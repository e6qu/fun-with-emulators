//! What nf_tables rules ([`crate::nftables`]) do to a connection, as
//! Linux's netfilter hooks run them on its first packet.
//!
//! - **The packet** is the connection's first: its IP and transport
//!   headers are made from its addresses and ports (a TCP one is a `SYN`)
//!   and `payload` expressions read them as Linux reads a packet's; its
//!   connection is new (`ct state new`, the original direction).
//! - **A hook** runs the base chains of the namespace's tables of the
//!   packet's family (and `inet`) that hang on it, in order of priority.
//!   A chain's rules run in order, each expression on the registers until
//!   one fails (`NFT_BREAK`) or a verdict ends it: `accept` goes on to the
//!   next chain, `drop` and `reject` end the hook; `jump`, `goto` and
//!   `return` move between the table's chains; the end of a base chain is
//!   its policy.
//! - **NAT chains** (`type nat`) run once per connection and kind, as
//!   Linux binds a connection's translation once: destination NAT on
//!   `prerouting` or `output`, source NAT on `postrouting` or `input`. The
//!   first chain that translates binds it.
//! - **Expressions** are those fwe evaluates ([`check`]); a rule with any
//!   other is refused when it is made.

use crate::nftables::{DATA_VALUE, Ruleset, Set, Table};
use fwe_abi::errno;

const NFTA_LIST_ELEM: u16 = 1;
const EXPR_NAME: u16 = 1;
const EXPR_DATA: u16 = 2;
const DATA_VERDICT: u16 = 2;
const VERDICT_CODE: u16 = 1;
const VERDICT_CHAIN: u16 = 2;
const VERDICT_CHAIN_ID: u16 = 3;
/// The type of a map's verdict data (`NFT_DATA_VERDICT`).
const NFT_DATA_VERDICT: u32 = 0xffff_ff00;

/// Verdict codes: Linux's `NF_DROP`, `NF_ACCEPT` and nf_tables' own.
const NF_DROP: i32 = 0;
const NF_ACCEPT: i32 = 1;
const NFT_CONTINUE: i32 = -1;
const NFT_BREAK: i32 = -2;
const NFT_JUMP: i32 = -3;
const NFT_GOTO: i32 = -4;
const NFT_RETURN: i32 = -5;

/// Netfilter's hooks (`NF_INET_*`).
pub const PREROUTING: u32 = 0;
pub const INPUT: u32 = 1;
pub const FORWARD: u32 = 2;
pub const OUTPUT: u32 = 3;
pub const POSTROUTING: u32 = 4;

/// The deepest chain a jump reaches (Linux's `NFT_JUMP_STACK_SIZE`).
const STACK: usize = 16;

/// `ct state` bits: established, related, new (`NF_CT_STATE_BIT`).
const CT_NEW: u32 = 1 << 3;

/// An interface a packet comes in on or goes out by.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Iface {
    pub index: u32,
    pub name: Vec<u8>,
    /// Its link kind (`veth`, `bridge`; empty for a loopback or the
    /// Mac's).
    pub kind: Vec<u8>,
    pub loopback: bool,
}

/// A connection's first packet, at a hook.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Packet {
    pub v6: bool,
    /// `IPPROTO_TCP` or `IPPROTO_UDP`.
    pub proto: u8,
    pub saddr: Vec<u8>,
    pub daddr: Vec<u8>,
    pub sport: u16,
    pub dport: u16,
    pub iif: Option<Iface>,
    pub oif: Option<Iface>,
    /// The connection's addresses and ports as first sent, before any
    /// translation in this namespace (`ct original`).
    pub orig: (Vec<u8>, Vec<u8>, u16, u16),
    /// Whether this namespace translated its destination already.
    pub dnat: bool,
    /// Its mark (`meta mark`), which rules set; none as it comes into a
    /// namespace.
    pub mark: u32,
}

/// What the namespace knows of addresses, for `fib` and `addrtype`.
pub trait Routes {
    /// Address `a`'s type here (`RTN_LOCAL`, `RTN_UNICAST`...).
    fn addr_type(&self, a: &[u8]) -> u8;
    /// The interface a packet to `a` leaves by.
    fn route(&self, a: &[u8]) -> Option<Iface>;
    /// The first address of interface `index` of the family of `v6`.
    fn addr_of(&self, index: u32, v6: bool) -> Option<Vec<u8>>;
}

/// A translation a rule binds a connection to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Nat {
    /// To this destination address and port (either kept if not given).
    Dnat(Option<Vec<u8>>, Option<u16>),
    /// From this source.
    Snat(Option<Vec<u8>>, Option<u16>),
    /// From the address of the interface it leaves by.
    Masquerade(Option<u16>),
    /// To this host itself: the address it came in on, at this port.
    Redirect(Option<u16>),
}

/// What a hook does with a packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// It goes on, translated so if a NAT chain bound it.
    Accept(Option<Nat>),
    /// It is dropped.
    Drop,
    /// It is rejected, the sender told with this error.
    Reject(i32),
}

/// One expression of a rule: its name and its attributes.
struct Expr<'a> {
    name: &'a [u8],
    attrs: Vec<(u16, &'a [u8])>,
}

impl<'a> Expr<'a> {
    fn get(&self, t: u16) -> Option<&'a [u8]> {
        self.attrs.iter().find(|(x, _)| *x == t).map(|(_, v)| *v)
    }
    fn u32(&self, t: u16) -> Option<u32> {
        self.get(t).and_then(be32)
    }
    /// A register attribute, as an offset into the registers' bytes.
    fn reg(&self, t: u16) -> Option<usize> {
        self.u32(t).and_then(reg_offset)
    }
}

fn be32(v: &[u8]) -> Option<u32> {
    v.get(..4).map(|b| u32::from_be_bytes(b.try_into().unwrap()))
}

fn attrs(b: &[u8]) -> Vec<(u16, &[u8])> {
    crate::netlink::attrs(b, 0).into_iter().map(|(t, v)| (t & 0x3fff, v)).collect()
}

/// The registers' bytes: `NFT_REG_1`..`NFT_REG_4` are 16 bytes each,
/// `NFT_REG32_00`..`NFT_REG32_15` the same space by 4 bytes; the verdict
/// register is kept apart.
const REGS: usize = 80;

/// Register number `r`'s offset into the registers' bytes.
fn reg_offset(r: u32) -> Option<usize> {
    match r {
        1..=4 => Some(r as usize * 16),
        8..=23 => Some(16 + (r as usize - 8) * 4),
        _ => None,
    }
}

/// A rule's expressions, as stored (`NFTA_RULE_EXPRESSIONS`' value).
fn exprs(list: &[u8]) -> Result<Vec<Expr<'_>>, i32> {
    let mut v = Vec::new();
    for (t, e) in attrs(list) {
        if t != NFTA_LIST_ELEM {
            return Err(errno::EINVAL);
        }
        let a = attrs(e);
        let name = a.iter().find(|(t, _)| *t == EXPR_NAME).map(|(_, v)| *v).ok_or(errno::EINVAL)?;
        let name = name.split(|&b| b == 0).next().unwrap_or_default();
        let data = a.iter().find(|(t, _)| *t == EXPR_DATA).map(|(_, v)| *v).unwrap_or_default();
        v.push(Expr { name, attrs: attrs(data) });
    }
    Ok(v)
}

/// Expression attributes (each kind's `NFTA_*`).
mod at {
    pub const IMM_DREG: u16 = 1;
    pub const IMM_DATA: u16 = 2;
    pub const CMP_SREG: u16 = 1;
    pub const CMP_OP: u16 = 2;
    pub const CMP_DATA: u16 = 3;
    pub const PAYLOAD_DREG: u16 = 1;
    pub const PAYLOAD_BASE: u16 = 2;
    pub const PAYLOAD_OFFSET: u16 = 3;
    pub const PAYLOAD_LEN: u16 = 4;
    pub const PAYLOAD_SREG: u16 = 5;
    pub const META_DREG: u16 = 1;
    pub const META_KEY: u16 = 2;
    pub const META_SREG: u16 = 3;
    pub const BITWISE_SREG: u16 = 1;
    pub const BITWISE_DREG: u16 = 2;
    pub const BITWISE_LEN: u16 = 3;
    pub const BITWISE_MASK: u16 = 4;
    pub const BITWISE_XOR: u16 = 5;
    pub const BITWISE_OP: u16 = 6;
    pub const BITWISE_DATA: u16 = 7;
    pub const BITWISE_SREG2: u16 = 8;
    pub const BYTEORDER_SREG: u16 = 1;
    pub const BYTEORDER_DREG: u16 = 2;
    pub const BYTEORDER_OP: u16 = 3;
    pub const BYTEORDER_LEN: u16 = 4;
    pub const BYTEORDER_SIZE: u16 = 5;
    pub const RANGE_SREG: u16 = 1;
    pub const RANGE_OP: u16 = 2;
    pub const RANGE_FROM: u16 = 3;
    pub const RANGE_TO: u16 = 4;
    pub const LOOKUP_SET: u16 = 1;
    pub const LOOKUP_SREG: u16 = 2;
    pub const LOOKUP_DREG: u16 = 3;
    pub const LOOKUP_SET_ID: u16 = 4;
    pub const LOOKUP_FLAGS: u16 = 5;
    pub const CT_DREG: u16 = 1;
    pub const CT_KEY: u16 = 2;
    pub const CT_DIRECTION: u16 = 3;
    pub const CT_SREG: u16 = 4;
    pub const NAT_TYPE: u16 = 1;
    pub const NAT_FAMILY: u16 = 2;
    pub const NAT_ADDR_MIN: u16 = 3;
    pub const NAT_PROTO_MIN: u16 = 5;
    pub const MASQ_PROTO_MIN: u16 = 2;
    pub const REDIR_PROTO_MIN: u16 = 1;
    pub const FIB_DREG: u16 = 1;
    pub const FIB_RESULT: u16 = 2;
    pub const FIB_FLAGS: u16 = 3;
    pub const REJECT_TYPE: u16 = 1;
    pub const XT_NAME: u16 = 1;
    pub const XT_REV: u16 = 2;
    pub const XT_INFO: u16 = 3;
}

/// The meta keys fwe has: length, protocol, mark, iif, oif, iifname,
/// oifname, iiftype, oiftype, nfproto, l4proto, pkttype, iifgroup,
/// oifgroup, prandom, iifkind, oifkind. (Not the socket's owner: fwe's
/// sockets do not carry it.)
const META_KEYS: [u32; 17] = [0, 1, 3, 4, 5, 6, 7, 8, 9, 15, 16, 19, 21, 22, 24, 26, 27];
/// The conntrack keys fwe has: state, direction, status, mark,
/// l3protocol, src, dst, protocol, proto-src, proto-dst, labels, zone,
/// ip saddr/daddr, ip6 saddr/daddr.
const CT_KEYS: [u32; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 14, 16, 17, 18, 19];

/// The xt extensions fwe acts on, through `nft_compat` (what
/// `iptables-nft` sends for what nf_tables has no expression of its own
/// for), with their revisions: a match, or a target (`target`).
pub fn xt_revisions(name: &[u8], target: bool) -> Option<&'static [u32]> {
    match (name, target) {
        (b"addrtype", false) => Some(&[0, 1]),
        (b"conntrack", false) => Some(&[1, 2, 3]),
        (b"comment", false) => Some(&[0]),
        (b"tcp", false) | (b"udp", false) => Some(&[0]),
        (b"MASQUERADE", true) | (b"REDIRECT", true) => Some(&[0]),
        (b"SNAT", true) | (b"DNAT", true) => Some(&[0, 1, 2]),
        (b"MARK", true) => Some(&[2]),
        _ => None,
    }
}

/// Whether a rule's expressions are each one fwe evaluates: `ENOENT` for
/// a kind it has none of (as Linux for one it has no module for),
/// `EOPNOTSUPP` for one that changes the packet or a key it does not
/// have.
pub fn check(list: &[u8]) -> Result<(), i32> {
    for e in exprs(list)? {
        match e.name {
            b"immediate" | b"cmp" | b"bitwise" | b"byteorder" | b"range" | b"lookup"
            | b"counter" | b"nat" | b"masq" | b"redir" | b"reject" => {}
            b"payload" => {
                if e.get(at::PAYLOAD_SREG).is_some()
                    || e.u32(at::PAYLOAD_BASE).is_none_or(|b| b > 2)
                {
                    return Err(errno::EOPNOTSUPP);
                }
            }
            b"meta" => {
                // Of what a rule sets, the mark.
                let key = e.u32(at::META_KEY);
                if e.get(at::META_SREG).is_some() && key != Some(3)
                    || key.is_none_or(|k| !META_KEYS.contains(&k))
                {
                    return Err(errno::EOPNOTSUPP);
                }
            }
            b"ct" => {
                if e.get(at::CT_SREG).is_some()
                    || e.u32(at::CT_KEY).is_none_or(|k| !CT_KEYS.contains(&k))
                {
                    return Err(errno::EOPNOTSUPP);
                }
            }
            b"fib" => {
                if e.u32(at::FIB_RESULT).is_none_or(|r| !(1..=3).contains(&r)) {
                    return Err(errno::EOPNOTSUPP);
                }
            }
            b"match" | b"target" => {
                let name =
                    e.get(at::XT_NAME).map(|v| v.split(|&b| b == 0).next().unwrap_or_default());
                let rev = e.u32(at::XT_REV).ok_or(errno::EINVAL)?;
                let revs =
                    name.and_then(|n| xt_revisions(n, e.name == b"target")).ok_or(errno::ENOENT)?;
                if !revs.contains(&rev) {
                    return Err(errno::EOPNOTSUPP);
                }
                if name == Some(b"conntrack") {
                    let info = e.get(at::XT_INFO).unwrap_or_default();
                    let flags = conntrack_flags(info, rev).ok_or(errno::EINVAL)?;
                    // State, protocol, addresses, ports, direction.
                    if flags & !(0x3f | 0xf00 | 0x1000 | 0x2000) != 0 {
                        return Err(errno::EOPNOTSUPP);
                    }
                }
            }
            _ => return Err(errno::ENOENT),
        }
    }
    Ok(())
}

/// The chains a rule's verdicts (and its verdict maps' elements are not
/// among them) name, by name.
pub fn chains_named(list: &[u8]) -> Vec<Vec<u8>> {
    let Ok(v) = exprs(list) else { return Vec::new() };
    v.iter()
        .filter(|e| e.name == b"immediate")
        .filter_map(|e| verdict_of(e.get(at::IMM_DATA)?).1)
        .collect()
}

/// The sets a rule looks things up in, by name.
pub fn sets_named(list: &[u8]) -> Vec<Vec<u8>> {
    let Ok(v) = exprs(list) else { return Vec::new() };
    v.iter()
        .filter(|e| e.name == b"lookup")
        .filter_map(|e| e.get(at::LOOKUP_SET).map(text))
        .collect()
}

fn text(v: &[u8]) -> Vec<u8> {
    v.split(|&b| b == 0).next().unwrap_or_default().to_vec()
}

/// A rule's expressions (or a map element's data, `elem`) with the ids a
/// batch gave its chains and sets (`NFTA_VERDICT_CHAIN_ID`,
/// `NFTA_LOOKUP_SET_ID`) put as the names they stand for, as Linux binds
/// them when the rule is made.
pub fn resolve_ids(
    list: &[u8],
    chain: &dyn Fn(u32) -> Option<Vec<u8>>,
    set: &dyn Fn(u32) -> Option<Vec<u8>>,
) -> Result<Vec<u8>, i32> {
    use crate::netlink::attr;
    let mut out = Vec::new();
    for (t, e) in crate::netlink::attrs(list, 0) {
        let mut el = Vec::new();
        let a = attrs(e);
        let name = a.iter().find(|(t, _)| *t == EXPR_NAME).map(|(_, v)| *v).unwrap_or_default();
        for (et, ev) in crate::netlink::attrs(e, 0) {
            if et & 0x3fff != EXPR_DATA {
                attr(&mut el, et, ev);
                continue;
            }
            let mut data = Vec::new();
            for (dt, dv) in crate::netlink::attrs(ev, 0) {
                let lookup = text(name) == b"lookup";
                match (lookup, dt & 0x3fff) {
                    (true, at::LOOKUP_SET_ID) => {
                        let id = be32(dv).ok_or(errno::EINVAL)?;
                        let mut s = set(id).ok_or(errno::ENOENT)?;
                        s.push(0);
                        attr(&mut data, at::LOOKUP_SET, &s);
                    }
                    // The name it carried with an id is the pattern an
                    // anonymous set was asked for under (`__set%d`).
                    (true, at::LOOKUP_SET) if inner_has(ev, at::LOOKUP_SET_ID) => {}
                    (false, at::IMM_DATA) if text(name) == b"immediate" => {
                        attr(&mut data, dt, &resolve_verdict(dv, chain)?);
                    }
                    _ => attr(&mut data, dt, dv),
                }
            }
            attr(&mut el, et, &data);
        }
        attr(&mut out, t, &el);
    }
    Ok(out)
}

fn inner_has(b: &[u8], t: u16) -> bool {
    attrs(b).iter().any(|(x, _)| *x == t)
}

/// A data attribute's value (`NFTA_DATA_*`) with a verdict's chain id put
/// as its name.
pub fn resolve_verdict(
    data: &[u8],
    chain: &dyn Fn(u32) -> Option<Vec<u8>>,
) -> Result<Vec<u8>, i32> {
    use crate::netlink::attr;
    let mut out = Vec::new();
    for (t, v) in crate::netlink::attrs(data, 0) {
        if t & 0x3fff != DATA_VERDICT {
            attr(&mut out, t, v);
            continue;
        }
        let mut vb = Vec::new();
        for (vt, vv) in crate::netlink::attrs(v, 0) {
            if vt & 0x3fff == VERDICT_CHAIN_ID {
                let id = be32(vv).ok_or(errno::EINVAL)?;
                let mut n = chain(id).ok_or(errno::ENOENT)?;
                n.push(0);
                attr(&mut vb, VERDICT_CHAIN, &n);
            } else {
                attr(&mut vb, vt, vv);
            }
        }
        attr(&mut out, t, &vb);
    }
    Ok(out)
}

/// A data attribute's verdict: its code and the chain it names.
fn verdict_of(data: &[u8]) -> (Option<i32>, Option<Vec<u8>>) {
    let Some(v) = attrs(data).into_iter().find(|(t, _)| *t == DATA_VERDICT).map(|(_, v)| v) else {
        return (None, None);
    };
    let va = attrs(v);
    let code =
        va.iter().find(|(t, _)| *t == VERDICT_CODE).and_then(|(_, v)| be32(v)).map(|c| c as i32);
    let chain = va.iter().find(|(t, _)| *t == VERDICT_CHAIN).map(|(_, v)| text(v));
    (code, chain)
}

/// A data attribute's value (`NFTA_DATA_VALUE`).
fn value_of(data: &[u8]) -> Option<&[u8]> {
    attrs(data).into_iter().find(|(t, _)| *t == DATA_VALUE).map(|(_, v)| v)
}

/// `xt_conntrack_mtinfo1`..`3`'s `match_flags`.
fn conntrack_flags(info: &[u8], rev: u32) -> Option<u16> {
    match rev {
        1 => info.get(146).map(|&b| u16::from(b)),
        _ => info.get(146..148).map(|b| u16::from_ne_bytes([b[0], b[1]])),
    }
}

/// The packet's network and transport headers.
struct Headers {
    nh: Vec<u8>,
    th: Vec<u8>,
}

fn headers(p: &Packet) -> Headers {
    let th = if p.proto == 6 {
        let mut t = vec![0u8; 20];
        t[0..2].copy_from_slice(&p.sport.to_be_bytes());
        t[2..4].copy_from_slice(&p.dport.to_be_bytes());
        // Data offset 5 words; `SYN`; a window.
        t[12] = 0x50;
        t[13] = 0x02;
        t[14..16].copy_from_slice(&64240u16.to_be_bytes());
        t
    } else {
        let mut t = vec![0u8; 8];
        t[0..2].copy_from_slice(&p.sport.to_be_bytes());
        t[2..4].copy_from_slice(&p.dport.to_be_bytes());
        t[4..6].copy_from_slice(&8u16.to_be_bytes());
        t
    };
    let nh = if p.v6 {
        let mut h = vec![0u8; 40];
        h[0] = 0x60;
        h[4..6].copy_from_slice(&(th.len() as u16).to_be_bytes());
        h[6] = p.proto;
        h[7] = 64;
        h[8..24].copy_from_slice(&fit::<16>(&p.saddr));
        h[24..40].copy_from_slice(&fit::<16>(&p.daddr));
        h
    } else {
        let mut h = vec![0u8; 20];
        h[0] = 0x45;
        h[2..4].copy_from_slice(&((20 + th.len()) as u16).to_be_bytes());
        h[6] = 0x40;
        h[8] = 64;
        h[9] = p.proto;
        h[12..16].copy_from_slice(&fit::<4>(&p.saddr));
        h[16..20].copy_from_slice(&fit::<4>(&p.daddr));
        h
    };
    Headers { nh, th }
}

fn fit<const N: usize>(a: &[u8]) -> [u8; N] {
    let mut b = [0u8; N];
    let n = a.len().min(N);
    b[..n].copy_from_slice(&a[..n]);
    b
}

/// An interface name as a register holds it (`IFNAMSIZ` bytes).
fn ifname(n: &[u8]) -> [u8; 16] {
    fit::<16>(n)
}

/// One run of a hook's rules over a packet.
struct Run<'a> {
    p: &'a Packet,
    h: Headers,
    routes: &'a dyn Routes,
    regs: [u8; REGS],
    nat: Option<Nat>,
    reject: i32,
    /// The packet's mark, as rules set it.
    mark: u32,
}

/// What an expression does: nothing more (`None`), a verdict and the
/// chain it names, or (`Err`) end the rule unmatched (`NFT_BREAK`).
type Step = Result<Option<(i32, Option<Vec<u8>>)>, ()>;

/// What a rule ends with.
enum End {
    Next,
    Verdict(i32, Option<Vec<u8>>),
}

impl Run<'_> {
    /// Store `v` at register offset `r`, the rest of its last 32-bit word
    /// zeroed (as Linux's `nft_reg_store8`..).
    fn store(&mut self, r: usize, v: &[u8]) -> bool {
        let end = r + v.len().div_ceil(4) * 4;
        if end > REGS {
            return false;
        }
        self.regs[r..end].fill(0);
        self.regs[r..r + v.len()].copy_from_slice(v);
        true
    }

    fn load(&self, r: usize, len: usize) -> Option<&[u8]> {
        self.regs.get(r..r + len)
    }

    /// Run one rule's expressions.
    fn rule(&mut self, t: &Table, list: &[u8]) -> End {
        let Ok(es) = exprs(list) else { return End::Next };
        for e in &es {
            match self.expr(t, e) {
                Ok(None) => {}
                Ok(Some((code, chain))) => return End::Verdict(code, chain),
                // The expression failed: the rule does not match.
                Err(()) => return End::Next,
            }
        }
        End::Next
    }

    /// Run one expression: a verdict it gives, or `Err` where the rule
    /// stops matching (`NFT_BREAK`).
    fn expr(&mut self, t: &Table, e: &Expr) -> Step {
        let p = self.p;
        match e.name {
            b"counter" => Ok(None),
            b"immediate" => {
                let data = e.get(at::IMM_DATA).ok_or(())?;
                if let (Some(code), chain) = verdict_of(data) {
                    return self.verdict(code, chain);
                }
                let r = e.reg(at::IMM_DREG).ok_or(())?;
                let v = value_of(data).ok_or(())?.to_vec();
                self.store(r, &v).then_some(None).ok_or(())
            }
            b"cmp" => {
                let r = e.reg(at::CMP_SREG).ok_or(())?;
                let data = value_of(e.get(at::CMP_DATA).ok_or(())?).ok_or(())?;
                let have = self.load(r, data.len()).ok_or(())?;
                let ord = have.cmp(data);
                let ok = match e.u32(at::CMP_OP).ok_or(())? {
                    0 => ord.is_eq(),
                    1 => ord.is_ne(),
                    2 => ord.is_lt(),
                    3 => ord.is_le(),
                    4 => ord.is_gt(),
                    5 => ord.is_ge(),
                    _ => return Err(()),
                };
                if ok { Ok(None) } else { Err(()) }
            }
            b"range" => {
                let r = e.reg(at::RANGE_SREG).ok_or(())?;
                let from = value_of(e.get(at::RANGE_FROM).ok_or(())?).ok_or(())?;
                let to = value_of(e.get(at::RANGE_TO).ok_or(())?).ok_or(())?;
                let have = self.load(r, from.len()).ok_or(())?;
                let inside = have >= from && have <= to;
                let want = e.u32(at::RANGE_OP).ok_or(())? == 0;
                if inside == want { Ok(None) } else { Err(()) }
            }
            b"payload" => {
                let base = e.u32(at::PAYLOAD_BASE).ok_or(())?;
                let off = e.u32(at::PAYLOAD_OFFSET).ok_or(())? as usize;
                let len = e.u32(at::PAYLOAD_LEN).ok_or(())? as usize;
                let r = e.reg(at::PAYLOAD_DREG).ok_or(())?;
                // (No link layer header: fwe's links carry no frames.)
                let src = match base {
                    1 => &self.h.nh,
                    2 => &self.h.th,
                    _ => return Err(()),
                };
                let v = src.get(off..off + len).ok_or(())?.to_vec();
                self.store(r, &v).then_some(None).ok_or(())
            }
            b"meta" if e.get(at::META_SREG).is_some() => {
                // `meta mark set`.
                let r = e.reg(at::META_SREG).ok_or(())?;
                let v = self.load(r, 4).ok_or(())?;
                self.mark = u32::from_ne_bytes(v.try_into().unwrap());
                Ok(None)
            }
            b"meta" => {
                let r = e.reg(at::META_DREG).ok_or(())?;
                let name_of = |i: &Option<Iface>| i.as_ref().map(|i| ifname(&i.name).to_vec());
                let v: Vec<u8> = match e.u32(at::META_KEY).ok_or(())? {
                    0 => ((self.h.nh.len() + self.h.th.len()) as u32).to_ne_bytes().to_vec(),
                    1 => (if p.v6 { 0x86ddu16 } else { 0x0800 }).to_be_bytes().to_vec(),
                    3 => self.mark.to_ne_bytes().to_vec(),
                    21 | 22 => 0u32.to_ne_bytes().to_vec(),
                    4 => p.iif.as_ref().ok_or(())?.index.to_ne_bytes().to_vec(),
                    5 => p.oif.as_ref().ok_or(())?.index.to_ne_bytes().to_vec(),
                    6 => name_of(&p.iif).ok_or(())?,
                    7 => name_of(&p.oif).ok_or(())?,
                    k @ (8 | 9) => {
                        let i = if k == 8 { &p.iif } else { &p.oif };
                        let ty: u16 = if i.as_ref().ok_or(())?.loopback { 772 } else { 1 };
                        ty.to_ne_bytes().to_vec()
                    }
                    15 => vec![if p.v6 { 10 } else { 2 }],
                    16 => vec![p.proto],
                    // `PACKET_HOST`.
                    19 => vec![0],
                    24 => (crate::shared::unique() as u32).to_ne_bytes().to_vec(),
                    k @ (26 | 27) => {
                        let i = if k == 26 { &p.iif } else { &p.oif };
                        ifname(&i.as_ref().ok_or(())?.kind).to_vec()
                    }
                    _ => return Err(()),
                };
                self.store(r, &v).then_some(None).ok_or(())
            }
            b"bitwise" => {
                let s = e.reg(at::BITWISE_SREG).ok_or(())?;
                let d = e.reg(at::BITWISE_DREG).ok_or(())?;
                let len = e.u32(at::BITWISE_LEN).ok_or(())? as usize;
                let src = self.load(s, len).ok_or(())?.to_vec();
                let out: Vec<u8> = match e.u32(at::BITWISE_OP).unwrap_or(0) {
                    0 => {
                        let mask = value_of(e.get(at::BITWISE_MASK).ok_or(())?).ok_or(())?;
                        let xor = value_of(e.get(at::BITWISE_XOR).ok_or(())?).ok_or(())?;
                        if mask.len() < len || xor.len() < len {
                            return Err(());
                        }
                        (0..len).map(|i| (src[i] & mask[i]) ^ xor[i]).collect()
                    }
                    op @ (1 | 2) => {
                        let shift = value_of(e.get(at::BITWISE_DATA).ok_or(())?)
                            .and_then(|v| v.get(..4))
                            .ok_or(())?;
                        let shift = u32::from_ne_bytes(shift.try_into().unwrap());
                        if shift >= 32 || !len.is_multiple_of(4) {
                            return Err(());
                        }
                        let words: Vec<u32> = src
                            .chunks(4)
                            .map(|c| u32::from_ne_bytes(c.try_into().unwrap()))
                            .collect();
                        let mut out = vec![0u32; words.len()];
                        let mut carry = 0u32;
                        if op == 1 {
                            for i in (0..words.len()).rev() {
                                out[i] = (words[i] << shift) | carry;
                                carry = words[i].checked_shr(32 - shift).unwrap_or(0);
                            }
                        } else {
                            for i in 0..words.len() {
                                out[i] = carry | (words[i] >> shift);
                                carry = words[i].checked_shl(32 - shift).unwrap_or(0);
                            }
                        }
                        out.iter().flat_map(|w| w.to_ne_bytes()).collect()
                    }
                    op @ (3..=5) => {
                        let s2 = e.reg(at::BITWISE_SREG2).ok_or(())?;
                        let other = self.load(s2, len).ok_or(())?.to_vec();
                        (0..len)
                            .map(|i| match op {
                                3 => src[i] & other[i],
                                4 => src[i] | other[i],
                                _ => src[i] ^ other[i],
                            })
                            .collect()
                    }
                    _ => return Err(()),
                };
                self.store(d, &out).then_some(None).ok_or(())
            }
            b"byteorder" => {
                let s = e.reg(at::BYTEORDER_SREG).ok_or(())?;
                let d = e.reg(at::BYTEORDER_DREG).ok_or(())?;
                let len = e.u32(at::BYTEORDER_LEN).ok_or(())? as usize;
                let size = e.u32(at::BYTEORDER_SIZE).ok_or(())? as usize;
                let _ = e.u32(at::BYTEORDER_OP);
                if !matches!(size, 2 | 4 | 8) {
                    return Err(());
                }
                // (Network order is big-endian, the host's little: either
                // way is a swap.)
                let mut v = self.load(s, len).ok_or(())?.to_vec();
                v.chunks_mut(size).for_each(|c| c.reverse());
                self.store(d, &v).then_some(None).ok_or(())
            }
            b"lookup" => {
                let name = e.get(at::LOOKUP_SET).map(text).ok_or(())?;
                let set = t.sets.iter().find(|s| s.name == name).ok_or(())?;
                let r = e.reg(at::LOOKUP_SREG).ok_or(())?;
                let key = self.load(r, set.key_len as usize).ok_or(())?.to_vec();
                let found = find_elem(set, &key);
                let inv = e.u32(at::LOOKUP_FLAGS).unwrap_or(0) & 1 != 0;
                if found.is_some() == inv {
                    return Err(());
                }
                if let (Some(dreg), Some(el)) = (e.u32(at::LOOKUP_DREG), found) {
                    let data = el.data.clone();
                    if set.data_type == NFT_DATA_VERDICT || dreg == 0 {
                        let (code, chain) = verdict_of(&data);
                        return self.verdict(code.ok_or(())?, chain);
                    }
                    let d = reg_offset(dreg).ok_or(())?;
                    let v = value_of(&data).ok_or(())?.to_vec();
                    return self.store(d, &v).then_some(None).ok_or(());
                }
                Ok(None)
            }
            b"ct" => {
                let r = e.reg(at::CT_DREG).ok_or(())?;
                // The original direction's addresses and ports, or the
                // reply's: from where the packet goes now, to where it
                // came from.
                let (os, od, osp, odp) = if e.u32(at::CT_DIRECTION) == Some(1) {
                    (&p.daddr, &p.saddr, &p.dport, &p.sport)
                } else {
                    (&p.orig.0, &p.orig.1, &p.orig.2, &p.orig.3)
                };
                let v: Vec<u8> = match e.u32(at::CT_KEY).ok_or(())? {
                    0 => CT_NEW.to_ne_bytes().to_vec(),
                    1 => vec![0],
                    // `IPS_DST_NAT` once translated here.
                    2 => (if p.dnat { 1u32 << 5 } else { 0 }).to_ne_bytes().to_vec(),
                    3 => 0u32.to_ne_bytes().to_vec(),
                    4 => vec![if p.v6 { 10 } else { 2 }],
                    5 | 16 | 18 => os.to_vec(),
                    6 | 17 | 19 => od.to_vec(),
                    7 => vec![p.proto],
                    8 => osp.to_be_bytes().to_vec(),
                    9 => odp.to_be_bytes().to_vec(),
                    10 => vec![0; 16],
                    14 => 0u16.to_ne_bytes().to_vec(),
                    _ => return Err(()),
                };
                self.store(r, &v).then_some(None).ok_or(())
            }
            b"fib" => {
                let r = e.reg(at::FIB_DREG).ok_or(())?;
                let flags = e.u32(at::FIB_FLAGS).unwrap_or(0);
                let a = if flags & 1 != 0 { &p.saddr } else { &p.daddr };
                let present = flags & 32 != 0;
                let v: Vec<u8> = match e.u32(at::FIB_RESULT).ok_or(())? {
                    3 => u32::from(self.routes.addr_type(a)).to_ne_bytes().to_vec(),
                    res => {
                        let mut oif = self.routes.route(a);
                        // Through the interface it came in on only.
                        if flags & 8 != 0
                            && oif.as_ref().map(|o| o.index) != p.iif.as_ref().map(|i| i.index)
                        {
                            oif = None;
                        }
                        match (res, present) {
                            (_, true) => vec![u8::from(oif.is_some())],
                            (1, _) => oif.map_or(0, |o| o.index).to_ne_bytes().to_vec(),
                            _ => ifname(&oif.map(|o| o.name).unwrap_or_default()).to_vec(),
                        }
                    }
                };
                self.store(r, &v).then_some(None).ok_or(())
            }
            b"nat" => {
                let addr = match e.reg(at::NAT_ADDR_MIN) {
                    Some(r) => Some(self.load(r, if p.v6 { 16 } else { 4 }).ok_or(())?.to_vec()),
                    None => None,
                };
                let port = match e.reg(at::NAT_PROTO_MIN) {
                    Some(r) => {
                        Some(u16::from_be_bytes(self.load(r, 2).ok_or(())?.try_into().unwrap()))
                    }
                    None => None,
                };
                let _ = e.u32(at::NAT_FAMILY);
                self.nat = Some(match e.u32(at::NAT_TYPE).ok_or(())? {
                    0 => Nat::Snat(addr, port),
                    _ => Nat::Dnat(addr, port),
                });
                Ok(Some((NF_ACCEPT, None)))
            }
            b"masq" | b"redir" => {
                let t = if e.name == b"masq" { at::MASQ_PROTO_MIN } else { at::REDIR_PROTO_MIN };
                let port = match e.reg(t) {
                    Some(r) => {
                        Some(u16::from_be_bytes(self.load(r, 2).ok_or(())?.try_into().unwrap()))
                    }
                    None => None,
                };
                self.nat = Some(if e.name == b"masq" {
                    Nat::Masquerade(port)
                } else {
                    Nat::Redirect(port)
                });
                Ok(Some((NF_ACCEPT, None)))
            }
            b"reject" => {
                // A TCP reset refuses; an ICMP error says unreachable.
                self.reject = if e.u32(at::REJECT_TYPE) == Some(1) {
                    errno::ECONNREFUSED
                } else {
                    errno::EHOSTUNREACH
                };
                Ok(Some((NF_DROP, None)))
            }
            b"match" => {
                let name = e.get(at::XT_NAME).map(text).ok_or(())?;
                let rev = e.u32(at::XT_REV).ok_or(())?;
                let info = e.get(at::XT_INFO).unwrap_or_default();
                if self.xt_match(&name, rev, info)? { Ok(None) } else { Err(()) }
            }
            b"target" => {
                let name = e.get(at::XT_NAME).map(text).ok_or(())?;
                let rev = e.u32(at::XT_REV).ok_or(())?;
                let info = e.get(at::XT_INFO).unwrap_or_default();
                if name == b"MARK" {
                    // `xt_mark_tginfo2`: the mark and the bits it sets; the
                    // packet goes on (`XT_CONTINUE`).
                    let w = |o: usize| {
                        info.get(o..o + 4).map(|b| u32::from_ne_bytes(b.try_into().unwrap()))
                    };
                    let (mark, mask) = (w(0).ok_or(())?, w(4).ok_or(())?);
                    self.mark = (self.mark & !mask) ^ mark;
                    return Ok(None);
                }
                self.nat = Some(xt_target(&name, rev, info, p.v6).ok_or(())?);
                Ok(Some((NF_ACCEPT, None)))
            }
            _ => Err(()),
        }
    }

    fn verdict(&mut self, code: i32, chain: Option<Vec<u8>>) -> Step {
        match code {
            NFT_CONTINUE => Ok(None),
            NFT_BREAK => Err(()),
            c => Ok(Some((c, chain))),
        }
    }

    /// An xt match (`iptables`' `-m`).
    fn xt_match(&self, name: &[u8], rev: u32, info: &[u8]) -> Result<bool, ()> {
        let p = self.p;
        let u16_at =
            |o: usize| info.get(o..o + 2).map(|b| u16::from_ne_bytes([b[0], b[1]])).ok_or(());
        match name {
            b"comment" => Ok(true),
            b"tcp" | b"udp" => {
                // `xt_tcp`/`xt_udp`: source and destination port ranges,
                // then (tcp) option, flag mask and compare, then invert
                // flags.
                let want = if name == b"tcp" { 6 } else { 17 };
                if p.proto != want {
                    return Ok(false);
                }
                let (s0, s1, d0, d1) = (u16_at(0)?, u16_at(2)?, u16_at(4)?, u16_at(6)?);
                let inv = if name == b"tcp" {
                    *info.get(11).ok_or(())?
                } else {
                    *info.get(8).ok_or(())?
                };
                let s = (s0..=s1).contains(&p.sport) != (inv & 1 != 0);
                let d = (d0..=d1).contains(&p.dport) != (inv & 2 != 0);
                if name == b"tcp" {
                    let (mask, cmp) = (*info.get(9).ok_or(())?, *info.get(10).ok_or(())?);
                    let flags = 0x02u8;
                    let f = (flags & mask == cmp) != (inv & 4 != 0);
                    return Ok(s && d && f);
                }
                Ok(s && d)
            }
            b"addrtype" => {
                // Revision 0: source and destination masks, invert flags
                // apart; 1 (`xt_addrtype_info_v1`): source, destination,
                // flags.
                let (src, dst, flags) = if rev == 0 {
                    let w = |o: usize| {
                        info.get(o..o + 4)
                            .map(|b| u32::from_ne_bytes(b.try_into().unwrap()))
                            .ok_or(())
                    };
                    let (s, d, is, id) = (w(0)?, w(4)?, w(8)?, w(12)?);
                    (s as u16, d as u16, u32::from(is != 0) | u32::from(id != 0) << 1)
                } else {
                    let f = info
                        .get(4..8)
                        .map(|b| u32::from_ne_bytes(b.try_into().unwrap()))
                        .ok_or(())?;
                    (u16_at(0)?, u16_at(2)?, f)
                };
                let ty = |a: &[u8]| 1u16 << self.routes.addr_type(a);
                let mut ok = true;
                if src != 0 {
                    ok &= (ty(&p.saddr) & src != 0) != (flags & 1 != 0);
                }
                if dst != 0 {
                    ok &= (ty(&p.daddr) & dst != 0) != (flags & 2 != 0);
                }
                Ok(ok)
            }
            b"conntrack" => {
                let flags = conntrack_flags(info, rev).ok_or(())?;
                let (inv, state) = if rev == 1 {
                    (u16::from(*info.get(147).ok_or(())?), u16::from(*info.get(148).ok_or(())?))
                } else {
                    (u16_at(148)?, u16_at(150)?)
                };
                let (os, od, osp, odp) = &p.orig;
                let ip = |o: usize| info.get(o..o + if p.v6 { 16 } else { 4 }).ok_or(());
                let masked = |a: &[u8], addr: &[u8], mask: &[u8]| {
                    a.iter().zip(addr).zip(mask).all(|((x, y), m)| x & m == y & m)
                };
                let port = |o: usize| u16_at(o).map(u16::from_be);
                let mut ok = true;
                let mut test = |bit: u16, hit: bool| {
                    if flags & bit != 0 {
                        ok &= hit != (inv & bit != 0);
                    }
                };
                // A new connection's state; untracked, SNAT and DNAT bits.
                test(1, state & (CT_NEW as u16) != 0);
                test(2, u16_at(136)? == u16::from(p.proto));
                test(4, masked(os, ip(0)?, ip(16)?));
                test(8, masked(od, ip(32)?, ip(48)?));
                // The reply's source is where it was sent; its
                // destination, where it came from.
                test(16, masked(&p.daddr, ip(64)?, ip(80)?));
                test(32, masked(&p.saddr, ip(96)?, ip(112)?));
                let range = |lo: u16, hi: Option<u16>, v: u16| v >= lo && v <= hi.unwrap_or(lo);
                let high = |o: usize| if rev == 3 { port(o).ok() } else { None };
                test(0x100, range(port(138)?, high(154), *osp));
                test(0x200, range(port(140)?, high(156), *odp));
                test(0x400, range(port(142)?, high(158), p.dport));
                test(0x800, range(port(144)?, high(160), p.sport));
                // The original direction.
                test(0x1000, info.get(if rev == 1 { 149 } else { 152 }).is_some());
                Ok(ok)
            }
            _ => Err(()),
        }
    }
}

/// An xt NAT target (`iptables`' `-j`): `MASQUERADE` and `REDIRECT`
/// (`nf_nat_ipv4_multi_range_compat`, `nf_nat_range` for IPv6), `SNAT`
/// and `DNAT` (that, `nf_nat_range`, `nf_nat_range2`).
fn xt_target(name: &[u8], rev: u32, info: &[u8], v6: bool) -> Option<Nat> {
    let u32_at = |o: usize| info.get(o..o + 4).map(|b| u32::from_ne_bytes(b.try_into().unwrap()));
    let port_at = |o: usize| info.get(o..o + 2).map(|b| u16::from_be_bytes([b[0], b[1]]));
    // (flags, address, port), from either layout.
    let range = || -> Option<(u32, Option<Vec<u8>>, Option<u16>)> {
        if rev == 0 && !v6 {
            let flags = u32_at(4)?;
            let addr = (flags & 1 != 0).then(|| info[8..12].to_vec());
            let port = if flags & 2 != 0 { port_at(16) } else { None };
            Some((flags, addr, port))
        } else {
            let flags = u32_at(0)?;
            let n = if v6 { 16 } else { 4 };
            let addr = (flags & 1 != 0).then(|| info.get(4..4 + n).map(<[u8]>::to_vec)).flatten();
            let port = if flags & 2 != 0 { port_at(36) } else { None };
            Some((flags, addr, port))
        }
    };
    let (_, addr, port) = range()?;
    match name {
        b"MASQUERADE" => Some(Nat::Masquerade(port)),
        b"REDIRECT" => Some(Nat::Redirect(port)),
        b"SNAT" => Some(Nat::Snat(addr, port)),
        b"DNAT" => Some(Nat::Dnat(addr, port)),
        _ => None,
    }
}

/// The element of `set` that holds `key`: an equal key, or, in an
/// interval set, a range holding it (one with an end key, or one that
/// starts at an element and ends at the next marked as an interval's
/// end).
fn find_elem<'s>(set: &'s Set, key: &[u8]) -> Option<&'s crate::nftables::Elem> {
    const INTERVAL: u32 = 0x4;
    if set.flags & INTERVAL == 0 {
        return set.elems.iter().find(|e| e.key == key);
    }
    if let Some(e) = set
        .elems
        .iter()
        .find(|e| !e.key_end.is_empty() && e.key[..] <= *key && *key <= e.key_end[..])
    {
        return Some(e);
    }
    // Ranges as start and end elements: the greatest start at or below
    // the key, unless it is an end.
    let mut sorted: Vec<&crate::nftables::Elem> =
        set.elems.iter().filter(|e| e.key_end.is_empty()).collect();
    sorted.sort_by(|a, b| a.key.cmp(&b.key));
    let below = sorted.into_iter().rev().find(|e| e.key[..] <= *key)?;
    (below.flags & 1 == 0).then_some(below)
}

/// Run hook `hook` of ruleset `rs` over packet `p`: its filter chains,
/// and its NAT chains if `nat` (the connection's translation of that kind
/// is not bound yet).
pub fn hook(rs: &Ruleset, hook: u32, p: &mut Packet, nat: bool, routes: &dyn Routes) -> Outcome {
    let fam = if p.v6 { crate::nftables::IPV6 } else { crate::nftables::IPV4 };
    let mut chains: Vec<(i32, usize, usize)> = Vec::new();
    for (ti, t) in rs.tables.iter().enumerate() {
        // A dormant table's chains hang on no hook.
        if t.flags & 1 != 0 || (t.family != fam && t.family != crate::nftables::INET) {
            continue;
        }
        for (ci, c) in t.chains.iter().enumerate() {
            if let Some(h) = &c.hook
                && h.num == hook
            {
                chains.push((h.priority, ti, ci));
            }
        }
    }
    chains.sort_by_key(|c| c.0);
    let seen: &Packet = p;
    let mut run = Run {
        p: seen,
        h: headers(seen),
        routes,
        regs: [0; REGS],
        nat: None,
        reject: 0,
        mark: seen.mark,
    };
    let mut bound: Option<Nat> = None;
    let mut outcome = None;
    for (_, ti, ci) in chains {
        let t = &rs.tables[ti];
        let is_nat = t.chains[ci].kind == b"nat";
        if is_nat && (!nat || bound.is_some()) {
            continue;
        }
        run.nat = None;
        match chain(&mut run, t, ci) {
            NF_ACCEPT => {
                if is_nat && run.nat.is_some() {
                    bound = run.nat.take();
                }
            }
            _ if run.reject != 0 => {
                outcome = Some(Outcome::Reject(run.reject));
                break;
            }
            _ => {
                outcome = Some(Outcome::Drop);
                break;
            }
        }
    }
    let mark = run.mark;
    p.mark = mark;
    outcome.unwrap_or(Outcome::Accept(bound))
}

/// Run base chain `ci` of table `t`: its verdict, `NF_ACCEPT` or
/// `NF_DROP`.
fn chain(run: &mut Run, t: &Table, ci: usize) -> i32 {
    let mut stack: Vec<(usize, usize)> = Vec::new();
    let (mut c, mut r) = (ci, 0usize);
    loop {
        let Some(rule) = t.chains[c].rules.get(r) else {
            // The end of a chain: back to the one that jumped here, or the
            // base chain's policy.
            match stack.pop() {
                Some((pc, pr)) => {
                    (c, r) = (pc, pr);
                    continue;
                }
                None => return t.chains[ci].policy as i32,
            }
        };
        run.regs = [0; REGS];
        match run.rule(t, &rule.exprs) {
            End::Next => r += 1,
            End::Verdict(code, target) => match code {
                NF_ACCEPT | NF_DROP => return code,
                NFT_RETURN => match stack.pop() {
                    Some((pc, pr)) => (c, r) = (pc, pr),
                    None => return t.chains[ci].policy as i32,
                },
                NFT_JUMP | NFT_GOTO => {
                    let Some(to) = target.and_then(|n| t.chains.iter().position(|x| x.name == n))
                    else {
                        return NF_DROP;
                    };
                    if code == NFT_JUMP {
                        if stack.len() >= STACK {
                            return NF_DROP;
                        }
                        stack.push((c, r + 1));
                    }
                    (c, r) = (to, 0);
                }
                // A queue, a stolen packet or another code: not one fwe
                // has, so the packet goes no further.
                _ => return NF_DROP,
            },
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::netlink::attr;
    use crate::nftables::{Chain, Hook, Rule};

    /// `RTN_LOCAL`, as an address's type.
    const RTN_LOCAL: u8 = 2;

    struct NoRoutes;
    impl Routes for NoRoutes {
        fn addr_type(&self, a: &[u8]) -> u8 {
            if a == [10, 0, 0, 1] { RTN_LOCAL } else { 1 }
        }
        fn route(&self, _: &[u8]) -> Option<Iface> {
            None
        }
        fn addr_of(&self, _: u32, _: bool) -> Option<Vec<u8>> {
            None
        }
    }

    pub(crate) fn expr(name: &str, data: &[u8]) -> Vec<u8> {
        let mut e = Vec::new();
        let mut n = name.as_bytes().to_vec();
        n.push(0);
        attr(&mut e, EXPR_NAME, &n);
        attr(&mut e, EXPR_DATA | 0x8000, data);
        let mut out = Vec::new();
        attr(&mut out, NFTA_LIST_ELEM | 0x8000, &e);
        out
    }

    fn be(v: u32) -> [u8; 4] {
        v.to_be_bytes()
    }

    fn value(v: &[u8]) -> Vec<u8> {
        let mut d = Vec::new();
        attr(&mut d, DATA_VALUE, v);
        d
    }

    /// `ip daddr == addr` into register 1.
    pub(crate) fn daddr_is(addr: [u8; 4]) -> Vec<u8> {
        let mut p = Vec::new();
        attr(&mut p, at::PAYLOAD_DREG, &be(1));
        attr(&mut p, at::PAYLOAD_BASE, &be(1));
        attr(&mut p, at::PAYLOAD_OFFSET, &be(16));
        attr(&mut p, at::PAYLOAD_LEN, &be(4));
        let mut c = Vec::new();
        attr(&mut c, at::CMP_SREG, &be(1));
        attr(&mut c, at::CMP_OP, &be(0));
        attr(&mut c, at::CMP_DATA | 0x8000, &value(&addr));
        [expr("payload", &p), expr("cmp", &c)].concat()
    }

    /// `dnat to addr:port` through registers 1 and 2.
    pub(crate) fn dnat(addr: [u8; 4], port: u16) -> Vec<u8> {
        let mut i1 = Vec::new();
        attr(&mut i1, at::IMM_DREG, &be(1));
        attr(&mut i1, at::IMM_DATA | 0x8000, &value(&addr));
        let mut i2 = Vec::new();
        attr(&mut i2, at::IMM_DREG, &be(2));
        attr(&mut i2, at::IMM_DATA | 0x8000, &value(&port.to_be_bytes()));
        let mut n = Vec::new();
        attr(&mut n, at::NAT_TYPE, &be(1));
        attr(&mut n, at::NAT_FAMILY, &be(2));
        attr(&mut n, at::NAT_ADDR_MIN, &be(1));
        attr(&mut n, at::NAT_PROTO_MIN, &be(2));
        [expr("immediate", &i1), expr("immediate", &i2), expr("nat", &n)].concat()
    }

    fn verdict(code: i32, chain: Option<&str>) -> Vec<u8> {
        let mut v = Vec::new();
        attr(&mut v, VERDICT_CODE, &(code as u32).to_be_bytes());
        if let Some(c) = chain {
            let mut n = c.as_bytes().to_vec();
            n.push(0);
            attr(&mut v, VERDICT_CHAIN, &n);
        }
        let mut d = Vec::new();
        attr(&mut d, DATA_VERDICT | 0x8000, &v);
        let mut i = Vec::new();
        attr(&mut i, at::IMM_DREG, &be(0));
        attr(&mut i, at::IMM_DATA | 0x8000, &d);
        expr("immediate", &i)
    }

    pub(crate) fn base(
        name: &str,
        kind: &str,
        hook: u32,
        priority: i32,
        policy: u32,
        rules: Vec<Vec<u8>>,
    ) -> Chain {
        Chain {
            name: name.into(),
            hook: Some(Hook { num: hook, priority, dev: Vec::new() }),
            policy,
            kind: kind.into(),
            rules: rules.into_iter().map(|exprs| Rule { exprs, ..Rule::default() }).collect(),
            ..Chain::default()
        }
    }

    fn packet(daddr: [u8; 4], dport: u16) -> Packet {
        Packet {
            proto: 6,
            saddr: vec![10, 0, 0, 9],
            daddr: daddr.to_vec(),
            sport: 40000,
            dport,
            ..Packet::default()
        }
    }

    /// A DNAT rule reached through a jump binds the connection; a filter
    /// chain's drop policy ends it unless a rule accepts it; the first
    /// NAT chain that translates wins.
    #[test]
    fn rules_translate_and_filter_a_connection() {
        let jump_to = verdict(NFT_JUMP, Some("DOCKER"));
        let nat = Table {
            family: crate::nftables::IPV4,
            name: b"nat".to_vec(),
            chains: vec![
                base("OUTPUT", "nat", OUTPUT, -100, 1, vec![jump_to]),
                Chain {
                    name: b"DOCKER".to_vec(),
                    rules: vec![Rule {
                        exprs: [daddr_is([127, 0, 0, 11]), dnat([127, 0, 0, 11], 5353)].concat(),
                        ..Rule::default()
                    }],
                    ..Chain::default()
                },
                base("LATER", "nat", OUTPUT, 0, 1, vec![dnat([1, 1, 1, 1], 1)]),
            ],
            ..Table::default()
        };
        let filter = Table {
            family: crate::nftables::INET,
            name: b"filter".to_vec(),
            chains: vec![base(
                "output",
                "filter",
                OUTPUT,
                0,
                0,
                vec![[daddr_is([127, 0, 0, 11]), verdict(NF_ACCEPT, None)].concat()],
            )],
            ..Table::default()
        };
        let rs = Ruleset { tables: vec![nat, filter], ..Ruleset::default() };
        for e in [&rs.tables[0].chains[1].rules[0].exprs, &rs.tables[1].chains[0].rules[0].exprs] {
            assert_eq!(check(e), Ok(()));
        }
        assert_eq!(
            hook(&rs, OUTPUT, &mut packet([127, 0, 0, 11], 53), true, &NoRoutes),
            Outcome::Accept(Some(Nat::Dnat(Some(vec![127, 0, 0, 11]), Some(5353))))
        );
        // Bound before: the NAT chains are not run again.
        assert_eq!(
            hook(&rs, OUTPUT, &mut packet([127, 0, 0, 11], 53), false, &NoRoutes),
            Outcome::Accept(None)
        );
        // Elsewhere: the later NAT chain translates, the filter drops it.
        assert_eq!(
            hook(&rs, OUTPUT, &mut packet([10, 0, 0, 2], 80), true, &NoRoutes),
            Outcome::Drop
        );
        let mut only_nat = rs.clone();
        only_nat.tables.pop();
        assert_eq!(
            hook(&only_nat, OUTPUT, &mut packet([10, 0, 0, 2], 80), true, &NoRoutes),
            Outcome::Accept(Some(Nat::Dnat(Some(vec![1, 1, 1, 1]), Some(1))))
        );
        assert_eq!(check(&expr("osf", &[])), Err(errno::ENOENT));
    }

    /// iptables' `-m addrtype --dst-type LOCAL` and `-j MASQUERADE`, as
    /// `nft_compat` carries them.
    #[test]
    fn xt_extensions_match_and_translate() {
        let mut m = Vec::new();
        attr(&mut m, at::XT_NAME, b"addrtype\0");
        attr(&mut m, at::XT_REV, &be(1));
        let mut info = vec![0u8; 8];
        info[2..4].copy_from_slice(&(1u16 << RTN_LOCAL).to_ne_bytes());
        attr(&mut m, at::XT_INFO, &info);
        let mut t = Vec::new();
        attr(&mut t, at::XT_NAME, b"MASQUERADE\0");
        attr(&mut t, at::XT_REV, &be(0));
        attr(
            &mut t,
            at::XT_INFO,
            &[1, 0, 0, 0].iter().copied().chain([0; 16]).collect::<Vec<u8>>(),
        );
        let rule = [expr("match", &m), expr("target", &t)].concat();
        assert_eq!(check(&rule), Ok(()));
        let rs = Ruleset {
            tables: vec![Table {
                family: crate::nftables::IPV4,
                chains: vec![base("POSTROUTING", "nat", POSTROUTING, 100, 1, vec![rule])],
                ..Table::default()
            }],
            ..Ruleset::default()
        };
        assert_eq!(
            hook(&rs, POSTROUTING, &mut packet([10, 0, 0, 1], 80), true, &NoRoutes),
            Outcome::Accept(Some(Nat::Masquerade(None)))
        );
        assert_eq!(
            hook(&rs, POSTROUTING, &mut packet([10, 0, 0, 2], 80), true, &NoRoutes),
            Outcome::Accept(None)
        );
    }
}
