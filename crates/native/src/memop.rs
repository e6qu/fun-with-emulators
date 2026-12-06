//! One AArch64 load or store carried out for the program, on memory reached
//! through [`Memory`] rather than at the address the program named.
//!
//! A host page of the guest's whose 4 KiB parts differ in what they allow
//! has the strictest of their protections on the host (`small_pages` in the
//! kernel crate), so an access one part allows can fault. fwe then finds
//! the instruction that faulted, works out what it reads or writes, checks
//! that each byte it touches allows it, and does it here through a second
//! mapping of the page that is fwe's to read and write. The program's
//! registers are changed as the instruction would have changed them and
//! its `pc` moved past it.
//!
//! Every load and store a program runs at EL0 is known: single registers
//! (immediate, unscaled, pre- and post-indexed, unprivileged, register
//! offset; general and SIMD), pairs, literal loads, the exclusive and
//! ordered forms, compare-and-swap (pairs too), the atomic memory
//! operations, SIMD structures (multiple, single, replicated) and `DC ZVA`.
//! Pointer-authenticated loads (`LDRAA`, `LDRAB`) are not ([`emulate`]
//! returns `Ok(false)`), nor what no Apple CPU runs (memory tagging,
//! `LD64B`, the memory copy and set instructions).
//!
//! An exclusive pair is kept in a [`Monitor`]: the load notes the address
//! and the value it read, and the store succeeds as a compare-and-swap
//! against that value, as QEMU's emulation of exclusives does. A store
//! whose exclusive load fwe did not carry out fails, and the program's loop
//! tries again.

use fwe_kernel::Regs;

/// What an atomic memory operation does with its operand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AtomicOp {
    Add,
    /// AND with the operand's complement (`LDCLR`).
    Clr,
    Eor,
    /// OR (`LDSET`).
    Set,
    Smax,
    Smin,
    Umax,
    Umin,
    Swp,
}

impl AtomicOp {
    /// The new value from `old` and `operand`, both of `size` bytes.
    pub fn apply(self, old: u64, operand: u64, size: usize) -> u64 {
        let bits = size as u32 * 8;
        let sext =
            |v: u64| if bits == 64 { v as i64 } else { ((v << (64 - bits)) as i64) >> (64 - bits) };
        let mask = if bits == 64 { u64::MAX } else { (1 << bits) - 1 };
        let v = match self {
            AtomicOp::Add => old.wrapping_add(operand),
            AtomicOp::Clr => old & !operand,
            AtomicOp::Eor => old ^ operand,
            AtomicOp::Set => old | operand,
            AtomicOp::Smax => {
                if sext(old) >= sext(operand) {
                    old
                } else {
                    operand
                }
            }
            AtomicOp::Smin => {
                if sext(old) <= sext(operand) {
                    old
                } else {
                    operand
                }
            }
            AtomicOp::Umax => (old & mask).max(operand & mask),
            AtomicOp::Umin => (old & mask).min(operand & mask),
            AtomicOp::Swp => operand,
        };
        v & mask
    }
}

/// The memory an emulated access goes to. Addresses are the program's.
pub trait Memory {
    /// Whether the `len` bytes from `addr` can be read, and written too if
    /// `write`: `Err` with the first that cannot.
    fn check(&mut self, addr: u64, len: u64, write: bool) -> Result<(), u64>;
    /// Read `buf.len()` bytes from `addr`: single-copy atomic when the
    /// length is 1, 2, 4, 8 or 16 and `addr` is aligned to it.
    fn read(&mut self, addr: u64, buf: &mut [u8]);
    /// Write `data` at `addr`, single-copy atomic as [`Memory::read`] is.
    fn write(&mut self, addr: u64, data: &[u8]);
    /// Atomically replace the `size` bytes at `addr` (aligned) by
    /// `op.apply(old, operand)`: the old value.
    fn rmw(&mut self, addr: u64, size: usize, op: AtomicOp, operand: u64) -> u64;
    /// Atomically replace the `size` bytes at `addr` (aligned; 1 to 16) by
    /// `new` if they hold `expected`: the old value.
    fn cas(&mut self, addr: u64, size: usize, expected: u128, new: u128) -> u128;
}

/// A thread's exclusive monitor, as fwe keeps it for the exclusive loads it
/// carries out: the address, length and value read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Monitor {
    pub held: Option<(u64, usize, u128)>,
}

/// Why an access was not made: the first byte not allowed, or an address
/// not aligned as the instruction requires (`SIGBUS` on Linux).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fault {
    pub addr: u64,
    pub alignment: bool,
}

/// What a single-register access moves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reg {
    /// A general register: zero-extended (`signed` 0), or sign-extended to
    /// 64 bits (`signed` 64) or to 32 (`signed` 32, the upper half zero).
    X { signed: u8 },
    /// A SIMD and floating-point register, the rest of it zeroed on a load.
    V,
}

/// A carried-out instruction's ordering: acquire after a load, release
/// before a store.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Order {
    Plain,
    Acquire,
    Release,
    Both,
}

fn fence_before(o: Order) {
    if matches!(o, Order::Release | Order::Both) {
        std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
    }
}

fn fence_after(o: Order) {
    if matches!(o, Order::Acquire | Order::Both) {
        std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
    }
}

/// The value of `imm`'s low `bits` bits, sign-extended.
fn sext(imm: u32, bits: u32) -> i64 {
    ((u64::from(imm) << (64 - bits)) as i64) >> (64 - bits)
}

/// A field of `insn`.
fn field(insn: u32, at: u32, bits: u32) -> u32 {
    (insn >> at) & ((1 << bits) - 1)
}

/// General register `n` as a data operand: register 31 is `xzr`.
fn xr(regs: &Regs, n: u32) -> u64 {
    if n == 31 { 0 } else { regs.x[n as usize] }
}

/// Set general register `n` (register 31, `xzr`, is left alone).
fn xw(regs: &mut Regs, n: u32, v: u64) {
    if n != 31 {
        regs.x[n as usize] = v;
    }
}

/// Base register `n`: register 31 is `sp`.
fn base(regs: &Regs, n: u32) -> u64 {
    if n == 31 { regs.sp } else { regs.x[n as usize] }
}

fn set_base(regs: &mut Regs, n: u32, v: u64) {
    if n == 31 {
        regs.sp = v;
    } else {
        regs.x[n as usize] = v;
    }
}

fn mask(bytes: usize) -> u128 {
    if bytes >= 16 { u128::MAX } else { (1u128 << (bytes * 8)) - 1 }
}

fn read_value(mem: &mut impl Memory, addr: u64, bytes: usize) -> u128 {
    let mut b = [0u8; 16];
    mem.read(addr, &mut b[..bytes]);
    u128::from_le_bytes(b)
}

fn write_value(mem: &mut impl Memory, addr: u64, bytes: usize, v: u128) {
    mem.write(addr, &v.to_le_bytes()[..bytes]);
}

/// A loaded value of `bytes` bytes in register form `r`.
fn extend(v: u128, bytes: usize, r: Reg) -> u128 {
    match r {
        Reg::V => v & mask(bytes),
        Reg::X { signed: 0 } => v & mask(bytes),
        Reg::X { signed } => {
            let bits = bytes as u32 * 8;
            let s = ((v as u64) << (64 - bits)) as i64 >> (64 - bits);
            if signed == 32 { u128::from(s as u64 & 0xffff_ffff) } else { u128::from(s as u64) }
        }
    }
}

fn reg_read(regs: &Regs, r: Reg, n: u32) -> u128 {
    match r {
        Reg::X { .. } => u128::from(xr(regs, n)),
        Reg::V => regs.fp.v[n as usize],
    }
}

fn reg_write(regs: &mut Regs, r: Reg, n: u32, v: u128) {
    match r {
        Reg::X { .. } => xw(regs, n, v as u64),
        Reg::V => regs.fp.v[n as usize] = v,
    }
}

/// Whether `addr` is aligned to `bytes`.
fn aligned(addr: u64, bytes: usize) -> bool {
    addr.is_multiple_of(bytes as u64)
}

/// Carry out load or store `insn`, at `pc` (`regs.pc`), on `mem`: the
/// registers as it leaves them and `pc` past it (`Ok(true)`); `Ok(false)`
/// for an instruction that is no load or store of those known; a fault
/// for one whose bytes `mem` does not allow, with nothing changed. `zva` is
/// the size of the block `DC ZVA` zeroes.
pub fn emulate(
    insn: u32,
    regs: &mut Regs,
    mem: &mut impl Memory,
    mon: &mut Monitor,
    zva: u64,
) -> Result<bool, Fault> {
    let done = if insn & 0x3b00_0000 == 0x1800_0000 {
        literal(insn, regs, mem)?
    } else if insn & 0x3a00_0000 == 0x2800_0000 {
        pair(insn, regs, mem)?
    } else if insn & 0x3f00_0000 == 0x0800_0000 {
        exclusive(insn, regs, mem, mon)?
    } else if insn & 0x3f20_0c00 == 0x1900_0000 {
        rcpc_unscaled(insn, regs, mem)?
    } else if insn & 0x3800_0000 == 0x3800_0000
        && insn & 0x0100_0000 == 0
        && insn & 0x0020_0000 != 0
    {
        match field(insn, 10, 2) {
            0b00 if field(insn, 26, 1) == 0 => atomic(insn, regs, mem)?,
            0b10 => single(insn, regs, mem)?,
            _ => false,
        }
    } else if insn & 0x3800_0000 == 0x3800_0000 {
        single(insn, regs, mem)?
    } else if insn & 0xbfbf_0000 == 0x0c00_0000 || insn & 0xbfa0_0000 == 0x0c80_0000 {
        structures(insn, regs, mem)?
    } else if insn & 0xbf9f_0000 == 0x0d00_0000 || insn & 0xbf80_0000 == 0x0d80_0000 {
        structure(insn, regs, mem)?
    } else if insn & 0xffff_ffe0 == 0xd50b_7420 {
        let at = xr(regs, field(insn, 0, 5)) & !(zva - 1);
        mem.check(at, zva, true).map_err(|addr| Fault { addr, alignment: false })?;
        mem.write(at, &vec![0u8; zva as usize]);
        true
    } else {
        false
    };
    if done {
        regs.pc = regs.pc.wrapping_add(4);
    }
    Ok(done)
}

/// Check `len` bytes from `addr` for `mem`, as a fault.
fn check(mem: &mut impl Memory, addr: u64, len: u64, write: bool) -> Result<(), Fault> {
    mem.check(addr, len, write).map_err(|addr| Fault { addr, alignment: false })
}

/// `LDR` (literal), `LDRSW` (literal), `PRFM` (literal), and their SIMD
/// forms.
fn literal(insn: u32, regs: &mut Regs, mem: &mut impl Memory) -> Result<bool, Fault> {
    let (opc, simd) = (field(insn, 30, 2), field(insn, 26, 1) == 1);
    let addr = regs.pc.wrapping_add((sext(field(insn, 5, 19), 19) << 2) as u64);
    let (bytes, r) = match (simd, opc) {
        (false, 0) => (4, Reg::X { signed: 0 }),
        (false, 1) => (8, Reg::X { signed: 0 }),
        (false, 2) => (4, Reg::X { signed: 64 }),
        // A prefetch never faults.
        (false, _) => return Ok(true),
        (true, 0) => (4, Reg::V),
        (true, 1) => (8, Reg::V),
        (true, 2) => (16, Reg::V),
        (true, _) => return Ok(false),
    };
    check(mem, addr, bytes as u64, false)?;
    let v = read_value(mem, addr, bytes);
    reg_write(regs, r, field(insn, 0, 5), extend(v, bytes, r));
    Ok(true)
}

/// `LDP`, `STP`, `LDNP`, `STNP`, `LDPSW`, general and SIMD, at an offset,
/// pre- or post-indexed.
fn pair(insn: u32, regs: &mut Regs, mem: &mut impl Memory) -> Result<bool, Fault> {
    let (opc, simd, mode) = (field(insn, 30, 2), field(insn, 26, 1) == 1, field(insn, 23, 2));
    let load = field(insn, 22, 1) == 1;
    let (bytes, r) = match (simd, opc) {
        (false, 0) => (4, Reg::X { signed: 0 }),
        (false, 1) if load && mode != 0 => (4, Reg::X { signed: 64 }),
        (false, 2) => (8, Reg::X { signed: 0 }),
        (true, 0) => (4, Reg::V),
        (true, 1) => (8, Reg::V),
        (true, 2) => (16, Reg::V),
        _ => return Ok(false),
    };
    let (t, t2, n) = (field(insn, 0, 5), field(insn, 10, 5), field(insn, 5, 5));
    let offset = sext(field(insn, 15, 7), 7) * bytes as i64;
    let b = base(regs, n);
    let addr = if mode == 0b01 { b } else { b.wrapping_add(offset as u64) };
    check(mem, addr, 2 * bytes as u64, !load)?;
    if load {
        let v1 = read_value(mem, addr, bytes);
        let v2 = read_value(mem, addr + bytes as u64, bytes);
        reg_write(regs, r, t, extend(v1, bytes, r));
        reg_write(regs, r, t2, extend(v2, bytes, r));
    } else {
        let (v1, v2) = (reg_read(regs, r, t), reg_read(regs, r, t2));
        write_value(mem, addr, bytes, v1);
        write_value(mem, addr + bytes as u64, bytes, v2);
    }
    if mode == 0b01 || mode == 0b11 {
        set_base(regs, n, b.wrapping_add(offset as u64));
    }
    Ok(true)
}

/// The exclusive and ordered forms: `LDXR`, `STXR` and their acquire and
/// release forms and pairs, `LDAR`, `STLR`, `LDLAR`, `STLLR`, `CAS` and
/// `CASP` with theirs.
fn exclusive(
    insn: u32,
    regs: &mut Regs,
    mem: &mut impl Memory,
    mon: &mut Monitor,
) -> Result<bool, Fault> {
    let size = field(insn, 30, 2);
    let (o2, load, o1, o0) =
        (field(insn, 23, 1), field(insn, 22, 1) == 1, field(insn, 21, 1), field(insn, 15, 1));
    let (s, t2, n, t) =
        (field(insn, 16, 5), field(insn, 10, 5), field(insn, 5, 5), field(insn, 0, 5));
    let addr = base(regs, n);
    let align = |bytes: usize| -> Result<(), Fault> {
        if aligned(addr, bytes) { Ok(()) } else { Err(Fault { addr, alignment: true }) }
    };
    let order = match (load, o0 == 1) {
        (true, true) => Order::Both,
        (true, false) => Order::Acquire,
        (false, true) => Order::Release,
        (false, false) => Order::Plain,
    };
    match (o2, o1) {
        // Exclusive, single or (size 1x) pair.
        (0, _) if o1 == 0 || size >= 2 => {
            let (elem, pair) = if o1 == 1 { (4 << (size & 1), true) } else { (1 << size, false) };
            let bytes = if pair { 2 * elem } else { elem };
            align(bytes)?;
            check(mem, addr, bytes as u64, !load)?;
            if load {
                let v = read_value(mem, addr, bytes);
                fence_after(if o0 == 1 { Order::Acquire } else { Order::Plain });
                mon.held = Some((addr, bytes, v));
                if pair {
                    xw(regs, t, (v & mask(elem)) as u64);
                    xw(regs, t2, (v >> (elem * 8)) as u64);
                } else {
                    xw(regs, t, v as u64);
                }
            } else {
                let new = if pair {
                    (u128::from(xr(regs, t)) & mask(elem))
                        | (u128::from(xr(regs, t2)) & mask(elem)) << (elem * 8)
                } else {
                    u128::from(xr(regs, t)) & mask(bytes)
                };
                fence_before(order);
                let ok = match mon.held.take() {
                    Some((a, b, expected)) if a == addr && b == bytes => {
                        mem.cas(addr, bytes, expected, new) == expected
                    }
                    _ => false,
                };
                xw(regs, s, u64::from(!ok));
            }
            Ok(true)
        }
        // Compare and swap pair (size 0x).
        (0, _) => {
            let elem = 4 << (size & 1);
            let bytes = 2 * elem;
            if s % 2 == 1 || t % 2 == 1 {
                return Ok(false);
            }
            align(bytes)?;
            check(mem, addr, bytes as u64, true)?;
            let pair_of = |a: u32| {
                (u128::from(xr(regs, a)) & mask(elem))
                    | (u128::from(xr(regs, a + 1)) & mask(elem)) << (elem * 8)
            };
            let (expected, new) = (pair_of(s), pair_of(t));
            fence_before(order);
            let old = mem.cas(addr, bytes, expected, new);
            fence_after(order);
            xw(regs, s, (old & mask(elem)) as u64);
            xw(regs, s + 1, (old >> (elem * 8)) as u64);
            Ok(true)
        }
        // Load-acquire, store-release.
        (_, 0) => {
            let bytes = 1usize << size;
            align(bytes)?;
            check(mem, addr, bytes as u64, !load)?;
            if load {
                let v = read_value(mem, addr, bytes);
                fence_after(Order::Acquire);
                xw(regs, t, v as u64);
            } else {
                fence_before(Order::Release);
                write_value(mem, addr, bytes, u128::from(xr(regs, t)));
            }
            Ok(true)
        }
        // Compare and swap.
        _ => {
            let bytes = 1usize << size;
            align(bytes)?;
            check(mem, addr, bytes as u64, true)?;
            let (expected, new) =
                (u128::from(xr(regs, s)) & mask(bytes), u128::from(xr(regs, t)) & mask(bytes));
            fence_before(order);
            let old = mem.cas(addr, bytes, expected, new);
            fence_after(order);
            xw(regs, s, old as u64);
            Ok(true)
        }
    }
}

/// `LDAPUR` and `STLUR`, and their sign-extending forms.
fn rcpc_unscaled(insn: u32, regs: &mut Regs, mem: &mut impl Memory) -> Result<bool, Fault> {
    let (size, opc) = (field(insn, 30, 2), field(insn, 22, 2));
    let bytes = 1usize << size;
    let r = match (opc, size) {
        (0, _) | (1, _) => Reg::X { signed: 0 },
        (2, 0..=2) => Reg::X { signed: 64 },
        (3, 0..=1) => Reg::X { signed: 32 },
        _ => return Ok(false),
    };
    let (n, t) = (field(insn, 5, 5), field(insn, 0, 5));
    let addr = base(regs, n).wrapping_add(sext(field(insn, 12, 9), 9) as u64);
    let load = opc != 0;
    check(mem, addr, bytes as u64, !load)?;
    if load {
        let v = read_value(mem, addr, bytes);
        fence_after(Order::Acquire);
        xw(regs, t, extend(v, bytes, r) as u64);
    } else {
        fence_before(Order::Release);
        write_value(mem, addr, bytes, u128::from(xr(regs, t)));
    }
    Ok(true)
}

/// The atomic memory operations: `LDADD`, `LDCLR`, `LDEOR`, `LDSET`,
/// `LDSMAX`, `LDSMIN`, `LDUMAX`, `LDUMIN`, `SWP` (their `ST` aliases too)
/// and `LDAPR`.
fn atomic(insn: u32, regs: &mut Regs, mem: &mut impl Memory) -> Result<bool, Fault> {
    let bytes = 1usize << field(insn, 30, 2);
    let (a, r) = (field(insn, 23, 1) == 1, field(insn, 22, 1) == 1);
    let (s, o3, opc) = (field(insn, 16, 5), field(insn, 15, 1), field(insn, 12, 3));
    let (n, t) = (field(insn, 5, 5), field(insn, 0, 5));
    let addr = base(regs, n);
    let op = match (o3, opc) {
        (0, 0) => AtomicOp::Add,
        (0, 1) => AtomicOp::Clr,
        (0, 2) => AtomicOp::Eor,
        (0, 3) => AtomicOp::Set,
        (0, 4) => AtomicOp::Smax,
        (0, 5) => AtomicOp::Smin,
        (0, 6) => AtomicOp::Umax,
        (0, 7) => AtomicOp::Umin,
        (1, 0) => AtomicOp::Swp,
        (1, 4) if a && !r && s == 31 => {
            // `LDAPR`.
            if !aligned(addr, bytes) {
                return Err(Fault { addr, alignment: true });
            }
            check(mem, addr, bytes as u64, false)?;
            let v = read_value(mem, addr, bytes);
            fence_after(Order::Acquire);
            xw(regs, t, v as u64);
            return Ok(true);
        }
        _ => return Ok(false),
    };
    if !aligned(addr, bytes) {
        return Err(Fault { addr, alignment: true });
    }
    check(mem, addr, bytes as u64, true)?;
    let order = match (a, r) {
        (true, true) => Order::Both,
        (true, false) => Order::Acquire,
        (false, true) => Order::Release,
        (false, false) => Order::Plain,
    };
    fence_before(order);
    let old = mem.rmw(addr, bytes, op, xr(regs, s) & mask(bytes) as u64);
    fence_after(order);
    xw(regs, t, old);
    Ok(true)
}

/// A single register: unsigned offset, unscaled, pre- and post-indexed,
/// unprivileged and register offset; general and SIMD; `PRFM`.
fn single(insn: u32, regs: &mut Regs, mem: &mut impl Memory) -> Result<bool, Fault> {
    let (size, simd, opc) = (field(insn, 30, 2), field(insn, 26, 1) == 1, field(insn, 22, 2));
    let (n, t) = (field(insn, 5, 5), field(insn, 0, 5));
    let (bytes, load, r) = if simd {
        match (opc, size) {
            (0 | 1, _) => (1usize << size, opc == 1, Reg::V),
            (2 | 3, 0) => (16, opc == 3, Reg::V),
            _ => return Ok(false),
        }
    } else {
        match (opc, size) {
            (0, _) => (1usize << size, false, Reg::X { signed: 0 }),
            (1, _) => (1usize << size, true, Reg::X { signed: 0 }),
            // A prefetch never faults.
            (2, 3) => return Ok(true),
            (2, _) => (1usize << size, true, Reg::X { signed: 64 }),
            (3, 0..=1) => (1usize << size, true, Reg::X { signed: 32 }),
            _ => return Ok(false),
        }
    };
    let scale = bytes.trailing_zeros();
    let b = base(regs, n);
    // The address, and the base's new value for a writeback.
    let (addr, back) = if field(insn, 24, 1) == 1 {
        (b.wrapping_add(u64::from(field(insn, 10, 12)) << scale), None)
    } else if field(insn, 21, 1) == 0 {
        let imm = sext(field(insn, 12, 9), 9) as u64;
        match field(insn, 10, 2) {
            0b01 => (b, Some(b.wrapping_add(imm))),
            0b11 => (b.wrapping_add(imm), Some(b.wrapping_add(imm))),
            _ => (b.wrapping_add(imm), None),
        }
    } else if field(insn, 10, 2) == 0b10 {
        let m = xr(regs, field(insn, 16, 5));
        let shift = if field(insn, 12, 1) == 1 { scale } else { 0 };
        let offset = match field(insn, 13, 3) {
            0b010 => m & 0xffff_ffff,
            0b011 => m,
            0b110 => m as u32 as i32 as i64 as u64,
            0b111 => m,
            _ => return Ok(false),
        };
        (b.wrapping_add(offset << shift), None)
    } else {
        // Pointer-authenticated loads.
        return Ok(false);
    };
    check(mem, addr, bytes as u64, !load)?;
    if load {
        let v = read_value(mem, addr, bytes);
        reg_write(regs, r, t, extend(v, bytes, r));
    } else {
        write_value(mem, addr, bytes, reg_read(regs, r, t));
    }
    if let Some(back) = back {
        set_base(regs, n, back);
    }
    Ok(true)
}

/// The element `e` of `esize` bytes of a SIMD register's value.
fn lane(v: u128, e: usize, esize: usize) -> u128 {
    (v >> (e * esize * 8)) & mask(esize)
}

fn set_lane(v: u128, e: usize, esize: usize, x: u128) -> u128 {
    let m = mask(esize) << (e * esize * 8);
    (v & !m) | ((x & mask(esize)) << (e * esize * 8))
}

/// `LD1`-`LD4` and `ST1`-`ST4` (multiple structures), at the base or
/// post-indexed.
fn structures(insn: u32, regs: &mut Regs, mem: &mut impl Memory) -> Result<bool, Fault> {
    let (q, load, opcode, size) =
        (field(insn, 30, 1), field(insn, 22, 1) == 1, field(insn, 12, 4), field(insn, 10, 2));
    let (rpt, selem) = match opcode {
        0b0000 => (1, 4),
        0b0010 => (4, 1),
        0b0100 => (1, 3),
        0b0110 => (3, 1),
        0b0111 => (1, 1),
        0b1000 => (1, 2),
        0b1010 => (2, 1),
        _ => return Ok(false),
    };
    if size == 3 && q == 0 && selem > 1 {
        return Ok(false);
    }
    let (n, t) = (field(insn, 5, 5), field(insn, 0, 5));
    let esize = 1usize << size;
    let datasize = if q == 1 { 16 } else { 8 };
    let elements = datasize / esize;
    let total = rpt * elements * selem * esize;
    let addr = base(regs, n);
    check(mem, addr, total as u64, !load)?;
    let mut offs = 0u64;
    for r in 0..rpt {
        for e in 0..elements {
            let mut tt = (t as usize + r) % 32;
            for _ in 0..selem {
                if load {
                    let x = read_value(mem, addr + offs, esize);
                    // The register's other half zeroed for 64 bits of it.
                    let old = if e == 0 { 0 } else { regs.fp.v[tt] };
                    regs.fp.v[tt] = set_lane(old, e, esize, x);
                } else {
                    write_value(mem, addr + offs, esize, lane(regs.fp.v[tt], e, esize));
                }
                offs += esize as u64;
                tt = (tt + 1) % 32;
            }
        }
    }
    if field(insn, 23, 1) == 1 {
        let m = field(insn, 16, 5);
        let step = if m == 31 { total as u64 } else { regs.x[m as usize] };
        set_base(regs, n, addr.wrapping_add(step));
    }
    Ok(true)
}

/// `LD1`-`LD4` and `ST1`-`ST4` (single structure, one lane) and
/// `LD1R`-`LD4R`, at the base or post-indexed.
fn structure(insn: u32, regs: &mut Regs, mem: &mut impl Memory) -> Result<bool, Fault> {
    let (q, load, r) = (field(insn, 30, 1), field(insn, 22, 1) == 1, field(insn, 21, 1));
    let (opcode, s, size) = (field(insn, 13, 3), field(insn, 12, 1), field(insn, 10, 2));
    let selem = ((((opcode & 1) << 1) | r) + 1) as usize;
    let (scale, index, replicate) = match opcode >> 1 {
        0 => (0, (q << 3 | s << 2 | size) as usize, false),
        1 if size & 1 == 0 => (1, (q << 2 | s << 1 | size >> 1) as usize, false),
        2 if size == 0 => (2, (q << 1 | s) as usize, false),
        2 if size == 1 && s == 0 => (3, q as usize, false),
        3 if load && s == 0 => (size, 0, true),
        _ => return Ok(false),
    };
    let (n, t) = (field(insn, 5, 5), field(insn, 0, 5));
    let esize = 1usize << scale;
    let total = selem * esize;
    let addr = base(regs, n);
    check(mem, addr, total as u64, !load)?;
    for k in 0..selem {
        let tt = (t as usize + k) % 32;
        let at = addr + (k * esize) as u64;
        if replicate {
            let x = read_value(mem, at, esize);
            let datasize = if q == 1 { 16 } else { 8 };
            let mut v = 0u128;
            for e in 0..datasize / esize {
                v = set_lane(v, e, esize, x);
            }
            regs.fp.v[tt] = v;
        } else if load {
            let x = read_value(mem, at, esize);
            regs.fp.v[tt] = set_lane(regs.fp.v[tt], index, esize, x);
        } else {
            write_value(mem, at, esize, lane(regs.fp.v[tt], index, esize));
        }
    }
    if field(insn, 23, 1) == 1 {
        let m = field(insn, 16, 5);
        let step = if m == 31 { total as u64 } else { regs.x[m as usize] };
        set_base(regs, n, addr.wrapping_add(step));
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Memory of a test: `bytes` from `at`, writable only from `ro_end`.
    struct Buf {
        at: u64,
        bytes: Vec<u8>,
        ro_end: u64,
    }

    impl Buf {
        fn new(at: u64, len: usize) -> Buf {
            Buf { at, bytes: (0..len).map(|i| i as u8).collect(), ro_end: at }
        }
        fn get(&self, addr: u64, len: usize) -> &[u8] {
            let o = (addr - self.at) as usize;
            &self.bytes[o..o + len]
        }
    }

    impl Memory for Buf {
        fn check(&mut self, addr: u64, len: u64, write: bool) -> Result<(), u64> {
            let end = self.at + self.bytes.len() as u64;
            for a in addr..addr + len {
                if a < self.at || a >= end || (write && a < self.ro_end) {
                    return Err(a);
                }
            }
            Ok(())
        }
        fn read(&mut self, addr: u64, buf: &mut [u8]) {
            let n = buf.len();
            buf.copy_from_slice(self.get(addr, n));
        }
        fn write(&mut self, addr: u64, data: &[u8]) {
            let o = (addr - self.at) as usize;
            self.bytes[o..o + data.len()].copy_from_slice(data);
        }
        fn rmw(&mut self, addr: u64, size: usize, op: AtomicOp, operand: u64) -> u64 {
            let mut b = [0u8; 8];
            self.read(addr, &mut b[..size]);
            let old = u64::from_le_bytes(b);
            let new = op.apply(old, operand, size);
            self.write(addr, &new.to_le_bytes()[..size]);
            old
        }
        fn cas(&mut self, addr: u64, size: usize, expected: u128, new: u128) -> u128 {
            let old = read_value(self, addr, size);
            if old == expected {
                write_value(self, addr, size, new);
            }
            old
        }
    }

    const AT: u64 = 0x10_0000;

    fn regs() -> Regs {
        Regs { pc: 0x4000, sp: AT + 0x100, ..Default::default() }
    }

    fn run(insn: u32, r: &mut Regs, m: &mut Buf) -> Result<bool, Fault> {
        emulate(insn, r, m, &mut Monitor::default(), 64)
    }

    fn word(m: &Buf, addr: u64) -> u64 {
        u64::from_le_bytes(m.get(addr, 8).try_into().unwrap())
    }

    /// `ldr x0, [x1, #16]`, `ldr w0, [x1, #4]`, `ldrsb x0, [x1, #0x80]`,
    /// `ldrsh w0`, `strb`, unscaled, pre- and post-indexed, and register
    /// offsets: values and writebacks as the hardware gives them.
    #[test]
    fn single_registers() {
        let mut m = Buf::new(AT, 0x200);
        let mut r = regs();
        r.x[1] = AT;
        // ldr x0, [x1, #16]
        assert_eq!(run(0xf940_0820, &mut r, &mut m), Ok(true));
        assert_eq!(r.x[0], 0x1716_1514_1312_1110);
        assert_eq!(r.pc, 0x4004);
        // ldr w0, [x1, #4]
        run(0xb940_0420, &mut r, &mut m).unwrap();
        assert_eq!(r.x[0], 0x0706_0504);
        // ldrsb x0, [x1, #0x80]
        run(0x3980_0020 | (0x80 << 10), &mut r, &mut m).unwrap();
        assert_eq!(r.x[0], 0xffff_ffff_ffff_ff80);
        // ldrsb w0, [x1, #0x80]: sign-extended to 32 bits only.
        run(0x39c0_0020 | (0x80 << 10), &mut r, &mut m).unwrap();
        assert_eq!(r.x[0], 0xffff_ff80);
        // ldrsw x0, [x1, #0x80] (scaled by 4: imm12 0x20)
        run(0xb980_0020 | (0x20 << 10), &mut r, &mut m).unwrap();
        assert_eq!(r.x[0], 0xffff_ffff_8382_8180);
        // strb w2, [x1, #3]
        r.x[2] = 0xaabb;
        run(0x3900_0c22, &mut r, &mut m).unwrap();
        assert_eq!(m.get(AT + 3, 1), &[0xbb]);
        // ldur x0, [x1, #-8] from x1 = AT + 0x10
        r.x[1] = AT + 0x10;
        run(0xf85f_8020, &mut r, &mut m).unwrap();
        assert_eq!(r.x[0], 0x0f0e_0d0c_0b0a_0908);
        // ldr x0, [x1], #8 (post-index)
        run(0xf840_8420, &mut r, &mut m).unwrap();
        assert_eq!((r.x[0], r.x[1]), (0x1716_1514_1312_1110, AT + 0x18));
        // str x2, [x1, #-8]! (pre-index)
        run(0xf81f_8c22, &mut r, &mut m).unwrap();
        assert_eq!((word(&m, AT + 0x10), r.x[1]), (0xaabb, AT + 0x10));
        // ldr x0, [x1, x3, lsl #3]
        r.x[3] = 2;
        run(0xf863_7820, &mut r, &mut m).unwrap();
        assert_eq!(r.x[0], 0x2726_2524_2322_2120);
        // ldrb w0, [x1, w3, sxtw] with w3 = -1
        r.x[3] = 0xffff_ffff;
        run(0x3863_c820, &mut r, &mut m).unwrap();
        assert_eq!(r.x[0], 0x0f);
        // ldr x0, [sp, #8]
        run(0xf940_07e0, &mut r, &mut m).unwrap();
        assert_eq!(r.x[0], 0x0f0e_0d0c_0b0a_0908);
        // ldapur x0, [x1, #-4] and stlur w2, [x1, #4], x1 = AT + 0x10
        r.x[1] = AT + 0x10;
        run(0xd95f_c020, &mut r, &mut m).unwrap();
        assert_eq!(r.x[0], 0x0000_aabb_0f0e_0d0c);
        run(0x9900_4022, &mut r, &mut m).unwrap();
        assert_eq!(m.get(AT + 0x14, 4), &[0xbb, 0xaa, 0, 0]);
    }

    /// SIMD registers: `ldr q0`, `ldr d1` (the rest of the register zeroed),
    /// `str s2`.
    #[test]
    fn simd_registers() {
        let mut m = Buf::new(AT, 0x100);
        let mut r = regs();
        r.x[1] = AT;
        r.fp.v[1] = u128::MAX;
        // ldr q0, [x1, #16]
        run(0x3dc0_0420, &mut r, &mut m).unwrap();
        assert_eq!(r.fp.v[0], u128::from_le_bytes(m.get(AT + 16, 16).try_into().unwrap()));
        // ldr d1, [x1]
        run(0xfd40_0021, &mut r, &mut m).unwrap();
        assert_eq!(r.fp.v[1], 0x0706_0504_0302_0100);
        // str s2, [x1, #8]
        r.fp.v[2] = 0xdead_beef;
        run(0xbd00_0822, &mut r, &mut m).unwrap();
        assert_eq!(m.get(AT + 8, 4), &[0xef, 0xbe, 0xad, 0xde]);
    }

    /// `ldp`, `stp` pre-indexed onto `sp`, `ldpsw`, `ldp q`.
    #[test]
    fn pairs() {
        let mut m = Buf::new(AT, 0x200);
        let mut r = regs();
        r.x[1] = AT;
        // ldp x2, x3, [x1, #16]
        run(0xa941_0c22, &mut r, &mut m).unwrap();
        assert_eq!((r.x[2], r.x[3]), (0x1716_1514_1312_1110, 0x1f1e_1d1c_1b1a_1918));
        // stp x29, x30, [sp, #-16]!
        r.x[29] = 1;
        r.x[30] = 2;
        run(0xa9bf_7bfd, &mut r, &mut m).unwrap();
        assert_eq!(r.sp, AT + 0xf0);
        assert_eq!((word(&m, AT + 0xf0), word(&m, AT + 0xf8)), (1, 2));
        // ldpsw x2, x3, [x1, #0x80]
        run(0x6950_0c22, &mut r, &mut m).unwrap();
        assert_eq!(r.x[2], 0xffff_ffff_8382_8180);
        assert_eq!(r.x[3], 0xffff_ffff_8786_8584);
        // ldp q0, q1, [x1]
        run(0xad40_0420, &mut r, &mut m).unwrap();
        assert_eq!(r.fp.v[1], u128::from_le_bytes(m.get(AT + 16, 16).try_into().unwrap()));
    }

    /// A store a byte of which is not writable changes nothing.
    #[test]
    fn a_store_not_allowed_changes_nothing() {
        let mut m = Buf::new(AT, 0x100);
        m.ro_end = AT + 0x14;
        let mut r = regs();
        r.x[1] = AT;
        r.x[2] = u64::MAX;
        let before = m.bytes.clone();
        // stp x2, x2, [x1, #8]: its second half writable, its first not.
        assert_eq!(run(0xa900_8822, &mut r, &mut m), Err(Fault { addr: AT + 8, alignment: false }));
        assert_eq!(m.bytes, before);
        assert_eq!(r.pc, 0x4000);
        // ... but a read of the same is allowed.
        assert_eq!(run(0xa940_8822, &mut r, &mut m), Ok(true));
    }

    /// Exclusives: a store after the exclusive load fwe carried out
    /// succeeds when the value is unchanged, fails once it changed, and one
    /// with no load before fails.
    #[test]
    fn exclusives() {
        let mut m = Buf::new(AT, 0x100);
        let mut r = regs();
        let mut mon = Monitor::default();
        r.x[1] = AT + 8;
        // ldaxr x0, [x1]
        emulate(0xc85f_fc20, &mut r, &mut m, &mut mon, 64).unwrap();
        assert_eq!(r.x[0], 0x0f0e_0d0c_0b0a_0908);
        // stlxr w3, x2, [x1]
        r.x[2] = 5;
        emulate(0xc803_fc22, &mut r, &mut m, &mut mon, 64).unwrap();
        assert_eq!((r.x[3], word(&m, AT + 8)), (0, 5));
        // Again with the value changed in between: it fails.
        emulate(0xc85f_fc20, &mut r, &mut m, &mut mon, 64).unwrap();
        m.write(AT + 8, &7u64.to_le_bytes());
        emulate(0xc803_fc22, &mut r, &mut m, &mut mon, 64).unwrap();
        assert_eq!((r.x[3], word(&m, AT + 8)), (1, 7));
        // No load before: it fails.
        emulate(0xc803_fc22, &mut r, &mut m, &mut mon, 64).unwrap();
        assert_eq!(r.x[3], 1);
        // Misaligned: an alignment fault.
        r.x[1] = AT + 9;
        assert_eq!(
            emulate(0xc85f_fc20, &mut r, &mut m, &mut mon, 64),
            Err(Fault { addr: AT + 9, alignment: true })
        );
        // ldxp x4, x5, [x1] and stxp w3, x6, x7, [x1]
        r.x[1] = AT + 0x20;
        emulate(0xc87f_1424, &mut r, &mut m, &mut mon, 64).unwrap();
        assert_eq!((r.x[4], r.x[5]), (0x2726_2524_2322_2120, 0x2f2e_2d2c_2b2a_2928));
        r.x[6] = 1;
        r.x[7] = 2;
        emulate(0xc823_1c26, &mut r, &mut m, &mut mon, 64).unwrap();
        assert_eq!((r.x[3], word(&m, AT + 0x20), word(&m, AT + 0x28)), (0, 1, 2));
    }

    /// `ldar`, `stlr`, `cas`, `casp`, `ldadd`, `swp`, `stadd`, `ldapr`.
    #[test]
    fn ordered_and_atomic() {
        let mut m = Buf::new(AT, 0x100);
        let mut r = regs();
        r.x[1] = AT + 8;
        // ldar w0, [x1]
        run(0x88df_fc20, &mut r, &mut m).unwrap();
        assert_eq!(r.x[0], 0x0b0a_0908);
        // stlr x2, [x1]
        r.x[2] = 9;
        run(0xc89f_fc22, &mut r, &mut m).unwrap();
        assert_eq!(word(&m, AT + 8), 9);
        // casal x3, x2, [x1]: x3 = 9 matches, so 10 is stored, x3 = 9.
        r.x[3] = 9;
        r.x[2] = 10;
        run(0xc8e3_fc22, &mut r, &mut m).unwrap();
        assert_eq!((r.x[3], word(&m, AT + 8)), (9, 10));
        // cas x3, x2, [x1] with x3 = 9 against 10: nothing stored, x3 = 10.
        run(0xc8a3_7c22, &mut r, &mut m).unwrap();
        assert_eq!((r.x[3], word(&m, AT + 8)), (10, 10));
        // casp x4, x5, x6, x7, [x1] at AT + 0x10
        r.x[1] = AT + 0x10;
        r.x[4] = 0x1716_1514_1312_1110;
        r.x[5] = 0x1f1e_1d1c_1b1a_1918;
        r.x[6] = 1;
        r.x[7] = 2;
        run(0x4824_7c26, &mut r, &mut m).unwrap();
        assert_eq!((word(&m, AT + 0x10), word(&m, AT + 0x18)), (1, 2));
        // ldadd x2, x0, [x1]: x0 = 1, memory 1 + 10.
        run(0xf822_0020, &mut r, &mut m).unwrap();
        assert_eq!((r.x[0], word(&m, AT + 0x10)), (1, 11));
        // swpal w2, w0, [x1]
        run(0xb8e2_8020, &mut r, &mut m).unwrap();
        assert_eq!((r.x[0], word(&m, AT + 0x10) & 0xffff_ffff), (11, 10));
        // stadd x2, [x1] (ldadd into xzr)
        run(0xf822_003f, &mut r, &mut m).unwrap();
        assert_eq!(word(&m, AT + 0x10), 20);
        // ldsmax w2, w0, [x1] with w2 = -1 (as 32 bits): the old 20 stays.
        r.x[2] = 0xffff_ffff;
        run(0xb822_4020, &mut r, &mut m).unwrap();
        assert_eq!(word(&m, AT + 0x10) & 0xffff_ffff, 20);
        // ldumax: 0xffffffff is larger.
        run(0xb822_6020, &mut r, &mut m).unwrap();
        assert_eq!(word(&m, AT + 0x10) & 0xffff_ffff, 0xffff_ffff);
        // ldapr x0, [x1]
        run(0xf8bf_c020, &mut r, &mut m).unwrap();
        assert_eq!(r.x[0], word(&m, AT + 0x10));
    }

    /// `ld1 {v0.16b, v1.16b}`, `ld2 {v0.4s, v1.4s}` (de-interleaved),
    /// `st1 {v0.8b}` post-indexed, `ld1 {v0.s}[1]`, `ld1r {v0.8h}`.
    #[test]
    fn structures() {
        let mut m = Buf::new(AT, 0x100);
        let mut r = regs();
        r.x[1] = AT;
        // ld1 {v0.16b, v1.16b}, [x1]
        run(0x4c40_a020, &mut r, &mut m).unwrap();
        assert_eq!(r.fp.v[1], u128::from_le_bytes(m.get(AT + 16, 16).try_into().unwrap()));
        // ld2 {v2.4s, v3.4s}, [x1]
        run(0x4c40_8822, &mut r, &mut m).unwrap();
        assert_eq!(lane(r.fp.v[2], 1, 4), 0x0b0a_0908);
        assert_eq!(lane(r.fp.v[3], 1, 4), 0x0f0e_0d0c);
        // st1 {v4.8b}, [x1], #8
        r.fp.v[4] = 0x8877_6655_4433_2211;
        run(0x0c9f_7024, &mut r, &mut m).unwrap();
        assert_eq!((word(&m, AT), r.x[1]), (0x8877_6655_4433_2211, AT + 8));
        // ld1 {v5.s}[1], [x1]
        r.fp.v[5] = u128::MAX;
        run(0x0d40_9025, &mut r, &mut m).unwrap();
        assert_eq!(r.fp.v[5], !(0xffff_ffffu128 << 32) | (0x0b0a_0908u128 << 32));
        // ld1r {v6.8h}, [x1]
        run(0x4d40_c426, &mut r, &mut m).unwrap();
        assert_eq!(lane(r.fp.v[6], 7, 2), 0x0908);
        // ld1r {v6.4h}, [x1]: the upper half zeroed.
        run(0x0d40_c426, &mut r, &mut m).unwrap();
        assert_eq!(r.fp.v[6] >> 64, 0);
    }

    /// `ldr x0, =literal`, `dc zva`, and an instruction that is no load or
    /// store.
    #[test]
    fn literal_zva_and_others() {
        let mut m = Buf::new(AT, 0x100);
        let mut r = regs();
        r.pc = AT + 0x40;
        // ldr x0, #-0x20 (imm19 = -8)
        run(0x58ff_ff00, &mut r, &mut m).unwrap();
        assert_eq!(r.x[0], 0x2726_2524_2322_2120);
        // dc zva, x2 with x2 inside the second block of 64.
        r.x[2] = AT + 0x47;
        run(0xd50b_7422, &mut r, &mut m).unwrap();
        assert!(m.get(AT + 0x40, 64).iter().all(|&b| b == 0));
        assert_eq!(m.get(AT + 0x3f, 1), &[0x3f]);
        // add x0, x1, x2
        assert_eq!(run(0x8b02_0020, &mut r, &mut m), Ok(false));
    }
}
