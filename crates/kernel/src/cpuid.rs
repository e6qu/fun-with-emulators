//! The arm64 ID registers a guest reads with `mrs`, emulated as Linux
//! emulates them (`try_emulate_mrs`, advertised by `HWCAP_CPUID`): in the
//! space op0 3, op1 0, CRn 0, CRm 0 or 2 to 7, each register Linux tracks
//! reads with the fields it shows user space at the hardware's values and
//! the rest at their safe values ([`fwe_abi::cpuid`]); one it does not
//! track reads as 0; `MIDR_EL1` is the CPU's, `MPIDR_EL1` Linux's safe value
//! and `REVIDR_EL1` 0. Any other register stays an undefined instruction
//! (`SIGILL`).
//!
//! The hardware's values are what the guest's hwcaps say of it: each field
//! user space sees stands for hwcaps (Linux's `arm64_elf_hwcaps`), so a
//! field holds the greatest value of those the guest has, and the features
//! fwe keeps from the guest (pointer authentication, SVE, SME) read as
//! absent, as their hwcaps do.

use fwe_abi::cpuid::{CAPS, Field, REGS};

/// Linux's `SYS_MPIDR_SAFE_VAL`, what `MPIDR_EL1` reads: bit 31, RES1.
pub const MPIDR: u64 = 1 << 31;

/// `mrs` instruction `word`, if it reads a register Linux emulates: the
/// register it writes (31: `xzr`, nothing), and the register read, by its
/// `CRm` and `op2` (op0 3, op1 0, CRn 0).
pub fn emulated(word: u32) -> Option<(usize, u8, u8)> {
    if word & 0xfff0_0000 != 0xd530_0000 {
        return None;
    }
    let op0 = 2 + (word >> 19 & 1);
    let (op1, crn, crm, op2) = (word >> 16 & 7, word >> 12 & 0xf, word >> 8 & 0xf, word >> 5 & 7);
    if (op0, op1, crn) != (3, 0, 0) {
        return None;
    }
    // `MIDR_EL1`, `MPIDR_EL1` and `REVIDR_EL1`; the feature registers.
    matches!((crm, op2), (0, 0 | 5 | 6) | (2..=7, _)).then_some((
        (word & 31) as usize,
        crm as u8,
        op2 as u8,
    ))
}

/// `mrs` instruction `word`, if it reads a register Linux emulates: the
/// register it writes (31: `xzr`, nothing) and the value, for a guest with
/// hwcaps `hwcaps` (`AT_HWCAP`, `AT_HWCAP2`) on this Mac.
pub fn mrs(word: u32, hwcaps: [u64; 2]) -> Option<(usize, u64)> {
    let (rt, crm, op2) = emulated(word)?;
    let value = match (crm, op2) {
        (0, 0) => midr(),
        (0, 5) => MPIDR,
        // `REVIDR_EL1`: implementation defined, emulated as 0.
        (0, _) => 0,
        _ => register(crm, op2, hwcaps),
    };
    Some((rt, value))
}

/// What user space reads of the ID register at `crm`, `op2` whose hardware
/// value is `hw`, as Linux shows it: its visible fields as they are, the
/// others at their safe values; 0 for one Linux does not track.
pub fn sanitized(crm: u8, op2: u8, hw: u64) -> u64 {
    let Some(reg) = REGS.iter().find(|r| r.crm == crm && r.op2 == op2) else { return 0 };
    reg.fields.iter().fold(0, |v, f| {
        let mask = (1u64 << f.width) - 1;
        let x = if f.visible { hw >> f.shift & mask } else { u64::from(f.safe) & mask };
        v | x << f.shift
    })
}

/// The value user space reads of the ID register at `crm`, `op2` (op0 3,
/// op1 0, CRn 0), for a guest with hwcaps `hwcaps`: 0 for one Linux does
/// not track.
pub fn register(crm: u8, op2: u8, hwcaps: [u64; 2]) -> u64 {
    let Some(reg) = REGS.iter().find(|r| r.crm == crm && r.op2 == op2) else { return 0 };
    reg.fields.iter().fold(0, |v, f| {
        let mut x = f.safe;
        if f.visible {
            for c in CAPS.iter().filter(|c| (c.crm, c.op2, c.shift) == (crm, op2, f.shift)) {
                let has =
                    (c.word as usize) < hwcaps.len() && hwcaps[c.word as usize] >> c.bit & 1 != 0;
                if has && above(c.least, x, f) {
                    x = c.least;
                }
            }
        }
        v | (u64::from(x) & ((1 << f.width) - 1)) << f.shift
    })
}

/// Whether field value `a` is greater than `b`, as field `f` compares them.
fn above(a: u8, b: u8, f: &Field) -> bool {
    if f.signed {
        let ext = |x: u8| (i64::from(x) << (64 - f.width)) >> (64 - f.width);
        ext(a) > ext(b)
    } else {
        a > b
    }
}

/// `MIDR_EL1`: the implementer, variant, part and revision of the
/// performance cores (a thread can run on either kind; Linux answers with
/// the one it runs on), architecture 0xf (described by the ID registers).
fn midr() -> u64 {
    static MIDR: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *MIDR.get_or_init(|| {
        let id = crate::host::cpu_identity();
        u64::from(id.implementer) << 24
            | u64::from(id.variant) << 20
            | 0xf << 16
            | u64::from(id.parts.1) << 4
            | u64::from(id.revision)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use fwe_abi::{hwcap as h1, hwcap2 as h2};

    /// The registers read as Linux shows them on a CPU with these hwcaps:
    /// `ID_AA64MMFR0_EL1`'s fields hidden at their safe values (gVisor reads
    /// its ASID width there), `ID_AA64PFR0_EL1`'s FP and Advanced SIMD with
    /// half precision and EL0 and EL1 at theirs, `ID_AA64ISAR0_EL1`'s from
    /// the hwcaps; others untracked as 0, and outside the space nothing.
    #[test]
    fn registers_read_as_linux_shows_them() {
        let caps = [
            h1::FP
                | h1::ASIMD
                | h1::FPHP
                | h1::ASIMDHP
                | h1::AES
                | h1::PMULL
                | h1::SHA2
                | h1::SHA512
                | h1::ATOMICS
                | h1::DIT,
            h2::BTI,
        ];
        // mrs x0, id_aa64mmfr0_el1 (gVisor's `GetASIDBits`).
        let (rt, mmfr0) = mrs(0xd538_0700, caps).unwrap();
        assert_eq!(rt, 0);
        // Its hidden fields at their safe values (the stage 2 granules'
        // among them).
        let expect = REGS.iter().find(|r| r.name == "ID_AA64MMFR0_EL1").unwrap();
        let hidden: u64 = expect
            .fields
            .iter()
            .filter(|f| !f.visible)
            .fold(0, |v, f| v | u64::from(f.safe) << f.shift);
        assert_eq!(mmfr0 & hidden, hidden);
        assert_eq!(mmfr0 >> 4 & 0xf, 0, "ASIDBits: 8-bit ASIDs");
        // mrs x3, id_aa64pfr0_el1: DIT 1, FP and AdvSIMD 1 (half
        // precision), EL1 and EL0 1 (AArch64).
        let (rt, pfr0) = mrs(0xd538_0403, caps).unwrap();
        assert_eq!(rt, 3);
        assert_eq!(pfr0, 1 << 48 | 1 << 20 | 1 << 16 | 1 << 4 | 1);
        // mrs x1, id_aa64isar0_el1: AES 2 (PMULL), SHA2 2 (SHA512),
        // atomics 2.
        let (_, isar0) = mrs(0xd538_0601, caps).unwrap();
        assert_eq!(isar0, 2 << 4 | 2 << 12 | 2 << 20);
        // Without FP: its field reads "not implemented" (0xf).
        assert_eq!(register(4, 0, [0, 0]) >> 16 & 0xf, 0xf);
        // mrs x2, id_aa64pfr1_el1: BTI 1.
        assert_eq!(mrs(0xd538_0422, caps).unwrap().1 & 0xf, 1);
        // MPIDR_EL1 and REVIDR_EL1; an untracked one (ID_AA64AFR0_EL1).
        assert_eq!(mrs(0xd538_00a0, caps), Some((0, 1 << 31)));
        assert_eq!(mrs(0xd538_00c0, caps), Some((0, 0)));
        assert_eq!(mrs(0xd538_0580, caps), Some((0, 0)));
        // Outside the space: CRm 1 (AArch32 registers), CTR_EL0, an msr.
        assert_eq!(mrs(0xd538_0100, caps), None);
        assert_eq!(mrs(0xd53b_0020, caps), None);
        assert_eq!(mrs(0xd518_0700, caps), None);
    }

    /// A hardware value shown as Linux shows it: visible fields kept,
    /// hidden ones at their safe values.
    #[test]
    fn hardware_values_are_sanitized() {
        // ID_AA64PFR0_EL1 of a CPU with EL0-EL3 in both states (2), RAS,
        // GIC, FP and AdvSIMD with half precision, DIT, CSV2 and CSV3.
        let hw = 1 << 60 | 1 << 56 | 1 << 48 | 1 << 28 | 1 << 24 | 1 << 20 | 1 << 16 | 0x2222;
        assert_eq!(sanitized(4, 0, hw), 1 << 48 | 1 << 20 | 1 << 16 | 0x0011);
        assert_eq!(sanitized(5, 4, u64::MAX), 0, "ID_AA64AFR0_EL1: untracked");
    }
}
