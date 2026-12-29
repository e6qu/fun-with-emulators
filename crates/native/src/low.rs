//! Memory below 4 GiB, which macOS keeps from every arm64 program, given
//! to the guest in a shadow elsewhere ([`fwe_kernel::lowmem`]): an
//! instruction of the guest's that reaches it faults on the host, and is
//! carried out here on the shadow (a load, store or atomic,
//! [`crate::memop`]), checked against the shadow's protections, which are
//! the guest's (a range not granted is held inaccessible there), and the
//! guest goes on past it.

use crate::{hostmem, memop};
use fwe_kernel::lowmem;

/// The guest's low memory as an instruction reaches it: at its address
/// plus the shadow's start.
struct Shadow {
    bias: u64,
}

/// Whether host protection `prot` allows a read, or a write.
fn allows(prot: i32, write: bool) -> bool {
    let need = if write { libc::PROT_WRITE } else { libc::PROT_READ };
    prot & need == need
}

impl memop::Memory for Shadow {
    fn check(&mut self, addr: u64, len: u64, write: bool) -> Result<(), u64> {
        if !lowmem::low(addr, len.max(1)) {
            return Err(addr);
        }
        let end = addr + len;
        let mut at = addr;
        while at < end {
            let host = at + self.bias;
            match fwe_kernel::mm::region::query(host) {
                Some(r) if r.start <= host && allows(r.protection, write) => {
                    at = r.start + r.size - self.bias;
                }
                _ => return Err(at),
            }
        }
        Ok(())
    }

    fn read(&mut self, addr: u64, out: &mut [u8]) {
        // SAFETY: [guest] the shadow, checked mapped and readable.
        unsafe { hostmem::read(addr + self.bias, out) }
    }

    fn write(&mut self, addr: u64, data: &[u8]) {
        // SAFETY: [guest] the shadow, checked mapped and writable.
        unsafe { hostmem::write(addr + self.bias, data) }
    }

    fn rmw(&mut self, addr: u64, size: usize, op: memop::AtomicOp, operand: u64) -> u64 {
        // SAFETY: [guest] the shadow, checked mapped and writable, aligned as
        // the instruction's own access is.
        unsafe { hostmem::atomic(addr + self.bias, size, |old| op.apply(old, operand, size)) }
    }

    fn cas(&mut self, addr: u64, size: usize, expected: u128, new: u128) -> u128 {
        // SAFETY: [guest] as for `rmw`.
        unsafe { hostmem::cas(addr + self.bias, size, expected, new) }
    }
}

thread_local! {
    /// The thread's exclusive monitor for the exclusive loads and stores
    /// of low memory fwe carries out (all of them: none runs on the host).
    static MONITOR: std::cell::RefCell<memop::Monitor> =
        const { std::cell::RefCell::new(memop::Monitor { held: None }) };
}

/// A fault at `addr`, below 4 GiB, of instruction `insn` (at `regs.pc`),
/// in a process with a shadow at `bias`: carried out on the shadow,
/// `regs` updated past it (true), or the guest's own fault (false: not a
/// load or store fwe knows, or one the guest's protections refuse).
pub fn fault(bias: u64, addr: u64, insn: u32, regs: &mut fwe_kernel::Regs, zva: u64) -> bool {
    if addr >= lowmem::TOP {
        return false;
    }
    let mut mem = Shadow { bias };
    MONITOR.with(|m| memop::emulate(insn, regs, &mut mem, &mut m.borrow_mut(), zva)) == Ok(true)
}
