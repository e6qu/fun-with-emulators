//! The kernel log: what `syslog(2)` (`dmesg`) reads, every fwe process's.
//!
//! fwe's kernel writes to it what Linux's writes there that a guest acts
//! on: the audit records of seccomp actions Linux logs
//! ([`crate::seccomp`]); and, as Linux on arm64 does by default
//! (`debug.exception-trace`), a thread's fault the process dies of
//! ([`unhandled_exception`]). A shared record ([`crate::shared`]) holds the
//! lines, each as Linux's `printk` makes it (`<level>[seconds.micros]
//! text`), up to Linux's buffer size, the oldest dropped first, and how
//! much of it a destructive read (`SYSLOG_ACTION_READ`) has taken.

use crate::shared::{Data, Record};
use crate::snapshot::{Dec, Enc};

/// The log's size (`CONFIG_LOG_BUF_SHIFT` of 17).
pub const LOG_BUF_LEN: usize = 1 << 17;

/// `KERN_WARNING`, the level of a line printed with none
/// (`default_message_loglevel`).
pub const DEFAULT: u8 = 4;

/// `KERN_NOTICE`, the level audit records are printed at.
pub const NOTICE: u8 = 5;

/// `KERN_INFO`, the level a thread's unhandled fault is printed at.
pub const INFO: u8 = 6;

/// The log's text and how much of its end is still unread.
#[derive(Clone, Debug, Default)]
pub struct Log {
    pub text: Vec<u8>,
    pub unread: usize,
}

impl Data for Log {
    fn encode(&self, e: &mut Enc) {
        e.bytes(&self.text);
        e.u64(self.unread as u64);
    }
    fn decode(d: &mut Dec) -> Self {
        let text = d.bytes();
        let unread = (d.u64() as usize).min(text.len());
        Log { text, unread }
    }
}

fn record() -> Option<&'static Record<Log>> {
    static R: std::sync::OnceLock<Option<Record<Log>>> = std::sync::OnceLock::new();
    R.get_or_init(|| Record::named("klog", 0, Log::default).ok()).as_ref()
}

/// Append `text` to the log at `level`, stamped with the time since boot.
pub fn log(level: u8, text: &str) {
    let Some(r) = record() else { return };
    let up = crate::host::uptime();
    let line = format!("<{level}>[{:5}.{:06}] {text}\n", up as u64, (up.fract() * 1e6) as u64);
    let _ = r.update(|l| {
        l.text.extend_from_slice(line.as_bytes());
        l.unread += line.len();
        if l.text.len() > LOG_BUF_LEN {
            let drop = l.text.len() - LOG_BUF_LEN;
            // Whole lines go.
            let cut = l.text[drop..]
                .iter()
                .position(|&b| b == b'\n')
                .map_or(l.text.len(), |p| drop + p + 1);
            l.text.drain(..cut);
            l.unread = l.unread.min(l.text.len());
        }
        Ok(())
    });
}

/// The last `len` bytes of the log (whole of it if shorter), and with
/// `clear` the log emptied (`SYSLOG_ACTION_READ_ALL`, `READ_CLEAR`).
pub fn read_all(len: usize, clear: bool) -> Vec<u8> {
    let Some(r) = record() else { return Vec::new() };
    let l = r.get();
    let out = l.text[l.text.len().saturating_sub(len)..].to_vec();
    if clear {
        self::clear();
    }
    out
}

/// Up to `len` bytes of what no destructive read has taken, taken now
/// (`SYSLOG_ACTION_READ`).
pub fn read_unread(len: usize) -> Vec<u8> {
    let Some(r) = record() else { return Vec::new() };
    r.update(|l| {
        let start = l.text.len() - l.unread;
        let n = l.unread.min(len);
        l.unread -= n;
        Ok(l.text[start..start + n].to_vec())
    })
    .unwrap_or_default()
}

/// How much is unread (`SYSLOG_ACTION_SIZE_UNREAD`).
pub fn unread() -> usize {
    record().map_or(0, |r| r.get().unread)
}

/// Empty the log (`SYSLOG_ACTION_CLEAR`).
pub fn clear() {
    if let Some(r) = record() {
        let _ = r.update(|l| {
            *l = Log::default();
            Ok(())
        });
    }
}

/// The exception class of syndrome `esr`, as Linux's
/// `esr_get_class_string` names it: those of the faults a guest dies of.
fn class_of(esr: u64) -> &'static str {
    match (esr >> 26) & 0x3f {
        0x00 => "Unknown/Uncategorized",
        0x20 => "IABT (lower EL)",
        0x22 => "PC Alignment",
        0x24 => "DABT (lower EL)",
        0x26 => "SP Alignment",
        0x3c => "BRK (AArch64)",
        _ => "UNRECOGNIZED EC",
    }
}

/// What an abort's fault status code (`esr`'s low six bits) names, as
/// Linux's arm64 `fault_info` does.
fn fault_of(esr: u64) -> String {
    let fsc = esr & 0x3f;
    let named = match fsc {
        0 => "ttbr address size fault",
        1 => "level 1 address size fault",
        2 => "level 2 address size fault",
        3 => "level 3 address size fault",
        4 => "level 0 translation fault",
        5 => "level 1 translation fault",
        6 => "level 2 translation fault",
        7 => "level 3 translation fault",
        9 => "level 1 access flag fault",
        10 => "level 2 access flag fault",
        11 => "level 3 access flag fault",
        13 => "level 1 permission fault",
        14 => "level 2 permission fault",
        15 => "level 3 permission fault",
        16 => "synchronous external abort",
        17 => "synchronous tag check fault",
        33 => "alignment fault",
        48 => "TLB conflict abort",
        _ => return format!("unknown {fsc}"),
    };
    named.to_string()
}

/// [`unhandled_exception`], where Linux's `unhandled_signal` shows the
/// fault: the signal's action (`handler`) is the default or to ignore it,
/// and no tracer traces the thread. The lines logged, if any.
pub fn unhandled_fault(handler: u64, esr: u64, regs: &crate::Regs) -> Option<String> {
    (handler <= 1 && !crate::ptrace::traced()).then(|| unhandled_exception(esr, regs))
}

/// Log the fault of syndrome `esr` a thread of registers `regs` dies of,
/// as Linux's arm64 `arm64_show_signal` and `__show_regs` print it: the
/// command and pid, the exception class and syndrome, the fault's kind,
/// the file mapping `pc` is in ([`crate::maps::vma_of`]: the file, the
/// offset in it, the mapping's start and length), then `pc`, `lr`, `sp`
/// and `x29` to `x0`. Returns the lines logged.
pub fn unhandled_exception(esr: u64, regs: &crate::Regs) -> String {
    let comm = crate::thread::name().map_or_else(String::new, |n| {
        let end = n.iter().position(|&b| b == 0).unwrap_or(n.len());
        String::from_utf8_lossy(&n[..end]).into_owned()
    });
    // SAFETY: getpid cannot fail.
    let pid = crate::pidns::to_guest(unsafe { libc::getpid() });
    let ec = (esr >> 26) & 0x3f;
    let what = match ec {
        0x20 | 0x24 => fault_of(esr),
        0x22 | 0x26 => String::from("SP/PC alignment exception"),
        _ => String::from("unhandled exception"),
    };
    let mut first = format!("{comm}[{pid}]: unhandled exception: ");
    if esr != 0 {
        first.push_str(&format!("{}, ESR {esr:#018x}, ", class_of(esr)));
    }
    first.push_str(&what);
    if let Some((file, off, start, len)) = crate::maps::vma_of(regs.pc) {
        first.push_str(&format!(" in {file}[{off:x},{start:x}+{len:x}]"));
    }
    let mut lines = vec![first];
    lines.push(format!("pc : {:016x}", regs.pc));
    lines.push(format!("lr : {:016x}", regs.x[30]));
    lines.push(format!("sp : {:016x}", regs.sp));
    // Three a line from x29 down, as `__show_regs` prints them.
    for row in (0..10).rev() {
        let line: Vec<String> =
            (row * 3..row * 3 + 3).rev().map(|i| format!("x{i:<2}: {:016x}", regs.x[i])).collect();
        lines.push(line.join(" "));
    }
    log(INFO, &lines[0]);
    for line in &lines[1..] {
        log(DEFAULT, line);
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A line logged is read back whole, as `printk` frames it.
    #[test]
    fn lines_are_read_back() {
        let tag = format!("fwe-klog-test-{}", std::process::id());
        log(NOTICE, &tag);
        let all = String::from_utf8(read_all(LOG_BUF_LEN, false)).unwrap();
        let line = all.lines().find(|l| l.ends_with(&tag)).unwrap();
        assert!(line.starts_with("<5>["), "{line}");
    }

    /// A fault a thread dies of is logged as Linux's arm64 kernel prints
    /// it: the unhandled exception's line, at `KERN_INFO`, then `pc`,
    /// `lr`, `sp` and the registers from x29 down, three a line.
    #[test]
    fn an_unhandled_fault_is_logged_as_linux_prints_it() {
        let mut regs = crate::Regs::default();
        for (i, x) in regs.x.iter_mut().enumerate() {
            *x = i as u64;
        }
        regs.pc = 0x10;
        regs.sp = 0xffff_0000;
        let text = unhandled_exception(0x9200_0006, &regs);
        let lines: Vec<&str> = text.lines().collect();
        let want = "]: unhandled exception: DABT (lower EL), ESR 0x0000000092000006, level 2 \
                    translation fault";
        assert!(lines[0].ends_with(want), "{}", lines[0]);
        assert_eq!(lines[1], "pc : 0000000000000010");
        assert_eq!(lines[2], "lr : 000000000000001e");
        assert_eq!(lines[3], "sp : 00000000ffff0000");
        assert_eq!(lines[4], "x29: 000000000000001d x28: 000000000000001c x27: 000000000000001b");
        assert_eq!(lines[13], "x2 : 0000000000000002 x1 : 0000000000000001 x0 : 0000000000000000");
        assert_eq!(lines.len(), 14);
        let all = String::from_utf8(read_all(LOG_BUF_LEN, false)).unwrap();
        assert!(all.lines().any(|l| l.starts_with("<6>[") && l.ends_with(lines[0])), "{all}");
    }
}
