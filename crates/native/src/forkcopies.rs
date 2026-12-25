//! Which pages a fork child copies (`FWE_FORK_COPIES`, for the benchmark):
//! each page a process writes after its fork is a copy of the page it
//! shared with its parent, and a fault, the cost of a fork beyond the
//! host's. The child notes, as the host's fork returns, the memory object each page
//! of fwe's own writable segments and of the host's smaller regions is
//! found in (`mach_vm_page_info`); as it ends, a page found in another
//! object now (a written page moves to the copy's own) or present now and
//! not then is one it copied or made. The pages of fwe's image are told by
//! offset (the benchmark names the statics on each), the others counted
//! by memory tag (`malloc`'s zones, stacks, fwe's own) and by the region
//! they are in (its start and end, which tell the guest's memory from the
//! host's).

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

/// Whether the run measures its fork children's copies.
static ON: AtomicBool = AtomicBool::new(false);

/// A page as the child was let go.
struct Seen {
    at: u64,
    /// Its tag, or [`FWE`].
    tag: u32,
    /// Its region's start and end.
    region: (u64, u64),
    /// The memory object it was found in, 0 for none present.
    object: u64,
}

/// The pages as the child was let go.
static SEEN: Mutex<Vec<Seen>> = Mutex::new(Vec::new());

/// The tag standing for fwe's own image.
const FWE: u32 = u32::MAX;

/// Turned on for the run by `FWE_FORK_COPIES` in fwe's environment.
pub fn init() {
    ON.store(std::env::var_os("FWE_FORK_COPIES").is_some(), Relaxed);
}

unsafe extern "C" {
    static mach_task_self_: libc::mach_port_t;
    fn _dyld_get_image_header(index: u32) -> *const MachHeader64;
    fn _dyld_get_image_vmaddr_slide(index: u32) -> isize;
    fn mach_vm_page_info(
        task: libc::mach_port_t,
        address: u64,
        flavor: i32,
        info: *mut i32,
        count: *mut u32,
    ) -> libc::kern_return_t;
}

/// `struct mach_header_64` (`<mach-o/loader.h>`).
#[repr(C)]
struct MachHeader64 {
    magic: u32,
    cputype: i32,
    cpusubtype: i32,
    filetype: u32,
    ncmds: u32,
    sizeofcmds: u32,
    flags: u32,
    reserved: u32,
}

/// `struct load_command`.
#[repr(C)]
struct LoadCommand {
    cmd: u32,
    cmdsize: u32,
}

/// `struct segment_command_64`.
#[repr(C)]
struct SegmentCommand64 {
    cmd: u32,
    cmdsize: u32,
    segname: [u8; 16],
    vmaddr: u64,
    vmsize: u64,
    fileoff: u64,
    filesize: u64,
    maxprot: i32,
    initprot: i32,
    nsects: u32,
    flags: u32,
}

/// `vm_page_info_basic`.
#[repr(C)]
#[derive(Default)]
struct PageInfo {
    disposition: i32,
    ref_count: i32,
    object_id: u64,
    offset: u64,
    depth: i32,
    pad: i32,
}

const LC_SEGMENT_64: u32 = 0x19;
const VM_PROT_WRITE: i32 = 0x2;
const VM_PAGE_INFO_BASIC: i32 = 1;
const VM_PAGE_QUERY_PAGE_PRESENT: i32 = 0x1;

/// fwe's image's start and its writable segments.
fn own_segments() -> (u64, Vec<(u64, u64)>) {
    // SAFETY: [ffi] the main image's header, mapped for the process's life; its
    // load commands follow it, `ncmds` of them.
    unsafe {
        let h = _dyld_get_image_header(0);
        let slide = _dyld_get_image_vmaddr_slide(0) as u64;
        let mut at = (h as *const u8).add(size_of::<MachHeader64>());
        let mut segs = Vec::new();
        for _ in 0..(*h).ncmds {
            let lc = &*(at as *const LoadCommand);
            if lc.cmd == LC_SEGMENT_64 {
                let seg = &*(at as *const SegmentCommand64);
                if seg.initprot & VM_PROT_WRITE != 0 {
                    let start = seg.vmaddr.wrapping_add(slide);
                    segs.push((start, start + seg.vmsize));
                }
            }
            at = at.add(lc.cmdsize as usize);
        }
        (h as u64, segs)
    }
}

/// The memory object page `addr` is found in, 0 for none present.
fn object_of(task: libc::mach_port_t, addr: u64) -> u64 {
    let mut info = PageInfo::default();
    let mut count = (size_of::<PageInfo>() / size_of::<i32>()) as u32;
    // SAFETY: [ffi] a valid out-record of `count` words.
    let r = unsafe {
        mach_vm_page_info(
            task,
            addr,
            VM_PAGE_INFO_BASIC,
            (&mut info as *mut PageInfo).cast(),
            &mut count,
        )
    };
    if r != 0 || info.disposition & VM_PAGE_QUERY_PAGE_PRESENT == 0 { 0 } else { info.object_id }
}

/// Every page looked at, with its tag and its region: fwe's writable
/// segments, and each region of the host's of 64 MiB or less (a guest's
/// reservations are larger, and none of fwe's own).
fn pages() -> Vec<(u64, u32, (u64, u64))> {
    let page = fwe_kernel::host::sys::sysconf(libc::_SC_PAGESIZE) as u64;
    let (_, ours) = own_segments();
    let mut out = Vec::new();
    for &(start, end) in &ours {
        out.extend((start..end).step_by(page as usize).map(|a| (a, FWE, (start, end))));
    }
    // SAFETY: [ffi] this task's own port.
    let task = unsafe { mach_task_self_ };
    for (start, end, tag) in fwe_kernel::mm::region::tags_of(task, 0, u64::MAX) {
        if end - start > 64 << 20 || ours.iter().any(|&(s, e)| start < e && s < end) {
            continue;
        }
        out.extend((start..end).step_by(page as usize).map(|a| (a, tag, (start, end))));
    }
    out
}

/// In a fork child as the host's fork returns: its pages' objects noted.
/// Inlined, so a process that measures nothing runs only its caller's
/// code (the fork section's) for it.
#[inline(always)]
pub fn child_begins() {
    if ON.load(Relaxed) {
        note_pages();
    }
}

#[cold]
#[inline(never)]
fn note_pages() {
    // SAFETY: [ffi] this task's own port.
    let task = unsafe { mach_task_self_ };
    let seen: Vec<Seen> = pages()
        .into_iter()
        .map(|(at, tag, region)| Seen { at, tag, region, object: object_of(task, at) })
        .collect();
    *SEEN.lock().unwrap_or_else(|e| e.into_inner()) = seen;
}

/// As the process ends, in a fork child that noted its pages: those it
/// copied or made since, as an `FWE_TIMING` mark. Inlined, as
/// [`child_begins`] is.
#[inline(always)]
pub fn report() {
    // (A process that measures nothing takes no lock: its first taking
    // allocates, a page written in every fork child.)
    if ON.load(Relaxed) {
        report_copies();
    }
}

#[cold]
#[inline(never)]
fn report_copies() {
    let seen = std::mem::take(&mut *SEEN.lock().unwrap_or_else(|e| e.into_inner()));
    if seen.is_empty() {
        return;
    }
    use std::fmt::Write;
    // SAFETY: [ffi] this task's own port.
    let task = unsafe { mach_task_self_ };
    let (base, _) = own_segments();
    let mut line = String::from("exit: fork copies: fwe");
    let mut by_tag = std::collections::BTreeMap::<u32, usize>::new();
    let mut by_region = std::collections::BTreeMap::<(u64, u64, u32), usize>::new();
    for Seen { at: a, tag, region, object: was } in seen {
        let now = object_of(task, a);
        if now == 0 || now == was {
            continue;
        }
        if tag == FWE {
            let _ = write!(line, " +{:#x}", a - base);
        } else {
            *by_tag.entry(tag).or_default() += 1;
            *by_region.entry((region.0, region.1, tag)).or_default() += 1;
        }
    }
    line.push_str("; by tag");
    for (tag, n) in by_tag {
        let _ = write!(line, " {tag}:{n}");
    }
    line.push_str("; by region");
    for ((start, end, tag), n) in by_region {
        let _ = write!(line, " {start:#x}-{end:#x}/{tag}:{n}");
    }
    fwe_kernel::timing::mark(&line);
}
