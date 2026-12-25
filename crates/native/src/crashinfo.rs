//! The note macOS's crash report of an fwe process carries (its
//! "Application Specific Information", the report's `asi`): a process
//! that ends of the guest's fault says there where the guest was, which
//! the report's own frames, in code of no image macOS knows, cannot.
//!
//! macOS's crash reporter reads the note from each image's
//! `__DATA,__crash_info` section, laid out as `CrashReporterClient.h`'s
//! `crashreporter_annotations_t` of version 5, eight 64-bit words (64
//! bytes: a section of another size is not read): a message is a C
//! string that lives until the process ends.

use std::ffi::CString;
use std::ptr::null_mut;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicPtr, AtomicU64, Ordering};

/// `crashreporter_annotations_t`, version 5. (macOS reads its fields;
/// fwe only writes the message.)
#[repr(C)]
#[allow(dead_code)]
struct Annotations {
    version: u64,
    message: AtomicPtr<libc::c_char>,
    signature_string: AtomicPtr<libc::c_char>,
    backtrace: AtomicPtr<libc::c_char>,
    message2: AtomicPtr<libc::c_char>,
    thread: AtomicU64,
    dialog_mode: u64,
    abort_cause: u64,
}

const _: () = assert!(std::mem::size_of::<Annotations>() == 64);

#[used]
#[unsafe(link_section = "__DATA,__crash_info")]
static ANNOTATIONS: Annotations = Annotations {
    version: 5,
    message: AtomicPtr::new(null_mut()),
    signature_string: AtomicPtr::new(null_mut()),
    backtrace: AtomicPtr::new(null_mut()),
    message2: AtomicPtr::new(null_mut()),
    thread: AtomicU64::new(0),
    dialog_mode: 0,
    abort_cause: 0,
};

/// Make `text` the crash report's note. The first note stands: the
/// process is ending of what it says.
pub fn note(text: &str) {
    static TEXT: OnceLock<CString> = OnceLock::new();
    let kept = TEXT.get_or_init(|| CString::new(text.replace('\0', " ")).unwrap_or_default());
    ANNOTATIONS.message.store(kept.as_ptr().cast_mut(), Ordering::Release);
}
