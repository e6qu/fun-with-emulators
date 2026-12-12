//! The few Metal calls fwe's Vulkan driver makes itself, through the
//! Objective-C runtime: a buffer on memory of fwe's (a dma-buf's,
//! [`super::dmabuf`]) and a texture of linear layout on that buffer, which
//! the Mac's driver then draws into and samples as an image's.
//!
//! Metal is the Mac's driver's to load (MoltenVK links it); these calls are
//! made only on a device of the driver's, so its classes are there. Each
//! object made is fwe's to release ([`release`]).

use std::ffi::{CStr, c_void};

/// An Objective-C object.
pub type Id = *mut c_void;
type Sel = *const c_void;

/// The Objective-C runtime's functions, found in the process when first
/// asked for: MoltenVK, which links Metal, has loaded the runtime by the
/// time a device of the driver's is used. Not linked: loaded in every fwe
/// process, its fork handler would write its pages in each fork child.
#[cfg(target_os = "macos")]
mod runtime {
    use super::{Id, Sel};
    use std::ffi::{CStr, c_char};
    use std::sync::OnceLock;

    /// The address of the runtime's function `name`.
    fn find(cell: &OnceLock<usize>, name: &CStr) -> usize {
        *cell.get_or_init(|| {
            // SAFETY: a NUL-terminated symbol name, looked up in every
            // image loaded.
            let f = unsafe { libc::dlsym(libc::RTLD_DEFAULT, name.as_ptr()) };
            assert!(!f.is_null(), "the Objective-C runtime is loaded before Metal is called");
            f as usize
        })
    }

    pub unsafe fn objc_get_class(name: *const c_char) -> Id {
        static F: OnceLock<usize> = OnceLock::new();
        let f = find(&F, c"objc_getClass");
        // SAFETY: `objc_getClass`'s address, called with its signature;
        // `name` is the caller's to keep valid.
        unsafe {
            let f: unsafe extern "C" fn(*const c_char) -> Id = std::mem::transmute(f);
            f(name)
        }
    }

    pub unsafe fn sel_register_name(name: *const c_char) -> Sel {
        static F: OnceLock<usize> = OnceLock::new();
        let f = find(&F, c"sel_registerName");
        // SAFETY: `sel_registerName`'s address, called with its signature;
        // `name` is the caller's to keep valid.
        unsafe {
            let f: unsafe extern "C" fn(*const c_char) -> Sel = std::mem::transmute(f);
            f(name)
        }
    }

    /// `objc_msgSend`, which each caller calls with its method's own
    /// signature.
    pub fn msg_send() -> unsafe extern "C" fn() {
        static F: OnceLock<usize> = OnceLock::new();
        let f = find(&F, c"objc_msgSend");
        // SAFETY: a function's address, as the runtime exports it.
        unsafe { std::mem::transmute::<usize, unsafe extern "C" fn()>(f) }
    }
}

// A Linux host has no Objective-C runtime and no Metal: no device of it
// is ever asked for, so nothing reaches these.
#[cfg(not(target_os = "macos"))]
mod runtime {
    use super::{Id, Sel};
    pub unsafe fn objc_get_class(_: *const std::ffi::c_char) -> Id {
        std::ptr::null_mut()
    }
    pub unsafe fn sel_register_name(_: *const std::ffi::c_char) -> Sel {
        std::ptr::null()
    }
    unsafe extern "C" fn unreachable_send() {
        unreachable!("no Objective-C runtime on this host")
    }
    pub fn msg_send() -> unsafe extern "C" fn() {
        unreachable_send
    }
}
use runtime::{msg_send, objc_get_class, sel_register_name};

fn sel(name: &CStr) -> Sel {
    // SAFETY: a NUL-terminated selector name.
    unsafe { sel_register_name(name.as_ptr()) }
}

/// `MTLResourceStorageModeShared`, `MTLResourceCPUCacheModeDefaultCache`:
/// memory the processor and the GPU share, as all of an Apple GPU's is.
const STORAGE_SHARED: u64 = 0;
/// `MTLTextureUsage`: read, written, drawn into, viewed in other formats.
const USAGE: u64 = 0x1 | 0x2 | 0x4 | 0x10;

/// The Metal pixel format of Vulkan format `format`, and its bytes per
/// pixel, for the formats a dma-buf's image can be of.
pub fn pixel_format(format: u32) -> Option<(u64, u64)> {
    Some(match format {
        // VK_FORMAT_R8_UNORM: MTLPixelFormatR8Unorm.
        9 => (10, 1),
        // VK_FORMAT_R8G8_UNORM: MTLPixelFormatRG8Unorm.
        16 => (30, 2),
        // VK_FORMAT_R8G8B8A8_UNORM, _SRGB: MTLPixelFormatRGBA8Unorm, _sRGB.
        37 => (70, 4),
        43 => (71, 4),
        // VK_FORMAT_B8G8R8A8_UNORM, _SRGB: MTLPixelFormatBGRA8Unorm, _sRGB.
        44 => (80, 4),
        50 => (81, 4),
        // VK_FORMAT_A2R10G10B10_UNORM_PACK32: MTLPixelFormatBGR10A2Unorm.
        58 => (94, 4),
        // VK_FORMAT_A2B10G10R10_UNORM_PACK32: MTLPixelFormatRGB10A2Unorm.
        64 => (90, 4),
        // VK_FORMAT_R16_UNORM: MTLPixelFormatR16Unorm.
        70 => (20, 2),
        // VK_FORMAT_R16G16B16A16_SFLOAT: MTLPixelFormatRGBA16Float.
        97 => (115, 8),
        _ => return None,
    })
}

/// The alignment `device` (an `MTLDevice`) needs of a linear texture's
/// rows of `pixel_format`, in bytes (0 for a null device).
///
/// # Safety
///
/// `device` MUST be an `MTLDevice` or null.
pub unsafe fn row_alignment(device: Id, pixel_format: u64) -> u64 {
    if device.is_null() {
        return 0;
    }
    // SAFETY: `minimumLinearTextureAlignmentForPixelFormat:` of an
    // `MTLDevice`, called with its own signature.
    unsafe {
        let f: unsafe extern "C" fn(Id, Sel, u64) -> u64 = std::mem::transmute(msg_send());
        f(device, sel(c"minimumLinearTextureAlignmentForPixelFormat:"), pixel_format)
    }
}

/// A buffer of `device` on the `len` bytes at `at` (page-aligned, a whole
/// number of pages, mapped for as long as the buffer lives), which Metal
/// does not copy; null if Metal refuses it.
///
/// # Safety
///
/// `device` MUST be an `MTLDevice`, and `[at, at + len)` memory that stays
/// mapped until the buffer is released.
pub unsafe fn buffer_on(device: Id, at: *mut c_void, len: u64) -> Id {
    if device.is_null() {
        return std::ptr::null_mut();
    }
    // SAFETY: `newBufferWithBytesNoCopy:length:options:deallocator:` of an
    // `MTLDevice`, called with its own signature (no deallocator: the
    // memory is fwe's to unmap).
    unsafe {
        let f: unsafe extern "C" fn(Id, Sel, *mut c_void, u64, u64, Id) -> Id =
            std::mem::transmute(msg_send());
        f(
            device,
            sel(c"newBufferWithBytesNoCopy:length:options:deallocator:"),
            at,
            len,
            STORAGE_SHARED,
            std::ptr::null_mut(),
        )
    }
}

/// A two-dimensional texture of `width` by `height` pixels of
/// `pixel_format` on `buffer`, from `offset`, `row_pitch` bytes a row; null
/// if Metal refuses it.
///
/// # Safety
///
/// `buffer` MUST be an `MTLBuffer` holding the texture's rows.
pub unsafe fn texture_on(
    buffer: Id,
    pixel_format: u64,
    width: u64,
    height: u64,
    offset: u64,
    row_pitch: u64,
) -> Id {
    if buffer.is_null() {
        return std::ptr::null_mut();
    }
    // SAFETY: the class's and objects' methods, each called with its own
    // signature; the descriptor is autoreleased, kept only for the call.
    unsafe {
        let class = objc_get_class(c"MTLTextureDescriptor".as_ptr());
        if class.is_null() {
            return std::ptr::null_mut();
        }
        let make: unsafe extern "C" fn(Id, Sel, u64, u64, u64, bool) -> Id =
            std::mem::transmute(msg_send());
        let desc = make(
            class,
            sel(c"texture2DDescriptorWithPixelFormat:width:height:mipmapped:"),
            pixel_format,
            width,
            height,
            false,
        );
        if desc.is_null() {
            return std::ptr::null_mut();
        }
        let set: unsafe extern "C" fn(Id, Sel, u64) = std::mem::transmute(msg_send());
        set(desc, sel(c"setUsage:"), USAGE);
        set(desc, sel(c"setStorageMode:"), STORAGE_SHARED);
        let new: unsafe extern "C" fn(Id, Sel, Id, u64, u64) -> Id =
            std::mem::transmute(msg_send());
        new(buffer, sel(c"newTextureWithDescriptor:offset:bytesPerRow:"), desc, offset, row_pitch)
    }
}

/// Release `object`, one fwe made (null: nothing).
///
/// # Safety
///
/// `object` MUST be an object fwe owns a reference to, not used after.
pub unsafe fn release(object: Id) {
    if object.is_null() {
        return;
    }
    // SAFETY: `release` of an object fwe owns, with its own signature.
    unsafe {
        let f: unsafe extern "C" fn(Id, Sel) = std::mem::transmute(msg_send());
        f(object, sel(c"release"));
    }
}
