//! What fwe's Vulkan driver says of the device beyond the Mac's driver:
//! its DRM render node, and memory by descriptor.
//!
//! - **`VK_EXT_physical_device_drm`**, where the render node is
//!   ([`super::drm`]): the device's primary node is 226:0, its render node
//!   226:128. Zink matches a render node a program found to a Vulkan
//!   device by these numbers.
//! - **`VK_KHR_external_memory_fd`**: memory by descriptor, which Zink
//!   takes a device with a render node to have. Its handle type is the
//!   dma-buf's alone, an image's ([`super::dmabuf`]): an opaque
//!   descriptor holds none of the Mac's driver's memory (Metal's memory is
//!   shared by Metal's own objects), so the device reports no such handle
//!   type, buffers of a descriptor are not supported, and memory is
//!   neither exported as an opaque descriptor nor imported from one
//!   ([`get_fd`], [`fd_properties`], [`allocation`]).

use super::generated::MOST_ARGS;
use super::provoking::find;
use super::result;
use crate::uaccess;
use fwe_abi::errno;

/// The extensions, as fwe offers them.
pub(super) const DRM: &std::ffi::CStr = c"VK_EXT_physical_device_drm";
pub(super) const DRM_VERSION: u32 = 1;
pub(super) const MEMORY_FD: &std::ffi::CStr = c"VK_KHR_external_memory_fd";
pub(super) const MEMORY_FD_VERSION: u32 = 1;

/// `VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DRM_PROPERTIES_EXT`.
const DRM_PROPERTIES: u32 = 1_000_353_000;
/// `VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_IMAGE_FORMAT_INFO`.
const EXTERNAL_IMAGE_FORMAT_INFO: u32 = 1_000_071_000;
/// `VK_STRUCTURE_TYPE_IMPORT_MEMORY_FD_INFO_KHR`.
const IMPORT_MEMORY_FD_INFO: u32 = 1_000_074_000;
/// `VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO`.
const EXPORT_MEMORY_ALLOCATE_INFO: u32 = 1_000_072_002;

/// The handle types a descriptor holds: `OPAQUE_FD` and `DMA_BUF_EXT`.
const FD_HANDLES: u32 = 0x1 | 0x200;
/// `OPAQUE_FD`, which no memory of the device is.
const OPAQUE_FD: u32 = 0x1;

/// `VK_ERROR_INVALID_EXTERNAL_HANDLE` and `VK_ERROR_TOO_MANY_OBJECTS`.
const ERROR_INVALID_EXTERNAL_HANDLE: i32 = -1_000_072_003;
const ERROR_TOO_MANY_OBJECTS: i32 = -10;

/// The extensions fwe adds to a device's list, always its own: a host
/// driver's descriptors and render node numbers would be the host's, not
/// the guest's ([`super::offered`] leaves the driver's out).
pub(super) fn offered() -> Vec<(Vec<u8>, u32)> {
    let mut out = Vec::new();
    if super::drm::present() {
        out.push((DRM.to_bytes().to_vec(), DRM_VERSION));
    }
    out.push((MEMORY_FD.to_bytes().to_vec(), MEMORY_FD_VERSION));
    out
}

/// Whether `name` is one of these extensions (fwe's, not the driver's to
/// enable).
pub(super) fn is_own(name: &[u8]) -> bool {
    [DRM, MEMORY_FD].iter().any(|e| e.to_bytes() == name)
        || super::dmabuf::is_own(name)
        || super::syncfile::is_own(name)
}

/// Whether command `index` is one of these extensions' (fwe's to answer,
/// for every device: the driver has none of them).
pub(super) fn answers(index: usize) -> bool {
    use super::generated::cmd;
    [
        cmd::vkGetMemoryFdKHR,
        cmd::vkGetMemoryFdPropertiesKHR,
        cmd::vkGetImageDrmFormatModifierPropertiesEXT,
        cmd::vkGetSemaphoreFdKHR,
        cmd::vkImportSemaphoreFdKHR,
    ]
    .contains(&index)
}

/// After `vkGetPhysicalDeviceProperties2(pd, properties)`: the nodes'
/// numbers.
pub(super) fn properties(properties: u64) {
    let Some(at) = find(properties, DRM_PROPERTIES) else { return };
    if !super::drm::present() {
        return;
    }
    use super::drm::{Kind, MAJOR};
    // hasPrimary, hasRender, primaryMajor, primaryMinor, renderMajor,
    // renderMinor.
    let _ = uaccess::write(at + 16, 1u32);
    let _ = uaccess::write(at + 20, 1u32);
    let _ = uaccess::write(at + 24, MAJOR as i64);
    let _ = uaccess::write(at + 32, Kind::Primary.minor() as i64);
    let _ = uaccess::write(at + 40, MAJOR as i64);
    let _ = uaccess::write(at + 48, Kind::Render.minor() as i64);
}

/// `vkGetPhysicalDeviceExternalBufferProperties(pd, info, properties)`:
/// for a descriptor's handle type, no features (`None` otherwise: the
/// driver's to answer).
pub(super) fn buffer_properties(w: &[u64; MOST_ARGS]) -> Option<Result<u64, i32>> {
    let handle = uaccess::read::<u32>(w[1] + 24).ok()?;
    if handle & FD_HANDLES == 0 {
        return None;
    }
    // externalMemoryProperties: features, exportFromImportedHandleTypes,
    // compatibleHandleTypes.
    Some(uaccess::zero(w[2] + 16, 12).map(|_| 0).map_err(|_| errno::EFAULT))
}

/// Before `vkGetPhysicalDeviceImageFormatProperties2(pd, info, ...)`: an
/// image of an opaque descriptor's handle type is not supported (a
/// dma-buf's is [`super::dmabuf`]'s to answer).
pub(super) fn image_format(w: &[u64; MOST_ARGS]) -> Option<i32> {
    let at = find(w[1], EXTERNAL_IMAGE_FORMAT_INFO)?;
    let handle = uaccess::read::<u32>(at + 16).ok()?;
    (handle & OPAQUE_FD != 0).then_some(result::ERROR_FORMAT_NOT_SUPPORTED)
}

/// `vkGetMemoryFdKHR` of memory not a dma-buf's: none was made
/// exportable as a descriptor, so none is made.
pub(super) fn get_fd() -> i32 {
    ERROR_TOO_MANY_OBJECTS
}

/// `vkGetMemoryFdPropertiesKHR` of a descriptor not a dma-buf: not memory
/// of the device's.
pub(super) fn fd_properties() -> i32 {
    ERROR_INVALID_EXTERNAL_HANDLE
}

/// Before `vkAllocateMemory(device, info, ...)`: memory imported from an
/// opaque descriptor, or exported as one, is refused (the device has
/// neither; a dma-buf's is [`super::dmabuf`]'s).
pub(super) fn allocation(info: u64) -> Option<i32> {
    if let Some(at) = find(info, IMPORT_MEMORY_FD_INFO) {
        let handle = uaccess::read::<u32>(at + 16).ok()?;
        return (handle & OPAQUE_FD != 0 || handle & FD_HANDLES == 0)
            .then_some(ERROR_INVALID_EXTERNAL_HANDLE);
    }
    let at = find(info, EXPORT_MEMORY_ALLOCATE_INFO)?;
    let handles = uaccess::read::<u32>(at + 16).ok()?;
    (handles & OPAQUE_FD != 0).then_some(ERROR_INVALID_EXTERNAL_HANDLE)
}
