//! dma-bufs: images of the GPU's memory that processes share by
//! descriptor (`VK_EXT_external_memory_dma_buf`, with
//! `VK_EXT_image_drm_format_modifier` for their layout), as a Linux GPU
//! driver's are shared. Mesa's buffers for a window (GBM's, Xwayland's
//! pixmaps, a Wayland program's buffers by `linux-dmabuf`) are such images.
//!
//! - **The memory** is a dma-buf of fwe's ([`crate::dmabuf`]): a file of
//!   its store, host shared memory every process holding it maps. Its
//!   image is a Metal texture of linear layout on a Metal buffer made on
//!   that memory ([`super::metal`]), which the Mac's driver draws into and
//!   samples as the image's own (`vkSetMTLTextureMVK`), with no copy: the
//!   GPU's memory is the processor's on an Apple GPU. The device's memory
//!   object the image is bound to is fwe's own, of a type the processor
//!   cannot map, so that the driver never copies a mapping of it into the
//!   texture; a mapping of the memory is fwe's of the dma-buf.
//! - **Layout:** one modifier, `DRM_FORMAT_MOD_LINEAR`, of the formats
//!   Metal has a linear texture of ([`metal::pixel_format`]): such an image
//!   is the driver's of linear tiling, its rows aligned as Metal needs
//!   them, or as the layout an import names gives them. Every such image
//!   is dedicated to its memory, as the driver's textures are.
//! - **Writes:** a page of each dma-buf's object past its pixels
//!   ([`crate::dmabuf::record_offset`]) records, for each process that has
//!   it as memory, the work it submitted to the GPU and the work done
//!   ([`Writes`], [`SLOTS`]). A submission of a device with such memory
//!   counts one more, and a thread of fwe's marks it done once the queue
//!   finishes it ([`Completer`]). What reads the memory waits for the
//!   others' work: a submission of a process that imported it, a program's
//!   own reads of its mapping (`DMA_BUF_IOCTL_SYNC`), and fwe's display
//!   before it shows a buffer of it ([`Writes::wait`]) — as Linux's
//!   implicit fences of a dma-buf order them.
//!
//! A device has these extensions where the driver gives an image a texture
//! of fwe's (MoltenVK) and exports its Metal device (`VK_EXT_metal_objects`),
//! and with them `VK_EXT_queue_family_foreign` ([`FOREIGN`]).

use super::chain::Copies;
use super::driver::Driver;
use super::generated::{MOST_ARGS, cmd};
use super::null::{device_call, memory_types};
use super::provoking::{find, read, write};
use super::{metal, objects, result};
use crate::forklock::ForkRwLock;
use crate::hostmap::HostMap;
use crate::uaccess;
use fwe_abi::errno;
use std::collections::BTreeMap;
use std::ffi::CStr;
use std::os::fd::{AsFd, AsRawFd, FromRawFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// The extensions, as fwe offers them.
pub(super) const DMA_BUF: &CStr = c"VK_EXT_external_memory_dma_buf";
pub(super) const DMA_BUF_VERSION: u32 = 1;
pub(super) const MODIFIER: &CStr = c"VK_EXT_image_drm_format_modifier";
pub(super) const MODIFIER_VERSION: u32 = 2;
/// Barriers that pass a dma-buf's image to and from another process's use
/// (`VK_QUEUE_FAMILY_FOREIGN_EXT`), which Zink takes dma-bufs to need: the
/// driver ignores a barrier's queue families, and the processes' work on
/// the memory is ordered by its record of writes.
pub(super) const FOREIGN: &CStr = c"VK_EXT_queue_family_foreign";
pub(super) const FOREIGN_VERSION: u32 = 1;
/// The driver's extension fwe makes them with.
const METAL_OBJECTS: &CStr = c"VK_EXT_metal_objects";

/// Structure types.
const EXTERNAL_IMAGE_FORMAT_INFO: u32 = 1_000_071_000;
const EXTERNAL_IMAGE_FORMAT_PROPERTIES: u32 = 1_000_071_001;
const EXTERNAL_MEMORY_IMAGE_CREATE_INFO: u32 = 1_000_072_001;
const EXPORT_MEMORY_ALLOCATE_INFO: u32 = 1_000_072_002;
const IMPORT_MEMORY_FD_INFO: u32 = 1_000_074_000;
const MEMORY_DEDICATED_REQUIREMENTS: u32 = 1_000_127_000;
const MEMORY_DEDICATED_ALLOCATE_INFO: u32 = 1_000_127_001;
const MODIFIER_PROPERTIES_LIST: u32 = 1_000_158_000;
const IMAGE_MODIFIER_INFO: u32 = 1_000_158_002;
const MODIFIER_LIST_CREATE_INFO: u32 = 1_000_158_003;
const MODIFIER_EXPLICIT_CREATE_INFO: u32 = 1_000_158_004;
const MODIFIER_PROPERTIES_LIST_2: u32 = 1_000_158_006;
const EXPORT_METAL_OBJECTS_INFO: u32 = 1_000_311_001;
const EXPORT_METAL_DEVICE_INFO: u32 = 1_000_311_002;

/// `VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT`.
const DMA_BUF_HANDLE: u32 = 0x200;
/// `VK_EXTERNAL_MEMORY_FEATURE_*`: dedicated only, exportable, importable.
const FEATURES: u32 = 0x1 | 0x2 | 0x4;
/// `VK_IMAGE_TILING_*`: optimal, linear, by DRM format modifier.
const OPTIMAL: u32 = 0;
const LINEAR: u32 = 1;
const BY_MODIFIER: u32 = 1_000_158_000;
/// `DRM_FORMAT_MOD_LINEAR`.
const MOD_LINEAR: u64 = 0;
/// `VK_IMAGE_TYPE_2D`.
const TYPE_2D: u32 = 1;
/// Memory properties: device-local, host-visible, lazily allocated.
const DEVICE_LOCAL: u32 = 0x1;
const HOST_VISIBLE: u32 = 0x2;
const LAZILY_ALLOCATED: u32 = 0x10;
/// `VK_ERROR_INVALID_EXTERNAL_HANDLE`, `VK_ERROR_OUT_OF_DEVICE_MEMORY`,
/// `VK_ERROR_INITIALIZATION_FAILED`, `VK_ERROR_FORMAT_NOT_SUPPORTED`.
const ERROR_INVALID_EXTERNAL_HANDLE: i32 = -1_000_072_003;
const ERROR_OUT_OF_DEVICE_MEMORY: i32 = -2;
const ERROR_INITIALIZATION_FAILED: i32 = -3;

/// The page of a dma-buf's memory (the host's), and the record of writes
/// in its last.
const PAGE: u64 = crate::filestore::data::PAGE;

/// An image of a dma-buf: its Metal pixel format, its size, and where its
/// pixels lie in its memory.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Image {
    pixel: u64,
    width: u64,
    height: u64,
    offset: u64,
    row_pitch: u64,
}

impl Image {
    /// The bytes of memory its pixels reach to, in whole pages.
    fn extent(&self) -> u64 {
        (self.offset + self.row_pitch * self.height).next_multiple_of(PAGE)
    }
}

/// A dma-buf's memory in this process: its device, fwe's descriptor of
/// the dma-buf, fwe's mapping of its pixels, the Metal objects on that
/// mapping, and its record of writes mapped ([`Writes`]), which a
/// submission not yet marked done holds too.
#[derive(Clone, Debug)]
pub(crate) struct Memory {
    device: u64,
    held: i32,
    map: Option<Arc<HostMap>>,
    record: Option<Arc<Writes>>,
    buffer: usize,
    texture: usize,
}

/// A dma-buf's record of the GPU writes of the processes that have it as
/// memory, mapped: one page ([`crate::dmabuf::record_offset`]).
#[derive(Debug)]
pub struct Writes(HostMap);

impl Writes {
    /// The record of dma-buf object `object`, mapped (for writing where
    /// `writes`: this process's submissions are counted in it).
    pub fn of(object: std::os::fd::BorrowedFd, writes: bool) -> Result<Writes, i32> {
        let at = crate::dmabuf::record_offset(object)?;
        let prot = if writes { libc::PROT_READ | libc::PROT_WRITE } else { libc::PROT_READ };
        HostMap::file(object.as_raw_fd(), at, PAGE as usize, prot, true)
            .map(Writes)
            .map_err(|e| e.linux())
    }

    /// Wait until the work submitted so far to the GPU that writes the
    /// dma-buf, by every process, is done: for a program's own reads of its
    /// pixels.
    pub fn wait(&self) {
        wait_slots(slots(self), false, None);
    }

    /// [`Writes::wait`] for at most `limit`: for fwe's display, which shows
    /// a buffer's pixels as they are if its writer's work never ends (a
    /// GPU's work that hangs, or a record a program wrote), so that no
    /// program holds up the others' windows. Whether the work was done.
    pub fn wait_at_most(&self, limit: std::time::Duration) -> bool {
        wait_slots(slots(self), false, Some(std::time::Instant::now() + limit))
    }
}

fn slots(record: &Writes) -> &[Slot; SLOTS] {
    // SAFETY: [shared] the page the record maps, while it lives, of plain words
    // every process holding the dma-buf shares.
    unsafe { &*(record.0.addr() as *const [Slot; SLOTS]) }
}

/// Such images and memory, by handle; each device's Metal device. Held
/// across a host fork ([`crate::forklock`]).
// fork: a fork child never calls the driver (its first open moves it into a fresh fwe).
pub(crate) static IMAGES: ForkRwLock<BTreeMap<u64, Image>> = ForkRwLock::new(BTreeMap::new());
// fork: a fork child never calls the driver (its first open moves it into a fresh fwe).
pub(crate) static MEMORIES: ForkRwLock<BTreeMap<u64, Memory>> = ForkRwLock::new(BTreeMap::new());
// fork: a fork child never calls the driver (its first open moves it into a fresh fwe).
static METAL_DEVICES: ForkRwLock<BTreeMap<u64, usize>> = ForkRwLock::new(BTreeMap::new());

/// Whether the driver can give dma-bufs: it sets an image's texture, and
/// a physical device of extensions `host` exports its Metal device.
fn possible(driver: &Driver, host: &[(Vec<u8>, u32)]) -> bool {
    driver.set_mtl_texture.is_some()
        && host.iter().any(|(n, _)| n.as_slice() == METAL_OBJECTS.to_bytes())
}

/// The extensions fwe adds to a physical device of extensions `host`.
pub(super) fn offered(driver: &Driver, host: &[(Vec<u8>, u32)]) -> Vec<(Vec<u8>, u32)> {
    if !possible(driver, host) {
        return Vec::new();
    }
    vec![
        (DMA_BUF.to_bytes().to_vec(), DMA_BUF_VERSION),
        (MODIFIER.to_bytes().to_vec(), MODIFIER_VERSION),
        (FOREIGN.to_bytes().to_vec(), FOREIGN_VERSION),
    ]
}

/// Whether `name` is one of these extensions (fwe's, not the driver's).
pub(super) fn is_own(name: &[u8]) -> bool {
    [DMA_BUF, MODIFIER, FOREIGN].iter().any(|e| e.to_bytes() == name)
}

/// The driver's extension a device that enables `names` (the guest's) is
/// made with too: its Metal objects, for dma-bufs' memory.
pub(super) fn host_extension(names: &[Vec<u8>]) -> Option<&'static CStr> {
    names
        .iter()
        .any(|n| [DMA_BUF, MODIFIER].iter().any(|e| e.to_bytes() == n.as_slice()))
        .then_some(METAL_OBJECTS)
}

/// The commands fwe answers here, passed on by `next` otherwise.
pub(super) fn call(
    driver: &Driver,
    index: usize,
    w: &[u64; MOST_ARGS],
    next: impl Fn(&[u64; MOST_ARGS]) -> Result<u64, i32>,
) -> Result<u64, i32> {
    let vk = |r: i32| Ok(r as u32 as u64);
    match index {
        cmd::vkGetPhysicalDeviceFormatProperties2
        | cmd::vkGetPhysicalDeviceFormatProperties2KHR => {
            let r = next(w)?;
            format_modifiers(driver, w[0], w[1] as u32, w[2]);
            Ok(r)
        }
        cmd::vkCreateImage => match create_image(driver, w) {
            Some(r) => r,
            None => next(w),
        },
        cmd::vkDestroyImage => {
            write(&IMAGES).remove(&w[1]);
            next(w)
        }
        cmd::vkGetImageMemoryRequirements => {
            let r = next(w)?;
            if let Some(i) = image(w[1]) {
                requirements(&i, w[2]);
            }
            Ok(r)
        }
        cmd::vkGetImageMemoryRequirements2 | cmd::vkGetImageMemoryRequirements2KHR => {
            let r = next(w)?;
            let handle = uaccess::read::<u64>(w[1] + 16).unwrap_or(0);
            if let Some(i) = image(handle) {
                requirements(&i, w[2] + 16);
                if let Some(d) = find(w[2], MEMORY_DEDICATED_REQUIREMENTS) {
                    let _ = uaccess::write(d + 16, [1u32, 1u32]);
                }
            }
            Ok(r)
        }
        cmd::vkGetImageSubresourceLayout => match image(w[1]) {
            Some(i) => layout(&i, w[3]).map(|()| 0),
            None => next(w),
        },
        cmd::vkGetImageSubresourceLayout2
        | cmd::vkGetImageSubresourceLayout2KHR
        | cmd::vkGetImageSubresourceLayout2EXT => match image(w[1]) {
            Some(i) => layout(&i, w[3] + 16).map(|()| 0),
            None => next(w),
        },
        cmd::vkGetImageDrmFormatModifierPropertiesEXT => match image(w[1]) {
            Some(_) => {
                uaccess::write(w[2] + 16, MOD_LINEAR).map_err(|_| errno::EFAULT)?;
                vk(result::SUCCESS)
            }
            None => vk(ERROR_INITIALIZATION_FAILED),
        },
        cmd::vkAllocateMemory => match allocate(driver, w) {
            Some(r) => r,
            None => next(w),
        },
        cmd::vkFreeMemory => {
            let gone = write(&MEMORIES).remove(&w[1]);
            let r = next(w)?;
            if let Some(m) = gone {
                let_go(m);
            }
            Ok(r)
        }
        cmd::vkMapMemory => match memory(w[1]).and_then(|m| m.map) {
            Some(map) => {
                let at = map.addr() as u64 + w[2];
                uaccess::write(w[5], at).map_err(|_| errno::EFAULT)?;
                vk(result::SUCCESS)
            }
            None => next(w),
        },
        cmd::vkMapMemory2 | cmd::vkMapMemory2KHR => {
            let handle = uaccess::read::<u64>(w[1] + 24).unwrap_or(0);
            match memory(handle).and_then(|m| m.map) {
                Some(map) => {
                    let offset = uaccess::read::<u64>(w[1] + 32).map_err(|_| errno::EFAULT)?;
                    uaccess::write(w[2], map.addr() as u64 + offset).map_err(|_| errno::EFAULT)?;
                    vk(result::SUCCESS)
                }
                None => next(w),
            }
        }
        cmd::vkUnmapMemory => match memory(w[1]) {
            Some(_) => Ok(0),
            None => next(w),
        },
        cmd::vkUnmapMemory2 | cmd::vkUnmapMemory2KHR => {
            let handle = uaccess::read::<u64>(w[1] + 24).unwrap_or(0);
            match memory(handle) {
                Some(_) => vk(result::SUCCESS),
                None => next(w),
            }
        }
        cmd::vkFlushMappedMemoryRanges | cmd::vkInvalidateMappedMemoryRanges => ranges(w, &next),
        cmd::vkGetMemoryFdKHR => {
            let handle = uaccess::read::<u64>(w[1] + 16).unwrap_or(0);
            let kind = uaccess::read::<u32>(w[1] + 24).unwrap_or(0);
            match memory(handle) {
                Some(m) if kind == DMA_BUF_HANDLE => match crate::dmabuf::export(m.held) {
                    Ok(fd) => {
                        uaccess::write(w[2], fd).map_err(|_| errno::EFAULT)?;
                        vk(result::SUCCESS)
                    }
                    Err(_) => vk(super::external::get_fd()),
                },
                _ => vk(super::external::get_fd()),
            }
        }
        cmd::vkGetMemoryFdPropertiesKHR => {
            if w[1] as u32 != DMA_BUF_HANDLE || !crate::dmabuf::is(w[2] as i32) {
                return vk(super::external::fd_properties());
            }
            let types = memory_types(driver, objects::parent(w[0])).unwrap_or_default();
            let bits = (0..types.len())
                .filter(|&i| types[i] & LAZILY_ALLOCATED == 0)
                .fold(0u32, |m, i| m | 1 << i);
            uaccess::write(w[3] + 16, bits).map_err(|_| errno::EFAULT)?;
            vk(result::SUCCESS)
        }
        cmd::vkQueueSubmit
        | cmd::vkQueueSubmit2
        | cmd::vkQueueSubmit2KHR
        | cmd::vkQueueBindSparse => submit(driver, w, &next),
        _ => next(w),
    }
}

fn image(handle: u64) -> Option<Image> {
    if handle == 0 {
        return None;
    }
    read(&IMAGES).get(&handle).copied()
}

fn memory(handle: u64) -> Option<Memory> {
    if handle == 0 {
        return None;
    }
    read(&MEMORIES).get(&handle).cloned()
}

/// After `vkGetPhysicalDeviceFormatProperties2(pd, format, props)`: the
/// modifiers of `format` a dma-buf's image can be of, where `props` asks
/// (`DRM_FORMAT_MOD_LINEAR`, with the format's linear features), or none.
fn format_modifiers(driver: &Driver, pd: u64, format: u32, props: u64) {
    let host = super::device_extensions(driver, pd).unwrap_or_default();
    let ours = possible(driver, &host) && metal::pixel_format(format).is_some();
    let linear = uaccess::read::<u32>(props + 16).unwrap_or(0);
    for (stype, size) in [(MODIFIER_PROPERTIES_LIST, 16u64), (MODIFIER_PROPERTIES_LIST_2, 24)] {
        let Some(list) = find(props, stype) else { continue };
        let count = u32::from(ours && linear != 0);
        let room = uaccess::read::<u32>(list + 16).unwrap_or(0);
        let entries = uaccess::read::<u64>(list + 24).unwrap_or(0);
        if entries != 0 && count > 0 && room > 0 {
            // modifier, planes, then the features (32 bits, or 64 in the
            // second form).
            let _ = uaccess::write(entries, MOD_LINEAR);
            let _ = uaccess::write(entries + 8, 1u32);
            if size == 16 {
                let _ = uaccess::write(entries + 12, linear);
            } else {
                let _ = uaccess::write(entries + 16, u64::from(linear));
            }
        }
        let told = if entries == 0 { count } else { count.min(room) };
        let _ = uaccess::write(list + 16, told);
    }
}

/// `vkGetPhysicalDeviceImageFormatProperties2(pd, info, props)` for an
/// image of a dma-buf (one of a DRM format modifier's tiling, or of
/// dma-bufs' handle type): what the driver allows a linear image of the
/// format, with dma-bufs' handle type; `None` for another image.
pub(super) fn image_format(driver: &Driver, w: &[u64; MOST_ARGS]) -> Option<Result<u64, i32>> {
    let info = w[1];
    let tiling = uaccess::read::<u32>(info + 24).ok()?;
    let handle = find(info, EXTERNAL_IMAGE_FORMAT_INFO)
        .and_then(|at| uaccess::read::<u32>(at + 16).ok())
        .unwrap_or(0);
    let dma = handle & DMA_BUF_HANDLE != 0;
    if !dma && tiling != BY_MODIFIER {
        return None;
    }
    let vk = |r: i32| Some(Ok(r as u32 as u64));
    let host = super::device_extensions(driver, w[0]).unwrap_or_default();
    let format = uaccess::read::<u32>(info + 16).ok()?;
    let kind = uaccess::read::<u32>(info + 20).ok()?;
    let modifier =
        find(info, IMAGE_MODIFIER_INFO).and_then(|at| uaccess::read::<u64>(at + 16).ok());
    let unsupported = !possible(driver, &host)
        || metal::pixel_format(format).is_none()
        || kind != TYPE_2D
        || tiling == OPTIMAL
        || (tiling == BY_MODIFIER && modifier != Some(MOD_LINEAR))
        || handle & !DMA_BUF_HANDLE != 0;
    if unsupported {
        return vk(result::ERROR_FORMAT_NOT_SUPPORTED);
    }
    // The driver's answer for a linear image of the format, its other
    // structures kept.
    let mut copies = Copies::default();
    let Ok(copy) = copies.structure(info, 40) else { return Some(Err(errno::EFAULT)) };
    // SAFETY: [ptr] `copy` is fwe's copy of the 40-byte structure.
    unsafe {
        let next = *copy.add(8).cast::<u64>();
        let Ok(chain) =
            copies.chain(next, |t| t != EXTERNAL_IMAGE_FORMAT_INFO && t != IMAGE_MODIFIER_INFO)
        else {
            return Some(Err(errno::EFAULT));
        };
        *copy.add(8).cast::<u64>() = chain;
        *copy.add(24).cast::<u32>() = LINEAR;
    }
    let r = device_call(
        driver,
        w[0],
        cmd::vkGetPhysicalDeviceImageFormatProperties2,
        &[w[0], copy as u64, w[2]],
    );
    let Ok(r) = r else { return Some(r) };
    if r as u32 as i32 == result::SUCCESS
        && let Some(at) = find(w[2], EXTERNAL_IMAGE_FORMAT_PROPERTIES)
    {
        // features, the handle types exported from an import, and those
        // compatible.
        let _ = uaccess::write(at + 16, [FEATURES, DMA_BUF_HANDLE, DMA_BUF_HANDLE]);
    }
    Some(Ok(r))
}

/// `vkCreateImage(device, info, allocator, image)` of an image of a
/// dma-buf: the driver's of linear tiling, its layout noted; `None` for
/// another.
fn create_image(driver: &Driver, w: &[u64; MOST_ARGS]) -> Option<Result<u64, i32>> {
    let info = w[1];
    let tiling = uaccess::read::<u32>(info + 52).ok()?;
    let handle = find(info, EXTERNAL_MEMORY_IMAGE_CREATE_INFO)
        .and_then(|at| uaccess::read::<u32>(at + 16).ok())
        .unwrap_or(0);
    if handle & DMA_BUF_HANDLE == 0 && tiling != BY_MODIFIER {
        return None;
    }
    let vk = |r: i32| Some(Ok(r as u32 as u64));
    let device = w[0];
    let format = uaccess::read::<u32>(info + 24).ok()?;
    // imageType, format, extent, mipLevels, arrayLayers, samples.
    let [kind, _, width, height, depth, mips, layers, samples]: [u32; 8] =
        uaccess::read(info + 20).ok()?;
    let Some((pixel, size)) = metal::pixel_format(format) else {
        return vk(ERROR_INITIALIZATION_FAILED);
    };
    if kind != TYPE_2D
        || depth != 1
        || mips != 1
        || layers != 1
        || samples != 1
        || tiling == OPTIMAL
    {
        return vk(ERROR_INITIALIZATION_FAILED);
    }
    // The layout an import names, or Metal's.
    let explicit = find(info, MODIFIER_EXPLICIT_CREATE_INFO);
    let (offset, row_pitch) = match explicit {
        Some(at) => {
            let modifier = uaccess::read::<u64>(at + 16).ok()?;
            let planes = uaccess::read::<u32>(at + 24).ok()?;
            let layouts = uaccess::read::<u64>(at + 32).ok()?;
            if modifier != MOD_LINEAR || planes != 1 || layouts == 0 {
                return vk(ERROR_INITIALIZATION_FAILED);
            }
            let [offset, _size, row_pitch]: [u64; 3] = uaccess::read(layouts).ok()?;
            (offset, row_pitch)
        }
        None => {
            if let Some(list) = find(info, MODIFIER_LIST_CREATE_INFO) {
                let count = uaccess::read::<u32>(list + 16).ok()?;
                let mods = uaccess::read::<u64>(list + 24).ok()?;
                let linear = (0..u64::from(count.min(64)))
                    .any(|i| uaccess::read::<u64>(mods + 8 * i) == Ok(MOD_LINEAR));
                if !linear {
                    return vk(ERROR_INITIALIZATION_FAILED);
                }
            }
            // SAFETY: [ffi] the device's own Metal device, or null.
            let align =
                unsafe { metal::row_alignment(metal_device(driver, device), pixel) }.max(64);
            (0, (u64::from(width) * size).next_multiple_of(align))
        }
    };
    if row_pitch < u64::from(width) * size {
        return vk(ERROR_INITIALIZATION_FAILED);
    }
    let mut copies = Copies::default();
    let Ok(copy) = copies.structure(info, 88) else { return Some(Err(errno::EFAULT)) };
    // SAFETY: [ptr] `copy` is fwe's copy of the 88-byte `VkImageCreateInfo`.
    unsafe {
        let next = *copy.add(8).cast::<u64>();
        let Ok(chain) = copies.chain(next, |t| {
            ![
                EXTERNAL_MEMORY_IMAGE_CREATE_INFO,
                MODIFIER_LIST_CREATE_INFO,
                MODIFIER_EXPLICIT_CREATE_INFO,
            ]
            .contains(&t)
        }) else {
            return Some(Err(errno::EFAULT));
        };
        *copy.add(8).cast::<u64>() = chain;
        *copy.add(52).cast::<u32>() = LINEAR;
    }
    let r = device_call(driver, device, cmd::vkCreateImage, &[device, copy as u64, w[2], w[3]]);
    let Ok(r) = r else { return Some(r) };
    if r as u32 as i32 == result::SUCCESS {
        let handle = uaccess::read::<u64>(w[3]).unwrap_or(0);
        let i =
            Image { pixel, width: u64::from(width), height: u64::from(height), offset, row_pitch };
        write(&IMAGES).insert(handle, i);
    }
    Some(Ok(r))
}

/// A dma-buf's image's memory requirements at `req` (a
/// `VkMemoryRequirements`): at least its pixels, in whole pages.
fn requirements(i: &Image, req: u64) {
    let [size, alignment]: [u64; 2] = uaccess::read(req).unwrap_or([0, 0]);
    let _ = uaccess::write(req, [size.max(i.extent()), alignment.max(PAGE)]);
}

/// A dma-buf's image's layout, written to `out` (a `VkSubresourceLayout`).
fn layout(i: &Image, out: u64) -> Result<(), i32> {
    let size = i.row_pitch * i.height;
    uaccess::write(out, [i.offset, size, i.row_pitch, size, size]).map_err(|_| errno::EFAULT)
}

/// Device `device`'s Metal device, as the driver exports it (null if it
/// does not).
fn metal_device(driver: &Driver, device: u64) -> metal::Id {
    if let Some(&d) = read(&METAL_DEVICES).get(&device) {
        return d as metal::Id;
    }
    let f = objects::device_proc(driver, device, c"vkExportMetalObjectsEXT");
    if f == 0 {
        return std::ptr::null_mut();
    }
    // `VkExportMetalDeviceInfoEXT` (its device at 16) in the chain of a
    // `VkExportMetalObjectsInfoEXT`.
    let mut dev = [u64::from(EXPORT_METAL_DEVICE_INFO), 0, 0];
    let info = [u64::from(EXPORT_METAL_OBJECTS_INFO), dev.as_mut_ptr() as u64];
    // SAFETY: [ffi] the driver's `vkExportMetalObjectsEXT`, given its device
    // and structures of fwe's of the layouts it reads.
    unsafe {
        let f: unsafe extern "C" fn(u64, *const u64) = std::mem::transmute(f);
        f(device, info.as_ptr());
    }
    if dev[2] != 0 {
        write(&METAL_DEVICES).insert(device, dev[2] as usize);
    }
    dev[2] as metal::Id
}

/// `vkAllocateMemory(device, info, allocator, memory)` of a dma-buf's
/// (exported or imported) for an image of one: `None` for other memory.
fn allocate(driver: &Driver, w: &[u64; MOST_ARGS]) -> Option<Result<u64, i32>> {
    let info = w[1];
    let exported = find(info, EXPORT_MEMORY_ALLOCATE_INFO)
        .and_then(|at| uaccess::read::<u32>(at + 16).ok())
        .is_some_and(|h| h & DMA_BUF_HANDLE != 0);
    let imported = find(info, IMPORT_MEMORY_FD_INFO)
        .and_then(|at| uaccess::read::<[i32; 2]>(at + 16).ok())
        .filter(|[h, _]| *h as u32 == DMA_BUF_HANDLE)
        .map(|[_, fd]| fd);
    if !exported && imported.is_none() {
        return None;
    }
    let vk = |r: i32| Some(Ok(r as u32 as u64));
    let device = w[0];
    let dedicated = find(info, MEMORY_DEDICATED_ALLOCATE_INFO)
        .and_then(|at| uaccess::read::<u64>(at + 16).ok())
        .unwrap_or(0);
    let Some(i) = image(dedicated) else { return vk(ERROR_INVALID_EXTERNAL_HANDLE) };
    let need = i.extent();
    let failed =
        if imported.is_some() { ERROR_INVALID_EXTERNAL_HANDLE } else { ERROR_OUT_OF_DEVICE_MEMORY };
    // The dma-buf: a new one, a page longer than its pixels (so they never
    // reach its record of writes), or the one imported, which holds them
    // (one of fwe's).
    let made = match imported {
        None => match crate::dmabuf::create(need + PAGE) {
            Ok(held) => Some(held),
            Err(_) => return vk(failed),
        },
        Some(_) => None,
    };
    let source = made.or(imported).unwrap_or(-1);
    let mapped = crate::dmabuf::object(source).ok().filter(|(object, len)| {
        *len >= need && crate::dmabuf::record_offset(object.as_fd()).is_ok_and(|at| at >= need)
    });
    let Some((object, len)) = mapped else {
        if let Some(held) = made {
            crate::dmabuf::release(held);
        }
        return vk(failed);
    };
    // fwe's mapping of it, the Metal buffer on that and the image's
    // texture on the buffer, given to the image.
    let map = HostMap::file(
        object.as_raw_fd(),
        0,
        len as usize,
        libc::PROT_READ | libc::PROT_WRITE,
        true,
    );
    let record = Writes::of(object.as_fd(), true);
    drop(object);
    let mut m = Memory {
        device,
        held: made.unwrap_or(-1),
        map: map.ok().map(Arc::new),
        record: record.ok().map(Arc::new),
        buffer: 0,
        texture: 0,
    };
    let textured = m.record.is_some()
        && m.map.clone().is_some_and(|map| {
            // SAFETY: [ffi] the mapping just made, page-aligned, whole pages,
            // which the memory holds until the buffer is released ([`let_go`]).
            m.buffer =
                unsafe { metal::buffer_on(metal_device(driver, device), map.ptr(), need) } as usize;
            // SAFETY: [ffi] the buffer just made holds the image's rows.
            m.texture = unsafe {
                metal::texture_on(
                    m.buffer as metal::Id,
                    i.pixel,
                    i.width,
                    i.height,
                    i.offset,
                    i.row_pitch,
                )
            } as usize;
            m.texture != 0
                && driver.set_mtl_texture.is_some_and(|f| {
                    // SAFETY: [ffi] MoltenVK's function, given an image of its
                    // own not bound yet and a texture of its device.
                    unsafe { f(dedicated, m.texture as metal::Id) == result::SUCCESS }
                })
        });
    if !textured {
        let_go(m);
        return vk(failed);
    }
    // The device's memory the image is bound to: fwe's, of a type the
    // processor does not map, its pixels in the texture alone.
    let r = own_memory(driver, device, info, w[3]);
    match r {
        Ok(r) if r as u32 as i32 == result::SUCCESS => {}
        other => {
            let_go(m);
            return Some(other);
        }
    }
    // An import takes the guest's descriptor, as Linux's does; fwe holds
    // the dma-buf on its own from here.
    if let Some(fd) = imported {
        match crate::dmabuf::adopt(fd) {
            Ok(held) => m.held = held,
            Err(_) => {
                let handle = uaccess::read::<u64>(w[3]).unwrap_or(0);
                let _ = device_call(driver, device, cmd::vkFreeMemory, &[device, handle, 0]);
                let_go(m);
                return vk(failed);
            }
        }
    }
    let handle = uaccess::read::<u64>(w[3]).unwrap_or(0);
    write(&MEMORIES).insert(handle, m);
    vk(result::SUCCESS)
}

/// The driver's memory for a dma-buf's image, as `info` (the guest's
/// `VkMemoryAllocateInfo`) asks but of a device-local type the processor
/// does not map, with only its dedication kept; written to `out`.
fn own_memory(driver: &Driver, device: u64, info: u64, out: u64) -> Result<u64, i32> {
    let types = memory_types(driver, objects::parent(device)).unwrap_or_default();
    let Some(index) = (0..types.len()).find(|&i| {
        types[i] & DEVICE_LOCAL != 0 && types[i] & (HOST_VISIBLE | LAZILY_ALLOCATED) == 0
    }) else {
        return Ok(ERROR_OUT_OF_DEVICE_MEMORY as u32 as u64);
    };
    let mut copies = Copies::default();
    let copy = copies.structure(info, 32)?;
    // SAFETY: [ptr] `copy` is fwe's copy of the 32-byte `VkMemoryAllocateInfo`.
    unsafe {
        let next = *copy.add(8).cast::<u64>();
        *copy.add(8).cast::<u64>() = copies.chain(next, |t| t == MEMORY_DEDICATED_ALLOCATE_INFO)?;
        *copy.add(24).cast::<u32>() = index as u32;
    }
    device_call(driver, device, cmd::vkAllocateMemory, &[device, copy as u64, 0, out])
}

/// What a dma-buf's memory holds goes: its Metal objects, fwe's
/// descriptor, and its hold on fwe's mapping (which goes with the last
/// submission that holds it).
fn let_go(m: Memory) {
    // SAFETY: [ffi] objects fwe made and owns, not used again.
    unsafe {
        metal::release(m.texture as metal::Id);
        metal::release(m.buffer as metal::Id);
    }
    if m.held >= 0 {
        crate::dmabuf::release(m.held);
    }
}

/// `vkFlushMappedMemoryRanges`/`vkInvalidateMappedMemoryRanges(device,
/// count, ranges)`: a dma-buf's memory has nothing to flush (its mapping
/// is the texture's memory); the other ranges are the driver's.
fn ranges(
    w: &[u64; MOST_ARGS],
    next: &impl Fn(&[u64; MOST_ARGS]) -> Result<u64, i32>,
) -> Result<u64, i32> {
    /// A `VkMappedMemoryRange`: 40 bytes, its memory at 16.
    const RANGE: u64 = 40;
    let count = w[1].min(1 << 16);
    let any = (0..count)
        .any(|k| memory(uaccess::read::<u64>(w[2] + k * RANGE + 16).unwrap_or(0)).is_some());
    if !any {
        return next(w);
    }
    let mut kept = Vec::new();
    for k in 0..count {
        let r: [u64; 5] = uaccess::read(w[2] + k * RANGE).map_err(|_| errno::EFAULT)?;
        if memory(r[2]).is_none() {
            kept.push(r);
        }
    }
    if kept.is_empty() {
        return Ok(result::SUCCESS as u32 as u64);
    }
    let mut v = *w;
    v[1] = kept.len() as u64;
    v[2] = kept.as_ptr() as u64;
    next(&v)
}

// --- The record of writes -------------------------------------------------

/// The processes a dma-buf's record has room for.
const SLOTS: usize = 64;
/// A slot's process while one takes it.
const CLAIMING: u64 = u64::MAX;

/// A process's part of a dma-buf's record: who (its host pid and start
/// time, 0 for none), and its work submitted and done, counted.
#[repr(C)]
pub(crate) struct Slot {
    pid: AtomicU64,
    start: AtomicU64,
    submitted: AtomicU64,
    done: AtomicU64,
}

/// This process's slot in `slots`, taken if it had none (one of a process
/// that ended is taken over); `None` if every slot is another's.
fn own_slot(slots: &[Slot; SLOTS]) -> Option<&Slot> {
    let (pid, start) = crate::sysvipc::me();
    let pid = pid as u64;
    if let Some(s) = slots
        .iter()
        .find(|s| s.pid.load(Ordering::Acquire) == pid && s.start.load(Ordering::Acquire) == start)
    {
        return Some(s);
    }
    for s in slots {
        let was = s.pid.load(Ordering::Acquire);
        let free = was == 0
            || (was != CLAIMING
                && !crate::procreg::alive_kept((was as i32, s.start.load(Ordering::Acquire))));
        // Claimed first, so no other process takes it over while its start
        // time is still the one before's.
        if free
            && s.pid.compare_exchange(was, CLAIMING, Ordering::AcqRel, Ordering::Acquire).is_ok()
        {
            // Nothing of the one before is waited for: taken as done.
            let n = s.submitted.load(Ordering::Acquire);
            s.done.store(n, Ordering::Release);
            s.start.store(start, Ordering::Release);
            s.pid.store(pid, Ordering::Release);
            return Some(s);
        }
    }
    None
}

/// Wait until the work submitted so far to the GPU by every process of
/// `slots` (other than this one if `others`) that lives is done, or until
/// `deadline`: whether it was done.
fn wait_slots(slots: &[Slot; SLOTS], others: bool, deadline: Option<std::time::Instant>) -> bool {
    let me = crate::sysvipc::me();
    for s in slots {
        let pid = s.pid.load(Ordering::Acquire);
        if pid == 0 || pid == CLAIMING {
            continue;
        }
        let who = (pid as i32, s.start.load(Ordering::Acquire));
        if others && who == me {
            continue;
        }
        let want = s.submitted.load(Ordering::Acquire);
        loop {
            let done = s.done.load(Ordering::Acquire);
            if done >= want
                || s.pid.load(Ordering::Acquire) != pid
                || !crate::procreg::alive_kept(who)
            {
                break;
            }
            let slice = std::time::Duration::from_millis(10);
            let slice = match deadline {
                Some(d) => match d.checked_duration_since(std::time::Instant::now()) {
                    Some(left) if !left.is_zero() => slice.min(left),
                    _ => return false,
                },
                None => slice,
            };
            crate::shared::guest_wait_word(&s.done, done, slice);
        }
    }
    true
}

/// For a program's own reads and writes of dma-buf `fd`'s mapping
/// (`DMA_BUF_IOCTL_SYNC`): wait for the GPU work submitted that writes it.
pub(crate) fn wait_for_writes(fd: i32) -> Result<(), i32> {
    let (object, _) = crate::dmabuf::object(fd)?;
    Writes::of(object.as_fd(), false)?.wait();
    Ok(())
}

/// `DMA_BUF_IOCTL_EXPORT_SYNC_FILE` of dma-buf `fd`: a sync file
/// signaled once the work submitted so far that writes it, by every
/// process, is done (work submitted later is not waited for).
pub(crate) fn export_sync(fd: i32) -> Result<i32, i32> {
    let (object, _) = crate::dmabuf::object(fd)?;
    let record = Writes::of(object.as_fd(), false)?;
    // Each living process's slot and the count it is to reach.
    let wanted: Vec<(usize, u64, u64, u64)> = slots(&record)
        .iter()
        .enumerate()
        .filter_map(|(i, s)| {
            let pid = s.pid.load(Ordering::Acquire);
            let start = s.start.load(Ordering::Acquire);
            let want = s.submitted.load(Ordering::Acquire);
            (pid != 0 && pid != CLAIMING && s.done.load(Ordering::Acquire) < want)
                .then_some((i, pid, start, want))
        })
        .collect();
    if wanted.is_empty() {
        return crate::syncfile::signaled();
    }
    let (out, signal) = crate::syncfile::create()?;
    let me = crate::sysvipc::me();
    let own = wanted.iter().all(|&(_, pid, start, _)| (pid as i32, start) == me);
    let id = own.then(|| crate::syncfile::id(out)).flatten();
    if let Some(id) = id {
        OWN_WORK.lock().unwrap_or_else(|e| e.into_inner()).insert(id);
    }
    let waited = std::thread::Builder::new().name("fwe-syncfile".into()).spawn(move || {
        let s = slots(&record);
        for (i, pid, start, want) in wanted {
            let slot = &s[i];
            loop {
                let done = slot.done.load(Ordering::Acquire);
                if done >= want
                    || slot.pid.load(Ordering::Acquire) != pid
                    || !crate::procreg::alive_kept((pid as i32, start))
                {
                    break;
                }
                crate::shared::guest_wait_word(
                    &slot.done,
                    done,
                    std::time::Duration::from_millis(10),
                );
            }
        }
        if let Some(id) = id {
            OWN_WORK.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
        }
        signal.signal();
    });
    if waited.is_err() {
        crate::syscalls::close_fd(out, &crate::creds::Creds::default());
        return Err(errno::ENOMEM);
    }
    Ok(out)
}

/// Sync files of this process's that stand for its own work alone, not yet
/// done (by [`crate::syncfile::id`]): work its device's queue does in the
/// order submitted, so that a later submission on it needs no wait for
/// them ([`own_work`]).
// fork: a fork child never calls the driver (its first open moves it into a fresh fwe).
static OWN_WORK: std::sync::Mutex<std::collections::BTreeSet<(u64, u64)>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());

/// Whether sync file `fd` stands for this process's own work on the GPU
/// alone (one [`export_sync`] made).
pub(super) fn own_work(fd: i32) -> bool {
    crate::syncfile::id(fd)
        .is_some_and(|id| OWN_WORK.lock().unwrap_or_else(|e| e.into_inner()).contains(&id))
}

/// `DMA_BUF_IOCTL_IMPORT_SYNC_FILE` of dma-buf `fd`: the work sync file
/// `sync` stands for counts as this process's writing it, so that its
/// readers wait for it.
pub(crate) fn import_sync(fd: i32, sync: i32) -> Result<(), i32> {
    let (object, _) = crate::dmabuf::object(fd)?;
    // A descriptor no poll can tell of is no sync file.
    let ready = crate::syncfile::wait(sync, 0)?;
    let record = Arc::new(Writes::of(object.as_fd(), true)?);
    let Some(slot) = own_slot(slots(&record)) else { return Err(errno::ENOSPC) };
    let n = slot.submitted.fetch_add(1, Ordering::AcqRel) + 1;
    // Done now if the work before it is: else marked by a thread of its
    // own, not holding up the caller until the GPU's work is.
    let follows = slot.done.load(Ordering::Acquire) + 1 >= n;
    let counted = vec![(record, n)];
    if ready && follows {
        mark_done(counted);
        return Ok(());
    }
    // Marked done however the wait ends: a count left owed would hold up
    // every count after it.
    let owed = Owed(Some(counted));
    // Waited for by a thread of its own, on fwe's own descriptor of it.
    let held = crate::fdtable::dup_reserved(sync)?;
    // SAFETY: [ffi] the descriptor just made, owned by the thread from now on.
    let held = unsafe { std::os::fd::OwnedFd::from_raw_fd(held) };
    std::thread::Builder::new()
        .name("fwe-syncfile".into())
        .spawn(move || {
            let _ = crate::syncfile::wait(held.as_raw_fd(), -1);
            drop(owed);
        })
        .map(|_| ())
        .map_err(|_| errno::ENOMEM)
}

/// Counts marked done as they are dropped.
struct Owed(Option<Counted>);

impl Drop for Owed {
    fn drop(&mut self) {
        if let Some(c) = self.0.take() {
            mark_done(c);
        }
    }
}

/// A queue submission (`vkQueueSubmit`, `vkQueueSubmit2`,
/// `vkQueueBindSparse`) on a device with dma-buf memory: first the
/// others' writes of that memory waited for, then the submission counted
/// in each one's record and marked done once the queue finishes it.
fn submit(
    driver: &Driver,
    w: &[u64; MOST_ARGS],
    next: &impl Fn(&[u64; MOST_ARGS]) -> Result<u64, i32>,
) -> Result<u64, i32> {
    let queue = w[0];
    let device = objects::parent(queue);
    QUEUES.lock().unwrap_or_else(|e| e.into_inner()).insert(device, queue);
    let records: Vec<Arc<Writes>> = read(&MEMORIES)
        .values()
        .filter(|m| m.device == device)
        .filter_map(|m| m.record.clone())
        .collect();
    if records.is_empty() {
        let _queue = SUBMITTING.lock().unwrap_or_else(|e| e.into_inner());
        return next(w);
    }
    for r in &records {
        wait_slots(slots(r), true, None);
    }
    let r = {
        let _queue = SUBMITTING.lock().unwrap_or_else(|e| e.into_inner());
        next(w)?
    };
    if r as u32 as i32 != result::SUCCESS {
        return Ok(r);
    }
    let mut counted = Vec::new();
    for rec in records {
        if let Some(s) = own_slot(slots(&rec)) {
            let n = s.submitted.fetch_add(1, Ordering::AcqRel) + 1;
            counted.push((rec, n));
        }
    }
    follow(driver, device, queue, None, counted, Vec::new());
    Ok(r)
}

/// What a fence's signal marks done: each record and its count.
type Counted = Vec<(Arc<Writes>, u64)>;

/// Held by each submission to a queue: fwe's own submissions
/// ([`submit_empty`]) are made on threads of the program's (Zink submits
/// on one thread and imports sync files on another), and a queue is to be
/// used by one thread at a time.
// fork: a fork child never calls the driver (its first open moves it into a fresh fwe).
static SUBMITTING: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The queue of each device its work was last submitted to.
// fork: a fork child never calls the driver (its first open moves it into a fresh fwe).
static QUEUES: std::sync::Mutex<BTreeMap<u64, u64>> = std::sync::Mutex::new(BTreeMap::new());

/// A queue of `device`'s for fwe's own submissions: the one its work was
/// last submitted to, or its first queue (family 0, index 0), where every
/// driver fwe runs on has its graphics queue.
fn queue_of(driver: &Driver, device: u64) -> Option<u64> {
    if let Some(&q) = QUEUES.lock().unwrap_or_else(|e| e.into_inner()).get(&device) {
        return Some(q);
    }
    let mut queue = 0u64;
    let _ = device_call(
        driver,
        device,
        cmd::vkGetDeviceQueue,
        &[device, 0, 0, &mut queue as *mut u64 as u64],
    );
    (queue != 0).then_some(queue)
}

/// `VK_STRUCTURE_TYPE_SUBMIT_INFO`, and `VK_PIPELINE_STAGE_ALL_COMMANDS_BIT`.
const SUBMIT_INFO: u64 = 4;
const ALL_COMMANDS: u32 = 0x1_0000;

/// A submission of no work to `queue` of `device`, which waits for
/// semaphore `wait` and signals `signal` (each if not 0), with `fence`
/// (or none, 0): whether the driver took it.
fn submit_empty(
    driver: &Driver,
    device: u64,
    queue: u64,
    wait: u64,
    signal: u64,
    fence: u64,
) -> bool {
    let stage = ALL_COMMANDS;
    let (waits, signals) = ([wait], [signal]);
    // `VkSubmitInfo`, word by word: its type, no chain; the waits, their
    // stages; no command buffers; the signals.
    let info: [u64; 9] = [
        SUBMIT_INFO,
        0,
        u64::from(wait != 0),
        waits.as_ptr() as u64,
        &stage as *const u32 as u64,
        0,
        0,
        u64::from(signal != 0),
        signals.as_ptr() as u64,
    ];
    let _queue = SUBMITTING.lock().unwrap_or_else(|e| e.into_inner());
    let r =
        device_call(driver, device, cmd::vkQueueSubmit, &[queue, 1, info.as_ptr() as u64, fence]);
    r.is_ok_and(|r| r as u32 as i32 == result::SUCCESS)
}

/// Semaphore `semaphore` of `device` signaled by the queue at once (its
/// payload imported from a sync file signaled already): whether it was.
pub(super) fn signal_now(driver: &Driver, device: u64, semaphore: u64) -> bool {
    queue_of(driver, device)
        .is_some_and(|queue| submit_empty(driver, device, queue, 0, semaphore, 0))
}

/// Once the work submitted so far to `device`'s queue is done, and with it
/// what signals semaphore `wait` (whose signal this takes, as an export of
/// its payload does): sync files `signals` signaled.
pub(super) fn after_work(
    driver: &Driver,
    device: u64,
    wait: u64,
    signals: Vec<crate::syncfile::Signal>,
) {
    match queue_of(driver, device) {
        Some(queue) => follow(driver, device, queue, Some(wait), Vec::new(), signals),
        // No queue, so no work: done.
        None => signals.into_iter().for_each(crate::syncfile::Signal::signal),
    }
}

/// What follows a fence of fwe's: the counts it marks done and the sync
/// files it signals.
type Followed = (u64, Counted, Vec<crate::syncfile::Signal>);

/// A device's thread of fwe's that marks submitted work done: each
/// submission is followed by an empty one with a fence of fwe's on its
/// queue, signaled once the queue finished all before it; the thread waits
/// for the fences in turn, marks each submission's count done and signals
/// the sync files that wait for it.
struct Completer {
    /// The fences to wait for and what follows each; `None` ends the
    /// thread.
    send: std::sync::mpsc::Sender<Option<Followed>>,
    /// Fences waited for, to use again.
    free: Arc<std::sync::Mutex<Vec<u64>>>,
    thread: std::thread::JoinHandle<()>,
}

// fork: a fork child never calls the driver (its first open moves it into a fresh fwe).
static COMPLETERS: std::sync::Mutex<BTreeMap<u64, Completer>> =
    std::sync::Mutex::new(BTreeMap::new());

/// Mark `counted` done, each count once the one before it is: the work a
/// sync file imported into a dma-buf counts, and can be done after work
/// submitted later ([`import_sync`]).
fn mark_done(counted: Counted) {
    for (map, n) in counted {
        if let Some(s) = own_slot(slots(&map)) {
            loop {
                let done = s.done.load(Ordering::Acquire);
                if done + 1 >= n {
                    break;
                }
                crate::shared::guest_wait_word(&s.done, done, std::time::Duration::from_millis(10));
            }
            s.done.fetch_max(n, Ordering::AcqRel);
            crate::shared::wake_word(&s.done);
        }
    }
}

/// Device `device`'s thread, made.
fn completer(device: u64) -> Option<Completer> {
    let (send, recv) = std::sync::mpsc::channel::<Option<Followed>>();
    let free = Arc::new(std::sync::Mutex::new(Vec::new()));
    let back = free.clone();
    let thread = std::thread::Builder::new()
        .name("fwe-dmabuf".into())
        .spawn(move || {
            let Ok(driver) = super::driver::get() else { return };
            while let Ok(Some((fence, counted, signals))) = recv.recv() {
                // One fence, all of them, no timeout.
                let fences = [fence];
                let _ = device_call(
                    driver,
                    device,
                    cmd::vkWaitForFences,
                    &[device, 1, fences.as_ptr() as u64, 1, u64::MAX],
                );
                mark_done(counted);
                signals.into_iter().for_each(crate::syncfile::Signal::signal);
                let _ = device_call(
                    driver,
                    device,
                    cmd::vkResetFences,
                    &[device, 1, fences.as_ptr() as u64],
                );
                back.lock().unwrap_or_else(|e| e.into_inner()).push(fence);
            }
        })
        .ok()?;
    Some(Completer { send, free, thread })
}

/// Follow the submission just made on `queue` (of `device`) with an empty
/// one (waiting for semaphore `wait`, if any) and a fence of fwe's, whose
/// signal marks `counted` done and signals `signals`; where there is no
/// fence or thread for it, the queue is waited for here.
fn follow(
    driver: &Driver,
    device: u64,
    queue: u64,
    wait: Option<u64>,
    counted: Counted,
    signals: Vec<crate::syncfile::Signal>,
) {
    let mut all = COMPLETERS.lock().unwrap_or_else(|e| e.into_inner());
    if !all.contains_key(&device)
        && let Some(c) = completer(device)
    {
        all.insert(device, c);
    }
    let fenced = all.get(&device).and_then(|c| {
        let fence = c.free.lock().unwrap_or_else(|e| e.into_inner()).pop().or_else(|| {
            // `VkFenceCreateInfo`: its type, no chain, no flags.
            let info = [8u64, 0, 0];
            let mut fence = 0u64;
            let r = device_call(
                driver,
                device,
                cmd::vkCreateFence,
                &[device, info.as_ptr() as u64, 0, &mut fence as *mut u64 as u64],
            );
            (r.is_ok_and(|r| r as u32 as i32 == result::SUCCESS) && fence != 0).then_some(fence)
        })?;
        if submit_empty(driver, device, queue, wait.unwrap_or(0), 0, fence) {
            Some((c, fence))
        } else {
            c.free.lock().unwrap_or_else(|e| e.into_inner()).push(fence);
            None
        }
    });
    match fenced {
        Some((c, fence)) => {
            let _ = c.send.send(Some((fence, counted, signals)));
        }
        None => {
            drop(all);
            if let Some(w) = wait {
                submit_empty(driver, device, queue, w, 0, 0);
            }
            let _ = device_call(driver, device, cmd::vkQueueWaitIdle, &[queue]);
            mark_done(counted);
            signals.into_iter().for_each(crate::syncfile::Signal::signal);
        }
    }
}

/// Device `device` goes: its thread ends once the work under way is done,
/// and its fences and Metal device are forgotten.
pub(super) fn stop(driver: &Driver, device: u64) {
    QUEUES.lock().unwrap_or_else(|e| e.into_inner()).remove(&device);
    let gone = COMPLETERS.lock().unwrap_or_else(|e| e.into_inner()).remove(&device);
    if let Some(c) = gone {
        let _ = device_call(driver, device, cmd::vkDeviceWaitIdle, &[device]);
        let _ = c.send.send(None);
        let _ = c.thread.join();
        for fence in c.free.lock().unwrap_or_else(|e| e.into_inner()).drain(..) {
            let _ = device_call(driver, device, cmd::vkDestroyFence, &[device, fence, 0]);
        }
    }
    write(&METAL_DEVICES).remove(&device);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record() -> Writes {
        Writes(HostMap::anonymous(PAGE as usize, libc::PROT_READ | libc::PROT_WRITE).unwrap())
    }

    /// A process's submissions are counted in a slot of its own, which its
    /// own submissions do not wait for, and whose work done ends a wait.
    #[test]
    fn records_count_each_process_work() {
        let map = record();
        let s = own_slot(slots(&map)).unwrap();
        assert_eq!(s.pid.load(Ordering::Relaxed), crate::sysvipc::me().0 as u64);
        assert!(std::ptr::eq(s, own_slot(slots(&map)).unwrap()));
        s.submitted.fetch_add(2, Ordering::Relaxed);
        // Its own work is not waited for by its own submissions.
        wait_slots(slots(&map), true, None);
        s.done.store(2, Ordering::Relaxed);
        wait_slots(slots(&map), false, None);
        // Marked done through a mapping of the record of its own.
        s.submitted.fetch_add(1, Ordering::Relaxed);
        mark_done(vec![(Arc::new(map), 3)]);
    }

    /// A slot of a process that ended is neither waited for nor kept: the
    /// next process to need one takes it over, its work taken as done.
    #[test]
    fn slots_of_ended_processes_are_taken_over() {
        let map = record();
        for s in slots(&map) {
            // A pid no process has (above macOS's 99998), with work
            // submitted and never done.
            s.pid.store(1_000_000, Ordering::Relaxed);
            s.start.store(1, Ordering::Relaxed);
            s.submitted.store(5, Ordering::Relaxed);
        }
        wait_slots(slots(&map), false, None);
        let s = own_slot(slots(&map)).unwrap();
        assert_eq!(s.pid.load(Ordering::Relaxed), crate::sysvipc::me().0 as u64);
        assert_eq!(s.done.load(Ordering::Relaxed), 5);
        // A slot being claimed is no process's.
        let other = &slots(&map)[1];
        other.pid.store(CLAIMING, Ordering::Relaxed);
        wait_slots(slots(&map), false, None);
        // Work a live process never finishes: a wait with a limit ends.
        s.submitted.fetch_add(1, Ordering::Relaxed);
        assert!(!map.wait_at_most(std::time::Duration::from_millis(30)));
        s.done.fetch_add(1, Ordering::Relaxed);
        assert!(map.wait_at_most(std::time::Duration::from_millis(30)));
    }

    /// An image's layout is its rows from its offset; its memory holds
    /// them in whole pages, and the record of writes after them.
    #[test]
    fn layouts_and_requirements() {
        let i = Image { pixel: 80, width: 100, height: 3, offset: 256, row_pitch: 512 };
        let mut out = [0u64; 5];
        layout(&i, out.as_mut_ptr() as u64).unwrap();
        assert_eq!(out, [256, 1536, 512, 1536, 1536]);
        assert_eq!(i.extent(), PAGE);
        let mut req = [64u64, 256, 0b11];
        requirements(&i, req.as_mut_ptr() as u64);
        assert_eq!(req, [PAGE, PAGE, 0b11]);
        let mut req = [3 * PAGE, 4 * PAGE, 0];
        requirements(&i, req.as_mut_ptr() as u64);
        assert_eq!(req[..2], [3 * PAGE, 4 * PAGE]);
    }

    /// A driver that cannot give an image a texture has no dma-bufs: none
    /// of its extensions offered, and no modifier of any format.
    #[test]
    fn no_dma_bufs_without_a_texture_of_fwe_s() {
        let driver = super::super::tests::fake_driver();
        let host = vec![(METAL_OBJECTS.to_bytes().to_vec(), 1)];
        assert!(offered(driver, &host).is_empty());
        // `VkFormatProperties2` (linear features) chaining a modifier list.
        let mut entries = [u64::MAX; 2];
        // Both written by the call, through the addresses it is given.
        let mut list = [u64::from(MODIFIER_PROPERTIES_LIST), 0, 1, entries.as_mut_ptr() as u64];
        let mut props = [5u64, list.as_mut_ptr() as u64, 0xff, 0];
        format_modifiers(driver, 0, 44, props.as_mut_ptr() as u64);
        assert_eq!(list[2] as u32, 0);
        assert_eq!(entries, [u64::MAX; 2]);
        assert!([DMA_BUF, MODIFIER, FOREIGN].iter().all(|e| is_own(e.to_bytes())));
        assert_eq!(host_extension(&[FOREIGN.to_bytes().to_vec()]), None);
        assert_eq!(host_extension(&[DMA_BUF.to_bytes().to_vec()]), Some(METAL_OBJECTS));
        assert_eq!(host_extension(&[b"VK_KHR_swapchain".to_vec()]), None);
    }
}
