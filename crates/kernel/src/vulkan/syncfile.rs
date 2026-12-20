//! Semaphores' sync files (`VK_KHR_external_semaphore_fd`, its `SYNC_FD`
//! handle type alone), fwe's own: what a Linux driver that shares dma-bufs
//! gives, which Zink takes such a driver to have (it hands the dma-bufs it
//! writes the semaphore of each submission, as a sync file).
//!
//! - **Export** (`vkGetSemaphoreFdKHR`): a sync file
//!   ([`crate::syncfile`]) signaled once the work that signals the
//!   semaphore is done: the queue the device's work was last submitted to
//!   is given a submission of no work that waits for the semaphore, with a
//!   fence of fwe's whose signal signals the file ([`super::dmabuf`]'s
//!   thread for the device). The semaphore's signal is taken by that
//!   wait, as a sync file's export takes it.
//! - **Import** (`vkImportSemaphoreFdKHR`, always temporary for this type):
//!   the sync file is waited for, closed (an import takes the descriptor),
//!   and the semaphore signaled by a submission of no work, so that the
//!   next wait for it finds it signaled. A sync file a dma-buf gave for
//!   this process's own work alone is not waited for: the device's queue
//!   does that work before what is submitted after it, as Metal's queue
//!   runs its command buffers in order. The descriptor -1 is a sync file
//!   signaled already.
//! - A semaphore made to be exported as one (`VkExportSemaphoreCreateInfo`)
//!   is the driver's ordinary semaphore.

use super::chain::Copies;
use super::driver::Driver;
use super::generated::{MOST_ARGS, cmd};
use super::null::device_call;
use super::provoking::find;
use super::result;
use crate::uaccess;
use fwe_abi::errno;

/// The extension, as fwe offers it.
pub(super) const SEMAPHORE_FD: &std::ffi::CStr = c"VK_KHR_external_semaphore_fd";
pub(super) const SEMAPHORE_FD_VERSION: u32 = 1;

/// `VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_SYNC_FD_BIT`.
const SYNC_FD: u32 = 0x10;
/// `VK_STRUCTURE_TYPE_EXPORT_SEMAPHORE_CREATE_INFO`.
const EXPORT_SEMAPHORE_CREATE_INFO: u32 = 1_000_077_000;
/// `VK_EXTERNAL_SEMAPHORE_FEATURE_EXPORTABLE_BIT`, `..._IMPORTABLE_BIT`.
const EXPORTABLE: u32 = 0x1;
const IMPORTABLE: u32 = 0x2;
/// `VK_ERROR_INVALID_EXTERNAL_HANDLE`, `VK_ERROR_TOO_MANY_OBJECTS`.
const ERROR_INVALID_EXTERNAL_HANDLE: i32 = -1_000_072_003;
const ERROR_TOO_MANY_OBJECTS: i32 = -10;

/// The commands fwe answers here, passed on by `next` otherwise.
pub(super) fn call(
    driver: &Driver,
    index: usize,
    w: &[u64; MOST_ARGS],
    next: impl Fn(&[u64; MOST_ARGS]) -> Result<u64, i32>,
) -> Result<u64, i32> {
    let vk = |r: i32| Ok(r as u32 as u64);
    match index {
        cmd::vkCreateSemaphore => create(driver, w, &next),
        cmd::vkGetPhysicalDeviceExternalSemaphoreProperties
        | cmd::vkGetPhysicalDeviceExternalSemaphorePropertiesKHR => {
            let handle = uaccess::read::<u32>(w[1] + 16).map_err(|_| errno::EFAULT)?;
            if handle != SYNC_FD {
                return next(w);
            }
            // exportFromImportedHandleTypes, compatibleHandleTypes,
            // externalSemaphoreFeatures.
            uaccess::write(w[2] + 16, [SYNC_FD, SYNC_FD, EXPORTABLE | IMPORTABLE])
                .map_err(|_| errno::EFAULT)?;
            Ok(0)
        }
        cmd::vkGetSemaphoreFdKHR => {
            let (device, info) = (w[0], w[1]);
            let semaphore = uaccess::read::<u64>(info + 16).map_err(|_| errno::EFAULT)?;
            let handle = uaccess::read::<u32>(info + 24).map_err(|_| errno::EFAULT)?;
            if handle != SYNC_FD {
                return vk(ERROR_INVALID_EXTERNAL_HANDLE);
            }
            let Ok((fd, signal)) = crate::syncfile::create() else {
                return vk(ERROR_TOO_MANY_OBJECTS);
            };
            if uaccess::write(w[2], fd).is_err() {
                crate::syscalls::close_fd(fd, &crate::creds::Creds::default());
                return Err(errno::EFAULT);
            }
            super::dmabuf::after_work(driver, device, semaphore, vec![signal]);
            vk(result::SUCCESS)
        }
        cmd::vkImportSemaphoreFdKHR => {
            let (device, info) = (w[0], w[1]);
            let semaphore = uaccess::read::<u64>(info + 16).map_err(|_| errno::EFAULT)?;
            // flags, handleType, fd.
            let [_flags, handle, fd]: [u32; 3] =
                uaccess::read(info + 24).map_err(|_| errno::EFAULT)?;
            let fd = fd as i32;
            if handle != SYNC_FD {
                return vk(ERROR_INVALID_EXTERNAL_HANDLE);
            }
            if fd != -1 {
                // This process's own work comes before what it submits
                // next on its queue; anyone else's is waited for.
                if !super::dmabuf::own_work(fd) && crate::syncfile::wait(fd, -1).is_err() {
                    return vk(ERROR_INVALID_EXTERNAL_HANDLE);
                }
                crate::syscalls::close_fd(fd, &crate::creds::Creds::default());
            }
            if super::dmabuf::signal_now(driver, device, semaphore) {
                vk(result::SUCCESS)
            } else {
                vk(ERROR_INVALID_EXTERNAL_HANDLE)
            }
        }
        _ => next(w),
    }
}

/// `vkCreateSemaphore(device, info, allocator, semaphore)`: one to be
/// exported as a sync file is made as the driver's ordinary one (any other
/// handle type is not the device's).
fn create(
    driver: &Driver,
    w: &[u64; MOST_ARGS],
    next: &impl Fn(&[u64; MOST_ARGS]) -> Result<u64, i32>,
) -> Result<u64, i32> {
    let info = w[1];
    let Some(at) = find(info, EXPORT_SEMAPHORE_CREATE_INFO) else { return next(w) };
    let handles = uaccess::read::<u32>(at + 16).map_err(|_| errno::EFAULT)?;
    if handles & !SYNC_FD != 0 {
        return Ok(ERROR_INVALID_EXTERNAL_HANDLE as u32 as u64);
    }
    let mut copies = Copies::default();
    // `VkSemaphoreCreateInfo`: its type, its chain, its flags.
    let copy = copies.structure(info, 24)?;
    // SAFETY: [ptr] `copy` is fwe's copy of the 24-byte structure.
    unsafe {
        let chain = *copy.add(8).cast::<u64>();
        let kept = copies.chain(chain, |t| t != EXPORT_SEMAPHORE_CREATE_INFO)?;
        *copy.add(8).cast::<u64>() = kept;
    }
    device_call(driver, w[0], cmd::vkCreateSemaphore, &[w[0], copy as u64, w[2], w[3]])
}

/// The extension fwe adds to every device's list.
pub(super) fn offered() -> (Vec<u8>, u32) {
    (SEMAPHORE_FD.to_bytes().to_vec(), SEMAPHORE_FD_VERSION)
}

/// Whether `name` is this extension (fwe's, not the driver's to enable).
pub(super) fn is_own(name: &[u8]) -> bool {
    SEMAPHORE_FD.to_bytes() == name
}
