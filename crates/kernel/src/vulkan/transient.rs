//! Transient attachments' memory types as Vulkan has them, where the
//! driver's differ.
//!
//! Vulkan gives every image of optimal tiling with transient attachment
//! usage (`VK_IMAGE_USAGE_TRANSIENT_ATTACHMENT_BIT`) the same memory
//! types, the device's lazily allocated ones among them, so a program can
//! allocate such an image's memory from those alone: ANGLE does, for the
//! multisampled image it renders a texture through. MoltenVK leaves them
//! out of the requirements of a transient image that is an input
//! attachment too (Metal reads an input attachment through a texture,
//! which memoryless storage cannot back), and the program then finds no
//! memory type for its image.
//!
//! - **Which images:** as a transient image of optimal tiling is made,
//!   fwe asks the driver its memory requirements; one without all the
//!   lazily allocated types is noted ([`IMAGES`]).
//! - **Requirements:** such an image's memory types have the lazily
//!   allocated types added (`vkGetImageMemoryRequirements` and its `2`
//!   forms), as do those of any transient image of optimal tiling asked
//!   of by its create info (`vkGetDeviceImageMemoryRequirements`).
//! - **Binding:** such an image bound to memory of a lazily allocated
//!   type is bound to memory fwe allocates for it alone instead, of a type
//!   the driver gives it (a device-local one first), which goes with the
//!   image. Lazily allocated memory promises only that its allocation can
//!   wait, never that it does.

use super::chain::Copies;
use super::driver::Driver;
use super::generated::{MOST_ARGS, cmd};
use super::null::{AllocateInfo, Requirements, device_call, memory_types, vk_ok};
use super::provoking::{read, write};
use super::{objects, result};
use crate::forklock::ForkRwLock;
use crate::uaccess;
use fwe_abi::errno;
use std::collections::BTreeMap;

/// `VK_IMAGE_USAGE_TRANSIENT_ATTACHMENT_BIT`, and `VK_IMAGE_TILING_OPTIMAL`.
const TRANSIENT: u32 = 0x40;
const OPTIMAL: u32 = 0;
/// Memory properties: device-local, lazily allocated.
const DEVICE_LOCAL: u32 = 0x1;
const LAZILY_ALLOCATED: u32 = 0x10;
/// `VkImageCreateInfo`: its tiling at 52, its usage at 56.
const TILING: u64 = 52;
const USAGE: u64 = 56;
/// `VkMemoryAllocateInfo`'s memory type index, at 24.
const TYPE_INDEX: u64 = 24;
/// `VkBindImageMemoryInfo`: 40 bytes, its image at 16, memory at 24,
/// offset at 32.
const BIND_INFO: usize = 40;
/// `VkMemoryRequirements2`'s requirements' memory types, at 32 (a
/// `VkMemoryRequirements`' at 16).
const TYPES2: u64 = 32;
const TYPES: u64 = 16;

/// A transient image the driver gives no lazily allocated type: its
/// device, what the driver requires of its memory, and fwe's memory for
/// it once it is bound (0 before).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Committed {
    pub device: u64,
    pub size: u64,
    pub types: u32,
    pub own: u64,
}

/// Such images, by handle. Held across a host fork
/// ([`crate::forklock`]).
pub(crate) static IMAGES: ForkRwLock<BTreeMap<u64, Committed>> = ForkRwLock::new(BTreeMap::new());
/// The memory of a lazily allocated type, by handle: its device.
pub(crate) static LAZY: ForkRwLock<BTreeMap<u64, u64>> = ForkRwLock::new(BTreeMap::new());

/// The lazily allocated memory types of `device`'s physical device, as a
/// mask (0 where it has none).
fn lazy_types(driver: &Driver, device: u64) -> u32 {
    let types = memory_types(driver, objects::parent(device)).unwrap_or_default();
    (0..types.len()).filter(|&i| types[i] & LAZILY_ALLOCATED != 0).fold(0, |m, i| m | 1 << i)
}

/// Whether image create info `info` (the guest's) is of a transient image
/// of optimal tiling.
fn transient(info: u64) -> bool {
    uaccess::read::<u32>(info + TILING) == Ok(OPTIMAL)
        && uaccess::read::<u32>(info + USAGE).is_ok_and(|u| u & TRANSIENT != 0)
}

/// The commands this touches, passed on by `next` (fwe's work of other
/// commands, or the driver).
pub(super) fn call(
    driver: &Driver,
    index: usize,
    w: &[u64; MOST_ARGS],
    next: impl Fn(&[u64; MOST_ARGS]) -> Result<u64, i32>,
) -> Result<u64, i32> {
    let device = w[0];
    match index {
        cmd::vkCreateImage => {
            let r = next(w)?;
            if r as u32 as i32 == result::SUCCESS && transient(w[1]) {
                let lazy = lazy_types(driver, device);
                let image = uaccess::read::<u64>(w[3]).unwrap_or(0);
                if lazy != 0 && image != 0 {
                    let mut req = Requirements::default();
                    device_call(
                        driver,
                        device,
                        cmd::vkGetImageMemoryRequirements,
                        &[device, image, &mut req as *mut Requirements as u64],
                    )?;
                    if req.type_bits & lazy != lazy {
                        let c = Committed { device, size: req.size, types: req.type_bits, own: 0 };
                        write(&IMAGES).insert(image, c);
                    }
                }
            }
            Ok(r)
        }
        cmd::vkDestroyImage => {
            let r = next(w)?;
            if let Some(c) = write(&IMAGES).remove(&w[1])
                && c.own != 0
            {
                let _ = device_call(driver, device, cmd::vkFreeMemory, &[device, c.own, 0]);
            }
            Ok(r)
        }
        cmd::vkGetImageMemoryRequirements => {
            let r = next(w)?;
            if read(&IMAGES).contains_key(&w[1]) {
                add_lazy(driver, device, w[2] + TYPES);
            }
            Ok(r)
        }
        cmd::vkGetImageMemoryRequirements2 | cmd::vkGetImageMemoryRequirements2KHR => {
            let r = next(w)?;
            let image = uaccess::read::<u64>(w[1] + 16).unwrap_or(0);
            if read(&IMAGES).contains_key(&image) {
                add_lazy(driver, device, w[2] + TYPES2);
            }
            Ok(r)
        }
        cmd::vkGetDeviceImageMemoryRequirements | cmd::vkGetDeviceImageMemoryRequirementsKHR => {
            let r = next(w)?;
            let info = uaccess::read::<u64>(w[1] + 16).unwrap_or(0);
            if info != 0 && transient(info) {
                add_lazy(driver, device, w[2] + TYPES2);
            }
            Ok(r)
        }
        cmd::vkAllocateMemory => {
            let r = next(w)?;
            if r as u32 as i32 == result::SUCCESS
                && let Ok(t) = uaccess::read::<u32>(w[1] + TYPE_INDEX)
                && t < 32
                && lazy_types(driver, device) >> t & 1 == 1
                && let Ok(memory) = uaccess::read::<u64>(w[3])
            {
                write(&LAZY).insert(memory, device);
            }
            Ok(r)
        }
        cmd::vkFreeMemory => {
            write(&LAZY).remove(&w[1]);
            next(w)
        }
        cmd::vkBindImageMemory => {
            if needs_own(w[1], w[2]) {
                let own = own(driver, w[1])?;
                let mut c = *w;
                (c[2], c[3]) = (own, 0);
                return next(&c);
            }
            next(w)
        }
        cmd::vkBindImageMemory2 | cmd::vkBindImageMemory2KHR => {
            let count = (w[1] as usize).min(1 << 16);
            let infos = uaccess::read_bytes(w[2], count * BIND_INFO).map_err(|_| errno::EFAULT)?;
            let field = |k: usize, at: usize| {
                u64::from_ne_bytes(infos[k * BIND_INFO + at..][..8].try_into().unwrap_or_default())
            };
            if !(0..count).any(|k| needs_own(field(k, 16), field(k, 24))) {
                return next(w);
            }
            let mut copy = infos.clone();
            for k in 0..count {
                let image = field(k, 16);
                if needs_own(image, field(k, 24)) {
                    let own = own(driver, image)?;
                    copy[k * BIND_INFO + 24..][..8].copy_from_slice(&own.to_ne_bytes());
                    copy[k * BIND_INFO + 32..][..8].copy_from_slice(&0u64.to_ne_bytes());
                }
            }
            let mut copies = Copies::default();
            let mut c = *w;
            c[2] = copies.bytes(&copy) as u64;
            next(&c)
        }
        _ => next(w),
    }
}

/// The lazily allocated types of `device` added to the memory types at
/// `at` (the guest's requirements).
fn add_lazy(driver: &Driver, device: u64, at: u64) {
    if let Ok(types) = uaccess::read::<u32>(at) {
        let _ = uaccess::write(at, types | lazy_types(driver, device));
    }
}

/// Whether `image` bound to `memory` is bound to fwe's memory instead.
fn needs_own(image: u64, memory: u64) -> bool {
    read(&IMAGES).contains_key(&image) && read(&LAZY).contains_key(&memory)
}

/// fwe's memory for `image`, allocated the first time.
fn own(driver: &Driver, image: u64) -> Result<u64, i32> {
    let c = read(&IMAGES).get(&image).copied().ok_or(errno::EINVAL)?;
    if c.own != 0 {
        return Ok(c.own);
    }
    let flags = memory_types(driver, objects::parent(c.device)).ok_or(errno::EINVAL)?;
    let usable = |i: usize| c.types >> i & 1 == 1;
    let type_index = (0..flags.len())
        .find(|&i| usable(i) && flags[i] & DEVICE_LOCAL != 0)
        .or_else(|| (0..flags.len()).find(|&i| usable(i)))
        .ok_or(errno::ENOMEM)?;
    let info = AllocateInfo { s_type: 5, next: 0, size: c.size, type_index: type_index as u32 };
    let mut memory = 0u64;
    vk_ok(device_call(
        driver,
        c.device,
        cmd::vkAllocateMemory,
        &[c.device, &info as *const AllocateInfo as u64, 0, &mut memory as *mut u64 as u64],
    )?)?;
    if let Some(e) = write(&IMAGES).get_mut(&image) {
        e.own = memory;
    }
    Ok(memory)
}

/// The end of `device`: fwe's memory for its images freed.
pub(super) fn stop(driver: &Driver, device: u64) {
    let mine: Vec<(u64, Committed)> =
        read(&IMAGES).iter().filter(|(_, c)| c.device == device).map(|(i, c)| (*i, *c)).collect();
    for (image, c) in mine {
        write(&IMAGES).remove(&image);
        if c.own != 0 {
            let _ = device_call(driver, device, cmd::vkFreeMemory, &[device, c.own, 0]);
        }
    }
    write(&LAZY).retain(|_, d| *d != device);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vulkan::Function;
    use crate::vulkan::generated;
    use std::ffi::c_void;
    use std::sync::Mutex;

    /// What the mock driver was asked: allocations (type, size), binds
    /// (image, memory, offset), frees.
    static ALLOCATED: Mutex<Vec<(u32, u64)>> = Mutex::new(Vec::new());
    static BOUND: Mutex<Vec<(u64, u64, u64)>> = Mutex::new(Vec::new());
    static FREED: Mutex<Vec<u64>> = Mutex::new(Vec::new());

    const PD: u64 = 0x7100_0000_1000;
    const DEVICE: u64 = 0x7100_0000_2000;
    /// The images the driver makes: one it gives no lazily allocated
    /// type, one it gives them.
    const INPUT: u64 = 0x7100_0000_3000;
    const PLAIN: u64 = 0x7100_0000_4000;

    /// Device-local, host-visible and coherent, device-local and lazily
    /// allocated.
    extern "C" fn memory_properties(_: *mut c_void, props: *mut u32) {
        // SAFETY: [ptr] `props` is a `VkPhysicalDeviceMemoryProperties`.
        unsafe {
            props.write(3);
            for (i, flags) in [0x1, 0x7, 0x11].into_iter().enumerate() {
                props.add(1 + 2 * i).write(flags);
                props.add(2 + 2 * i).write(0);
            }
        }
    }

    extern "C" fn create_image(
        _: *mut c_void,
        info: *const u32,
        _: *const c_void,
        out: *mut u64,
    ) -> i32 {
        // SAFETY: [ptr] `info` is a `VkImageCreateInfo`, `out` an image handle.
        unsafe {
            let input = info.add(USAGE as usize / 4).read() & 0x80 != 0;
            out.write(if input { INPUT } else { PLAIN });
        }
        0
    }

    extern "C" fn requirements(_: *mut c_void, image: u64, req: *mut Requirements) {
        // MoltenVK's: no memoryless type for an input attachment.
        let types = if image == INPUT { 0b011 } else { 0b111 };
        // SAFETY: [ptr] `req` is a `VkMemoryRequirements`.
        unsafe { req.write(Requirements { size: 8192, alignment: 256, type_bits: types }) };
    }

    extern "C" fn allocate(
        _: *mut c_void,
        info: *const AllocateInfo,
        _: *const c_void,
        out: *mut u64,
    ) -> i32 {
        // SAFETY: [ptr] `info` is a `VkMemoryAllocateInfo`, `out` a handle.
        let (t, size) = unsafe { ((*info).type_index, (*info).size) };
        ALLOCATED.lock().unwrap().push((t, size));
        // SAFETY: [ptr] as above.
        unsafe {
            out.write(
                0x7200_0000_0000 + u64::from(t) * 0x100 + ALLOCATED.lock().unwrap().len() as u64,
            )
        };
        0
    }

    extern "C" fn bind(_: *mut c_void, image: u64, memory: u64, offset: u64) -> i32 {
        BOUND.lock().unwrap().push((image, memory, offset));
        0
    }

    extern "C" fn bind2(_: *mut c_void, count: u32, infos: *const u8) -> i32 {
        for k in 0..count as usize {
            // SAFETY: [ptr] `infos` holds `count` `VkBindImageMemoryInfo`s.
            let f =
                |at: usize| unsafe { infos.add(k * BIND_INFO + at).cast::<u64>().read_unaligned() };
            BOUND.lock().unwrap().push((f(16), f(24), f(32)));
        }
        0
    }

    extern "C" fn free(_: *mut c_void, memory: u64, _: *const c_void) {
        FREED.lock().unwrap().push(memory);
    }

    extern "C" fn destroy_image(_: *mut c_void, _: u64, _: *const c_void) {}

    fn driver() -> &'static Driver {
        unsafe extern "C" fn none(_: *mut c_void, _: *const std::ffi::c_char) -> *const c_void {
            std::ptr::null()
        }
        static D: std::sync::OnceLock<Driver> = std::sync::OnceLock::new();
        D.get_or_init(|| Driver {
            get_instance_proc_addr: none,
            interface: 7,
            portability: false,
            manifest: "mock.json".into(),
            set_mtl_texture: None,
        })
    }

    fn command(index: usize, w: &[u64]) -> u64 {
        let mut words = [0u64; MOST_ARGS];
        words[..w.len()].copy_from_slice(w);
        let driver = driver();
        call(driver, index, &words, |w| {
            let f = objects::function(driver, index, w[0]).ok_or(errno::EINVAL)?;
            // SAFETY: [ffi] the mock's function for the command, with its
            // words.
            Ok(unsafe { generated::call(index, f, w) })
        })
        .unwrap()
    }

    fn image_info(usage: u32) -> [u32; 22] {
        let mut info = [0u32; 22];
        info[0] = 14;
        info[USAGE as usize / 4] = usage;
        info
    }

    /// Every command this answers reaches it: fwe's own code is called
    /// only for the commands the generator marks (`tools/gen-vulkan.py`'s
    /// `HOST_SPECIAL`).
    #[test]
    fn its_commands_are_fwes_to_answer() {
        for index in [
            cmd::vkCreateImage,
            cmd::vkDestroyImage,
            cmd::vkGetImageMemoryRequirements,
            cmd::vkGetImageMemoryRequirements2,
            cmd::vkGetImageMemoryRequirements2KHR,
            cmd::vkGetDeviceImageMemoryRequirements,
            cmd::vkGetDeviceImageMemoryRequirementsKHR,
            cmd::vkAllocateMemory,
            cmd::vkFreeMemory,
            cmd::vkBindImageMemory,
            cmd::vkBindImageMemory2,
            cmd::vkBindImageMemory2KHR,
        ] {
            assert!(generated::SPECIAL[index], "{}", generated::NAMES[index]);
        }
    }

    #[test]
    fn a_transient_input_attachment_is_given_lazily_allocated_memory_and_bound_to_fwes() {
        objects::add_for_test_under(
            PD,
            &[(cmd::vkGetPhysicalDeviceMemoryProperties, memory_properties as Function)],
            0,
        );
        objects::add_for_test_under(
            DEVICE,
            &[
                (cmd::vkCreateImage, create_image as Function),
                (cmd::vkGetImageMemoryRequirements, requirements as Function),
                (cmd::vkAllocateMemory, allocate as Function),
                (cmd::vkBindImageMemory, bind as Function),
                (cmd::vkBindImageMemory2, bind2 as Function),
                (cmd::vkFreeMemory, free as Function),
                (cmd::vkDestroyImage, destroy_image as Function),
            ],
            PD,
        );
        let make = |usage: u32| {
            let info = image_info(usage);
            let mut image = 0u64;
            command(
                cmd::vkCreateImage,
                &[DEVICE, info.as_ptr() as u64, 0, &mut image as *mut u64 as u64],
            );
            image
        };
        let types = |image: u64| {
            let mut req = Requirements::default();
            command(
                cmd::vkGetImageMemoryRequirements,
                &[DEVICE, image, &mut req as *mut Requirements as u64],
            );
            req.type_bits
        };
        // Color, input and transient attachment: ANGLE's multisampled image.
        let input = make(0x10 | 0x80 | TRANSIENT);
        let plain = make(0x10 | TRANSIENT);
        assert_eq!((input, plain), (INPUT, PLAIN));
        assert_eq!(types(input), 0b111, "the lazily allocated type added");
        assert_eq!(types(plain), 0b111, "the driver's own");
        assert!(read(&IMAGES).contains_key(&INPUT) && !read(&IMAGES).contains_key(&PLAIN));

        // The program's memory of the lazily allocated type.
        let lazy_info = AllocateInfo { s_type: 5, next: 0, size: 8192, type_index: 2 };
        let mut lazy = 0u64;
        command(
            cmd::vkAllocateMemory,
            &[DEVICE, &lazy_info as *const AllocateInfo as u64, 0, &mut lazy as *mut u64 as u64],
        );
        assert!(read(&LAZY).contains_key(&lazy));

        // Bound to it: the input attachment is bound to fwe's device-local
        // memory, the other to the program's.
        command(cmd::vkBindImageMemory, &[DEVICE, input, lazy, 4096]);
        let infos: [[u64; 5]; 1] = [[1_000_157_001, 0, plain, lazy, 0]];
        command(cmd::vkBindImageMemory2, &[DEVICE, 1, infos.as_ptr() as u64]);
        let own = read(&IMAGES)[&INPUT].own;
        assert_ne!(own, 0);
        assert_eq!(*BOUND.lock().unwrap(), [(input, own, 0), (plain, lazy, 0)]);
        assert_eq!(ALLOCATED.lock().unwrap()[1], (0, 8192), "device-local, its size");

        // fwe's memory goes with the image.
        command(cmd::vkDestroyImage, &[DEVICE, input, 0]);
        assert_eq!(*FREED.lock().unwrap(), [own]);
        assert!(!read(&IMAGES).contains_key(&INPUT));
    }
}
