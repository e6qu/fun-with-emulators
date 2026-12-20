//! Last-vertex provoking (`VK_EXT_provoking_vertex`'s `provokingVertexLast`)
//! where the driver has only the first (MoltenVK, but for builds with
//! Metal's private interfaces).
//!
//! A flat (not interpolated) value of a fragment is its primitive's
//! provoking vertex's: Vulkan's first vertex by default, its last in the
//! last-vertex mode, Metal's always the first. So fwe draws a primitive of
//! a pipeline in the last-vertex mode with its vertices rotated, the last
//! first (a triangle's winding kept: `(v0, v1, v2)` as `(v2, v0, v1)`; a
//! line's ends swapped), as ANGLE does on Metal:
//!
//! - **The extension:** listed where the driver lists none ([`offered`]),
//!   and taken out of the names the driver gets; its feature reported.
//! - **Which pipelines:** those in the last-vertex mode whose fragment
//!   shader has a flat input (a built-in's aside): the mode changes nothing
//!   else. Their mode is the first for the driver; the shader modules'
//!   entry points with flat inputs are known by handle ([`flat_entries`]), an
//!   inline module's too. A pipeline of strips or fans, or with primitive
//!   restart, has a variant of fwe's drawing lists without restart
//!   ([`Pipeline::variant`]); with those states dynamic, they are set for
//!   the draw and set back.
//! - **Draws:** each such draw is an indexed draw of a list. A draw that
//!   is not indexed reads fwe's table of rotated indices for its topology
//!   ([`Table`]), its first vertex the draw's vertex offset. An indexed
//!   draw's list, and an indirect draw's command, are made on the GPU by
//!   fwe's compute shader (`shaders/provoking.comp`) from a job fwe writes
//!   as the draw is recorded: the guest's indices are read at their
//!   buffer's device address, restarts taken out, and the draw is drawn
//!   indirectly from the command the shader writes.
//! - **When the jobs run:** before each render pass instance, fwe records
//!   a dispatch of the jobs of the instance's draws, whose count is written
//!   in the dispatch's indirect arguments as the draws are recorded: the
//!   render pass is not split (on a tile-based GPU, Apple's, a split would
//!   store and load its attachments). A secondary command buffer's jobs
//!   join its primary's at `vkCmdExecuteCommands`. The guest's compute
//!   pipeline and push constants are bound again after the dispatch.
//! - **What it takes from the device:** buffer device addresses and 64-bit
//!   integers in shaders, which fwe enables; the guest's index and
//!   indirect buffers take device addresses, and its memory is allocated
//!   with them.
//!
//! Limits: indices a shader writes in the render pass instance that draws
//! with them are read as they were when it began; a render pass instance
//! resumed in another command buffer than the one that began it draws
//! its last-vertex draws with the first vertex provoking (fwe says so once);
//! where fwe's work before a render pass instance cannot be recorded, the
//! guest's begin still is (its end will be), and fwe says why.

use super::chain::Copies;
use super::driver::Driver;
use super::generated::{self, MOST_ARGS, cmd};
use super::null::{AllocateInfo, BufferInfo, Requirements, device_call, host_memory, vk_ok};
use super::spirv::Module as Spirv;
use super::spirv_grammar::{decoration, executionmodel, op, storageclass};
use super::{objects, result, words};
use crate::forklock::ForkRwLock;
use crate::uaccess;
use fwe_abi::errno;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};

/// Structure types.
const FEATURES2: u32 = 1_000_059_000;
const PROVOKING_FEATURES: u32 = 1_000_254_000;
const PROVOKING_STATE: u32 = 1_000_254_001;
const PROVOKING_PROPERTIES: u32 = 1_000_254_002;
const VULKAN12_FEATURES: u32 = 51;
const ADDRESS_FEATURES: u32 = 1_000_257_000;
const ALLOCATE_FLAGS: u32 = 1_000_060_000;
const ADDRESS_INFO: u32 = 1_000_244_001;
const USAGE2: u32 = 1_000_470_006;
pub(super) const SHADER_MODULE_INFO: u32 = 16;
pub(super) const STAGE_INFO: u32 = 18;
const COMPUTE_PIPELINE_INFO: u32 = 29;
const LAYOUT_INFO: u32 = 30;
pub(super) const MEMORY_BARRIER: u32 = 46;

/// `VkPhysicalDeviceFeatures`' size, and `shaderInt64`'s offset in it.
const FEATURES_SIZE: usize = 220;
const SHADER_INT64: usize = 160;
/// `bufferDeviceAddress`' offset in `VkPhysicalDeviceVulkan12Features`.
const VULKAN12_ADDRESS: usize = 168;

/// Buffer usages.
const STORAGE: u32 = 0x20;
const INDEX: u32 = 0x40;
const INDIRECT: u32 = 0x100;
const VERTEX_BUFFER: u32 = 0x80;
const DEVICE_ADDRESS: u32 = 0x2_0000;

/// Dynamic states.
pub(super) const DYNAMIC_TOPOLOGY: u32 = 1_000_267_002;
pub(super) const DYNAMIC_RESTART: u32 = 1_000_377_004;

/// `VkIndexType`s.
const UINT16: u32 = 0;
const UINT32: u32 = 1;
const UINT8: u32 = 1_000_265_000;

/// Shader stages.
const FRAGMENT: u32 = 0x10;
const COMPUTE: u32 = 0x20;

/// `VkRenderingFlags`' resuming bit, and a command buffer's
/// render-pass-continue usage.
const RESUMING: u32 = 0x4;
const CONTINUE: u32 = 0x2;

/// A pipeline's library bit and derivative bit.
const LIBRARY: u32 = 0x800;
const DERIVATIVE: u32 = 0x4;

/// The job layout `shaders/provoking.comp` reads.
pub(super) const CHUNK_HEADER: usize = 32;
pub(super) const JOB_SIZE: usize = 80;
/// A chunk's bytes.
const CHUNK_BYTES: u64 = 65536;

/// The record chains of a render pass instance, each read by a compute
/// shader of fwe's before it: the rotations' jobs, and transform
/// feedback's gathers and events ([`super::xfb`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Chain {
    Rotate = 0,
    Gather = 1,
    Event = 2,
}

impl Chain {
    pub(super) const ALL: [Chain; 3] = [Chain::Rotate, Chain::Gather, Chain::Event];

    /// A record's bytes.
    pub(super) fn record(self) -> usize {
        match self {
            Chain::Rotate => JOB_SIZE,
            Chain::Gather => super::xfb::GATHER_SIZE,
            Chain::Event => super::xfb::EVENT_SIZE,
        }
    }

    /// The records a chunk holds.
    pub(super) fn per_chunk(self) -> usize {
        (CHUNK_BYTES as usize - CHUNK_HEADER) / self.record()
    }
}
/// The least an output buffer of fwe's holds.
const SLAB_BYTES: u64 = 1 << 20;
/// The most a command buffer's indirect draws' lists take, together.
const MOST_OUTPUT: u64 = 256 << 20;
/// The primitives fwe's table holds at least once an indirect draw that
/// is not indexed reads it: such a draw of more is cut to these.
const INDIRECT_PRIMITIVES: u32 = 1 << 20;
/// `VK_WHOLE_SIZE`.
const WHOLE: u64 = !0;

/// A primitive topology fwe rotates: its list's vertices each primitive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Topology {
    TriangleList = 0,
    TriangleStrip = 1,
    TriangleFan = 2,
    LineList = 3,
    LineStrip = 4,
}

impl Topology {
    /// Vulkan's `VkPrimitiveTopology`, if it is one fwe rotates (points
    /// have one vertex; adjacency and patches no last vertex of Metal's).
    fn of(vk: u32) -> Option<Topology> {
        Some(match vk {
            1 => Topology::LineList,
            2 => Topology::LineStrip,
            3 => Topology::TriangleList,
            4 => Topology::TriangleStrip,
            5 => Topology::TriangleFan,
            _ => return None,
        })
    }

    pub(super) fn verts(self) -> u32 {
        if (self as u32) < 3 { 3 } else { 2 }
    }

    /// The list topology it is drawn as.
    fn list(self) -> u32 {
        if self.verts() == 3 { 3 } else { 1 }
    }

    /// The most primitives `count` vertices make.
    pub(super) fn primitives(self, count: u32) -> u32 {
        match self {
            Topology::TriangleList => count / 3,
            Topology::LineList => count / 2,
            Topology::LineStrip => count.saturating_sub(1),
            Topology::TriangleStrip | Topology::TriangleFan => count.saturating_sub(2),
        }
    }

    /// Primitive `i`'s vertices, of a draw of no restart, rotated.
    pub(super) fn rotated(self, i: u32) -> [u32; 3] {
        match self {
            Topology::TriangleList => [3 * i + 2, 3 * i, 3 * i + 1],
            Topology::TriangleStrip if i.is_multiple_of(2) => [i + 2, i, i + 1],
            Topology::TriangleStrip => [i + 2, i + 1, i],
            Topology::TriangleFan => [i + 2, 0, i + 1],
            Topology::LineList => [2 * i + 1, 2 * i, 0],
            Topology::LineStrip => [i + 1, i, 0],
        }
    }
}

/// A buffer of fwe's, its memory mapped: a job chunk, a table, or lists
/// and commands the shader writes.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Slab {
    pub buffer: u64,
    pub memory: u64,
    pub mapped: u64,
    pub address: u64,
    pub size: u64,
}

/// A table of rotated indices: its slab and how many primitives it holds.
#[derive(Clone, Copy, Debug, Default)]
struct Table {
    slab: Slab,
    primitives: u32,
}

/// A device fwe rotates the draws of.
#[derive(Debug, Default)]
pub(super) struct Device {
    pub(super) pd: u64,
    /// Whether its draws in the last-vertex mode are rotated, and its
    /// transform feedback's pipelines, where it captures.
    pub(super) last: bool,
    pub(super) xfb: Option<super::xfb::Pipelines>,
    module: u64,
    layout: u64,
    pipeline: u64,
    tables: [Table; 5],
    free_chunks: Vec<Slab>,
    free_slabs: Vec<Slab>,
    /// Slabs no command buffer can read any more after the device's end
    /// (tables grown past).
    retired: Vec<Slab>,
}

/// A pipeline whose draws fwe rotates.
#[derive(Clone, Copy, Debug)]
struct Pipeline {
    device: u64,
    topology: u32,
    restart: bool,
    dynamic_topology: bool,
    dynamic_restart: bool,
    /// fwe's pipeline of lists without restart, where the guest's draws
    /// other topologies or restarts and has them static.
    variant: u64,
}

/// An index buffer binding of the guest's.
#[derive(Clone, Copy, Debug)]
pub(super) struct IndexBinding {
    pub(super) buffer: u64,
    pub(super) offset: u64,
    pub(super) size: u64,
    pub(super) kind: u32,
    /// The command that bound it: `vkCmdBindIndexBuffer` or a `2`.
    command: usize,
}

/// What fwe knows of a command buffer of such a device.
#[derive(Debug, Default)]
pub(super) struct Cb {
    pub(super) device: u64,
    pub(super) continues: bool,
    pub(super) graphics: u64,
    pub(super) compute: u64,
    pub(super) index: Option<IndexBinding>,
    pub(super) topology: Option<(usize, u32)>,
    pub(super) restart: Option<(usize, bool)>,
    /// The guest's compute push constants in fwe's 8 bytes: the layout of
    /// the last push, the bytes and which of them were pushed.
    push: Option<(u64, [u8; 8], u8)>,
    pub(super) chunks: Vec<Slab>,
    pub(super) slabs: Vec<Slab>,
    /// Bytes used of the last of `slabs`.
    pub(super) used: u64,
    /// Whether a render pass instance is being recorded.
    pub(super) in_pass: bool,
    /// Whether commands are being recorded inside a render pass instance
    /// now (a secondary's, continuing its primary's, are).
    pub(super) inside: bool,
    /// The instance's chains: each one's first chunk, its last and the
    /// records in it.
    pub(super) pass: [Option<(usize, usize, usize)>; 3],
    /// A secondary's records, for its primary's pass.
    pub(super) pending: [Vec<Vec<u8>>; 3],
    /// Transform feedback's state.
    pub(super) xfb: super::xfb::CbState,
}

/// The devices, by handle.
pub(super) static DEVICES: ForkRwLock<BTreeMap<u64, Device>> = ForkRwLock::new(BTreeMap::new());
/// The shader modules of such devices: their fragment entry points with
/// flat inputs.
// fork: a fork child never calls the driver (its first open moves it into a fresh fwe).
static MODULES: ForkRwLock<BTreeMap<u64, Vec<String>>> = ForkRwLock::new(BTreeMap::new());
/// The pipelines fwe rotates the draws of.
// fork: a fork child never calls the driver (its first open moves it into a fresh fwe).
static PIPELINES: ForkRwLock<BTreeMap<u64, Pipeline>> = ForkRwLock::new(BTreeMap::new());
/// The guest's buffers of such devices: their device and size.
pub(super) static BUFFERS: ForkRwLock<BTreeMap<u64, (u64, u64)>> = ForkRwLock::new(BTreeMap::new());
/// The command buffers of such devices.
pub(super) static CBS: ForkRwLock<BTreeMap<u64, Cb>> = ForkRwLock::new(BTreeMap::new());
/// Some device has the mode on.
static ANY: AtomicBool = AtomicBool::new(false);
/// Said once: a draw fwe could not rotate.
static SAID: AtomicBool = AtomicBool::new(false);

pub(super) fn read<T>(l: &'static ForkRwLock<T>) -> std::sync::RwLockReadGuard<'static, T> {
    l.read().unwrap_or_else(|e| e.into_inner())
}

pub(super) fn write<T>(l: &'static ForkRwLock<T>) -> std::sync::RwLockWriteGuard<'static, T> {
    l.write().unwrap_or_else(|e| e.into_inner())
}

/// Whether some device has the mode on: when none has, every command fwe
/// watches here is a plain call.
pub(super) fn any() -> bool {
    ANY.load(Ordering::Relaxed)
}

/// A call of command `index` of the object in `args[0]`.
pub(super) fn call(driver: &Driver, index: usize, args: &[u64]) -> Result<u64, i32> {
    let f = objects::function(driver, index, args[0]).ok_or(errno::EINVAL)?;
    // SAFETY: [ffi] the driver's function for the object, with arguments built
    // for the command.
    Ok(unsafe { generated::call(index, f, &words(args)) })
}

/// What the driver of a physical device has of what fwe's rewritten draws
/// take, and whether it has the last-vertex mode itself.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct HostFeatures {
    pub last: bool,
    pub int64: bool,
    pub addresses: bool,
    pub vertex_stores: bool,
    pub multi_draw_indirect: bool,
}

pub(super) fn host_features(driver: &Driver, pd: u64) -> HostFeatures {
    let names = [cmd::vkGetPhysicalDeviceFeatures2, cmd::vkGetPhysicalDeviceFeatures2KHR];
    let Some((index, f)) = objects::function_of(driver, &names, pd) else {
        return HostFeatures::default();
    };
    let mut provoking = [0u64; 3];
    provoking[0] = u64::from(PROVOKING_FEATURES);
    let mut address = [0u64; 4];
    address[0] = u64::from(ADDRESS_FEATURES);
    address[1] = provoking.as_mut_ptr() as u64;
    let mut f2 = [0u64; 30];
    f2[0] = u64::from(FEATURES2);
    f2[1] = address.as_mut_ptr() as u64;
    // SAFETY: [ffi] the driver's function for `pd`, given a chain of fwe's
    // structures, each as long as its type's.
    unsafe { generated::call(index, f, &words(&[pd, f2.as_mut_ptr() as u64])) };
    let bytes = |w: &[u64], at: usize| (w[at / 8] >> ((at % 8) * 8)) as u32 != 0;
    HostFeatures {
        last: bytes(&provoking, 16),
        int64: bytes(&f2, 16 + SHADER_INT64),
        addresses: bytes(&address, 16),
        vertex_stores: bytes(&f2, 16 + super::xfb::VERTEX_STORES),
        multi_draw_indirect: bytes(&f2, 16 + super::xfb::MULTI_DRAW_INDIRECT),
    }
}

/// The extension, as fwe offers it where the driver lists none.
pub(super) const EXTENSION: &std::ffi::CStr = c"VK_EXT_provoking_vertex";
pub(super) const EXTENSION_VERSION: u32 = 1;

/// Whether fwe offers the extension itself for physical device `pd`: its
/// driver lists none (MoltenVK lists it only on Metal's private
/// interfaces, which Homebrew's does not use) and fwe gives the mode.
pub(super) fn offered(driver: &Driver, pd: u64) -> bool {
    let Some(host) = super::device_extensions(driver, pd) else { return false };
    !host.iter().any(|(n, _)| n.as_slice() == EXTENSION.to_bytes()) && needed(driver, pd)
}

/// Whether fwe gives the last-vertex mode for physical device `pd`: its
/// driver has not, and has what the rotations take.
fn needed(driver: &Driver, pd: u64) -> bool {
    let f = host_features(driver, pd);
    !f.last && f.int64 && f.addresses
}

/// After `vkGetPhysicalDeviceFeatures2(pd, features)` filled the guest's
/// chain: the last-vertex mode is offered where fwe gives it.
pub(super) fn features(driver: &Driver, pd: u64, features: u64) {
    if let Some(at) = find(features, PROVOKING_FEATURES)
        && uaccess::read::<u32>(at + 16) == Ok(0)
        && needed(driver, pd)
    {
        let _ = uaccess::write(at + 16, 1u32);
    }
}

/// After `vkGetPhysicalDeviceProperties2(pd, properties)`: the mode is
/// each pipeline's own.
pub(super) fn properties(driver: &Driver, pd: u64, properties: u64) {
    if let Some(at) = find(properties, PROVOKING_PROPERTIES)
        && needed(driver, pd)
    {
        let _ = uaccess::write(at + 16, 1u32);
    }
}

/// The structure of type `stype` in the guest's chain after `first`.
pub(super) fn find(first: u64, stype: u32) -> Option<u64> {
    let mut at = uaccess::read::<u64>(first + 8).ok()?;
    for _ in 0..256 {
        if at == 0 {
            return None;
        }
        if uaccess::read::<u32>(at).ok()? == stype {
            return Some(at);
        }
        at = uaccess::read::<u64>(at + 8).ok()?;
    }
    None
}

/// The structure of type `stype` in a chain of fwe's copies.
pub(super) fn find_copy(first: u64, stype: u32) -> Option<*mut u8> {
    let mut at = first;
    for _ in 0..256 {
        if at == 0 {
            return None;
        }
        let p = at as *mut u8;
        // SAFETY: [ptr] `p` is a structure of fwe's copy of a chain, each at
        // least a header.
        unsafe {
            if p.cast::<u32>().read() == stype {
                return Some(p);
            }
            at = p.add(8).cast::<u64>().read();
        }
    }
    None
}

/// Whether the device create info `info` (fwe's copy, its chain copied)
/// turns the last-vertex mode on where the driver of `pd` lacks it: if
/// so, the mode is taken out of the copy.
pub(super) fn device_wants(driver: &Driver, pd: u64, info: *mut u8) -> bool {
    // SAFETY: [ptr] `info` is fwe's copy of a `VkDeviceCreateInfo`, its chain
    // fwe's copies.
    unsafe {
        let chain = info.add(8).cast::<u64>().read();
        let Some(p) = find_copy(chain, PROVOKING_FEATURES) else { return false };
        let last = p.add(16).cast::<u32>();
        if last.read() == 0 || !needed(driver, pd) {
            return false;
        }
        last.write(0);
    }
    true
}

/// What fwe's rewritten draws take turned on in the device create info
/// `info` (fwe's copy, its chain copied): buffer device addresses and
/// 64-bit shader integers, and for transform feedback (`xfb`) stores from
/// vertex shaders and several indirect draws in one. The extensions fwe
/// adds are pushed to `extra`.
pub(super) fn enable(
    info: *mut u8,
    xfb: bool,
    copies: &mut Copies,
    extra: &mut Vec<&'static std::ffi::CStr>,
) {
    let mut on = vec![SHADER_INT64];
    if xfb {
        on.extend([super::xfb::VERTEX_STORES, super::xfb::MULTI_DRAW_INDIRECT]);
    }
    // SAFETY: [ptr] `info` is fwe's copy of a `VkDeviceCreateInfo`, its chain
    // fwe's copies.
    unsafe {
        let chain = info.add(8).cast::<u64>().read();
        if let Some(f2) = find_copy(chain, FEATURES2) {
            for &at in &on {
                f2.add(16 + at).cast::<u32>().write(1);
            }
        } else {
            let given = info.add(64).cast::<u64>().read();
            let mut features = vec![0u8; FEATURES_SIZE];
            if given != 0 {
                features = uaccess::read_bytes(given, FEATURES_SIZE).unwrap_or(features);
            }
            for &at in &on {
                features[at..at + 4].copy_from_slice(&1u32.to_ne_bytes());
            }
            info.add(64).cast::<u64>().write(copies.bytes(&features) as u64);
        }
        if let Some(v12) = find_copy(chain, VULKAN12_FEATURES) {
            v12.add(VULKAN12_ADDRESS).cast::<u32>().write(1);
        } else if let Some(a) = find_copy(chain, ADDRESS_FEATURES) {
            a.add(16).cast::<u32>().write(1);
        } else {
            let mut a = [0u8; 32];
            a[..4].copy_from_slice(&ADDRESS_FEATURES.to_ne_bytes());
            a[8..16].copy_from_slice(&chain.to_ne_bytes());
            a[16..20].copy_from_slice(&1u32.to_ne_bytes());
            info.add(8).cast::<u64>().write(copies.bytes(&a) as u64);
            extra.push(c"VK_KHR_buffer_device_address");
        }
    }
}

/// Make fwe's compute pipelines for `device` (of `pd`): its draws in the
/// last-vertex mode rotated from now on (`last`), its transform feedback
/// captured (`xfb`).
pub(super) fn start(
    driver: &Driver,
    device: u64,
    pd: u64,
    last: bool,
    xfb: bool,
) -> Result<(), i32> {
    let mut d = Device { pd, last, ..Default::default() };
    let made = (|| {
        d.layout = compute_layout(driver, device)?;
        if last {
            d.module = compute_module(driver, device, super::shaders::PROVOKING)?;
            d.pipeline = compute_pipeline(driver, device, d.module, d.layout)?;
        }
        if xfb {
            d.xfb = Some(super::xfb::make_pipelines(driver, device, d.layout)?);
        }
        Ok(())
    })();
    if made.is_err() {
        stop_device(driver, device, d);
        return made;
    }
    write(&DEVICES).insert(device, d);
    ANY.store(true, Ordering::Relaxed);
    Ok(())
}

/// A shader module of fwe's `code` for `device`.
pub(super) fn compute_module(driver: &Driver, device: u64, code: &[u32]) -> Result<u64, i32> {
    // VkShaderModuleCreateInfo: its size at 24, its code at 32.
    let mut info = [0u64; 5];
    info[0] = u64::from(SHADER_MODULE_INFO);
    info[3] = (code.len() * 4) as u64;
    info[4] = code.as_ptr() as u64;
    let mut module = 0u64;
    vk_ok(device_call(
        driver,
        device,
        cmd::vkCreateShaderModule,
        &[device, info.as_ptr() as u64, 0, &mut module as *mut u64 as u64],
    )?)?;
    Ok(module)
}

/// The layout of fwe's compute pipelines: 8 bytes of push constants, an
/// address.
fn compute_layout(driver: &Driver, device: u64) -> Result<u64, i32> {
    // VkPushConstantRange: compute, 8 bytes from 0.
    let range = [COMPUTE, 0, 8];
    // VkPipelineLayoutCreateInfo: its ranges' count at 32, them at 40.
    let mut info = [0u64; 6];
    info[0] = u64::from(LAYOUT_INFO);
    info[4] = 1;
    info[5] = range.as_ptr() as u64;
    let mut layout = 0u64;
    vk_ok(device_call(
        driver,
        device,
        cmd::vkCreatePipelineLayout,
        &[device, info.as_ptr() as u64, 0, &mut layout as *mut u64 as u64],
    )?)?;
    Ok(layout)
}

/// A compute pipeline of `module`'s `main` with `layout`.
pub(super) fn compute_pipeline(
    driver: &Driver,
    device: u64,
    module: u64,
    layout: u64,
) -> Result<u64, i32> {
    // VkComputePipelineCreateInfo: its stage (a VkPipelineShaderStageCreateInfo)
    // at 24, its layout at 72; 96 bytes.
    let mut info = [0u64; 12];
    info[0] = u64::from(COMPUTE_PIPELINE_INFO);
    info[3] = u64::from(STAGE_INFO);
    info[5] = u64::from(COMPUTE) << 32;
    info[6] = module;
    info[7] = c"main".as_ptr() as u64;
    info[9] = layout;
    info[11] = u64::MAX; // basePipelineIndex -1
    let mut pipeline = 0u64;
    vk_ok(device_call(
        driver,
        device,
        cmd::vkCreateComputePipelines,
        &[device, 0, 1, info.as_ptr() as u64, 0, &mut pipeline as *mut u64 as u64],
    )?)?;
    Ok(pipeline)
}

/// A slab of at least `size` bytes for `device`.
pub(super) fn slab(driver: &Driver, device: u64, pd: u64, size: u64) -> Result<Slab, i32> {
    let mut s = Slab { size, ..Default::default() };
    let info = BufferInfo {
        s_type: 12,
        next: 0,
        flags: 0,
        size,
        // Read as indices, commands and vertices; filled and copied (fwe's
        // queries).
        usage: STORAGE | INDEX | INDIRECT | DEVICE_ADDRESS | VERTEX_BUFFER | 0x1 | 0x2,
        sharing: 0,
        families: 0,
        family_list: 0,
    };
    vk_ok(device_call(
        driver,
        device,
        cmd::vkCreateBuffer,
        &[device, &info as *const BufferInfo as u64, 0, &mut s.buffer as *mut u64 as u64],
    )?)?;
    let made = (|| {
        let mut req = Requirements::default();
        device_call(
            driver,
            device,
            cmd::vkGetBufferMemoryRequirements,
            &[device, s.buffer, &mut req as *mut Requirements as u64],
        )?;
        // VkMemoryAllocateFlagsInfo: device addresses.
        let flags = [u64::from(ALLOCATE_FLAGS), 0, 2];
        let info = AllocateInfo {
            s_type: 5,
            next: flags.as_ptr() as u64,
            size: req.size,
            type_index: host_memory(driver, pd, req.type_bits)?,
        };
        vk_ok(device_call(
            driver,
            device,
            cmd::vkAllocateMemory,
            &[device, &info as *const AllocateInfo as u64, 0, &mut s.memory as *mut u64 as u64],
        )?)?;
        vk_ok(device_call(
            driver,
            device,
            cmd::vkBindBufferMemory,
            &[device, s.buffer, s.memory, 0],
        )?)?;
        vk_ok(device_call(
            driver,
            device,
            cmd::vkMapMemory,
            &[device, s.memory, 0, WHOLE, 0, &mut s.mapped as *mut u64 as u64],
        )?)?;
        s.address = device_address(driver, device, s.buffer)?;
        if s.mapped == 0 || s.address == 0 {
            return Err(errno::ENOMEM);
        }
        Ok(())
    })();
    if let Err(e) = made {
        free_slab(driver, device, &s);
        return Err(e);
    }
    Ok(s)
}

pub(super) fn free_slab(driver: &Driver, device: u64, s: &Slab) {
    if s.buffer != 0 {
        let _ = device_call(driver, device, cmd::vkDestroyBuffer, &[device, s.buffer, 0]);
    }
    if s.memory != 0 {
        let _ = device_call(driver, device, cmd::vkFreeMemory, &[device, s.memory, 0]);
    }
}

/// The end of `device`: what fwe made for it is destroyed.
pub(super) fn stop(driver: &Driver, device: u64) {
    if !any() {
        return;
    }
    let Some(d) = write(&DEVICES).remove(&device) else { return };
    let cbs: Vec<Cb> = {
        let mut all = write(&CBS);
        let gone: Vec<u64> =
            all.iter().filter(|(_, c)| c.device == device).map(|(k, _)| *k).collect();
        gone.into_iter().filter_map(|k| all.remove(&k)).collect()
    };
    let mut d = d;
    for c in cbs {
        d.free_chunks.extend(c.chunks);
        d.free_slabs.extend(c.slabs);
    }
    write(&PIPELINES).retain(|_, p| p.device != device);
    write(&BUFFERS).retain(|_, b| b.0 != device);
    super::xfb::stop(driver, device);
    stop_device(driver, device, d);
}

fn stop_device(driver: &Driver, device: u64, d: Device) {
    for s in d.free_chunks.iter().chain(&d.free_slabs).chain(&d.retired) {
        free_slab(driver, device, s);
    }
    for t in &d.tables {
        free_slab(driver, device, &t.slab);
    }
    if d.pipeline != 0 {
        let _ = device_call(driver, device, cmd::vkDestroyPipeline, &[device, d.pipeline, 0]);
    }
    if let Some(x) = &d.xfb {
        super::xfb::destroy_pipelines(driver, device, x);
    }
    if d.layout != 0 {
        let _ = device_call(driver, device, cmd::vkDestroyPipelineLayout, &[device, d.layout, 0]);
    }
    if d.module != 0 {
        let _ = device_call(driver, device, cmd::vkDestroyShaderModule, &[device, d.module, 0]);
    }
}

pub(super) fn marked(device: u64) -> bool {
    read(&DEVICES).contains_key(&device)
}

/// The fragment entry points of `words`' module with a flat input (but a
/// built-in's, which no vertex gives).
pub(super) fn flat_entries(words: &[u32]) -> Vec<String> {
    let Ok(m) = Spirv::parse(words) else { return Vec::new() };
    let flat_struct = |s: u32| {
        m.insts.iter().any(|i| {
            i.op == op::OpMemberDecorate
                && i.operands.first() == Some(&s)
                && i.operands.get(2) == Some(&decoration::Flat)
        })
    };
    let builtin_struct = |s: u32| {
        m.insts.iter().any(|i| {
            i.op == op::OpMemberDecorate
                && i.operands.first() == Some(&s)
                && i.operands.get(2) == Some(&decoration::BuiltIn)
        })
    };
    let is_flat = |v: u32| {
        if m.decorated(v, decoration::BuiltIn) {
            return false;
        }
        let Some((mut t, _)) = m.def(v).and_then(|i| i.result_type()).and_then(|p| m.pointee(p))
        else {
            return false;
        };
        while let Some(i) = m.def(t).filter(|i| i.op == op::OpTypeArray) {
            t = i.args()[0];
        }
        m.decorated(v, decoration::Flat) || (flat_struct(t) && !builtin_struct(t))
    };
    m.entry_points()
        .into_iter()
        .filter(|e| e.model == executionmodel::Fragment)
        .filter(|e| {
            e.interface.iter().any(|&v| {
                m.def(v).is_some_and(|i| {
                    i.op == op::OpVariable && i.args().first() == Some(&storageclass::Input)
                }) && is_flat(v)
            })
        })
        .map(|e| e.name)
        .collect()
}

/// The guest's SPIR-V at `code`, `size` bytes.
pub(super) fn guest_words(code: u64, size: u64) -> Vec<u32> {
    let bytes = uaccess::read_bytes(code, size.min(64 << 20) as usize).unwrap_or_default();
    bytes.as_chunks::<4>().0.iter().map(|c| u32::from_le_bytes(*c)).collect()
}

/// `vkCreateShaderModule(device, info, allocator, module)` on a device of
/// the mode, of `words` (the guest's, rewritten where fwe rewrites them):
/// a module's flat fragment entry points are kept.
pub(super) fn create_module(
    driver: &Driver,
    w: &[u64; MOST_ARGS],
    words: Vec<u32>,
) -> Result<u64, i32> {
    if let Some(r) = super::xfb::create_module(driver, w, &words) {
        return r;
    }
    let r = super::fixes::create_from(driver, w, &words)?;
    if r as u32 as i32 == result::SUCCESS
        && let Ok(module) = uaccess::read::<u64>(w[3])
    {
        write(&MODULES).insert(module, flat_entries(&words));
    }
    Ok(r)
}

/// The commands fwe watches for the mode ([`any`]).
pub(super) fn special(driver: &Driver, index: usize, w: &[u64; MOST_ARGS]) -> Result<u64, i32> {
    match index {
        cmd::vkCreateBuffer => create_buffer(driver, w),
        cmd::vkDestroyBuffer => {
            write(&BUFFERS).remove(&w[1]);
            plain(driver, index, w)
        }
        cmd::vkAllocateMemory => allocate(driver, w),
        cmd::vkDestroyShaderModule => {
            write(&MODULES).remove(&w[1]);
            super::xfb::destroy_module(w[1]);
            plain(driver, index, w)
        }
        cmd::vkDestroyPipeline => {
            if let Some(p) = write(&PIPELINES).remove(&w[1])
                && p.variant != 0
            {
                let _ = device_call(driver, w[0], cmd::vkDestroyPipeline, &[w[0], p.variant, 0]);
            }
            super::xfb::destroy_pipeline(driver, w[0], w[1]);
            plain(driver, index, w)
        }
        cmd::vkBeginCommandBuffer => {
            let device = objects::grandparent(w[0]);
            if marked(device) {
                let flags = uaccess::read::<u32>(w[1] + 16).unwrap_or(0);
                reset(driver, w[0]);
                write(&CBS).insert(
                    w[0],
                    Cb {
                        device,
                        continues: flags & CONTINUE != 0,
                        inside: flags & CONTINUE != 0,
                        ..Default::default()
                    },
                );
            }
            plain(driver, index, w)
        }
        cmd::vkResetCommandBuffer => {
            reset(driver, w[0]);
            plain(driver, index, w)
        }
        cmd::vkFreeCommandBuffers => {
            for i in 0..w[2].min(1 << 20) {
                if let Ok(cb) = uaccess::read::<u64>(w[3] + i * 8) {
                    reset(driver, cb);
                }
            }
            plain(driver, index, w)
        }
        cmd::vkResetCommandPool | cmd::vkDestroyCommandPool => {
            let of_pool: Vec<u64> =
                read(&CBS).keys().copied().filter(|&cb| objects::parent(cb) == w[1]).collect();
            for cb in of_pool {
                reset(driver, cb);
            }
            plain(driver, index, w)
        }
        cmd::vkCreateQueryPool
        | cmd::vkDestroyQueryPool
        | cmd::vkResetQueryPool
        | cmd::vkResetQueryPoolEXT
        | cmd::vkGetQueryPoolResults => match super::xfb::device_command(driver, index, w) {
            Some(r) => r,
            None => plain(driver, index, w),
        },
        _ => command(driver, index, w),
    }
}

fn plain(driver: &Driver, index: usize, w: &[u64; MOST_ARGS]) -> Result<u64, i32> {
    super::plain(driver, index, w)
}

/// `vkCreateBuffer`: an index or indirect buffer takes a device address.
fn create_buffer(driver: &Driver, w: &[u64; MOST_ARGS]) -> Result<u64, i32> {
    if !marked(w[0]) {
        return plain(driver, cmd::vkCreateBuffer, w);
    }
    let mut copies = Copies::default();
    let info = copies.structure(w[1], std::mem::size_of::<BufferInfo>())?;
    // SAFETY: [ptr] `info` is fwe's copy of the guest's `VkBufferCreateInfo`.
    let size = unsafe {
        let next = info.add(8).cast::<u64>().read();
        let chain = copies.chain(next, |_| true)?;
        info.add(8).cast::<u64>().write(chain);
        // What fwe's shaders read takes a device address; transform
        // feedback's buffers and counters, which the driver has not, are
        // storage buffers fwe's shaders write.
        let with = |usage: u64| {
            let xfb = u64::from(super::xfb::XFB_BUFFER | super::xfb::XFB_COUNTER);
            let mut u = usage;
            if u & xfb != 0 {
                u = (u & !xfb) | u64::from(STORAGE | DEVICE_ADDRESS);
            }
            if u & u64::from(INDEX | INDIRECT | VERTEX_BUFFER) != 0 {
                u |= u64::from(DEVICE_ADDRESS);
            }
            u
        };
        let usage = info.add(32).cast::<u32>();
        usage.write(with(u64::from(usage.read())) as u32);
        if let Some(u2) = find_copy(chain, USAGE2) {
            let usage = u2.add(16).cast::<u64>();
            usage.write(with(usage.read()));
        }
        info.add(24).cast::<u64>().read()
    };
    let mut c = *w;
    c[1] = info as u64;
    let r = plain(driver, cmd::vkCreateBuffer, &c)?;
    if r as u32 as i32 == result::SUCCESS
        && let Ok(buffer) = uaccess::read::<u64>(w[3])
    {
        write(&BUFFERS).insert(buffer, (w[0], size));
    }
    Ok(r)
}

/// `vkAllocateMemory`: allocated to have device addresses.
fn allocate(driver: &Driver, w: &[u64; MOST_ARGS]) -> Result<u64, i32> {
    if !marked(w[0]) {
        return plain(driver, cmd::vkAllocateMemory, w);
    }
    let mut copies = Copies::default();
    let info = copies.structure(w[1], std::mem::size_of::<AllocateInfo>())?;
    // SAFETY: [ptr] `info` is fwe's copy of the guest's `VkMemoryAllocateInfo`.
    unsafe {
        let next = info.add(8).cast::<u64>().read();
        let chain = copies.chain(next, |_| true)?;
        if let Some(f) = find_copy(chain, ALLOCATE_FLAGS) {
            let flags = f.add(16).cast::<u32>();
            flags.write(flags.read() | 2);
            info.add(8).cast::<u64>().write(chain);
        } else {
            let mut f = [0u8; 24];
            f[..4].copy_from_slice(&ALLOCATE_FLAGS.to_ne_bytes());
            f[8..16].copy_from_slice(&chain.to_ne_bytes());
            f[16..20].copy_from_slice(&2u32.to_ne_bytes());
            info.add(8).cast::<u64>().write(copies.bytes(&f) as u64);
        }
    }
    let mut c = *w;
    c[1] = info as u64;
    plain(driver, cmd::vkAllocateMemory, &c)
}

/// What a pipeline create info asks: whether it is in the last-vertex
/// mode with flat inputs, its topology and restart and whether they are
/// dynamic.
struct Asked {
    flat_last: bool,
    topology: u32,
    restart: bool,
    dynamic_topology: bool,
    dynamic_restart: bool,
}

/// `vkCreateGraphicsPipelines(device, cache, count, infos, allocator,
/// pipelines)`: the last-vertex mode is the first for the driver; a
/// pipeline with flat inputs in it is known, and has its variant made; a
/// pipeline whose vertex shader captures has its capture pipeline made.
pub(super) fn create_pipelines(driver: &Driver, w: &[u64; MOST_ARGS]) -> Result<u64, i32> {
    const INFO: usize = 144;
    let device = w[0];
    let count = w[2] as usize;
    if !marked(device) || count == 0 || count > 4096 {
        return plain(driver, cmd::vkCreateGraphicsPipelines, w);
    }
    let (last, xfb) =
        read(&DEVICES).get(&device).map_or((false, false), |d| (d.last, d.xfb.is_some()));
    let mut copies = Copies::default();
    let infos = copies.structure(w[3], INFO * count)?;
    let mut asked = Vec::with_capacity(count);
    for i in 0..count {
        // SAFETY: [ptr] `infos` holds `count` copies of the guest's create
        // infos.
        let info = unsafe { infos.add(i * INFO) };
        asked.push(ask(info, last, xfb, &mut copies)?);
    }
    let mut capturing = Vec::with_capacity(count);
    for i in (0..count).filter(|_| xfb) {
        // SAFETY: [ptr] as above.
        let info = unsafe { infos.add(i * INFO) };
        match super::xfb::prepare(info, &mut copies) {
            Ok(a) => capturing.push(a),
            Err(r) => {
                for k in 0..count as u64 {
                    let _ = uaccess::write(w[5] + k * 8, 0u64);
                }
                return Ok(r as u32 as u64);
            }
        }
    }
    // The driver's infos: the stages' inline modules rewritten where fwe
    // rewrites them (in copies: the capture pipelines are made from
    // `infos`).
    // SAFETY: [ptr] `infos` holds `count` copies of create infos.
    let given = unsafe { std::slice::from_raw_parts(infos, INFO * count) }.to_vec();
    let theirs = copies.bytes(&given);
    super::fixes::inline_modules(theirs, count, true, &mut copies)?;
    let mut c = *w;
    c[3] = theirs as u64;
    let r = plain(driver, cmd::vkCreateGraphicsPipelines, &c)?;
    super::fixes::refused(r, theirs, count, true);
    if r as u32 as i32 != result::SUCCESS {
        return Ok(r);
    }
    // Each capturing pipeline's capture pipeline, or none of the call's.
    for (i, a) in capturing.into_iter().enumerate() {
        let Some(a) = a else { continue };
        let pipeline = uaccess::read::<u64>(w[5] + i as u64 * 8).unwrap_or(0);
        // SAFETY: [ptr] as above.
        let info = unsafe { infos.add(i * INFO) };
        if let Err(r) = super::xfb::made(driver, device, w[1], info, a, pipeline, &mut copies) {
            for k in 0..count as u64 {
                let made = uaccess::read::<u64>(w[5] + k * 8).unwrap_or(0);
                if made != 0 {
                    super::xfb::destroy_pipeline(driver, device, made);
                    let _ = device_call(driver, device, cmd::vkDestroyPipeline, &[device, made, 0]);
                }
                let _ = uaccess::write(w[5] + k * 8, 0u64);
            }
            return Ok(r);
        }
    }
    let mut made = Vec::new();
    for (i, a) in asked.iter().enumerate() {
        let Some(a) = a.as_ref().filter(|a| a.flat_last) else { continue };
        let pipeline = uaccess::read::<u64>(w[5] + i as u64 * 8).unwrap_or(0);
        let Some(t) = Topology::of(a.topology).filter(|_| pipeline != 0) else { continue };
        let mut p = Pipeline {
            device,
            topology: a.topology,
            restart: a.restart,
            dynamic_topology: a.dynamic_topology,
            dynamic_restart: a.dynamic_restart,
            variant: 0,
        };
        if (!a.dynamic_topology && a.topology != t.list()) || (!a.dynamic_restart && a.restart) {
            let topology = if a.dynamic_topology { a.topology } else { t.list() };
            // SAFETY: [ptr] as above.
            let info = unsafe { infos.add(i * INFO) };
            match variant(driver, device, w[1], info, topology, &mut copies) {
                Ok(v) => p.variant = v,
                Err(r) => {
                    // No pipeline whose draws fwe could not draw as asked:
                    // the call's go, and the guest has its error.
                    for (_, q) in &made {
                        let q: &Pipeline = q;
                        if q.variant != 0 {
                            let _ = device_call(
                                driver,
                                device,
                                cmd::vkDestroyPipeline,
                                &[device, q.variant, 0],
                            );
                        }
                    }
                    for k in 0..count as u64 {
                        let made = uaccess::read::<u64>(w[5] + k * 8).unwrap_or(0);
                        if made != 0 {
                            let _ = device_call(
                                driver,
                                device,
                                cmd::vkDestroyPipeline,
                                &[device, made, 0],
                            );
                        }
                        let _ = uaccess::write(w[5] + k * 8, 0u64);
                    }
                    return Ok(r);
                }
            }
        }
        made.push((pipeline, p));
    }
    write(&PIPELINES).extend(made);
    Ok(r)
}

/// What the create info `info` (fwe's copy) asks, its last-vertex mode
/// made the first in a copy of its rasterization state where fwe rotates
/// (`last`), the stream state taken out where fwe captures (`xfb`); `None`
/// for a library's or one not in the mode.
fn ask(info: *mut u8, last: bool, xfb: bool, copies: &mut Copies) -> Result<Option<Asked>, i32> {
    // SAFETY: [ptr] `info` is fwe's copy of a `VkGraphicsPipelineCreateInfo`.
    unsafe {
        let flags = info.add(16).cast::<u32>().read();
        let raster = info.add(64).cast::<u64>().read();
        if flags & LIBRARY != 0 || raster == 0 {
            return Ok(None);
        }
        // The rasterization state the driver gets: without transform
        // feedback's stream state where fwe gives transform feedback.
        let state = copies.structure(raster, 64)?;
        let chain = copies.chain(state.add(8).cast::<u64>().read(), |t| {
            !xfb || t != super::xfb::XFB_STREAM_STATE
        })?;
        state.add(8).cast::<u64>().write(chain);
        info.add(64).cast::<u64>().write(state as u64);
        if !last {
            return Ok(None);
        }
        let Some(p) = find_copy(chain, PROVOKING_STATE) else { return Ok(None) };
        if p.add(16).cast::<u32>().read() != 1 {
            return Ok(None);
        }
        p.add(16).cast::<u32>().write(0);
        let mut flat = false;
        let stages = info.add(24).cast::<u64>().read();
        for s in 0..u64::from(info.add(20).cast::<u32>().read().min(16)) {
            let at = stages + s * 48;
            if uaccess::read::<u32>(at + 20) != Ok(FRAGMENT) {
                continue;
            }
            let module = uaccess::read::<u64>(at + 24).unwrap_or(0);
            let name = uaccess::read_cstr(uaccess::read::<u64>(at + 32).unwrap_or(0), 256)
                .unwrap_or_default();
            let name = String::from_utf8_lossy(&name).into_owned();
            flat = if module != 0 {
                read(&MODULES).get(&module).is_some_and(|e| e.contains(&name))
            } else {
                let inline = find(at, SHADER_MODULE_INFO);
                inline.is_some_and(|m| {
                    let size = uaccess::read::<u64>(m + 24).unwrap_or(0);
                    let code = uaccess::read::<u64>(m + 32).unwrap_or(0);
                    flat_entries(&guest_words(code, size)).contains(&name)
                })
            };
        }
        let ia = info.add(40).cast::<u64>().read();
        let (topology, restart) = if ia != 0 {
            (
                uaccess::read::<u32>(ia + 20).unwrap_or(0),
                uaccess::read::<u32>(ia + 24).unwrap_or(0) != 0,
            )
        } else {
            (0, false)
        };
        let (mut dynamic_topology, mut dynamic_restart) = (false, false);
        let dynamic = info.add(96).cast::<u64>().read();
        if dynamic != 0 {
            let n = uaccess::read::<u32>(dynamic + 20).unwrap_or(0).min(256);
            let list = uaccess::read::<u64>(dynamic + 24).unwrap_or(0);
            for k in 0..u64::from(n) {
                match uaccess::read::<u32>(list + k * 4) {
                    Ok(DYNAMIC_TOPOLOGY) => dynamic_topology = true,
                    Ok(DYNAMIC_RESTART) => dynamic_restart = true,
                    _ => {}
                }
            }
        }
        Ok(Some(Asked { flat_last: flat, topology, restart, dynamic_topology, dynamic_restart }))
    }
}

/// fwe's variant of the pipeline of create info `info`: `topology`, no
/// restart.
fn variant(
    driver: &Driver,
    device: u64,
    cache: u64,
    info: *mut u8,
    topology: u32,
    copies: &mut Copies,
) -> Result<u64, u64> {
    let fail = |e: i32| e as u32 as u64;
    let one = copies.bytes(
        // SAFETY: [ptr] `info` is fwe's copy of a create info of 144 bytes.
        unsafe { std::slice::from_raw_parts(info, 144) },
    );
    // SAFETY: [ptr] `one` is a copy of it.
    unsafe {
        let flags = one.add(16).cast::<u32>();
        flags.write(flags.read() & !DERIVATIVE);
        one.add(128).cast::<u64>().write(0);
        one.add(136).cast::<i32>().write(-1);
        let ia = one.add(40).cast::<u64>().read();
        let mut state = [0u8; 32];
        if ia != 0 {
            state = uaccess::read(ia).map_err(|_| fail(result::ERROR_UNKNOWN))?;
        } else {
            state[..4].copy_from_slice(&20u32.to_ne_bytes());
        }
        state[20..24].copy_from_slice(&topology.to_ne_bytes());
        state[24..28].copy_from_slice(&0u32.to_ne_bytes());
        one.add(40).cast::<u64>().write(copies.bytes(&state) as u64);
    }
    let mut pipeline = 0u64;
    let r = device_call(
        driver,
        device,
        cmd::vkCreateGraphicsPipelines,
        &[device, cache, 1, one as u64, 0, &mut pipeline as *mut u64 as u64],
    )
    .map_err(|_| fail(result::ERROR_UNKNOWN))?;
    if r as u32 as i32 != result::SUCCESS {
        return Err(r);
    }
    Ok(pipeline)
}

/// A command buffer's resources back to its device, and fwe's record of
/// it gone.
fn reset(_driver: &Driver, cb: u64) {
    let Some(c) = write(&CBS).remove(&cb) else { return };
    if let Some(d) = write(&DEVICES).get_mut(&c.device) {
        d.free_chunks.extend(c.chunks);
        d.free_slabs.extend(c.slabs);
    }
}

/// The commands recorded in a command buffer, watched where it is one of
/// such a device's.
fn command(driver: &Driver, index: usize, w: &[u64; MOST_ARGS]) -> Result<u64, i32> {
    let cb = w[0];
    if !read(&CBS).contains_key(&cb) {
        return plain(driver, index, w);
    }
    if let Some(r) = super::xfb::command(driver, index, w) {
        return r;
    }
    match index {
        cmd::vkCmdBindPipeline => {
            if let Some(c) = write(&CBS).get_mut(&cb) {
                match w[1] {
                    0 => c.graphics = w[2],
                    1 => c.compute = w[2],
                    _ => {}
                }
            }
            plain(driver, index, w)
        }
        cmd::vkCmdBindIndexBuffer | cmd::vkCmdBindIndexBuffer2 | cmd::vkCmdBindIndexBuffer2KHR => {
            let binding = if index == cmd::vkCmdBindIndexBuffer {
                IndexBinding {
                    buffer: w[1],
                    offset: w[2],
                    size: WHOLE,
                    kind: w[3] as u32,
                    command: index,
                }
            } else {
                IndexBinding {
                    buffer: w[1],
                    offset: w[2],
                    size: w[3],
                    kind: w[4] as u32,
                    command: index,
                }
            };
            if let Some(c) = write(&CBS).get_mut(&cb) {
                c.index = (binding.buffer != 0).then_some(binding);
            }
            plain(driver, index, w)
        }
        cmd::vkCmdSetPrimitiveTopology | cmd::vkCmdSetPrimitiveTopologyEXT => {
            if let Some(c) = write(&CBS).get_mut(&cb) {
                c.topology = Some((index, w[1] as u32));
            }
            plain(driver, index, w)
        }
        cmd::vkCmdSetPrimitiveRestartEnable | cmd::vkCmdSetPrimitiveRestartEnableEXT => {
            if let Some(c) = write(&CBS).get_mut(&cb) {
                c.restart = Some((index, w[1] as u32 != 0));
            }
            plain(driver, index, w)
        }
        cmd::vkCmdPushConstants => {
            push_constants(cb, w[1], w[2] as u32, w[3] as u32, w[4] as u32, w[5]);
            plain(driver, index, w)
        }
        cmd::vkCmdPushConstants2 | cmd::vkCmdPushConstants2KHR => {
            // VkPushConstantsInfo: layout 16, stages 24, offset 28, size 32,
            // values 40.
            if let Ok(info) = uaccess::read::<[u64; 6]>(w[1]) {
                push_constants(
                    cb,
                    info[2],
                    info[3] as u32,
                    (info[3] >> 32) as u32,
                    info[4] as u32,
                    info[5],
                );
            }
            plain(driver, index, w)
        }
        // The guest's begin is recorded whatever becomes of fwe's work
        // before it: its end will be.
        cmd::vkCmdBeginRenderPass | cmd::vkCmdBeginRenderPass2 | cmd::vkCmdBeginRenderPass2KHR => {
            if let Err(e) = begin_pass(driver, cb, false) {
                prologue_failed(e);
            }
            plain(driver, index, w)
        }
        cmd::vkCmdBeginRendering | cmd::vkCmdBeginRenderingKHR => {
            let flags = uaccess::read::<u32>(w[1] + 16).unwrap_or(0);
            if let Err(e) = begin_pass(driver, cb, flags & RESUMING != 0) {
                prologue_failed(e);
            }
            plain(driver, index, w)
        }
        cmd::vkCmdEndRenderPass
        | cmd::vkCmdEndRenderPass2
        | cmd::vkCmdEndRenderPass2KHR
        | cmd::vkCmdEndRendering
        | cmd::vkCmdEndRenderingKHR
        | cmd::vkCmdEndRendering2EXT
        | cmd::vkCmdEndRendering2KHR => {
            if let Some(c) = write(&CBS).get_mut(&cb) {
                c.inside = false;
            }
            plain(driver, index, w)
        }
        cmd::vkCmdExecuteCommands => {
            let mut records: Vec<(Chain, Vec<u8>)> = Vec::new();
            {
                let cbs = read(&CBS);
                for i in 0..w[1].min(1 << 16) {
                    if let Ok(s) = uaccess::read::<u64>(w[2] + i * 8)
                        && let Some(sc) = cbs.get(&s)
                    {
                        for chain in Chain::ALL {
                            records.extend(
                                sc.pending[chain as usize].iter().map(|r| (chain, r.clone())),
                            );
                        }
                    }
                }
            }
            for (chain, r) in records {
                if !push(driver, cb, chain, &r)? {
                    say();
                }
            }
            plain(driver, index, w)
        }
        cmd::vkCmdDraw
        | cmd::vkCmdDrawIndexed
        | cmd::vkCmdDrawIndirect
        | cmd::vkCmdDrawIndexedIndirect
        | cmd::vkCmdDrawIndirectCount
        | cmd::vkCmdDrawIndirectCountKHR
        | cmd::vkCmdDrawIndirectCountAMD
        | cmd::vkCmdDrawIndexedIndirectCount
        | cmd::vkCmdDrawIndexedIndirectCountKHR
        | cmd::vkCmdDrawIndexedIndirectCountAMD => {
            let r = draw(driver, index, w)?;
            super::xfb::after_draw(driver, index, w)?;
            Ok(r)
        }
        _ => plain(driver, index, w),
    }
}

fn push_constants(cb: u64, layout: u64, stages: u32, offset: u32, size: u32, values: u64) {
    if stages & COMPUTE == 0 || offset >= 8 {
        return;
    }
    let end = (offset + size).min(8);
    let Ok(bytes) = uaccess::read_bytes(values, (end - offset) as usize) else { return };
    if let Some(c) = write(&CBS).get_mut(&cb) {
        let (_, mut held, mut mask) = c.push.unwrap_or((layout, [0; 8], 0));
        for (k, b) in (offset..end).zip(bytes) {
            held[k as usize] = b;
            mask |= 1 << k;
        }
        c.push = Some((layout, held, mask));
    }
}

/// Before a render pass instance of `cb` begins: the dispatches of its
/// records, their chains' first chunks made (none for an instance
/// resumed, whose draws go to the chains of the one it resumes, in the
/// same command buffer, or else to none).
fn begin_pass(driver: &Driver, cb: u64, resuming: bool) -> Result<(), i32> {
    let (device, pd, last, pipeline, layout, xfb) = {
        let cbs = read(&CBS);
        let Some(c) = cbs.get(&cb) else { return Ok(()) };
        let devices = read(&DEVICES);
        let Some(d) = devices.get(&c.device) else { return Ok(()) };
        (c.device, d.pd, d.last, d.pipeline, d.layout, d.xfb)
    };
    if let Some(c) = write(&CBS).get_mut(&cb) {
        c.in_pass = resuming && c.in_pass;
    }
    if resuming {
        if let Some(c) = write(&CBS).get_mut(&cb) {
            c.inside = true;
        }
        return Ok(());
    }
    let mut first = [None; 3];
    for chain in Chain::ALL {
        let wanted = match chain {
            Chain::Rotate => last,
            Chain::Gather | Chain::Event => xfb.is_some(),
        };
        if wanted {
            first[chain as usize] = Some(take_chunk(driver, device, pd)?);
        }
    }
    let (compute, push) = {
        let mut cbs = write(&CBS);
        let Some(c) = cbs.get_mut(&cb) else { return Ok(()) };
        c.in_pass = true;
        c.inside = true;
        for chain in Chain::ALL {
            c.pass[chain as usize] = first[chain as usize].map(|chunk| {
                c.chunks.push(chunk);
                (c.chunks.len() - 1, c.chunks.len() - 1, 0)
            });
        }
        (c.compute, c.push)
    };
    let barrier = |src: u32, dst: u32, from: u32, to: u32| {
        let b = [u64::from(MEMORY_BARRIER), 0, u64::from(from) | (u64::from(to) << 32)];
        call(
            driver,
            cmd::vkCmdPipelineBarrier,
            &[cb, u64::from(src), u64::from(dst), 0, 1, b.as_ptr() as u64, 0, 0, 0, 0],
        )
    };
    let dispatch = |pipeline: u64, layout: u64, chunk: &Slab, indirect: bool| -> Result<(), i32> {
        call(driver, cmd::vkCmdBindPipeline, &[cb, 1, pipeline])?;
        let address = chunk.address;
        call(
            driver,
            cmd::vkCmdPushConstants,
            &[cb, layout, u64::from(COMPUTE), 0, 8, &address as *const u64 as u64],
        )?;
        if indirect {
            call(driver, cmd::vkCmdDispatchIndirect, &[cb, chunk.buffer, 0])?;
        } else {
            call(driver, cmd::vkCmdDispatch, &[cb, 1, 1, 1])?;
        }
        Ok(())
    };
    // What came before, read by the records' shaders.
    barrier(0x10000, 0x800, 0x10000, 0x20 | 0x40)?;
    if let Some(chunk) = &first[Chain::Rotate as usize] {
        dispatch(pipeline, layout, chunk, true)?;
    }
    if let (Some(x), Some(g), Some(e)) =
        (xfb, &first[Chain::Gather as usize], &first[Chain::Event as usize])
    {
        dispatch(x.gather, x.layout, g, true)?;
        // The gathers' counts, read by the accounting.
        barrier(0x800, 0x800, 0x40, 0x20 | 0x40)?;
        dispatch(x.account, x.layout, e, false)?;
    }
    // What they wrote, read by the draws: indices, commands, vertices.
    barrier(0x800, 0x2 | 0x4 | 0x8, 0x40, 0x1 | 0x2 | 0x4 | 0x20)?;
    // The guest's compute state, as it was.
    if compute != 0 {
        call(driver, cmd::vkCmdBindPipeline, &[cb, 1, compute])?;
    }
    if let Some((layout, held, mask)) = push {
        let mut k = 0;
        while k < 8 {
            if mask >> k & 1 == 0 {
                k += 1;
                continue;
            }
            let start = k;
            while k < 8 && mask >> k & 1 == 1 {
                k += 1;
            }
            call(
                driver,
                cmd::vkCmdPushConstants,
                &[
                    cb,
                    layout,
                    u64::from(COMPUTE),
                    start as u64,
                    (k - start) as u64,
                    held[start..].as_ptr() as u64,
                ],
            )?;
        }
    }
    Ok(())
}

/// A chunk for a pass, its header the dispatch of none.
fn take_chunk(driver: &Driver, device: u64, pd: u64) -> Result<Slab, i32> {
    let free = write(&DEVICES).get_mut(&device).and_then(|d| d.free_chunks.pop());
    let chunk = match free {
        Some(c) => c,
        None => slab(driver, device, pd, CHUNK_BYTES)?,
    };
    let header: [u32; 8] = [0, 1, 1, 0, 0, 0, 0, 0];
    // SAFETY: [shared] the chunk's memory is mapped, `CHUNK_BYTES` long.
    unsafe {
        std::ptr::copy_nonoverlapping(
            header.as_ptr().cast::<u8>(),
            chunk.mapped as *mut u8,
            CHUNK_HEADER,
        )
    };
    Ok(chunk)
}

/// `record` added to `cb`'s pass's chain `chain`, or to its pending
/// records where it is a secondary continuing its primary's: whether it
/// has one to go to.
pub(super) fn push(driver: &Driver, cb: u64, chain: Chain, record: &[u8]) -> Result<bool, i32> {
    debug_assert_eq!(record.len(), chain.record());
    let k = chain as usize;
    let (device, pd, need_chunk) = {
        let mut cbs = write(&CBS);
        let Some(c) = cbs.get_mut(&cb) else { return Ok(false) };
        if !c.in_pass {
            if c.continues {
                c.pending[k].push(record.to_vec());
                return Ok(true);
            }
            return Ok(false);
        }
        let Some((_, _, n)) = c.pass[k] else { return Ok(false) };
        let pd = read(&DEVICES).get(&c.device).map_or(0, |d| d.pd);
        (c.device, pd, n > 0 && n % chain.per_chunk() == 0)
    };
    let fresh = if need_chunk { Some(take_chunk(driver, device, pd)?) } else { None };
    let mut cbs = write(&CBS);
    let Some(c) = cbs.get_mut(&cb) else { return Ok(false) };
    let Some((first, mut last, n)) = c.pass[k] else { return Ok(false) };
    if let Some(chunk) = fresh {
        c.chunks.push(chunk);
        let at = c.chunks[last].mapped + 16;
        // SAFETY: [shared] the last chunk's header is mapped; its next at 16.
        unsafe { (at as *mut u64).write(chunk.address) };
        last = c.chunks.len() - 1;
    }
    let slot = n % chain.per_chunk();
    let at = c.chunks[last].mapped + (CHUNK_HEADER + slot * chain.record()) as u64;
    // SAFETY: [shared] the chunk is mapped and `CHUNK_BYTES` long; slot is
    // within.
    unsafe {
        std::ptr::copy_nonoverlapping(record.as_ptr(), at as *mut u8, record.len());
        (c.chunks[first].mapped as *mut u32).write((n + 1) as u32);
    }
    c.pass[k] = Some((first, last, n + 1));
    Ok(true)
}

/// fwe's work before a render pass instance could not be recorded (`e`):
/// said once, the trace file told each time; the instance's draws in the
/// last-vertex mode or capturing are drawn as the driver draws them.
fn prologue_failed(e: i32) {
    static SAID_FAILED: AtomicBool = AtomicBool::new(false);
    let message = format!(
        "fwe: the work fwe records before a render pass instance (last-vertex provoking, \
         transform feedback) failed (errno {e}): its draws are drawn as the driver draws them"
    );
    crate::trace::note_to_file(&message);
    if !SAID_FAILED.swap(true, Ordering::Relaxed) {
        eprintln!("{message}");
    }
}

/// Said once on fwe's error output: a draw drawn with the first vertex.
pub(super) fn say() {
    if !SAID.swap(true, Ordering::Relaxed) {
        eprintln!(
            "fwe: a draw in Vulkan's last-vertex mode, in a render pass instance resumed from another \
             command buffer, is drawn with its first vertex provoking"
        );
    }
}

/// `size` bytes of `cb`'s output slabs, 4-aligned: the slab and offset.
pub(super) fn output(driver: &Driver, cb: u64, size: u64) -> Result<(Slab, u64), i32> {
    let size = size.max(4).next_multiple_of(4);
    let (device, pd, fits) = {
        let cbs = read(&CBS);
        let c = &cbs[&cb];
        let fits = c.slabs.last().is_some_and(|s| c.used + size <= s.size);
        let pd = read(&DEVICES).get(&c.device).map_or(0, |d| d.pd);
        (c.device, pd, fits)
    };
    if !fits {
        let free = write(&DEVICES).get_mut(&device).and_then(|d| {
            let i = d.free_slabs.iter().position(|s| s.size >= size)?;
            Some(d.free_slabs.swap_remove(i))
        });
        let s = match free {
            Some(s) => s,
            None => slab(driver, device, pd, size.max(SLAB_BYTES))?,
        };
        let mut cbs = write(&CBS);
        let c = cbs.get_mut(&cb).ok_or(errno::EINVAL)?;
        c.slabs.push(s);
        c.used = 0;
    }
    let mut cbs = write(&CBS);
    let c = cbs.get_mut(&cb).ok_or(errno::EINVAL)?;
    let s = *c.slabs.last().ok_or(errno::EINVAL)?;
    let at = c.used;
    c.used += size;
    Ok((s, at))
}

/// fwe's table for `t` holding at least `primitives`: its slab.
fn table(driver: &Driver, device: u64, t: Topology, primitives: u32) -> Result<Table, i32> {
    let (have, pd) = {
        let devices = read(&DEVICES);
        let d = devices.get(&device).ok_or(errno::EINVAL)?;
        (d.tables[t as usize], d.pd)
    };
    if have.primitives >= primitives && have.slab.buffer != 0 {
        return Ok(have);
    }
    let want = primitives.max(have.primitives.saturating_mul(2)).max(4096);
    let verts = t.verts();
    let s = slab(driver, device, pd, u64::from(want) * u64::from(verts) * 4)?;
    let out = s.mapped as *mut u32;
    for i in 0..want {
        let v = t.rotated(i);
        for k in 0..verts {
            // SAFETY: [ptr] the slab holds `want * verts` indices.
            unsafe { out.add((i * verts + k) as usize).write(v[k as usize]) };
        }
    }
    let new = Table { slab: s, primitives: want };
    let mut devices = write(&DEVICES);
    let d = devices.get_mut(&device).ok_or(errno::EINVAL)?;
    if have.slab.buffer != 0 {
        // Command buffers recorded already read the old one.
        d.retired.push(have.slab);
    }
    d.tables[t as usize] = new;
    Ok(new)
}

/// The device address of the guest's buffer `buffer` at `offset`.
pub(super) fn address(driver: &Driver, device: u64, buffer: u64, offset: u64) -> Result<u64, i32> {
    let a = device_address(driver, device, buffer)?;
    if a == 0 {
        return Err(errno::EINVAL);
    }
    Ok(a + offset)
}

/// `vkGetBufferDeviceAddress` of `buffer`, by the name the driver gave
/// `device`: core from Vulkan 1.2 (the program's API version); below it,
/// VK_KHR_buffer_device_address's, which fwe enables.
fn device_address(driver: &Driver, device: u64, buffer: u64) -> Result<u64, i32> {
    let info = [u64::from(ADDRESS_INFO), 0, buffer];
    let names = [cmd::vkGetBufferDeviceAddress, cmd::vkGetBufferDeviceAddressKHR];
    let (index, f) = objects::function_of(driver, &names, device).ok_or(errno::EINVAL)?;
    // SAFETY: [ffi] the driver's function for the device, given an address info
    // of fwe's naming the buffer.
    Ok(unsafe { generated::call(index, f, &words(&[device, info.as_ptr() as u64])) })
}

/// A direct draw's numbers, named as the shader's job holds them, whose
/// order is not the Vulkan command's.
#[derive(Clone, Copy, Default)]
struct Direct {
    count: u32,
    first: u32,
    instances: u32,
    vertex_offset: u32,
    first_instance: u32,
}

/// A job's record, as the shader reads it.
#[allow(clippy::too_many_arguments)]
fn job(
    src: u64,
    dst: u64,
    command: u64,
    result: u64,
    count_at: u64,
    direct: Direct,
    kind: u32,
    capacity: u32,
    dst_first: u32,
    draw: u32,
) -> [u8; JOB_SIZE] {
    let mut j = [0u8; JOB_SIZE];
    for (k, v) in [src, dst, command, result, count_at].into_iter().enumerate() {
        j[k * 8..k * 8 + 8].copy_from_slice(&v.to_ne_bytes());
    }
    let Direct { count, first, instances, vertex_offset, first_instance } = direct;
    let rest =
        [count, first, instances, vertex_offset, first_instance, kind, capacity, dst_first, draw];
    for (k, v) in rest.into_iter().enumerate() {
        j[40 + k * 4..44 + k * 4].copy_from_slice(&v.to_ne_bytes());
    }
    j
}

/// A draw: drawn rotated where its pipeline is in the last-vertex mode
/// with flat inputs.
fn draw(driver: &Driver, index: usize, w: &[u64; MOST_ARGS]) -> Result<u64, i32> {
    let cb = w[0];
    let (c_device, pipeline, binding, dyn_topology, dyn_restart) = {
        let cbs = read(&CBS);
        let c = &cbs[&cb];
        (c.device, c.graphics, c.index, c.topology, c.restart)
    };
    let Some(p) = read(&PIPELINES).get(&pipeline).copied() else {
        return plain(driver, index, w);
    };
    let vk_topology =
        if p.dynamic_topology { dyn_topology.map_or(p.topology, |t| t.1) } else { p.topology };
    let Some(t) = Topology::of(vk_topology) else { return plain(driver, index, w) };
    let restart = if p.dynamic_restart { dyn_restart.is_some_and(|r| r.1) } else { p.restart };
    let verts = t.verts();
    let device = c_device;
    let indexed = matches!(
        index,
        cmd::vkCmdDrawIndexed
            | cmd::vkCmdDrawIndexedIndirect
            | cmd::vkCmdDrawIndexedIndirectCount
            | cmd::vkCmdDrawIndexedIndirectCountKHR
            | cmd::vkCmdDrawIndexedIndirectCountAMD
    );
    let indirect = !matches!(index, cmd::vkCmdDraw | cmd::vkCmdDrawIndexed);
    // What is bound for the draw: the index buffer, and how it is drawn.
    enum How {
        Direct { count: u32, instances: u32, first: u32, vertex_offset: i32, first_instance: u32 },
        Indirect { buffer: u64, offset: u64, draws: u32 },
    }
    let (bind, how) = if !indexed && !indirect {
        // vkCmdDraw(cb, vertexCount, instanceCount, firstVertex, firstInstance)
        let prims = t.primitives(w[1] as u32);
        let tab = table(driver, device, t, prims)?;
        (
            tab.slab.buffer,
            How::Direct {
                count: prims * verts,
                instances: w[2] as u32,
                first: 0,
                vertex_offset: w[3] as u32 as i32,
                first_instance: w[4] as u32,
            },
        )
    } else {
        let size = match binding.map(|b| b.kind) {
            Some(UINT16) => 2,
            Some(UINT32) => 4,
            Some(UINT8) => 1,
            _ if indexed => return plain(driver, index, w),
            _ => 0,
        };
        let src = if indexed {
            let b = binding.ok_or(errno::EINVAL)?;
            address(driver, device, b.buffer, b.offset)?
        } else {
            0
        };
        // Indices each draw's list holds at most.
        let (draws, per_draw, command, stride, count_at) = match index {
            cmd::vkCmdDrawIndexed => {
                let prims = t.primitives(w[1] as u32);
                (1, prims * verts, 0, 0, 0)
            }
            _ => {
                // (cb, buffer, offset, [countBuffer, countOffset,] maxDraws, stride)
                let counted =
                    !matches!(index, cmd::vkCmdDrawIndirect | cmd::vkCmdDrawIndexedIndirect);
                let (draws, stride, count_at) = if counted {
                    (w[5] as u32, w[6] as u32, address(driver, device, w[3], w[4])?)
                } else {
                    (w[3] as u32, w[4] as u32, 0)
                };
                let available = if indexed {
                    let b = binding.ok_or(errno::EINVAL)?;
                    let whole = read(&BUFFERS).get(&b.buffer).map_or(0, |x| x.1);
                    let bytes =
                        if b.size == WHOLE { whole.saturating_sub(b.offset) } else { b.size };
                    (bytes / size as u64).min(u64::from(u32::MAX)) as u32
                } else {
                    table(driver, device, t, INDIRECT_PRIMITIVES)?.primitives * verts
                };
                let per = if indexed { t.primitives(available) * verts } else { available };
                let per = if indexed {
                    let most = (MOST_OUTPUT / 4 / u64::from(draws.max(1))) as u32;
                    if per > most {
                        eprintln!(
                            "fwe: an indirect draw in Vulkan's last-vertex mode is cut to {most} indices a draw"
                        );
                    }
                    per.min(most)
                } else {
                    per
                };
                (draws, per, address(driver, device, w[1], w[2])?, stride, count_at)
            }
        };
        let (out, out_at) = if indexed {
            output(driver, cb, u64::from(per_draw) * u64::from(draws) * 4)?
        } else {
            let tab =
                read(&DEVICES).get(&device).map(|d| d.tables[t as usize]).ok_or(errno::EINVAL)?;
            (tab.slab, 0)
        };
        let (results, results_at) = output(driver, cb, 20 * u64::from(draws))?;
        let kind = t as u32
            | (size << 8)
            | (u32::from(restart && indexed) << 16)
            | (u32::from(indexed) << 17);
        for k in 0..draws {
            let dst_at = if indexed { out_at + u64::from(k) * u64::from(per_draw) * 4 } else { 0 };
            let direct = if index == cmd::vkCmdDrawIndexed {
                // (cb, indexCount, instanceCount, firstIndex, vertexOffset, firstInstance)
                Direct {
                    count: w[1] as u32,
                    instances: w[2] as u32,
                    first: w[3] as u32,
                    vertex_offset: w[4] as u32,
                    first_instance: w[5] as u32,
                }
            } else {
                Direct::default()
            };
            let j = job(
                src,
                out.address + dst_at,
                if command != 0 { command + u64::from(k) * u64::from(stride) } else { 0 },
                results.address + results_at + u64::from(k) * 20,
                count_at,
                direct,
                kind,
                per_draw,
                (dst_at / 4) as u32,
                k,
            );
            if !push(driver, cb, Chain::Rotate, &j)? {
                say();
                return plain(driver, index, w);
            }
        }
        (out.buffer, How::Indirect { buffer: results.buffer, offset: results_at, draws })
    };
    // The draw, its states set for it and set back.
    let topology_command = dyn_topology.map(|t| t.0).unwrap_or(cmd::vkCmdSetPrimitiveTopology);
    let restart_command = dyn_restart.map(|r| r.0).unwrap_or(cmd::vkCmdSetPrimitiveRestartEnable);
    if p.variant != 0 {
        call(driver, cmd::vkCmdBindPipeline, &[cb, 0, p.variant])?;
    }
    if p.dynamic_topology && vk_topology != t.list() {
        call(driver, topology_command, &[cb, u64::from(t.list())])?;
    }
    if p.dynamic_restart && restart {
        call(driver, restart_command, &[cb, 0])?;
    }
    call(driver, cmd::vkCmdBindIndexBuffer, &[cb, bind, 0, u64::from(UINT32)])?;
    let r = match how {
        How::Direct { count, instances, first, vertex_offset, first_instance } => call(
            driver,
            cmd::vkCmdDrawIndexed,
            &[
                cb,
                u64::from(count),
                u64::from(instances),
                u64::from(first),
                vertex_offset as u32 as u64,
                u64::from(first_instance),
            ],
        )?,
        How::Indirect { buffer, offset, draws } => call(
            driver,
            cmd::vkCmdDrawIndexedIndirect,
            &[cb, buffer, offset, u64::from(draws), 20],
        )?,
    };
    if let Some(b) = binding {
        if b.command == cmd::vkCmdBindIndexBuffer {
            call(driver, b.command, &[cb, b.buffer, b.offset, u64::from(b.kind)])?;
        } else {
            call(driver, b.command, &[cb, b.buffer, b.offset, b.size, u64::from(b.kind)])?;
        }
    }
    if p.dynamic_restart && restart {
        call(driver, restart_command, &[cb, 1])?;
    }
    if p.dynamic_topology && vk_topology != t.list() {
        call(driver, topology_command, &[cb, u64::from(vk_topology)])?;
    }
    if p.variant != 0 {
        call(driver, cmd::vkCmdBindPipeline, &[cb, 0, pipeline])?;
    }
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Vulkan's primitive `i` of topology `t` (first vertex first), and its
    /// provoking vertex in the last-vertex mode.
    fn vulkan(t: Topology, i: u32) -> (Vec<u32>, u32) {
        match t {
            Topology::TriangleList => (vec![3 * i, 3 * i + 1, 3 * i + 2], 3 * i + 2),
            Topology::TriangleStrip => (vec![i, i + 1 + i % 2, i + 2 - i % 2], i + 2),
            Topology::TriangleFan => (vec![i + 1, i + 2, 0], i + 2),
            Topology::LineList => (vec![2 * i, 2 * i + 1], 2 * i + 1),
            Topology::LineStrip => (vec![i, i + 1], i + 1),
        }
    }

    /// fwe's rotated primitives start with Vulkan's last-vertex provoking
    /// vertex and keep each triangle's winding (a rotation of Vulkan's
    /// order).
    #[test]
    fn a_rotated_primitive_starts_with_the_last_vertex_and_keeps_its_winding() {
        for t in [
            Topology::TriangleList,
            Topology::TriangleStrip,
            Topology::TriangleFan,
            Topology::LineList,
            Topology::LineStrip,
        ] {
            for i in 0..9 {
                let (order, provoking) = vulkan(t, i);
                let r = &t.rotated(i)[..t.verts() as usize];
                assert_eq!(r[0], provoking, "{t:?} {i}");
                if t.verts() == 3 {
                    let rotations: Vec<Vec<u32>> =
                        (0..3).map(|k| (0..3).map(|j| order[(j + k) % 3]).collect()).collect();
                    assert!(rotations.contains(&r.to_vec()), "{t:?} {i}: {r:?} of {order:?}");
                } else {
                    let mut both = r.to_vec();
                    both.sort();
                    assert_eq!(both, order, "{t:?} {i}");
                }
            }
        }
    }

    /// Each chain's chunks are laid out as its shader reads them.
    #[test]
    fn jobs_are_laid_out_as_the_shader_reads_them() {
        for (chain, src, size, per_chunk) in [
            (Chain::Rotate, include_str!("shaders/provoking.comp"), "JOB_SIZE", "CHUNK_JOBS"),
            (Chain::Gather, include_str!("shaders/xfb_gather.comp"), "JOB_SIZE", "CHUNK_JOBS"),
            (Chain::Event, include_str!("shaders/xfb_account.comp"), "EVENT", "CHUNK_EVENTS"),
        ] {
            assert!(
                src.contains(&format!("const uint CHUNK_HEADER = {CHUNK_HEADER};")),
                "{chain:?}"
            );
            assert!(src.contains(&format!("const uint {size} = {};", chain.record())), "{chain:?}");
            assert!(
                src.contains(&format!("const uint {per_chunk} = {};", chain.per_chunk())),
                "{chain:?}"
            );
        }
        let direct =
            Direct { count: 6, first: 7, instances: 8, vertex_offset: 9, first_instance: 10 };
        let j = job(1, 2, 3, 4, 5, direct, 11, 12, 13, 14);
        let word = |at: usize| u32::from_ne_bytes(j[at..at + 4].try_into().unwrap());
        assert_eq!(u64::from_ne_bytes(j[32..40].try_into().unwrap()), 5);
        // In the shader's order: count, first, instances, vertex_offset,
        // first_instance.
        let src = include_str!("shaders/provoking.comp");
        let fields = ["uint count;", "uint first;", "uint instances;", "int vertex_offset;"];
        let at: Vec<usize> = fields.iter().map(|f| src.find(f).unwrap()).collect();
        assert!(at.windows(2).all(|p| p[0] < p[1]), "{at:?}");
        assert_eq!(
            (word(40), word(44), word(48), word(52), word(56), word(60), word(72)),
            (6, 7, 8, 9, 10, 11, 14)
        );
    }

    /// fwe's shader is valid SPIR-V for Vulkan 1.2.
    #[test]
    fn the_shader_is_valid() {
        let m = Spirv::parse(super::super::shaders::PROVOKING).unwrap();
        let path = std::env::temp_dir().join(format!("fwe-provoking-{}.spv", std::process::id()));
        std::fs::write(&path, m.bytes()).unwrap();
        let run = std::process::Command::new("spirv-val")
            .args(["--target-env", "vulkan1.2"])
            .arg(&path)
            .output()
            .expect("spirv-val (Khronos' SPIRV-Tools) runs the SPIR-V tests");
        let _ = std::fs::remove_file(&path);
        assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stderr));
    }

    fn glsl(source: &str) -> Vec<u32> {
        let dir = std::env::temp_dir();
        let src = dir.join(format!("fwe-flat-{}-{}.frag", std::process::id(), source.len()));
        let out = src.with_extension("spv");
        std::fs::write(&src, source).unwrap();
        let run = std::process::Command::new("glslangValidator")
            .args(["--target-env", "vulkan1.1", "-o"])
            .arg(&out)
            .arg(&src)
            .output()
            .expect("glslangValidator (Khronos' glslang) runs the SPIR-V tests");
        assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stdout));
        let bytes = std::fs::read(&out).unwrap();
        let _ = std::fs::remove_file(&src);
        let _ = std::fs::remove_file(&out);
        bytes.as_chunks::<4>().0.iter().map(|c| u32::from_le_bytes(*c)).collect()
    }

    /// A fragment shader's flat inputs are found, in a block's members and
    /// arrays too; a built-in (`gl_PrimitiveID`, flat) is not one.
    #[test]
    fn flat_inputs_are_found() {
        let flat = glsl(
            "#version 450
layout(location = 0) flat in uint id;
layout(location = 0) out vec4 o;
void main() { o = vec4(float(id)); }
",
        );
        assert_eq!(flat_entries(&flat), ["main"]);
        let block = glsl(
            "#version 450
layout(location = 0) in B { flat ivec2 a[2]; } b;
layout(location = 0) out vec4 o;
void main() { o = vec4(float(b.a[1].x)); }
",
        );
        assert_eq!(flat_entries(&block), ["main"]);
        let none = glsl(
            "#version 450
layout(location = 0) in vec4 c;
layout(location = 0) out vec4 o;
void main() { o = c * float(gl_PrimitiveID); }
",
        );
        assert!(flat_entries(&none).is_empty());
    }
}
