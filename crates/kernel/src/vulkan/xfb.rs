//! Transform feedback (`VK_EXT_transform_feedback`) where the driver has
//! none (MoltenVK): the shaders.
//!
//! A vertex shader's captured outputs are those its SPIR-V decorates with
//! a transform feedback buffer (`XfbBuffer`) and an offset in it
//! (`Offset`), the buffer's stride given by `XfbStride` ([`captures`]).
//! The driver gets the shader without them ([`without_xfb`]); fwe's
//! capture pipeline gets it rewritten to store them itself
//! ([`capture_shader`]): as the shader returns, each captured output is
//! read back and stored, 32 bits at a time, at its buffer's address for
//! the draw, plus its vertex's slot times the stride, plus its offset,
//! through physical storage buffer pointers. What the capture draw tells
//! the shader comes in an input of fwe's (a vertex attribute of stride 0,
//! not push constants, which would leave the guest's descriptor sets and
//! push constants incompatible): the address of the draw's record
//! ([`record`]), which holds the buffers' addresses, the unrolled vertex
//! list (one instance's, which each instance draws) and where the draw's
//! slots start. The capture draw draws the unrolled vertices in order, so
//! its `gl_VertexIndex` is the vertex's place in the list: the shader's
//! own `gl_VertexIndex` is the index the list holds there.
//!
//! At run time (the draws fwe rewrites, [`super::provoking`]): fwe offers
//! the extension (one stream, four buffers, its queries) where the driver
//! has buffer device addresses, 64-bit shader integers, stores from vertex
//! shaders and several indirect draws in one. Each draw that captures
//! records a gather job and an event; before its render pass instance,
//! fwe's shaders unroll each such draw's vertices in Vulkan's order and
//! gather its vertex records (`shaders/xfb_gather.comp`), then account the
//! instance's events in order (`shaders/xfb_account.comp`): where each
//! buffer is written, how many of a draw's primitives fit (whole ones
//! only), the counters and the queries. After the guest's draw, the
//! capture draw runs the capture pipeline (rasterizer discard) over the
//! gathered vertices, from the commands the accounting wrote: the whole
//! instances that fit, then the rest of the last. fwe's query pools hold
//! each query's primitives written and needed and whether it is
//! available.

use super::chain::Copies;
use super::driver::Driver;
use super::generated::{MOST_ARGS, cmd};
use super::null::device_call;
use super::provoking::{self, CBS, Chain, DEVICES, Slab, read, write};
use super::spirv::{EntryPoint, Inst, Module};
use super::spirv_grammar::{
    addressingmodel, builtin, capability, decoration, executionmode, executionmodel, op,
    storageclass,
};
use super::{objects, result};
use crate::forklock::ForkRwLock;
use crate::uaccess;
use fwe_abi::errno;
use std::collections::BTreeMap;

/// A captured output: where its value is (a variable, and a member of
/// its block), its buffer and offset, its type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Capture {
    pub variable: u32,
    pub member: Option<u32>,
    pub buffer: u32,
    pub offset: u32,
    pub ty: u32,
}

/// The record of a capture draw, as the capture shader reads it: each
/// buffer's address for the draw (where its first slot is), the address of
/// the unrolled list of the draw's vertex indices, the slot the draw's
/// first instance starts at, the vertices of each instance, and the draw's
/// first instance.
pub mod record {
    pub const BUFFERS: u32 = 0;
    pub const LIST: u32 = 32;
    pub const FIRST_SLOT: u32 = 40;
    pub const PER_INSTANCE: u32 = 44;
    pub const FIRST_INSTANCE: u32 = 48;
    pub const SIZE: u32 = 56;
}

/// Why a shader's capture cannot be made.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// A captured value of a type of 64 bits (Metal has none).
    Wide,
    /// A captured value of a type fwe does not take apart.
    Type(u32),
    /// No vertex entry point of that name.
    NoEntry,
}

/// The captured outputs of `m`'s vertex entry point `e`, and each
/// buffer's stride.
pub fn captures(m: &Module, e: &EntryPoint) -> (Vec<Capture>, [u32; 4]) {
    let mut strides = [0u32; 4];
    let mut out = Vec::new();
    let deco = |target: u32, d: u32| {
        m.decorations(target)
            .into_iter()
            .find(|(x, _)| *x == d)
            .map(|(_, a)| a.first().copied().unwrap_or(0))
    };
    let member_deco = |s: u32, k: u32, d: u32| {
        m.insts
            .iter()
            .find(|i| i.op == op::OpMemberDecorate && i.operands.get(..3) == Some(&[s, k, d][..]))
            .and_then(|i| i.operands.get(3).copied())
    };
    for &v in &e.interface {
        let Some(var) = m
            .def(v)
            .filter(|i| i.op == op::OpVariable && i.args().first() == Some(&storageclass::Output))
        else {
            continue;
        };
        let Some((pointee, _)) = var.result_type().and_then(|p| m.pointee(p)) else { continue };
        let block_buffer = deco(v, decoration::XfbBuffer);
        if let Some(b) = block_buffer
            && let Some(s) = deco(v, decoration::XfbStride)
        {
            strides[b as usize & 3] = s;
        }
        if let Some(o) = deco(v, decoration::Offset) {
            out.push(Capture {
                variable: v,
                member: None,
                buffer: block_buffer.unwrap_or(0),
                offset: o,
                ty: pointee,
            });
            continue;
        }
        if let Some(s) = m.def(pointee).filter(|i| i.op == op::OpTypeStruct) {
            for (k, &mt) in s.args().iter().enumerate() {
                let k = k as u32;
                if let Some(o) = member_deco(pointee, k, decoration::Offset) {
                    let b = member_deco(pointee, k, decoration::XfbBuffer)
                        .or(block_buffer)
                        .unwrap_or(0);
                    if let Some(st) = member_deco(pointee, k, decoration::XfbStride) {
                        strides[b as usize & 3] = st;
                    }
                    out.push(Capture {
                        variable: v,
                        member: Some(k),
                        buffer: b,
                        offset: o,
                        ty: mt,
                    });
                }
            }
        }
    }
    (out, strides)
}

/// Whether `m` captures anything (has the `Xfb` execution mode).
pub fn has_xfb(m: &Module) -> bool {
    m.insts
        .iter()
        .any(|i| i.op == op::OpExecutionMode && i.operands.get(1) == Some(&executionmode::Xfb))
}

/// `m` without what transform feedback adds: its capability, its
/// execution mode, its buffers' and strides' decorations, and the offsets
/// of its outputs (the offsets of other blocks' members stay).
pub fn without_xfb(m: &mut Module) {
    let outputs: Vec<u32> = m.globals(storageclass::Output);
    let output_structs: Vec<u32> = outputs
        .iter()
        .filter_map(|&v| m.def(v).and_then(|i| i.result_type()).and_then(|p| m.pointee(p)))
        .map(|(t, _)| t)
        .filter(|&t| m.def(t).is_some_and(|i| i.op == op::OpTypeStruct))
        .collect();
    m.insts.retain(|i| match i.op {
        op::OpCapability => i.operands != [capability::TransformFeedback],
        op::OpExecutionMode => i.operands.get(1) != Some(&executionmode::Xfb),
        op::OpDecorate => {
            !matches!(
                i.operands.get(1).copied(),
                Some(decoration::XfbBuffer | decoration::XfbStride)
            ) && !(i.operands.get(1) == Some(&decoration::Offset)
                && outputs.contains(&i.operands[0]))
        }
        op::OpMemberDecorate => {
            !matches!(
                i.operands.get(2).copied(),
                Some(decoration::XfbBuffer | decoration::XfbStride)
            ) && !(i.operands.get(2) == Some(&decoration::Offset)
                && output_structs.contains(&i.operands[0]))
        }
        _ => true,
    });
}

/// The builtin input `b` of `m` (its variable, made and put in the
/// interface of the entry points of `function` if `m` has none).
fn builtin_input(m: &mut Module, function: u32, b: u32) -> u32 {
    let found = m.globals(storageclass::Input).into_iter().find(|&v| {
        m.decorations(v).iter().any(|(d, a)| *d == decoration::BuiltIn && a.first() == Some(&b))
    });
    if let Some(v) = found {
        m.add_interface(function, v);
        return v;
    }
    let int = m.type_int(32, true);
    let p = m.type_pointer(storageclass::Input, int);
    let v = m.variable(p, storageclass::Input);
    m.decorate(v, decoration::BuiltIn, &[b]);
    m.add_interface(function, v);
    v
}

/// Code a rewrite adds: instructions, and the ids it makes.
struct Emit<'a> {
    m: &'a mut Module,
    code: Vec<Inst>,
}

impl Emit<'_> {
    fn op(&mut self, o: u16, ty: u32, args: &[u32]) -> u32 {
        let id = self.m.id();
        let mut operands = vec![ty, id];
        operands.extend_from_slice(args);
        self.code.push(Inst::new(o, operands));
        id
    }

    /// A pointer of type `p` to physical address `address`. An address
    /// that a load gave is copied first: SPIRV-Cross translates a load
    /// through a scalar's pointer converted straight from a loaded value
    /// as the pointer itself, the load dropped (`ulong* (x)` where
    /// `*(ulong*)x` is meant), and keeps a copy as a value of its own.
    fn pointer(&mut self, p: u32, address: u32) -> u32 {
        let loaded = self.code.iter().any(|i| i.op == op::OpLoad && i.result_id() == Some(address));
        let address = if loaded {
            let ty = self.m.type_int(64, false);
            self.op(op::OpCopyObject, ty, &[address])
        } else {
            address
        };
        self.op(op::OpConvertUToPtr, p, &[address])
    }

    /// The 32-bit word at physical address `address` (a 64-bit integer).
    fn load32(&mut self, address: u32) -> u32 {
        let uint = self.m.type_int(32, false);
        let p = self.m.type_pointer(storageclass::PhysicalStorageBuffer, uint);
        let ptr = self.pointer(p, address);
        self.op(op::OpLoad, uint, &[ptr, 0x2, 4])
    }

    fn load64(&mut self, address: u32) -> u32 {
        let ulong = self.m.type_int(64, false);
        let p = self.m.type_pointer(storageclass::PhysicalStorageBuffer, ulong);
        let ptr = self.pointer(p, address);
        self.op(op::OpLoad, ulong, &[ptr, 0x2, 8])
    }

    fn add64(&mut self, a: u32, k: u64) -> u32 {
        if k == 0 {
            return a;
        }
        let ulong = self.m.type_int(64, false);
        let c = self.m.constant_u64(k);
        self.op(op::OpIAdd, ulong, &[a, c])
    }

    /// Store `value` of type `ty` at `address` + `at`, 32 bits at a time.
    fn store(&mut self, value: u32, ty: u32, address: u32, at: u64) -> Result<u64, Refused> {
        let def = self.m.def(ty).cloned().ok_or(Refused::Type(ty))?;
        let uint = self.m.type_int(32, false);
        match def.op {
            op::OpTypeFloat | op::OpTypeInt => {
                if def.args()[0] != 32 {
                    return Err(Refused::Wide);
                }
                let word = if def.op == op::OpTypeInt && def.args()[1] == 0 {
                    value
                } else {
                    self.op(op::OpBitcast, uint, &[value])
                };
                let a = self.add64(address, at);
                let p = self.m.type_pointer(storageclass::PhysicalStorageBuffer, uint);
                let ptr = self.pointer(p, a);
                self.code.push(Inst::new(op::OpStore, [ptr, word, 0x2, 4]));
                Ok(4)
            }
            op::OpTypeVector | op::OpTypeMatrix | op::OpTypeArray => {
                let element = def.args()[0];
                let n = if def.op == op::OpTypeArray {
                    let len = self.m.def(def.args()[1]).cloned().ok_or(Refused::Type(ty))?;
                    if len.op != op::OpConstant {
                        return Err(Refused::Type(ty));
                    }
                    len.args()[0]
                } else {
                    def.args()[1]
                };
                let mut size = 0;
                for k in 0..n {
                    let part = self.op(op::OpCompositeExtract, element, &[value, k]);
                    size += self.store(part, element, address, at + size)?;
                }
                Ok(size)
            }
            op::OpTypeStruct => {
                let mut size = 0;
                for (k, &mt) in def.args().to_vec().iter().enumerate() {
                    let part = self.op(op::OpCompositeExtract, mt, &[value, k as u32]);
                    size += self.store(part, mt, address, at + size)?;
                }
                Ok(size)
            }
            _ => Err(Refused::Type(ty)),
        }
    }
}

/// `words`' vertex shader of entry point `entry` as fwe's capture shader:
/// its captured outputs stored at the addresses the draw's record gives,
/// which it reads at the address its input at `location` holds (two
/// 32-bit integers, low first). The module's words, or why not.
pub fn capture_shader(words: &[u32], entry: &str, location: u32) -> Result<Vec<u32>, Refused> {
    let mut m = Module::parse(words).map_err(|_| Refused::NoEntry)?;
    let e = m
        .entry_points()
        .into_iter()
        .find(|e| e.model == executionmodel::Vertex && e.name == entry)
        .ok_or(Refused::NoEntry)?;
    let (caps, strides) = captures(&m, &e);
    without_xfb(&mut m);
    m.capability(capability::PhysicalStorageBufferAddresses);
    m.capability(capability::Int64);
    m.extension("SPV_KHR_physical_storage_buffer");
    for i in &mut m.insts {
        if i.op == op::OpMemoryModel {
            i.operands[0] = addressingmodel::PhysicalStorageBuffer64;
        }
    }
    let uint = m.type_int(32, false);
    let int = m.type_int(32, true);
    let ulong = m.type_int(64, false);
    let uvec2 = m.type_vector(uint, 2);
    let input = m.type_pointer(storageclass::Input, uvec2);
    let params = m.variable(input, storageclass::Input);
    m.decorate(params, decoration::Location, &[location]);
    m.add_interface(e.function, params);
    let vertex_index = builtin_input(&mut m, e.function, builtin::VertexIndex);
    let instance_index = builtin_input(&mut m, e.function, builtin::InstanceIndex);
    let private_int = m.type_pointer(storageclass::Private, int);
    let own_index = m.variable(private_int, storageclass::Private);
    let private_ulong = m.type_pointer(storageclass::Private, ulong);
    let own_slot = m.variable(private_ulong, storageclass::Private);
    let private_record = m.variable(private_ulong, storageclass::Private);
    // The shader's own reads of gl_VertexIndex read the list's index.
    let start = m.functions_start();
    let end = m.insts.len() - 1;
    let vertex_index_type =
        m.def(vertex_index).and_then(|i| i.result_type()).and_then(|p| m.pointee(p)).map(|t| t.0);
    if vertex_index_type == Some(int) {
        m.replace_uses_in(vertex_index, own_index, start..=end);
    } else {
        return Err(Refused::Type(vertex_index_type.unwrap_or(0)));
    }
    // At the entry: the record, the slot, the index.
    let mut x = Emit { m: &mut m, code: Vec::new() };
    let p = x.op(op::OpLoad, uvec2, &[params]);
    let record = x.op(op::OpBitcast, ulong, &[p]);
    x.code.push(Inst::new(op::OpStore, [private_record, record]));
    let vi = x.op(op::OpLoad, int, &[vertex_index]);
    let vi = x.op(op::OpBitcast, uint, &[vi]);
    let ii = x.op(op::OpLoad, int, &[instance_index]);
    let ii = x.op(op::OpBitcast, uint, &[ii]);
    let a = x.add64(record, u64::from(record::FIRST_SLOT));
    let first_slot = x.load32(a);
    let a = x.add64(record, u64::from(record::PER_INSTANCE));
    let per_instance = x.load32(a);
    let a = x.add64(record, u64::from(record::FIRST_INSTANCE));
    let first_instance = x.load32(a);
    let instance = x.op(op::OpISub, uint, &[ii, first_instance]);
    let before = x.op(op::OpIMul, uint, &[instance, per_instance]);
    let in_draw = x.op(op::OpIAdd, uint, &[before, vi]);
    let slot = x.op(op::OpIAdd, uint, &[first_slot, in_draw]);
    let slot64 = x.op(op::OpUConvert, ulong, &[slot]);
    x.code.push(Inst::new(op::OpStore, [own_slot, slot64]));
    // (The list is one instance's: every instance draws it.)
    let a = x.add64(record, u64::from(record::LIST));
    let list = x.load64(a);
    let four = x.m.constant_u64(4);
    let vi64 = x.op(op::OpUConvert, ulong, &[vi]);
    let offset = x.op(op::OpIMul, ulong, &[vi64, four]);
    let at_list = x.op(op::OpIAdd, ulong, &[list, offset]);
    let index = x.load32(at_list);
    let index = x.op(op::OpBitcast, int, &[index]);
    x.code.push(Inst::new(op::OpStore, [own_index, index]));
    let entry_code = std::mem::take(&mut x.code);
    // Before each return of the entry function: the captured outputs.
    let returns = |m: &Module| -> Result<Vec<usize>, Refused> {
        let range = m.function(e.function).ok_or(Refused::NoEntry)?;
        Ok(range.filter(|&k| m.insts[k].op == op::OpReturn).collect())
    };
    let mut stores_each = Vec::new();
    for _ in returns(x.m)? {
        let record = x.op(op::OpLoad, ulong, &[private_record]);
        let slot = x.op(op::OpLoad, ulong, &[own_slot]);
        for c in &caps {
            let stride = u64::from(strides[c.buffer as usize & 3]);
            let a = x.add64(record, u64::from(record::BUFFERS) + 8 * u64::from(c.buffer));
            let base = x.load64(a);
            let s = x.m.constant_u64(stride);
            let off = x.op(op::OpIMul, ulong, &[slot, s]);
            let address = x.op(op::OpIAdd, ulong, &[base, off]);
            let value = match c.member {
                None => x.op(op::OpLoad, c.ty, &[c.variable]),
                Some(k) => {
                    let pointer = x.m.type_pointer(storageclass::Output, c.ty);
                    let kc = x.m.constant_u32(k);
                    let ptr = x.op(op::OpAccessChain, pointer, &[c.variable, kc]);
                    x.op(op::OpLoad, c.ty, &[ptr])
                }
            };
            x.store(value, c.ty, address, u64::from(c.offset))?;
        }
        stores_each.push(std::mem::take(&mut x.code));
    }
    // The places found once everything the code declares is declared (a
    // declaration moves the functions down), and filled from the last
    // return up, then the entry, so each stays where it was found.
    for (r, code) in returns(&m)?.into_iter().zip(stores_each).rev() {
        m.insts.splice(r..r, code);
    }
    let at = m.function_entry(e.function).ok_or(Refused::NoEntry)?;
    m.insts.splice(at..at, entry_code);
    Ok(m.words())
}

// The runtime: what fwe offers, the objects it changes, and the commands
// it adds to a command buffer's.

/// The extension, as fwe offers it.
pub(super) const EXTENSION: &std::ffi::CStr = c"VK_EXT_transform_feedback";
pub(super) const EXTENSION_VERSION: u32 = 1;

/// Structure types, query type and usages of the extension's.
const XFB_FEATURES: u32 = 1_000_028_000;
const XFB_PROPERTIES: u32 = 1_000_028_001;
pub(super) const XFB_STREAM_STATE: u32 = 1_000_028_002;
/// `VkQueryPoolCreateInfo`'s structure type.
const QUERY_POOL_INFO: u32 = 11;
pub(super) const XFB_QUERY: u32 = 1_000_028_004;
pub(super) const XFB_BUFFER: u32 = 0x800;
pub(super) const XFB_COUNTER: u32 = 0x1000;
/// `vertexPipelineStoresAndAtomics` and `multiDrawIndirect` in
/// `VkPhysicalDeviceFeatures`.
pub(super) const VERTEX_STORES: usize = 100;
pub(super) const MULTI_DRAW_INDIRECT: usize = 36;
/// The dynamic rasterizer discard state.
const DYNAMIC_DISCARD: u32 = 1_000_377_001;
/// Shader stages: vertex, then those after it before rasterization.
const VERTEX: u32 = 0x1;
const LATER_STAGES: u32 = 0x2 | 0x4 | 0x8;

/// A gather job's bytes (`shaders/xfb_gather.comp`), and an event's
/// (`shaders/xfb_account.comp`).
pub(super) const GATHER_SIZE: usize = 88;
pub(super) const EVENT_SIZE: usize = 128;
/// A query's record in fwe's pool: primitives written, needed, available.
const QUERY_SIZE: u64 = 24;
/// The most vertices an indirect draw that is not indexed has captured.
pub(super) const INDIRECT_VERTICES: u32 = 1 << 18;

/// A device's transform feedback pipelines: the gathers' and the
/// accounting's (their layout the rotations').
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Pipelines {
    pub gather: u64,
    pub account: u64,
    pub layout: u64,
    gather_module: u64,
    account_module: u64,
}

/// A command buffer's transform feedback: the buffers bound (each one's
/// address at its offset and its size), whether it is active, the queries
/// counting (their records' addresses), the guest's vertex bindings and
/// rasterizer discard.
#[derive(Clone, Debug, Default)]
pub(super) struct CbState {
    bound: [(u64, u64); 4],
    active: bool,
    queries: Vec<(u64, u32, u64)>,
    vertex: BTreeMap<u32, VertexBinding>,
    discard: Option<(usize, bool)>,
}

/// A vertex binding of the guest's: its buffer, offset, size and stride,
/// and the command that bound it.
#[derive(Clone, Copy, Debug)]
struct VertexBinding {
    buffer: u64,
    offset: u64,
    size: u64,
    stride: u64,
    command: usize,
}

/// A pipeline whose vertex shader captures: fwe's capture pipeline, the
/// guest's vertex bindings (number, stride, whether per vertex), the
/// binding and location fwe's input takes, the strides of the buffers it
/// writes, its topology (and whether it is dynamic), whether its stride
/// and rasterizer discard are dynamic.
#[derive(Clone, Debug)]
struct Capturing {
    device: u64,
    restart: bool,
    dynamic_restart: bool,
    capture: u64,
    bindings: Vec<(u32, u32, bool)>,
    params: u32,
    strides: [u32; 4],
    topology: u32,
    dynamic_topology: bool,
    dynamic_stride: bool,
    dynamic_discard: bool,
}

/// fwe's query pools, by the handle of a pool of the driver's that stands
/// for each (so the handle is one, its debug name too): their device,
/// records and queries.
// fork: a fork child never calls the driver (its first open moves it into a fresh fwe).
static POOLS: ForkRwLock<BTreeMap<u64, (u64, Slab, u32)>> = ForkRwLock::new(BTreeMap::new());
/// The capturing vertex shaders' modules: their words as the guest gave them.
// fork: a fork child never calls the driver (its first open moves it into a fresh fwe).
static MODULES: ForkRwLock<BTreeMap<u64, Vec<u32>>> = ForkRwLock::new(BTreeMap::new());
/// The pipelines that capture.
// fork: a fork child never calls the driver (its first open moves it into a fresh fwe).
static CAPTURING: ForkRwLock<BTreeMap<u64, Capturing>> = ForkRwLock::new(BTreeMap::new());

/// Whether fwe gives transform feedback for physical device `pd`: its
/// driver has none, and has what fwe's takes (buffer device addresses,
/// 64-bit shader integers, stores from vertex shaders, several indirect
/// draws in one).
pub(super) fn possible(driver: &Driver, pd: u64) -> bool {
    let Some(host) = super::device_extensions(driver, pd) else { return false };
    if host.iter().any(|(n, _)| n.as_slice() == EXTENSION.to_bytes()) {
        return false;
    }
    let f = provoking::host_features(driver, pd);
    f.int64 && f.addresses && f.vertex_stores && f.multi_draw_indirect
}

/// After `vkGetPhysicalDeviceFeatures2`: transform feedback offered where
/// fwe gives it (one stream).
pub(super) fn features(driver: &Driver, pd: u64, features: u64) {
    if let Some(at) = provoking::find(features, XFB_FEATURES)
        && possible(driver, pd)
    {
        let _ = uaccess::write(at + 16, [1u32, 0]);
    }
}

/// After `vkGetPhysicalDeviceProperties2`: what fwe's transform feedback
/// is.
pub(super) fn properties(driver: &Driver, pd: u64, properties: u64) {
    if let Some(at) = provoking::find(properties, XFB_PROPERTIES)
        && possible(driver, pd)
    {
        // Streams, buffers, a buffer's size, a stream's and a buffer's data
        // each vertex, a stride, queries, lines and triangles each stream,
        // the rasterized stream chosen, draws from a counter.
        let _ = uaccess::write(at + 16, [1u32, 4]);
        let _ = uaccess::write(at + 24, 1u64 << 31);
        let _ = uaccess::write(at + 32, [512u32, 512, 2048, 1, 0, 0, 0]);
    }
}

/// Whether the device create info `info` (fwe's copy, its chain copied),
/// which names the extension, turns transform feedback on where fwe gives
/// it: its structure is taken out of the copy's chain either way, the
/// driver having none.
pub(super) fn device_wants(driver: &Driver, pd: u64, info: *mut u8) -> bool {
    // SAFETY: [ptr] `info` is fwe's copy of a `VkDeviceCreateInfo`, its chain
    // fwe's copies.
    unsafe {
        let mut link = info.add(8).cast::<u64>();
        let mut wanted = false;
        for _ in 0..256 {
            let at = link.read();
            if at == 0 {
                break;
            }
            let p = at as *mut u8;
            if p.cast::<u32>().read() == XFB_FEATURES {
                wanted = p.add(16).cast::<u32>().read() != 0;
                link.write(p.add(8).cast::<u64>().read());
                continue;
            }
            link = p.add(8).cast::<u64>();
        }
        wanted && possible(driver, pd)
    }
}

/// `device`'s transform feedback pipelines, made with `layout`.
pub(super) fn make_pipelines(driver: &Driver, device: u64, layout: u64) -> Result<Pipelines, i32> {
    let mut p = Pipelines { layout, ..Default::default() };
    let made = (|| {
        p.gather_module = provoking::compute_module(driver, device, super::shaders::XFB_GATHER)?;
        p.gather = provoking::compute_pipeline(driver, device, p.gather_module, layout)?;
        p.account_module = provoking::compute_module(driver, device, super::shaders::XFB_ACCOUNT)?;
        p.account = provoking::compute_pipeline(driver, device, p.account_module, layout)?;
        Ok(())
    })();
    if let Err(e) = made {
        destroy_pipelines(driver, device, &p);
        return Err(e);
    }
    Ok(p)
}

pub(super) fn destroy_pipelines(driver: &Driver, device: u64, p: &Pipelines) {
    for pipeline in [p.gather, p.account] {
        if pipeline != 0 {
            let _ = device_call(driver, device, cmd::vkDestroyPipeline, &[device, pipeline, 0]);
        }
    }
    for module in [p.gather_module, p.account_module] {
        if module != 0 {
            let _ = device_call(driver, device, cmd::vkDestroyShaderModule, &[device, module, 0]);
        }
    }
}

/// The end of `device`: its pools and pipelines' records forgotten.
pub(super) fn stop(driver: &Driver, device: u64) {
    let pools: Vec<(u64, Slab)> = {
        let mut all = write(&POOLS);
        let gone: Vec<u64> = all.iter().filter(|(_, p)| p.0 == device).map(|(k, _)| *k).collect();
        gone.into_iter().filter_map(|k| all.remove(&k).map(|p| (k, p.1))).collect()
    };
    for (pool, s) in pools {
        provoking::free_slab(driver, device, &s);
        let _ = device_call(driver, device, cmd::vkDestroyQueryPool, &[device, pool, 0]);
    }
    let captures: Vec<u64> = {
        let mut all = write(&CAPTURING);
        let gone: Vec<u64> =
            all.iter().filter(|(_, c)| c.device == device).map(|(k, _)| *k).collect();
        gone.into_iter().filter_map(|k| all.remove(&k)).map(|c| c.capture).collect()
    };
    for p in captures {
        let _ = device_call(driver, device, cmd::vkDestroyPipeline, &[device, p, 0]);
    }
}

fn has_xfb_device(device: u64) -> bool {
    read(&DEVICES).get(&device).is_some_and(|d| d.xfb.is_some())
}

/// `vkCreateShaderModule` on a device that captures: a module whose
/// vertex shader captures is the driver's without its transform feedback,
/// and kept as the guest gave it for the capture pipelines.
pub(super) fn create_module(
    driver: &Driver,
    w: &[u64; MOST_ARGS],
    words: &[u32],
) -> Option<Result<u64, i32>> {
    if !has_xfb_device(w[0]) {
        return None;
    }
    let mut m = Module::parse(words).ok()?;
    if !has_xfb(&m) {
        return None;
    }
    without_xfb(&mut m);
    let r = super::fixes::create_from(driver, w, &m.words());
    if let Ok(r) = r
        && r as u32 as i32 == result::SUCCESS
        && let Ok(module) = uaccess::read::<u64>(w[3])
    {
        write(&MODULES).insert(module, words.to_vec());
    }
    Some(r)
}

pub(super) fn destroy_module(module: u64) {
    write(&MODULES).remove(&module);
}

/// What a pipeline create info's capture takes: its vertex shader's
/// words and entry point, read before the driver sees the info.
pub(super) struct Asked {
    words: Vec<u32>,
    entry: String,
    specialization: u64,
}

/// Prepare create info `info` (fwe's copy) for the driver where its
/// vertex shader captures: an inline module made the driver's without
/// transform feedback (the stream state is taken out with the rest of the
/// rasterization state's chain, `provoking::ask`); what its capture
/// pipeline takes, or an error for a capture fwe cannot make.
pub(super) fn prepare(info: *mut u8, copies: &mut Copies) -> Result<Option<Asked>, i32> {
    // SAFETY: [ptr] `info` is fwe's copy of a `VkGraphicsPipelineCreateInfo`.
    unsafe {
        let count = info.add(20).cast::<u32>().read().min(16) as usize;
        let given = info.add(24).cast::<u64>().read();
        if given == 0 || count == 0 {
            return Ok(None);
        }
        let stages = copies.structure(given, 48 * count)?;
        let mut asked = None;
        let mut later = 0;
        for k in 0..count {
            let s = stages.add(48 * k);
            let stage = s.add(20).cast::<u32>().read();
            later |= stage & LATER_STAGES;
            if stage != VERTEX {
                continue;
            }
            let module = s.add(24).cast::<u64>().read();
            let specialization = s.add(40).cast::<u64>().read();
            let name = uaccess::read_cstr(s.add(32).cast::<u64>().read(), 256).unwrap_or_default();
            let entry = String::from_utf8_lossy(&name).into_owned();
            let words = if module != 0 {
                read(&MODULES).get(&module).cloned()
            } else {
                let at = provoking::find(given + 48 * k as u64, provoking::SHADER_MODULE_INFO);
                at.and_then(|m| {
                    let size = uaccess::read::<u64>(m + 24).ok()?;
                    let code = uaccess::read::<u64>(m + 32).ok()?;
                    let words = provoking::guest_words(code, size);
                    let words = super::fixes::rewrite(&words).unwrap_or(words);
                    let mut parsed = Module::parse(&words).ok()?;
                    if !has_xfb(&parsed) {
                        return None;
                    }
                    // The driver's inline module, without transform feedback.
                    without_xfb(&mut parsed);
                    let stripped = parsed.words();
                    let chain = copies.chain(s.add(8).cast::<u64>().read(), |_| true).ok()?;
                    let mi = provoking::find_copy(chain, provoking::SHADER_MODULE_INFO)?;
                    let bytes: Vec<u8> = stripped.iter().flat_map(|w| w.to_le_bytes()).collect();
                    mi.add(24).cast::<u64>().write(bytes.len() as u64);
                    mi.add(32).cast::<u64>().write(copies.bytes(&bytes) as u64);
                    s.add(8).cast::<u64>().write(chain);
                    Some(words)
                })
            };
            if let Some(words) = words {
                asked = Some(Asked { words, entry, specialization });
            }
        }
        info.add(24).cast::<u64>().write(stages as u64);
        if asked.is_some() && later != 0 {
            // A capture after tessellation or a geometry shader, which
            // MoltenVK has not.
            return Err(result::ERROR_FEATURE_NOT_PRESENT);
        }
        Ok(asked)
    }
}

/// After the driver made `pipeline` from create info `info` (fwe's copy):
/// its capture pipeline, made where it captures.
pub(super) fn made(
    driver: &Driver,
    device: u64,
    cache: u64,
    info: *mut u8,
    asked: Asked,
    pipeline: u64,
    copies: &mut Copies,
) -> Result<(), u64> {
    let fail = |e: i32| e as u32 as u64;
    // SAFETY: [ptr] `info` is fwe's copy of a create info of 144 bytes, its
    // pointers the guest's (or fwe's copies).
    unsafe {
        let vertex_input = info.add(32).cast::<u64>().read();
        let (mut bindings, mut attributes) = (Vec::new(), Vec::new());
        if vertex_input != 0 {
            let n = uaccess::read::<u32>(vertex_input + 20).unwrap_or(0).min(32);
            let at = uaccess::read::<u64>(vertex_input + 24).unwrap_or(0);
            for k in 0..u64::from(n) {
                if let Ok(b) = uaccess::read::<[u32; 3]>(at + 12 * k) {
                    bindings.push(b);
                }
            }
            let n = uaccess::read::<u32>(vertex_input + 32).unwrap_or(0).min(32);
            let at = uaccess::read::<u64>(vertex_input + 40).unwrap_or(0);
            for k in 0..u64::from(n) {
                if let Ok(a) = uaccess::read::<[u32; 4]>(at + 16 * k) {
                    attributes.push(a);
                }
            }
        }
        let params = bindings.iter().map(|b| b[0] + 1).max().unwrap_or(0);
        let location = attributes.iter().map(|a| a[0] + 1).max().unwrap_or(0);
        let words = capture_shader(&asked.words, &asked.entry, location).map_err(|r| {
            eprintln!("fwe: a vertex shader's transform feedback cannot be captured: {r:?}");
            fail(result::ERROR_FEATURE_NOT_PRESENT)
        })?;
        let m = Module::parse(&asked.words).map_err(|_| fail(result::ERROR_UNKNOWN))?;
        let e = m
            .entry_points()
            .into_iter()
            .find(|e| e.model == executionmodel::Vertex && e.name == asked.entry)
            .ok_or(fail(result::ERROR_UNKNOWN))?;
        let (_, strides) = captures(&m, &e);
        let module = provoking::compute_module(driver, device, &words).map_err(fail)?;
        let one = copies.bytes(std::slice::from_raw_parts(info, 144));
        let made = (|| -> Result<u64, u64> {
            // The vertex stage alone, its module fwe's.
            let stages: [u64; 6] = [
                u64::from(provoking::STAGE_INFO),
                0,
                u64::from(VERTEX) << 32,
                module,
                copies.bytes(&{
                    let mut n = asked.entry.as_bytes().to_vec();
                    n.push(0);
                    n
                }) as u64,
                asked.specialization,
            ];
            let stage_at =
                copies.bytes(&stages.iter().flat_map(|w| w.to_ne_bytes()).collect::<Vec<u8>>());
            one.add(20).cast::<u32>().write(1);
            one.add(24).cast::<u64>().write(stage_at as u64);
            // The vertex input and fwe's: a binding of stride 0 holding the
            // record's address.
            bindings.push([params, 0, 0]);
            attributes.push([location, params, 101, 0]); // R32G32_UINT
            let bytes = |v: &[[u32; 4]]| {
                v.iter().flatten().flat_map(|w| w.to_ne_bytes()).collect::<Vec<u8>>()
            };
            let b3: Vec<u8> = bindings.iter().flatten().flat_map(|w| w.to_ne_bytes()).collect();
            let mut vi = [0u8; 48];
            if vertex_input != 0 {
                vi = uaccess::read(vertex_input).map_err(|_| fail(result::ERROR_UNKNOWN))?;
            } else {
                vi[..4].copy_from_slice(&19u32.to_ne_bytes());
            }
            vi[20..24].copy_from_slice(&(bindings.len() as u32).to_ne_bytes());
            vi[24..32].copy_from_slice(&(copies.bytes(&b3) as u64).to_ne_bytes());
            vi[32..36].copy_from_slice(&(attributes.len() as u32).to_ne_bytes());
            vi[40..48].copy_from_slice(&(copies.bytes(&bytes(&attributes)) as u64).to_ne_bytes());
            one.add(32).cast::<u64>().write(copies.bytes(&vi) as u64);
            // Points, each slot's vertex once (no restart).
            let mut ia = [0u8; 32];
            ia[..4].copy_from_slice(&20u32.to_ne_bytes());
            one.add(40).cast::<u64>().write(copies.bytes(&ia) as u64);
            // Rasterizer discard, static.
            let raster = one.add(64).cast::<u64>().read();
            let mut rs = [0u8; 64];
            if raster != 0 {
                std::ptr::copy_nonoverlapping(raster as *const u8, rs.as_mut_ptr(), 64);
            }
            rs[24..28].copy_from_slice(&1u32.to_ne_bytes());
            one.add(64).cast::<u64>().write(copies.bytes(&rs) as u64);
            let dynamic = one.add(96).cast::<u64>().read();
            if dynamic != 0 {
                let n = uaccess::read::<u32>(dynamic + 20).unwrap_or(0).min(256);
                let list = uaccess::read::<u64>(dynamic + 24).unwrap_or(0);
                let states: Vec<u32> = (0..u64::from(n))
                    .filter_map(|k| uaccess::read::<u32>(list + 4 * k).ok())
                    .filter(|&s| {
                        ![DYNAMIC_DISCARD, provoking::DYNAMIC_TOPOLOGY, provoking::DYNAMIC_RESTART]
                            .contains(&s)
                    })
                    .collect();
                let mut ds: [u8; 32] =
                    uaccess::read(dynamic).map_err(|_| fail(result::ERROR_UNKNOWN))?;
                ds[20..24].copy_from_slice(&(states.len() as u32).to_ne_bytes());
                let sb: Vec<u8> = states.iter().flat_map(|s| s.to_ne_bytes()).collect();
                ds[24..32].copy_from_slice(&(copies.bytes(&sb) as u64).to_ne_bytes());
                one.add(96).cast::<u64>().write(copies.bytes(&ds) as u64);
            }
            let flags = one.add(16).cast::<u32>();
            flags.write(flags.read() & !0x4);
            one.add(128).cast::<u64>().write(0);
            one.add(136).cast::<i32>().write(-1);
            let mut capture = 0u64;
            let r = device_call(
                driver,
                device,
                cmd::vkCreateGraphicsPipelines,
                &[device, cache, 1, one as u64, 0, &mut capture as *mut u64 as u64],
            )
            .map_err(|_| fail(result::ERROR_UNKNOWN))?;
            if r as u32 as i32 != result::SUCCESS {
                return Err(r);
            }
            Ok(capture)
        })();
        // The pipeline holds what it needs of the module.
        let _ = device_call(driver, device, cmd::vkDestroyShaderModule, &[device, module, 0]);
        let capture = made?;
        let has_dynamic = |state: u32| {
            let dynamic = info.add(96).cast::<u64>().read();
            dynamic != 0 && {
                let n = uaccess::read::<u32>(dynamic + 20).unwrap_or(0).min(256);
                let list = uaccess::read::<u64>(dynamic + 24).unwrap_or(0);
                (0..u64::from(n)).any(|k| uaccess::read::<u32>(list + 4 * k) == Ok(state))
            }
        };
        let ia = info.add(40).cast::<u64>().read();
        let topology = if ia != 0 { uaccess::read::<u32>(ia + 20).unwrap_or(0) } else { 0 };
        let guest_bindings: Vec<(u32, u32, bool)> =
            bindings[..bindings.len() - 1].iter().map(|b| (b[0], b[1], b[2] == 0)).collect();
        write(&CAPTURING).insert(
            pipeline,
            Capturing {
                device,
                restart: ia != 0 && uaccess::read::<u32>(ia + 24).unwrap_or(0) != 0,
                dynamic_restart: has_dynamic(provoking::DYNAMIC_RESTART),
                capture,
                bindings: guest_bindings,
                params,
                strides,
                topology,
                dynamic_topology: has_dynamic(provoking::DYNAMIC_TOPOLOGY),
                dynamic_stride: has_dynamic(1_000_267_005),
                dynamic_discard: has_dynamic(DYNAMIC_DISCARD),
            },
        );
    }
    Ok(())
}

/// `vkDestroyPipeline` of a capturing pipeline: its capture too.
pub(super) fn destroy_pipeline(driver: &Driver, device: u64, pipeline: u64) {
    if let Some(c) = write(&CAPTURING).remove(&pipeline) {
        let _ = device_call(driver, device, cmd::vkDestroyPipeline, &[device, c.capture, 0]);
    }
}

/// Whether fwe answers command `index` for `handle`: transform feedback's
/// commands, for a device that captures and its command buffers (and,
/// asked of an instance or physical device, wherever fwe can capture).
pub(super) fn answers(index: usize, handle: u64) -> bool {
    const OWN: [usize; 5] = [
        cmd::vkCmdBindTransformFeedbackBuffersEXT,
        cmd::vkCmdBeginTransformFeedbackEXT,
        cmd::vkCmdEndTransformFeedbackEXT,
        cmd::vkCmdBeginQueryIndexedEXT,
        cmd::vkCmdEndQueryIndexedEXT,
    ];
    if !OWN.contains(&index) {
        return false;
    }
    let devices = read(&DEVICES);
    if let Some(d) = devices.get(&handle) {
        return d.xfb.is_some();
    }
    if let Some(d) = devices.get(&objects::grandparent(handle)) {
        // A command buffer of a device.
        return d.xfb.is_some();
    }
    // An instance (of no object), whose answer is for any of its devices.
    objects::parent(handle) == 0 && objects::grandparent(handle) == 0
}

/// The guest's vertex bindings, as `vkCmdBindVertexBuffers(2)` sets them.
pub(super) fn track_vertex(index: usize, w: &[u64; MOST_ARGS]) {
    let mut cbs = write(&CBS);
    let Some(c) = cbs.get_mut(&w[0]) else { return };
    let second = index != cmd::vkCmdBindVertexBuffers;
    for k in 0..w[2].min(32) {
        let Ok(buffer) = uaccess::read::<u64>(w[3] + 8 * k) else { return };
        let offset = uaccess::read::<u64>(w[4] + 8 * k).unwrap_or(0);
        let size = if second && w[5] != 0 {
            uaccess::read::<u64>(w[5] + 8 * k).unwrap_or(WHOLE)
        } else {
            WHOLE
        };
        let stride =
            if second && w[6] != 0 { uaccess::read::<u64>(w[6] + 8 * k).unwrap_or(0) } else { 0 };
        c.xfb.vertex.insert(
            (w[1] + k) as u32,
            VertexBinding { buffer, offset, size, stride, command: index },
        );
    }
}

/// `VK_WHOLE_SIZE`.
const WHOLE: u64 = !0;

/// A guest buffer's size (as made), less `offset`, or `size` where given.
fn range(buffer: u64, offset: u64, size: u64) -> u64 {
    if size != WHOLE {
        return size;
    }
    read(&provoking::BUFFERS).get(&buffer).map_or(0, |b| b.1).saturating_sub(offset)
}

/// A command of a command buffer of a device that captures: the result
/// where fwe answers it, `None` where the driver does.
pub(super) fn command(
    driver: &Driver,
    index: usize,
    w: &[u64; MOST_ARGS],
) -> Option<Result<u64, i32>> {
    let cb = w[0];
    let device = read(&CBS).get(&cb).map(|c| c.device)?;
    if !has_xfb_device(device) {
        return None;
    }
    let pool_of = |pool: u64| read(&POOLS).get(&pool).map(|p| (p.1, p.2));
    Some(match index {
        cmd::vkCmdSetRasterizerDiscardEnable | cmd::vkCmdSetRasterizerDiscardEnableEXT => {
            if let Some(c) = write(&CBS).get_mut(&cb) {
                c.xfb.discard = Some((index, w[1] as u32 != 0));
            }
            return None;
        }
        // (cb, first, count, buffers, offsets, sizes)
        cmd::vkCmdBindTransformFeedbackBuffersEXT => (|| {
            let mut bound = Vec::new();
            for k in 0..w[2].min(4) {
                let buffer = uaccess::read::<u64>(w[3] + 8 * k).map_err(|_| errno::EFAULT)?;
                let offset = uaccess::read::<u64>(w[4] + 8 * k).map_err(|_| errno::EFAULT)?;
                let size = if w[5] != 0 {
                    uaccess::read::<u64>(w[5] + 8 * k).unwrap_or(WHOLE)
                } else {
                    WHOLE
                };
                bound.push((
                    provoking::address(driver, device, buffer, offset)?,
                    range(buffer, offset, size),
                ));
            }
            if let Some(c) = write(&CBS).get_mut(&cb) {
                for (k, b) in bound.into_iter().enumerate() {
                    if let Some(slot) = c.xfb.bound.get_mut(w[1] as usize + k) {
                        *slot = b;
                    }
                }
            }
            Ok(0)
        })(),
        // (cb, firstCounter, count, counters, offsets)
        cmd::vkCmdBeginTransformFeedbackEXT | cmd::vkCmdEndTransformFeedbackEXT => (|| {
            let begin = index == cmd::vkCmdBeginTransformFeedbackEXT;
            let mut e = [0u64; EVENT_SIZE / 8];
            e[0] = if begin { 0 } else { 2 };
            let bound = read(&CBS).get(&cb).map(|c| c.xfb.bound).unwrap_or_default();
            for b in 0..4 {
                e[1 + b] = bound[b].0;
                e[5 + b] = bound[b].1;
            }
            if w[3] != 0 {
                for k in 0..w[2].min(4) {
                    let b = (w[1] + k) as usize;
                    let counter = uaccess::read::<u64>(w[3] + 8 * k).unwrap_or(0);
                    let offset =
                        if w[4] != 0 { uaccess::read::<u64>(w[4] + 8 * k).unwrap_or(0) } else { 0 };
                    if counter != 0 && b < 4 {
                        e[9 + b] = provoking::address(driver, device, counter, offset)?;
                    }
                }
            }
            if !provoking::push(driver, cb, Chain::Event, &event_bytes(&e))? {
                provoking::say();
            }
            if let Some(c) = write(&CBS).get_mut(&cb) {
                c.xfb.active = begin;
            }
            Ok(0)
        })(),
        cmd::vkCmdBeginQuery
        | cmd::vkCmdBeginQueryIndexedEXT
        | cmd::vkCmdEndQuery
        | cmd::vkCmdEndQueryIndexedEXT => {
            let (slab, count) = pool_of(w[1])?;
            let query = w[2] as u32;
            if query >= count {
                return Some(Err(errno::EINVAL));
            }
            let begin = matches!(index, cmd::vkCmdBeginQuery | cmd::vkCmdBeginQueryIndexedEXT);
            (|| {
                let at = u64::from(query) * QUERY_SIZE;
                let in_pass = read(&CBS).get(&cb).is_some_and(|c| c.inside);
                if in_pass {
                    let mut e = [0u64; EVENT_SIZE / 8];
                    e[0] = if begin { 3 } else { 4 };
                    e[1] = slab.address + at;
                    if !provoking::push(driver, cb, Chain::Event, &event_bytes(&e))? {
                        provoking::say();
                    }
                } else if begin {
                    provoking::call(
                        driver,
                        cmd::vkCmdFillBuffer,
                        &[cb, slab.buffer, at, QUERY_SIZE, 0],
                    )?;
                } else {
                    provoking::call(
                        driver,
                        cmd::vkCmdFillBuffer,
                        &[cb, slab.buffer, at + 16, 4, 1],
                    )?;
                }
                if let Some(c) = write(&CBS).get_mut(&cb) {
                    c.xfb.queries.retain(|q| (q.0, q.1) != (w[1], query));
                    if begin {
                        c.xfb.queries.push((w[1], query, slab.address + at));
                    }
                }
                Ok(0)
            })()
        }
        // (cb, pool, first, count)
        cmd::vkCmdResetQueryPool => {
            let (slab, _) = pool_of(w[1])?;
            provoking::call(
                driver,
                cmd::vkCmdFillBuffer,
                &[cb, slab.buffer, w[2] * QUERY_SIZE, w[3] * QUERY_SIZE, 0],
            )
            .map(|_| 0)
        }
        // (cb, pool, first, count, dst, dstOffset, stride, flags)
        cmd::vkCmdCopyQueryPoolResults => {
            let (slab, _) = pool_of(w[1])?;
            (|| {
                let wide = w[7] & 0x1 != 0;
                let with_available = w[7] & 0x4 != 0;
                let size = if wide { 8 } else { 4 };
                let mut regions: Vec<[u64; 3]> = Vec::new();
                for q in 0..w[3].min(1 << 16) {
                    let from = (w[2] + q) * QUERY_SIZE;
                    let to = w[5] + q * w[6];
                    regions.push([from, to, size]);
                    regions.push([from + 8, to + size, size]);
                    if with_available {
                        regions.push([from + 16, to + 2 * size, size]);
                    }
                }
                let b = [u64::from(provoking::MEMORY_BARRIER), 0, 0x10000 | (0x800 << 32)];
                provoking::call(
                    driver,
                    cmd::vkCmdPipelineBarrier,
                    &[cb, 0x10000, 0x1000, 0, 1, b.as_ptr() as u64, 0, 0, 0, 0],
                )?;
                provoking::call(
                    driver,
                    cmd::vkCmdCopyBuffer,
                    &[cb, slab.buffer, w[4], regions.len() as u64, regions.as_ptr() as u64],
                )?;
                Ok(0)
            })()
        }
        cmd::vkCmdPipelineBarrier
        | cmd::vkCmdPipelineBarrier2
        | cmd::vkCmdPipelineBarrier2KHR
        | cmd::vkCmdWaitEvents
        | cmd::vkCmdWaitEvents2
        | cmd::vkCmdWaitEvents2KHR
        | cmd::vkCmdSetEvent
        | cmd::vkCmdSetEvent2
        | cmd::vkCmdSetEvent2KHR
        | cmd::vkCmdResetEvent
        | cmd::vkCmdResetEvent2
        | cmd::vkCmdResetEvent2KHR => {
            let in_pass = read(&CBS).get(&cb).is_some_and(|c| c.inside);
            let mut copies = Copies::default();
            let w2 = match barriers(index, w, in_pass, &mut copies) {
                Ok(Some(w2)) => w2,
                Ok(None) => return None,
                Err(e) => return Some(Err(e)),
            };
            provoking::call(driver, index, &w2)
        }
        _ => return None,
    })
}

/// Transform feedback's stages and accesses, which the driver has not, as
/// those of fwe's capture: its vertex shaders' stores and (outside a
/// render pass) its compute shaders' reads and writes of counters and
/// queries.
const XFB_STAGE: u64 = 0x0100_0000;
const XFB_ACCESS: u64 = 0x0200_0000 | 0x0400_0000 | 0x0800_0000;
const XFB_READS: u64 = 0x0400_0000;

fn stages(mask: u64, in_pass: bool) -> u64 {
    if mask & XFB_STAGE == 0 {
        return mask;
    }
    (mask & !XFB_STAGE) | 0x8 | if in_pass { 0 } else { 0x800 }
}

fn accesses(mask: u64) -> u64 {
    if mask & XFB_ACCESS == 0 {
        return mask;
    }
    let read = if mask & XFB_READS != 0 { 0x20 } else { 0 };
    let write = if mask & (XFB_ACCESS & !XFB_READS) != 0 { 0x40 } else { 0 };
    (mask & !XFB_ACCESS) | read | write
}

/// The words of a synchronization command `index` whose stages or
/// accesses name transform feedback's, made the capture's (its barriers
/// copied); `None` where none do.
fn barriers(
    index: usize,
    w: &[u64; MOST_ARGS],
    in_pass: bool,
    copies: &mut Copies,
) -> Result<Option<Vec<u64>>, i32> {
    let mut w2 = w.to_vec();
    let changed = std::cell::Cell::new(false);
    // Arrays of barriers whose access masks (32-bit, at 16 and 20) are fixed.
    let fix_v1 = |count: u64, at: u64, size: usize, copies: &mut Copies| -> Result<u64, i32> {
        if count == 0 || at == 0 {
            return Ok(at);
        }
        let n = count.min(1 << 16) as usize;
        let list = copies.structure(at, size * n)?;
        for k in 0..n {
            // SAFETY: [ptr] `list` holds `n` barriers of `size` bytes.
            unsafe {
                for off in [16, 20] {
                    let a = list.add(size * k + off).cast::<u32>();
                    let fixed = accesses(u64::from(a.read())) as u32;
                    changed.set(changed.get() | (fixed != a.read()));
                    a.write(fixed);
                }
            }
        }
        Ok(list as u64)
    };
    // A `VkDependencyInfo` whose barriers' stages and accesses (64-bit, at
    // 16, 24, 32 and 40) are fixed.
    let fix_v2 = |info: u64, copies: &mut Copies| -> Result<u64, i32> {
        let d = copies.structure(info, 64)?;
        let mut any = false;
        for (count_at, list_at, size) in [(20usize, 24usize, 48usize), (32, 40, 80), (48, 56, 96)] {
            // SAFETY: [ptr] `d` is a copy of the guest's 64-byte dependency
            // info.
            unsafe {
                let n = d.add(count_at).cast::<u32>().read().min(1 << 16) as usize;
                let at = d.add(list_at).cast::<u64>().read();
                if n == 0 || at == 0 {
                    continue;
                }
                let list = copies.structure(at, size * n)?;
                for k in 0..n {
                    for (off, stage) in [(16, true), (24, false), (32, true), (40, false)] {
                        let m = list.add(size * k + off).cast::<u64>();
                        let fixed =
                            if stage { stages(m.read(), in_pass) } else { accesses(m.read()) };
                        any |= fixed != m.read();
                        m.write(fixed);
                    }
                }
                d.add(list_at).cast::<u64>().write(list as u64);
            }
        }
        changed.set(changed.get() | any);
        Ok(d as u64)
    };
    match index {
        // (cb, srcStage, dstStage, flags, memories, buffers, images)
        cmd::vkCmdPipelineBarrier => {
            for k in [1, 2] {
                let fixed = stages(w[k], in_pass);
                changed.set(changed.get() | (fixed != w[k]));
                w2[k] = fixed;
            }
            w2[5] = fix_v1(w[4], w[5], 24, copies)?;
            w2[7] = fix_v1(w[6], w[7], 56, copies)?;
            w2[9] = fix_v1(w[8], w[9], 72, copies)?;
        }
        // (cb, eventCount, events, srcStage, dstStage, memories, buffers, images)
        cmd::vkCmdWaitEvents => {
            for k in [3, 4] {
                let fixed = stages(w[k], in_pass);
                changed.set(changed.get() | (fixed != w[k]));
                w2[k] = fixed;
            }
            w2[6] = fix_v1(w[5], w[6], 24, copies)?;
            w2[8] = fix_v1(w[7], w[8], 56, copies)?;
            w2[10] = fix_v1(w[9], w[10], 72, copies)?;
        }
        // (cb, event, stageMask)
        cmd::vkCmdSetEvent
        | cmd::vkCmdResetEvent
        | cmd::vkCmdResetEvent2
        | cmd::vkCmdResetEvent2KHR => {
            let fixed = stages(w[2], in_pass);
            changed.set(changed.get() | (fixed != w[2]));
            w2[2] = fixed;
        }
        // (cb, dependencyInfo)
        cmd::vkCmdPipelineBarrier2 | cmd::vkCmdPipelineBarrier2KHR => {
            w2[1] = fix_v2(w[1], copies)?;
        }
        // (cb, event, dependencyInfo)
        cmd::vkCmdSetEvent2 | cmd::vkCmdSetEvent2KHR => {
            w2[2] = fix_v2(w[2], copies)?;
        }
        // (cb, eventCount, events, dependencyInfos)
        _ => {
            let n = w[1].min(1 << 16);
            let infos: Vec<u8> = (0..n)
                .map(|k| fix_v2(w[3] + 64 * k, copies))
                .collect::<Result<Vec<u64>, i32>>()?
                .into_iter()
                .flat_map(|d| {
                    // SAFETY: [ptr] each is a copy of a 64-byte dependency
                    // info.
                    unsafe { std::slice::from_raw_parts(d as *const u8, 64) }.to_vec()
                })
                .collect();
            if n > 0 {
                w2[3] = copies.bytes(&infos) as u64;
            }
        }
    }
    Ok(changed.get().then_some(w2))
}

fn event_bytes(e: &[u64; EVENT_SIZE / 8]) -> Vec<u8> {
    e.iter().flat_map(|v| v.to_ne_bytes()).collect()
}

/// A device's command for fwe's query pools: the result where fwe answers
/// it, `None` where the driver does.
pub(super) fn device_command(
    driver: &Driver,
    index: usize,
    w: &[u64; MOST_ARGS],
) -> Option<Result<u64, i32>> {
    let device = w[0];
    match index {
        // (device, info, allocator, pool)
        cmd::vkCreateQueryPool => {
            if !has_xfb_device(device) || uaccess::read::<u32>(w[1] + 20) != Ok(XFB_QUERY) {
                return None;
            }
            let count = uaccess::read::<u32>(w[1] + 24).unwrap_or(0);
            Some((|| {
                // The driver's stand-in: an occlusion pool of one query.
                let mut info = [0u64; 4];
                info[0] = u64::from(QUERY_POOL_INFO);
                info[3] = 1; // queryCount, at 24
                let mut pool = 0u64;
                super::null::vk_ok(device_call(
                    driver,
                    device,
                    cmd::vkCreateQueryPool,
                    &[device, info.as_ptr() as u64, 0, &mut pool as *mut u64 as u64],
                )?)?;
                let pd = read(&DEVICES).get(&device).map_or(0, |d| d.pd);
                let s = match provoking::slab(
                    driver,
                    device,
                    pd,
                    (u64::from(count) * QUERY_SIZE).max(64),
                ) {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = device_call(
                            driver,
                            device,
                            cmd::vkDestroyQueryPool,
                            &[device, pool, 0],
                        );
                        return Err(e);
                    }
                };
                // SAFETY: [shared] the slab's memory is mapped, `s.size` long.
                unsafe { std::ptr::write_bytes(s.mapped as *mut u8, 0, s.size as usize) };
                if uaccess::write(w[3], pool).is_err() {
                    provoking::free_slab(driver, device, &s);
                    let _ =
                        device_call(driver, device, cmd::vkDestroyQueryPool, &[device, pool, 0]);
                    return Err(errno::EFAULT);
                }
                write(&POOLS).insert(pool, (device, s, count));
                Ok(0)
            })())
        }
        cmd::vkDestroyQueryPool => {
            let (_, s, _) = write(&POOLS).remove(&w[1])?;
            provoking::free_slab(driver, device, &s);
            Some(device_call(driver, device, cmd::vkDestroyQueryPool, &[device, w[1], 0]))
        }
        // (device, pool, first, count)
        cmd::vkResetQueryPool | cmd::vkResetQueryPoolEXT => {
            let (_, s, count) = read(&POOLS).get(&w[1]).copied()?;
            let first = w[2].min(u64::from(count));
            let n = w[3].min(u64::from(count) - first);
            // SAFETY: [shared] the records of the queries named, within the
            // slab.
            unsafe {
                std::ptr::write_bytes(
                    (s.mapped + first * QUERY_SIZE) as *mut u8,
                    0,
                    (n * QUERY_SIZE) as usize,
                )
            };
            Some(Ok(0))
        }
        // (device, pool, first, count, dataSize, data, stride, flags)
        cmd::vkGetQueryPoolResults => {
            let (_, s, count) = read(&POOLS).get(&w[1]).copied()?;
            Some(results(&s, count, w).map(|r| r as u32 as u64))
        }
        _ => None,
    }
}

/// `vkGetQueryPoolResults` of fwe's pool `s` of `count` queries.
fn results(s: &Slab, count: u32, w: &[u64; MOST_ARGS]) -> Result<i32, i32> {
    let (first, n, data, stride, flags) = (w[2], w[3], w[5], w[6], w[7]);
    if first + n > u64::from(count) {
        return Ok(result::ERROR_UNKNOWN);
    }
    let wide = flags & 0x1 != 0;
    let wait = flags & 0x2 != 0;
    let with_available = flags & 0x4 != 0;
    let partial = flags & 0x8 != 0;
    let record = |q: u64| -> [u64; 3] {
        let at = (s.mapped + (first + q) * QUERY_SIZE) as *const u64;
        // SAFETY: [shared] the query's record, within the slab; the GPU writes
        // it, so it is read as it is now.
        unsafe { [at.read_volatile(), at.add(1).read_volatile(), at.add(2).read_volatile()] }
    };
    let mut ready = true;
    for q in 0..n {
        let mut r = record(q);
        // Waited for as the driver's own waits are: until the GPU has it,
        // or a signal for the thread comes (`EINTR`: the stub asks again).
        while wait && r[2] == 0 {
            if crate::thread::wait_ends() {
                return Err(errno::EINTR);
            }
            crate::procstore::guest_sleep(std::time::Duration::from_micros(50));
            r = record(q);
        }
        let available = r[2] != 0;
        ready &= available;
        let mut values = vec![r[0], r[1]];
        if with_available {
            values.push(u64::from(available));
        }
        if !available && !partial && !with_available {
            continue;
        }
        let at = data + q * stride;
        for (k, v) in values.iter().enumerate() {
            let written = if wide {
                uaccess::write(at + 8 * k as u64, *v)
            } else if available || partial || k == 2 {
                uaccess::write(at + 4 * k as u64, *v as u32)
            } else {
                Ok(())
            };
            if written.is_err() {
                return Ok(result::ERROR_UNKNOWN);
            }
        }
    }
    Ok(if ready { result::SUCCESS } else { result::NOT_READY })
}

/// After a draw recorded in `cb`: its capture, where transform feedback is
/// active and the pipeline captures.
pub(super) fn after_draw(driver: &Driver, index: usize, w: &[u64; MOST_ARGS]) -> Result<(), i32> {
    let cb = w[0];
    let (device, pipeline, binding, topology_state, restart_state, state) = {
        let cbs = read(&CBS);
        let Some(c) = cbs.get(&cb) else { return Ok(()) };
        if !c.xfb.active {
            return Ok(());
        }
        (c.device, c.graphics, c.index, c.topology, c.restart, c.xfb.clone())
    };
    let Some(p) = read(&CAPTURING).get(&pipeline).cloned() else { return Ok(()) };
    let topology =
        if p.dynamic_topology { topology_state.map_or(p.topology, |t| t.1) } else { p.topology };
    if topology > 5 {
        provoking::say();
        return Ok(());
    }
    let restart = if p.dynamic_restart { restart_state.is_some_and(|r| r.1) } else { p.restart };
    let verts: u32 = match topology {
        0 => 1,
        1 | 2 => 2,
        _ => 3,
    };
    let unrolled = |count: u32| -> u32 {
        let prims = match topology {
            0 => count,
            1 => count / 2,
            2 => count.saturating_sub(1),
            3 => count / 3,
            _ => count.saturating_sub(2),
        };
        prims.saturating_mul(verts)
    };
    let indexed = matches!(
        index,
        cmd::vkCmdDrawIndexed
            | cmd::vkCmdDrawIndexedIndirect
            | cmd::vkCmdDrawIndexedIndirectCount
            | cmd::vkCmdDrawIndexedIndirectCountKHR
            | cmd::vkCmdDrawIndexedIndirectCountAMD
    );
    let size: u32 = if indexed {
        match binding.map(|b| b.kind) {
            Some(0) => 2,
            Some(1) => 4,
            Some(1_000_265_000) => 1,
            _ => {
                provoking::say();
                return Ok(());
            }
        }
    } else {
        0
    };
    let src = match (indexed, binding) {
        (true, Some(b)) => provoking::address(driver, device, b.buffer, b.offset)?,
        _ => 0,
    };
    // Direct draws' words, and indirect draws' commands and count.
    let (draws, direct, command, stride, count_at, capacity) = match index {
        cmd::vkCmdDraw => (1, [w[1], w[3], w[2], 0, w[4]], 0, 0, 0, unrolled(w[1] as u32)),
        cmd::vkCmdDrawIndexed => {
            (1, [w[1], w[3], w[2], w[4], w[5]], 0, 0, 0, unrolled(w[1] as u32))
        }
        _ => {
            let counted = !matches!(index, cmd::vkCmdDrawIndirect | cmd::vkCmdDrawIndexedIndirect);
            let (draws, stride, count_at) = if counted {
                (w[5] as u32, w[6] as u32, provoking::address(driver, device, w[3], w[4])?)
            } else {
                (w[3] as u32, w[4] as u32, 0)
            };
            let capacity = match binding.filter(|_| indexed) {
                Some(b) => unrolled(
                    (range(b.buffer, b.offset, b.size) / u64::from(size)).min(u64::from(u32::MAX))
                        as u32,
                ),
                None => INDIRECT_VERTICES,
            };
            (
                draws,
                [0; 5],
                provoking::address(driver, device, w[1], w[2])?,
                stride,
                count_at,
                capacity,
            )
        }
    };
    let kind = topology | (size << 8) | (u32::from(restart) << 16) | (u32::from(indexed) << 17);
    // The vertex-rate bindings gathered: their number, stride, the guest's
    // record address.
    let mut gathered: Vec<(u32, u64, u64)> = Vec::new();
    for &(b, pipeline_stride, per_vertex) in &p.bindings {
        let Some(v) = state.vertex.get(&b).filter(|v| v.buffer != 0) else { continue };
        let stride = if p.dynamic_stride { v.stride } else { u64::from(pipeline_stride) };
        if !per_vertex || stride == 0 {
            continue;
        }
        gathered.push((b, stride, provoking::address(driver, device, v.buffer, v.offset)?));
    }
    let queries: Vec<u64> = state.queries.iter().map(|q| q.2).take(2).collect();
    for k in 0..draws {
        let (list, list_at) = provoking::output(driver, cb, u64::from(capacity) * 4)?;
        let (counts, counts_at) = provoking::output(driver, cb, 16)?;
        let (record, record_at) = provoking::output(driver, cb, u64::from(record::SIZE))?;
        let (params, params_at) = provoking::output(driver, cb, 8)?;
        let (commands, commands_at) = provoking::output(driver, cb, 32)?;
        let record_address = record.address + record_at;
        // SAFETY: [shared] each part is mapped and as long as it was asked to
        // be.
        unsafe {
            ((record.mapped + record_at + u64::from(record::LIST)) as *mut u64)
                .write(list.address + list_at);
            ((params.mapped + params_at) as *mut u64).write(record_address);
            std::ptr::write_bytes((commands.mapped + commands_at) as *mut u8, 0, 32);
        }
        let mut bindings = Vec::new();
        let mut binds = Vec::new();
        for &(b, stride, from) in &gathered {
            let (g, g_at) = provoking::output(driver, cb, u64::from(capacity) * stride)?;
            bindings.extend_from_slice(&(g.address + g_at).to_ne_bytes());
            bindings.extend_from_slice(&from.to_ne_bytes());
            bindings.extend_from_slice(&(stride as u32).to_ne_bytes());
            bindings.extend_from_slice(&0u32.to_ne_bytes());
            binds.push((b, g.buffer, g_at));
        }
        let (bslab, b_at) = provoking::output(driver, cb, bindings.len().max(4) as u64)?;
        // SAFETY: [shared] as above.
        unsafe {
            std::ptr::copy_nonoverlapping(
                bindings.as_ptr(),
                (bslab.mapped + b_at) as *mut u8,
                bindings.len(),
            )
        };
        let mut job = Vec::with_capacity(GATHER_SIZE);
        let command_k = if command != 0 { command + u64::from(k) * u64::from(stride) } else { 0 };
        for v in [
            src,
            command_k,
            count_at,
            list.address + list_at,
            counts.address + counts_at,
            bslab.address + b_at,
        ] {
            job.extend_from_slice(&v.to_ne_bytes());
        }
        let words = [
            gathered.len() as u32,
            direct[0] as u32,
            direct[1] as u32,
            direct[2] as u32,
            direct[3] as u32,
            direct[4] as u32,
            kind,
            capacity,
            k,
            0,
        ];
        for v in words {
            job.extend_from_slice(&v.to_ne_bytes());
        }
        let mut e = [0u64; EVENT_SIZE / 8];
        e[0] = 1;
        e[1] = counts.address + counts_at;
        e[2] = record_address;
        e[3] = commands.address + commands_at;
        for (q, &at) in queries.iter().enumerate() {
            e[4 + q] = at;
        }
        e[6] = u64::from(p.strides[0]) | (u64::from(p.strides[1]) << 32);
        e[7] = u64::from(p.strides[2]) | (u64::from(p.strides[3]) << 32);
        e[8] = u64::from(verts);
        if !provoking::push(driver, cb, Chain::Gather, &job)?
            || !provoking::push(driver, cb, Chain::Event, &event_bytes(&e))?
        {
            provoking::say();
            return Ok(());
        }
        // The capture draw, its states set for it and set back.
        provoking::call(driver, cmd::vkCmdBindPipeline, &[cb, 0, p.capture])?;
        for &(b, buffer, offset) in &binds {
            provoking::call(
                driver,
                cmd::vkCmdBindVertexBuffers,
                &[cb, u64::from(b), 1, &buffer as *const u64 as u64, &offset as *const u64 as u64],
            )?;
        }
        let at = params_at;
        let (size, stride) = (8u64, 0u64);
        if p.dynamic_stride {
            // The core command, or its first name where the device has not.
            let command = if objects::function(driver, cmd::vkCmdBindVertexBuffers2, cb).is_some() {
                cmd::vkCmdBindVertexBuffers2
            } else {
                cmd::vkCmdBindVertexBuffers2EXT
            };
            provoking::call(
                driver,
                command,
                &[
                    cb,
                    u64::from(p.params),
                    1,
                    &params.buffer as *const u64 as u64,
                    &at as *const u64 as u64,
                    &size as *const u64 as u64,
                    &stride as *const u64 as u64,
                ],
            )?;
        } else {
            provoking::call(
                driver,
                cmd::vkCmdBindVertexBuffers,
                &[
                    cb,
                    u64::from(p.params),
                    1,
                    &params.buffer as *const u64 as u64,
                    &at as *const u64 as u64,
                ],
            )?;
        }
        provoking::call(
            driver,
            cmd::vkCmdDrawIndirect,
            &[cb, commands.buffer, commands_at, 2, 16],
        )?;
        provoking::call(driver, cmd::vkCmdBindPipeline, &[cb, 0, pipeline])?;
        for &(b, ..) in &binds {
            if let Some(v) = state.vertex.get(&b) {
                let (buffer, offset, size, stride) = (v.buffer, v.offset, v.size, v.stride);
                if v.command == cmd::vkCmdBindVertexBuffers {
                    provoking::call(
                        driver,
                        v.command,
                        &[
                            cb,
                            u64::from(b),
                            1,
                            &buffer as *const u64 as u64,
                            &offset as *const u64 as u64,
                        ],
                    )?;
                } else {
                    provoking::call(
                        driver,
                        v.command,
                        &[
                            cb,
                            u64::from(b),
                            1,
                            &buffer as *const u64 as u64,
                            &offset as *const u64 as u64,
                            &size as *const u64 as u64,
                            &stride as *const u64 as u64,
                        ],
                    )?;
                }
            }
        }
        // The guest's dynamic states the capture pipeline set statically.
        if p.dynamic_discard
            && let Some((command, on)) = state.discard
        {
            provoking::call(driver, command, &[cb, u64::from(on)])?;
        }
        if p.dynamic_topology
            && let Some((command, t)) = topology_state
        {
            provoking::call(driver, command, &[cb, u64::from(t)])?;
        }
        if p.dynamic_restart
            && let Some((command, on)) = restart_state
        {
            provoking::call(driver, command, &[cb, u64::from(on)])?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A number no other call has had, for scratch files' names.
    fn unique() -> usize {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    }

    fn glsl(stage: &str, source: &str) -> Vec<u32> {
        let dir = std::env::temp_dir();
        let src = dir.join(format!("fwe-xfb-{}-{}.{stage}", std::process::id(), unique()));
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

    fn validate(words: &[u32]) {
        let path = std::env::temp_dir().join(format!(
            "fwe-xfb-val-{}-{}.spv",
            std::process::id(),
            unique()
        ));
        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        std::fs::write(&path, bytes).unwrap();
        let run = std::process::Command::new("spirv-val")
            .args(["--target-env", "vulkan1.1"])
            .arg(&path)
            .output()
            .expect("spirv-val (Khronos' SPIRV-Tools) runs the SPIR-V tests");
        #[cfg(target_os = "macos")]
        let msl = std::process::Command::new("MoltenVKShaderConverter")
            .args(["-q", "-si"])
            .arg(&path)
            .arg("-mo")
            .arg(path.with_extension("metal"))
            .output();
        let _ = std::fs::remove_file(&path);
        assert!(
            run.status.success(),
            "{}{}",
            String::from_utf8_lossy(&run.stdout),
            String::from_utf8_lossy(&run.stderr)
        );
        // MoltenVK's own converter makes Metal of it, where it is installed.
        #[cfg(target_os = "macos")]
        if let Ok(msl) = msl {
            let _ = std::fs::remove_file(path.with_extension("metal"));
            assert!(
                msl.status.success(),
                "{}{}",
                String::from_utf8_lossy(&msl.stdout),
                String::from_utf8_lossy(&msl.stderr)
            );
        }
    }

    const SHADER: &str = "#version 450
layout(location = 0) in vec4 pos;
layout(location = 1) in uint id;
layout(xfb_buffer = 0, xfb_stride = 32, location = 0) out Captured {
    layout(xfb_offset = 0) vec4 colour;
    layout(xfb_offset = 16) uint which;
    vec2 not_captured;
} c;
layout(xfb_buffer = 1, xfb_stride = 8, xfb_offset = 0, location = 3) out ivec2 pair;
layout(xfb_buffer = 2, xfb_stride = 16) out gl_PerVertex { layout(xfb_offset = 0) vec4 gl_Position; float gl_PointSize; };
void main() {
    gl_Position = pos;
    c.colour = pos * 2.0;
    c.which = id + uint(gl_VertexIndex);
    c.not_captured = vec2(1.0);
    pair = ivec2(gl_VertexIndex, -1);
    if (id == 7u) return;
}
";

    /// The captured outputs are found: block members, a variable, a
    /// built-in; each with its buffer, offset and the buffers' strides.
    #[test]
    fn captured_outputs_are_found() {
        let words = glsl("vert", SHADER);
        let m = Module::parse(&words).unwrap();
        assert!(has_xfb(&m));
        let e = &m.entry_points()[0];
        let (caps, strides) = captures(&m, e);
        let mut found: Vec<(u32, u32, Option<u32>)> =
            caps.iter().map(|c| (c.buffer, c.offset, c.member)).collect();
        found.sort();
        assert_eq!(found, [(0, 0, Some(0)), (0, 16, Some(1)), (1, 0, None), (2, 0, Some(0))]);
        assert_eq!(strides[0], 32);
        assert_eq!(strides[1], 8);
        assert_eq!(strides[2], 16);
    }

    /// The driver's copy has no transform feedback left and stays valid;
    /// the capture shader is valid, and Metal is made of both.
    #[test]
    fn the_shaders_are_valid() {
        let words = glsl("vert", SHADER);
        let mut m = Module::parse(&words).unwrap();
        without_xfb(&mut m);
        assert!(!has_xfb(&m));
        assert!(captures(&m, &m.entry_points()[0]).0.is_empty());
        validate(&m.words());
        let capture = capture_shader(&words, "main", 7).unwrap();
        validate(&capture);
        let c = Module::parse(&capture).unwrap();
        // Two returns (the early one and the end): the stores before each.
        let stores =
            c.insts.iter().filter(|i| i.op == op::OpStore && i.operands.len() == 4).count();
        // colour 4 + which 1 + pair 2 + position 4 = 11 words, twice.
        assert_eq!(stores, 22);
    }

    /// No pointer of the capture shader's is converted straight from a
    /// loaded value (buffer 0's address, at the record's start, is read
    /// through the record loaded at a return), which SPIRV-Cross
    /// translates without the load through it; in the Metal MoltenVK's
    /// converter makes, every address read through a pointer is loaded.
    #[test]
    fn no_pointer_is_made_of_a_load() {
        let capture = capture_shader(&glsl("vert", SHADER), "main", 7).unwrap();
        let c = Module::parse(&capture).unwrap();
        let loads: Vec<u32> =
            c.insts.iter().filter(|i| i.op == op::OpLoad).filter_map(|i| i.result_id()).collect();
        let converted: Vec<u32> =
            c.insts.iter().filter(|i| i.op == op::OpConvertUToPtr).map(|i| i.operands[2]).collect();
        assert!(!converted.is_empty());
        assert!(converted.iter().all(|a| !loads.contains(a)), "{converted:?} {loads:?}");
        #[cfg(target_os = "macos")]
        {
            let path = std::env::temp_dir().join(format!(
                "fwe-xfb-msl-{}-{}.spv",
                std::process::id(),
                unique()
            ));
            let bytes: Vec<u8> = capture.iter().flat_map(|w| w.to_le_bytes()).collect();
            std::fs::write(&path, bytes).unwrap();
            let metal = path.with_extension("metal");
            let run = std::process::Command::new("MoltenVKShaderConverter")
                .args(["-q", "-si"])
                .arg(&path)
                .arg("-mo")
                .arg(&metal)
                .output();
            let msl = std::fs::read_to_string(&metal).unwrap_or_default();
            let _ = std::fs::remove_file(&path);
            let _ = std::fs::remove_file(&metal);
            if run.is_ok() {
                let cast = "reinterpret_cast<device ulong*>(";
                let unread =
                    msl.match_indices(cast).filter(|(k, _)| !msl[..*k].ends_with("*(")).count();
                assert!(msl.contains(cast) && unread == 0, "{msl}");
            }
        }
    }

    /// The list holds one instance's vertices, which every instance
    /// draws: the shader's own `gl_VertexIndex` is the list's index at the
    /// capture draw's `gl_VertexIndex` (an offset of 4 bytes times it),
    /// not at its vertex's place in the whole draw.
    #[test]
    fn the_list_is_read_at_the_capture_draws_vertex() {
        let capture = capture_shader(&glsl("vert", SHADER), "main", 7).unwrap();
        let c = Module::parse(&capture).unwrap();
        let def = |id: u32| c.insts.iter().find(|i| i.result_id() == Some(id));
        let builtin = c
            .globals(storageclass::Input)
            .into_iter()
            .find(|&v| {
                c.decorations(v).iter().any(|(d, a)| {
                    *d == decoration::BuiltIn && a.first() == Some(&builtin::VertexIndex)
                })
            })
            .unwrap();
        // UConvert(Bitcast(Load(gl_VertexIndex))), times 4.
        let of_vertex = |id: u32| {
            let Some(u) = def(id).filter(|i| i.op == op::OpUConvert) else { return false };
            let Some(b) = def(u.operands[2]).filter(|i| i.op == op::OpBitcast) else {
                return false;
            };
            def(b.operands[2]).is_some_and(|l| l.op == op::OpLoad && l.operands[2] == builtin)
        };
        let offsets = c
            .insts
            .iter()
            .filter(|i| i.op == op::OpIMul)
            .filter(|i| i.operands[2..].iter().any(|&a| of_vertex(a)));
        assert_eq!(offsets.count(), 1);
    }

    /// A captured double is refused (Metal has none).
    #[test]
    fn a_wide_capture_is_refused() {
        let words = glsl(
            "vert",
            "#version 450
layout(xfb_buffer = 0, xfb_offset = 0, location = 0) out double d;
void main() { d = 1.0; gl_Position = vec4(0.0); }
",
        );
        assert_eq!(capture_shader(&words, "main", 1), Err(Refused::Wide));
    }
}
