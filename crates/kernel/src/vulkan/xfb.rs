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
//! list and where the draw's slots start. The capture draw draws the
//! unrolled vertices in order, so its `gl_VertexIndex` is the vertex's
//! place in the list: the shader's own `gl_VertexIndex` is the index the
//! list holds there.

use super::spirv::{EntryPoint, Inst, Module};
use super::spirv_grammar::{
    addressingmodel, builtin, capability, decoration, executionmode, executionmodel, op,
    storageclass,
};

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

    /// The 32-bit word at physical address `address` (a 64-bit integer).
    fn load32(&mut self, address: u32) -> u32 {
        let uint = self.m.type_int(32, false);
        let p = self.m.type_pointer(storageclass::PhysicalStorageBuffer, uint);
        let ptr = self.op(op::OpConvertUToPtr, p, &[address]);
        self.op(op::OpLoad, uint, &[ptr, 0x2, 4])
    }

    fn load64(&mut self, address: u32) -> u32 {
        let ulong = self.m.type_int(64, false);
        let p = self.m.type_pointer(storageclass::PhysicalStorageBuffer, ulong);
        let ptr = self.op(op::OpConvertUToPtr, p, &[address]);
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
                let ptr = self.op(op::OpConvertUToPtr, p, &[a]);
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
    let a = x.add64(record, u64::from(record::LIST));
    let list = x.load64(a);
    let four = x.m.constant_u64(4);
    let in_draw64 = x.op(op::OpUConvert, ulong, &[in_draw]);
    let offset = x.op(op::OpIMul, ulong, &[in_draw64, four]);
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
