//! SPIR-V modules, read and rewritten: what fwe's Vulkan driver changes in
//! a program's shaders before the Mac's driver compiles them.
//!
//! A [`Module`] is its header and its instructions, each an opcode and its
//! operand words, as SPIR-V's binary form has them; [`Module::words`]
//! writes it back. Edits keep SPIR-V's logical layout (section 2.4 of the
//! specification): an instruction added goes at the end of the section its
//! opcode belongs in ([`Module::insert`]), a type or constant is found
//! where the module declares it already and declared once otherwise (a
//! module MUST NOT declare a non-aggregate type twice), and each new id
//! raises the header's bound ([`Module::id`]). What an opcode's operands
//! are comes from Khronos' grammar ([`super::spirv_grammar`]).

use super::spirv_grammar::{decoration, op, result, storageclass};

/// SPIR-V's magic number, the module's first word.
pub const MAGIC: u32 = 0x0723_0203;

/// An instruction: its opcode and operand words (all but the first word,
/// which holds the opcode and the word count).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inst {
    pub op: u16,
    pub operands: Vec<u32>,
}

impl Inst {
    pub fn new(op: u16, operands: impl Into<Vec<u32>>) -> Inst {
        Inst { op, operands: operands.into() }
    }

    /// Its result type and result id, where its opcode has them.
    fn layout(&self) -> (bool, bool) {
        result(self.op).unwrap_or((false, false))
    }

    /// Its result type's id, if it has one.
    pub fn result_type(&self) -> Option<u32> {
        let (t, _) = self.layout();
        if t { self.operands.first().copied() } else { None }
    }

    /// Its result id, if it has one.
    pub fn result_id(&self) -> Option<u32> {
        match self.layout() {
            (true, true) => self.operands.get(1).copied(),
            (false, true) => self.operands.first().copied(),
            _ => None,
        }
    }

    /// Its operands after its result type and id.
    pub fn args(&self) -> &[u32] {
        let skip = match self.layout() {
            (true, true) => 2,
            (false, true) | (true, false) => 1,
            (false, false) => 0,
        };
        self.operands.get(skip..).unwrap_or(&[])
    }
}

/// SPIR-V's literal string at the start of `words`: its text (UTF-8, up to
/// its NUL), and how many words it takes.
pub fn string(words: &[u32]) -> (String, usize) {
    let mut bytes = Vec::new();
    for (i, w) in words.iter().enumerate() {
        for b in w.to_le_bytes() {
            if b == 0 {
                return (String::from_utf8_lossy(&bytes).into_owned(), i + 1);
            }
            bytes.push(b);
        }
    }
    (String::from_utf8_lossy(&bytes).into_owned(), words.len())
}

/// `text` as SPIR-V's literal string: its bytes, NUL-terminated, padded
/// with NULs to whole words.
pub fn string_words(text: &str) -> Vec<u32> {
    let mut bytes = text.as_bytes().to_vec();
    bytes.push(0);
    while !bytes.len().is_multiple_of(4) {
        bytes.push(0);
    }
    bytes.as_chunks::<4>().0.iter().map(|c| u32::from_le_bytes(*c)).collect()
}

/// Why words are not a module fwe reads.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// Fewer than a header's five words, or no SPIR-V magic number.
    NotSpirv,
    /// An instruction at word `at` runs past the end, or counts no words.
    Truncated { at: usize },
    /// An opcode SPIR-V's grammar has not, at word `at`.
    UnknownOpcode { op: u16, at: usize },
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::NotSpirv => write!(f, "not a SPIR-V module"),
            Error::Truncated { at } => write!(f, "an instruction at word {at} is cut short"),
            Error::UnknownOpcode { op, at } => write!(f, "opcode {op} at word {at} is unknown"),
        }
    }
}

/// The logical layout's sections, in order (SPIR-V 2.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Section {
    Capability,
    Extension,
    ExtInstImport,
    MemoryModel,
    EntryPoint,
    ExecutionMode,
    DebugSource,
    DebugName,
    Annotation,
    /// Types, constants, global variables (and the debug lines and
    /// non-semantic instructions among them).
    Global,
    Function,
}

/// The section an instruction of opcode `o` belongs in, outside a
/// function.
pub fn section(o: u16) -> Section {
    match o {
        op::OpCapability => Section::Capability,
        op::OpExtension => Section::Extension,
        op::OpExtInstImport => Section::ExtInstImport,
        op::OpMemoryModel => Section::MemoryModel,
        op::OpEntryPoint => Section::EntryPoint,
        op::OpExecutionMode | op::OpExecutionModeId => Section::ExecutionMode,
        op::OpString | op::OpSourceExtension | op::OpSource | op::OpSourceContinued => {
            Section::DebugSource
        }
        op::OpName | op::OpMemberName | op::OpModuleProcessed => Section::DebugName,
        op::OpDecorate
        | op::OpMemberDecorate
        | op::OpDecorationGroup
        | op::OpGroupDecorate
        | op::OpGroupMemberDecorate
        | op::OpDecorateId
        | op::OpDecorateString
        | op::OpMemberDecorateString => Section::Annotation,
        op::OpFunction => Section::Function,
        _ => Section::Global,
    }
}

/// An entry point: its execution model, its function, its name and its
/// interface's ids.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryPoint {
    pub model: u32,
    pub function: u32,
    pub name: String,
    pub interface: Vec<u32>,
}

/// A module: its header (magic, version, generator, bound, schema) and its
/// instructions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Module {
    pub header: [u32; 5],
    pub insts: Vec<Inst>,
}

impl Module {
    /// The module in `words` (in either byte order, as its magic number
    /// tells).
    pub fn parse(words: &[u32]) -> Result<Module, Error> {
        let swap = match words.first() {
            Some(&MAGIC) => false,
            Some(&m) if m.swap_bytes() == MAGIC => true,
            _ => return Err(Error::NotSpirv),
        };
        if words.len() < 5 {
            return Err(Error::NotSpirv);
        }
        let word = |i: usize| if swap { words[i].swap_bytes() } else { words[i] };
        let header = [word(0), word(1), word(2), word(3), word(4)];
        let mut insts = Vec::new();
        let mut at = 5;
        while at < words.len() {
            let first = word(at);
            let (count, o) = ((first >> 16) as usize, (first & 0xffff) as u16);
            if count == 0 || at + count > words.len() {
                return Err(Error::Truncated { at });
            }
            if result(o).is_none() {
                return Err(Error::UnknownOpcode { op: o, at });
            }
            insts.push(Inst::new(o, (at + 1..at + count).map(word).collect::<Vec<_>>()));
            at += count;
        }
        Ok(Module { header, insts })
    }

    /// The module in `bytes` (a whole number of words).
    pub fn parse_bytes(bytes: &[u8]) -> Result<Module, Error> {
        if !bytes.len().is_multiple_of(4) {
            return Err(Error::NotSpirv);
        }
        let words: Vec<u32> =
            bytes.as_chunks::<4>().0.iter().map(|c| u32::from_le_bytes(*c)).collect();
        Module::parse(&words)
    }

    /// The module's words, in this host's byte order.
    pub fn words(&self) -> Vec<u32> {
        let mut out = self.header.to_vec();
        for i in &self.insts {
            out.push(((i.operands.len() as u32 + 1) << 16) | u32::from(i.op));
            out.extend_from_slice(&i.operands);
        }
        out
    }

    /// The module's bytes.
    pub fn bytes(&self) -> Vec<u8> {
        self.words().iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    /// A new id: the bound, raised.
    pub fn id(&mut self) -> u32 {
        let id = self.header[3];
        self.header[3] += 1;
        id
    }

    /// Where the functions start: the first `OpFunction`, or the end.
    pub fn functions_start(&self) -> usize {
        self.insts.iter().position(|i| i.op == op::OpFunction).unwrap_or(self.insts.len())
    }

    /// `inst` added at the end of the section its opcode belongs in (an
    /// instruction of the global section before the functions). Where it
    /// went.
    pub fn insert(&mut self, inst: Inst) -> usize {
        let want = section(inst.op);
        let end = self.functions_start();
        let at = if want == Section::Function {
            self.insts.len()
        } else {
            self.insts[..end].iter().position(|i| section(i.op) > want).unwrap_or(end)
        };
        self.insts.insert(at, inst);
        at
    }

    /// The instruction whose result is `id`.
    pub fn def(&self, id: u32) -> Option<&Inst> {
        self.insts.iter().find(|i| i.result_id() == Some(id))
    }

    /// Capability `cap` declared, if it is not.
    pub fn capability(&mut self, cap: u32) {
        let has = self.insts.iter().any(|i| i.op == op::OpCapability && i.operands == [cap]);
        if !has {
            self.insert(Inst::new(op::OpCapability, [cap]));
        }
    }

    /// Extension `name` declared, if it is not.
    pub fn extension(&mut self, name: &str) {
        let words = string_words(name);
        let has = self.insts.iter().any(|i| i.op == op::OpExtension && i.operands == words);
        if !has {
            self.insert(Inst::new(op::OpExtension, words));
        }
    }

    /// The decorations of `target` (not its members'): each decoration and
    /// its literal operands.
    pub fn decorations(&self, target: u32) -> Vec<(u32, &[u32])> {
        self.insts
            .iter()
            .filter(|i| i.op == op::OpDecorate && i.operands.first() == Some(&target))
            .filter_map(|i| Some((*i.operands.get(1)?, &i.operands[2..])))
            .collect()
    }

    /// Whether `target` has decoration `d`.
    pub fn decorated(&self, target: u32, d: u32) -> bool {
        self.decorations(target).iter().any(|(x, _)| *x == d)
    }

    /// `target` given decoration `d` with literal operands `args`.
    pub fn decorate(&mut self, target: u32, d: u32, args: &[u32]) {
        let mut operands = vec![target, d];
        operands.extend_from_slice(args);
        self.insert(Inst::new(op::OpDecorate, operands));
    }

    /// `target`'s decoration `d` removed.
    pub fn undecorate(&mut self, target: u32, d: u32) {
        self.insts.retain(|i| {
            !(i.op == op::OpDecorate
                && i.operands.first() == Some(&target)
                && i.operands.get(1) == Some(&d))
        });
    }

    /// The global type or constant declared by `o` with operands `args`
    /// (after its result id), declared if the module has none: its id.
    fn global(&mut self, o: u16, typed: Option<u32>, args: &[u32]) -> u32 {
        let found = self.insts[..self.functions_start()].iter().find(|i| {
            i.op == o && i.result_type() == typed && i.args() == args && i.result_id().is_some()
        });
        if let Some(id) = found.and_then(Inst::result_id) {
            return id;
        }
        let id = self.id();
        let mut operands: Vec<u32> = typed.into_iter().collect();
        operands.push(id);
        operands.extend_from_slice(args);
        self.insert(Inst::new(o, operands));
        id
    }

    /// The integer type of `width` bits, signed or not.
    pub fn type_int(&mut self, width: u32, signed: bool) -> u32 {
        self.global(op::OpTypeInt, None, &[width, u32::from(signed)])
    }

    /// The float type of `width` bits.
    pub fn type_float(&mut self, width: u32) -> u32 {
        self.global(op::OpTypeFloat, None, &[width])
    }

    /// The vector type of `n` `component`s.
    pub fn type_vector(&mut self, component: u32, n: u32) -> u32 {
        self.global(op::OpTypeVector, None, &[component, n])
    }

    /// The pointer type to `pointee` in `storage`.
    pub fn type_pointer(&mut self, storage: u32, pointee: u32) -> u32 {
        self.global(op::OpTypePointer, None, &[storage, pointee])
    }

    /// The array type of `len` (a constant's id) `element`s. (An array type
    /// is an aggregate a module can declare twice; it is found where it is
    /// declared undecorated, as one fwe makes is.)
    pub fn type_array(&mut self, element: u32, len: u32) -> u32 {
        let found = self.insts[..self.functions_start()]
            .iter()
            .filter(|i| i.op == op::OpTypeArray && i.args() == [element, len])
            .filter_map(Inst::result_id)
            .find(|&id| self.decorations(id).is_empty());
        if let Some(id) = found {
            return id;
        }
        let id = self.id();
        self.insert(Inst::new(op::OpTypeArray, [id, element, len]));
        id
    }

    /// The constant of 32-bit unsigned type with value `value`.
    pub fn constant_u32(&mut self, value: u32) -> u32 {
        let uint = self.type_int(32, false);
        self.global(op::OpConstant, Some(uint), &[value])
    }

    /// The constant of 64-bit unsigned type with value `value`.
    pub fn constant_u64(&mut self, value: u64) -> u32 {
        let ulong = self.type_int(64, false);
        self.global(op::OpConstant, Some(ulong), &[value as u32, (value >> 32) as u32])
    }

    /// The null constant (`OpConstantNull`) of type `ty`.
    pub fn constant_null(&mut self, ty: u32) -> u32 {
        self.global(op::OpConstantNull, Some(ty), &[])
    }

    /// A new global variable of pointer type `pointer` in `storage`.
    pub fn variable(&mut self, pointer: u32, storage: u32) -> u32 {
        let id = self.id();
        self.insert(Inst::new(op::OpVariable, [pointer, id, storage]));
        id
    }

    /// The type a pointer type points to, and its storage class.
    pub fn pointee(&self, pointer: u32) -> Option<(u32, u32)> {
        let i = self.def(pointer).filter(|i| i.op == op::OpTypePointer)?;
        Some((*i.args().get(1)?, *i.args().first()?))
    }

    /// The module's entry points.
    pub fn entry_points(&self) -> Vec<EntryPoint> {
        self.insts
            .iter()
            .filter(|i| i.op == op::OpEntryPoint && i.operands.len() >= 3)
            .map(|i| {
                let (name, used) = string(&i.operands[2..]);
                EntryPoint {
                    model: i.operands[0],
                    function: i.operands[1],
                    name,
                    interface: i.operands[2 + used..].to_vec(),
                }
            })
            .collect()
    }

    /// Global variable `id` put in the interface of the entry points of
    /// function `function`, where it is not.
    pub fn add_interface(&mut self, function: u32, id: u32) {
        for i in &mut self.insts {
            if i.op != op::OpEntryPoint || i.operands.get(1) != Some(&function) {
                continue;
            }
            let (_, used) = string(&i.operands[2..]);
            if !i.operands[2 + used..].contains(&id) {
                i.operands.push(id);
            }
        }
    }

    /// The global variables of storage class `storage`.
    pub fn globals(&self, storage: u32) -> Vec<u32> {
        self.insts[..self.functions_start()]
            .iter()
            .filter(|i| i.op == op::OpVariable && i.args().first() == Some(&storage))
            .filter_map(Inst::result_id)
            .collect()
    }

    /// Where the instructions of function `function` are: from its
    /// `OpFunction` to its `OpFunctionEnd`, both included.
    pub fn function(&self, function: u32) -> Option<std::ops::RangeInclusive<usize>> {
        let start = self
            .insts
            .iter()
            .position(|i| i.op == op::OpFunction && i.result_id() == Some(function))?;
        let end = self.insts[start..].iter().position(|i| i.op == op::OpFunctionEnd)? + start;
        Some(start..=end)
    }

    /// Where an instruction goes to be among the first of function
    /// `function`'s first block, after its `OpVariable`s (where a function's
    /// variables are, and what is run before anything else is).
    pub fn function_entry(&self, function: u32) -> Option<usize> {
        let range = self.function(function)?;
        let label = self.insts[range.clone()].iter().position(|i| i.op == op::OpLabel)?;
        let mut at = range.start() + label + 1;
        while self.insts.get(at).is_some_and(|i| i.op == op::OpVariable || i.op == op::OpLine) {
            at += 1;
        }
        Some(at)
    }

    /// Every use of id `from` as an operand (not as a result) made `to`,
    /// in the instructions `range` holds (of functions).
    pub fn replace_uses_in(&mut self, from: u32, to: u32, range: std::ops::RangeInclusive<usize>) {
        for i in &mut self.insts[range] {
            let (t, r) = result(i.op).unwrap_or((false, false));
            let skip_type = usize::from(t);
            let result_at = if r { Some(skip_type) } else { None };
            for (n, w) in i.operands.iter_mut().enumerate() {
                if Some(n) != result_at && *w == from && ids_at(i.op, n) {
                    *w = to;
                }
            }
        }
    }

    /// The Input or Output variables of a shader's interface with
    /// decoration `d`.
    pub fn interface_with(&self, storage: u32, d: u32) -> Vec<u32> {
        self.globals(storage).into_iter().filter(|&v| self.decorated(v, d)).collect()
    }
}

/// Whether operand `n` of an instruction of opcode `o` (in a function) is
/// an id, for [`Module::replace_uses_in`]: every operand is, but for the
/// literals of the few instructions whose operands mix them in fixed
/// places, which are told apart here.
fn ids_at(o: u16, n: usize) -> bool {
    match o {
        // Result type, result id, then a composite and literal indices.
        op::OpCompositeExtract => n < 3,
        // Result type, result id, object, composite, literal indices.
        op::OpCompositeInsert => n < 4,
        // Result type, result id, vector 1, vector 2, literal components.
        op::OpVectorShuffle => n < 4,
        // Pointer, object, then memory-access literals (and the ids of
        // their aligned/available operands, which `replace_uses_in` is not
        // given).
        op::OpStore => n < 2,
        op::OpLoad => n < 3,
        op::OpCopyMemory => n < 2,
        // Selector, default, then (literal, label) pairs.
        op::OpSwitch => n < 2 || n % 2 == 1,
        // Result type, result id, set, literal instruction, operands.
        op::OpExtInst => n != 3,
        _ => true,
    }
}

/// The storage classes of a shader's interface variables, for the
/// rewrites: what a program's flat inputs are.
pub const INPUT: u32 = storageclass::Input;
pub const OUTPUT: u32 = storageclass::Output;
/// The decoration of a flat (not interpolated) input or output.
pub const FLAT: u32 = decoration::Flat;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vulkan::spirv_grammar::{capability, executionmodel};

    /// GLSL `source`, a shader of `stage` (`vert`, `frag`...), compiled to
    /// SPIR-V by glslangValidator for Vulkan 1.1.
    fn glsl(stage: &str, source: &str) -> Module {
        let dir = std::env::temp_dir().join(format!("fwe-spirv-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let name = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let src = dir.join(format!("{name}.{stage}"));
        let out = dir.join(format!("{name}-{stage}.spv"));
        std::fs::write(&src, source).unwrap();
        let run = std::process::Command::new("glslangValidator")
            .args(["--target-env", "vulkan1.1", "-o"])
            .arg(&out)
            .arg(&src)
            .output()
            .expect("glslangValidator (Khronos' glslang) runs the SPIR-V tests");
        assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stdout));
        let m = Module::parse_bytes(&std::fs::read(&out).unwrap()).unwrap();
        let _ = std::fs::remove_file(&src);
        let _ = std::fs::remove_file(&out);
        m
    }

    /// `spirv-val`'s verdict on `m` for Vulkan 1.1: `Ok`, or what it said.
    fn validate(m: &Module) -> Result<(), String> {
        let path = std::env::temp_dir().join(format!(
            "fwe-spirv-val-{}-{:p}.spv",
            std::process::id(),
            m as *const Module
        ));
        std::fs::write(&path, m.bytes()).unwrap();
        let run = std::process::Command::new("spirv-val")
            .args(["--target-env", "vulkan1.1"])
            .arg(&path)
            .output()
            .expect("spirv-val (Khronos' SPIRV-Tools) runs the SPIR-V tests");
        let _ = std::fs::remove_file(&path);
        if run.status.success() {
            Ok(())
        } else {
            Err(format!(
                "{}{}",
                String::from_utf8_lossy(&run.stdout),
                String::from_utf8_lossy(&run.stderr)
            ))
        }
    }

    const FRAGMENT: &str = "#version 450
layout(location = 0) flat in uint id;
layout(location = 1) in vec4 colour;
layout(location = 0) out vec4 result;
void main() { result = colour * float(id); }
";

    /// A module read and written back is the same words.
    #[test]
    fn a_module_reads_and_writes_back() {
        let m = glsl("frag", FRAGMENT);
        let words = m.words();
        assert_eq!(words[0], MAGIC);
        assert_eq!(Module::parse(&words).unwrap(), m);
        // In the other byte order too.
        let swapped: Vec<u32> = words.iter().map(|w| w.swap_bytes()).collect();
        assert_eq!(Module::parse(&swapped).unwrap(), m);
        assert_eq!(Module::parse(&words[..3]), Err(Error::NotSpirv));
        // The last instruction (`OpFunctionEnd`, one word) said to be two.
        let mut cut = words.clone();
        *cut.last_mut().unwrap() += 1 << 16;
        assert_eq!(Module::parse(&cut), Err(Error::Truncated { at: words.len() - 1 }));
        validate(&m).unwrap();
    }

    /// The entry point, its interface and the flat input are found; the
    /// sections' order holds as things are added.
    #[test]
    fn a_module_is_read_and_added_to_in_its_layout() {
        let mut m = glsl("frag", FRAGMENT);
        let entries = m.entry_points();
        assert_eq!(entries.len(), 1);
        assert_eq!(
            (entries[0].model, entries[0].name.as_str()),
            (executionmodel::Fragment, "main")
        );
        let flat = m.interface_with(INPUT, FLAT);
        assert_eq!(flat.len(), 1);
        assert!(entries[0].interface.contains(&flat[0]));

        let before = m.header[3];
        let uint = m.type_int(32, false);
        assert_eq!(m.header[3], before, "the module's uint is found, not declared again");
        let three = m.constant_u32(3);
        assert_eq!(m.constant_u32(3), three);
        let array = m.type_array(uint, three);
        let pointer = m.type_pointer(INPUT, array);
        let v = m.variable(pointer, INPUT);
        m.decorate(v, decoration::Location, &[2]);
        m.decorate(v, decoration::PerVertexKHR, &[]);
        m.add_interface(entries[0].function, v);
        m.capability(capability::FragmentBarycentricKHR);
        m.capability(capability::FragmentBarycentricKHR);
        m.extension("SPV_KHR_fragment_shader_barycentric");
        assert_eq!(m.insts.iter().filter(|i| i.op == op::OpCapability).count(), 2);
        let order: Vec<Section> =
            m.insts[..m.functions_start()].iter().map(|i| section(i.op)).collect();
        assert!(order.windows(2).all(|w| w[0] <= w[1]), "{order:?}");
        assert!(m.decorated(v, decoration::PerVertexKHR));
        m.undecorate(v, decoration::PerVertexKHR);
        assert!(!m.decorated(v, decoration::PerVertexKHR));
        m.decorate(v, decoration::PerVertexKHR, &[]);
        validate(&m).unwrap();
    }

    /// Strings are NUL-terminated and padded to words.
    #[test]
    fn strings_take_whole_words() {
        assert_eq!(string_words("main"), [u32::from_le_bytes(*b"main"), 0]);
        assert_eq!(string_words("abc"), [u32::from_le_bytes(*b"abc\0")]);
        assert_eq!(string(&string_words("GLSL.std.450")), ("GLSL.std.450".into(), 4));
    }
}
