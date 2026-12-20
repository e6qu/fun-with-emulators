//! Shaders rewritten so the Mac's driver can translate them: a rewrite
//! that keeps a module's meaning, made to every module before the driver
//! sees it, where MoltenVK's translation to Metal (SPIRV-Cross) writes
//! Metal its compiler refuses.
//!
//! - **Composite arguments** go through a copy in the caller: a function
//!   call's argument of an array or structure type, passed by value, is
//!   stored to a variable of the calling function's and loaded from it.
//!   SPIRV-Cross passes an array loaded from a buffer as the buffer's own
//!   array (`const device float4[2]`) where the function takes its own
//!   array type (`spvUnsafeArray<float4, 2>`), which Metal has no
//!   conversion for; a function's variable is of the function's type.
//!   An array is copied into it element by element, each taken from the
//!   composite the array was extracted from: SPIRV-Cross also takes an
//!   array member of a structure with explicit layout (a plain array in
//!   Metal) for its own array type, both when copying it whole and when
//!   keeping it as a value. (Shaders whose functions take arrays by value:
//!   naga's, which wgpu's and blade's programs, such as Zed, make.)
//! - **Whole locations** between the vertex and fragment shaders: where a
//!   vertex shader's outputs or a fragment shader's inputs split a
//!   location into components (`Component` decorations, as Mesa packs
//!   them: Zink's), the location's variables become one four-component
//!   variable of the location, copied to and from private variables of
//!   the old ones' types. SPIRV-Cross names a component's variable apart
//!   (`user(locn1_3)` for location 1's fourth) and the whole location's
//!   by the location alone (`user(locn1)`), so a fragment shader reading
//!   a component that its vertex shader writes as part of a whole
//!   location is not linked by Metal; whole on both sides, it is.
//!
//! - **Names that hide Metal's types** are renamed: a variable's debug
//!   name (`OpName`) of `sampler`, as Mesa names a sampled image (Zink's
//!   shaders: glamor's, WebKit's, Firefox's), becomes the parameter's
//!   name in Metal, where it hides the `sampler` type the next parameter
//!   is of, and Metal's compiler refuses the function. SPIRV-Cross renames
//!   the other names Metal reserves; a debug name means nothing to a
//!   shader.
//!
//! Modules are rewritten as they are made (`vkCreateShaderModule`) and
//! where a pipeline's stage has its module inline
//! (`VkShaderModuleCreateInfo` in its chain).
//!
//! A pipeline the driver refuses is noted in the trace file, when the run
//! traces to one, with each stage's entry point and SPIR-V (as the driver
//! got it, in hexadecimal words): what a translation MoltenVK gets wrong
//! looks like, for a rewrite of it. Modules are kept by handle for that
//! while the run traces to a file.

use super::chain::Copies;
use super::driver::Driver;
use super::generated::{MOST_ARGS, cmd};
use super::provoking::{read, write};
use super::spirv::{Inst, Module};
use super::spirv_grammar::{decoration, executionmodel, op, storageclass};
use super::{plain, provoking};
use crate::forklock::ForkRwLock;
use std::collections::HashMap;
use std::fmt::Write as _;

/// Modules' code as the driver got it, by handle, while the run traces to
/// a file.
// fork: a fork child never calls the driver (its first open moves it into a fresh fwe).
static KEPT: ForkRwLock<Option<HashMap<u64, Vec<u32>>>> = ForkRwLock::new(None);

/// `VkShaderModuleCreateInfo`'s structure type and size: its code's size
/// at 24, its code at 32.
const MODULE_INFO: u32 = provoking::SHADER_MODULE_INFO;
const MODULE_INFO_SIZE: usize = 40;
/// A graphics pipeline's create info: its stages' count at 20 and list at
/// 24, 144 bytes; a stage's (48 bytes) chain at 8 and module at 24. A
/// compute pipeline's create info: its stage at 24, 96 bytes.
const GRAPHICS_INFO: usize = 144;
const STAGE_INFO: usize = 48;
const COMPUTE_INFO: usize = 96;

/// Module `words` rewritten, or `None` where it needs no rewrite (or is
/// not SPIR-V fwe reads, which the driver answers as it does).
pub(super) fn rewrite(words: &[u32]) -> Option<Vec<u32>> {
    let mut m = Module::parse(words).ok()?;
    let copied = copy_composite_arguments(&mut m);
    let whole = whole_locations(&mut m);
    let renamed = metal_names(&mut m);
    (copied || whole || renamed).then(|| m.words())
}

/// The debug names SPIRV-Cross leaves as they are that hide a type of
/// Metal's where they name an entry point's parameter.
const HIDE_METAL_TYPES: [&str; 1] = ["sampler"];

/// Every debug name of [`HIDE_METAL_TYPES`] given a `_`: whether any was.
fn metal_names(m: &mut Module) -> bool {
    let mut any = false;
    for inst in m.insts.iter_mut().filter(|i| i.op == op::OpName) {
        let Some((&target, text)) = inst.operands.split_first() else { continue };
        let (name, _) = super::spirv::string(text);
        if HIDE_METAL_TYPES.contains(&name.as_str()) {
            let mut operands = vec![target];
            operands.extend(super::spirv::string_words(&format!("{name}_")));
            inst.operands = operands;
            any = true;
        }
    }
    any
}

/// An interface variable of a location split into components: its id,
/// type, scalar type, first component and components.
#[derive(Clone, Copy)]
struct Part {
    var: u32,
    ty: u32,
    scalar: u32,
    component: u32,
    count: u32,
}

/// The decorations a split location's variables can carry and keep, as
/// the whole location's: their interpolation.
const INTERPOLATION: [u32; 4] =
    [decoration::Flat, decoration::NoPerspective, decoration::Centroid, decoration::Sample];

/// Every location split into components among a vertex shader's outputs
/// or a fragment shader's inputs made whole: whether any was.
fn whole_locations(m: &mut Module) -> bool {
    let mut any = false;
    // One location at a time, each found anew in the module as it now is.
    while let Some((entry, storage, location, parts)) = split_location(m) {
        make_whole(m, &entry, storage, location, &parts);
        any = true;
    }
    any
}

/// The first location of an entry point's interface (a vertex shader's
/// outputs, a fragment shader's inputs) split into components that can be
/// made whole: the entry point, the storage class, the location and its
/// parts.
fn split_location(m: &Module) -> Option<(super::spirv::EntryPoint, u32, u32, Vec<Part>)> {
    let entries = m.entry_points();
    for e in &entries {
        let storage = match e.model {
            executionmodel::Vertex => storageclass::Output,
            executionmodel::Fragment => storageclass::Input,
            _ => continue,
        };
        let mut locations: std::collections::BTreeMap<u32, Vec<Part>> = Default::default();
        let mut unfit: Vec<u32> = Vec::new();
        for &var in &e.interface {
            let Some(pointer) =
                m.def(var).filter(|i| i.op == op::OpVariable).and_then(|i| i.result_type())
            else {
                continue;
            };
            let Some((ty, _)) = m.pointee(pointer).filter(|&(_, c)| c == storage) else { continue };
            let decorations = m.decorations(var);
            let Some(location) = decorations
                .iter()
                .find(|(d, _)| *d == decoration::Location)
                .and_then(|(_, a)| a.first().copied())
            else {
                continue;
            };
            let component = decorations
                .iter()
                .find(|(d, _)| *d == decoration::Component)
                .and_then(|(_, a)| a.first().copied())
                .unwrap_or(0);
            let kept = |d: u32| {
                d == decoration::Location
                    || d == decoration::Component
                    || d == decoration::RelaxedPrecision
                    || INTERPOLATION.contains(&d)
            };
            let shape = scalar_and_count(m, ty);
            let shared = entries.iter().filter(|o| o.interface.contains(&var)).count() > 1;
            match shape {
                Some((scalar, count)) if !shared && decorations.iter().all(|(d, _)| kept(*d)) => {
                    locations.entry(location).or_default().push(Part {
                        var,
                        ty,
                        scalar,
                        component,
                        count,
                    })
                }
                _ => unfit.push(location),
            }
        }
        for (location, parts) in locations {
            if unfit.contains(&location) || parts.iter().all(|p| p.component == 0) {
                continue;
            }
            let interpolation = |v: u32| -> Vec<u32> {
                let mut d: Vec<u32> = m
                    .decorations(v)
                    .iter()
                    .map(|(d, _)| *d)
                    .filter(|d| INTERPOLATION.contains(d))
                    .collect();
                d.sort_unstable();
                d
            };
            let first = &parts[0];
            let mut covered = 0u32;
            let fits = parts.iter().all(|p| {
                let bits = ((1u32 << p.count) - 1) << p.component;
                let free = covered & bits == 0;
                covered |= bits;
                free && p.component + p.count <= 4
                    && p.scalar == first.scalar
                    && interpolation(p.var) == interpolation(first.var)
            });
            if fits {
                return Some((e.clone(), storage, location, parts));
            }
        }
    }
    None
}

/// A 32-bit scalar or vector type's scalar type and components.
fn scalar_and_count(m: &Module, ty: u32) -> Option<(u32, u32)> {
    let i = m.def(ty)?;
    let scalar = |t: u32| {
        m.def(t).is_some_and(|s| {
            (s.op == op::OpTypeFloat || s.op == op::OpTypeInt) && s.args().first() == Some(&32)
        })
    };
    match i.op {
        op::OpTypeFloat | op::OpTypeInt if scalar(ty) => Some((ty, 1)),
        op::OpTypeVector if scalar(i.args()[0]) && i.args()[1] <= 4 => {
            Some((i.args()[0], i.args()[1]))
        }
        _ => None,
    }
}

/// Location `location`'s `parts` in `entry`'s interface (of `storage`)
/// made one four-component variable, copied from at the entry point's
/// start (inputs) or to at each of its returns (outputs) through private
/// variables of the parts' types.
fn make_whole(
    m: &mut Module,
    entry: &super::spirv::EntryPoint,
    storage: u32,
    location: u32,
    parts: &[Part],
) {
    let scalar = parts[0].scalar;
    // Global declarations first: they move the functions.
    let vec4 = m.type_vector(scalar, 4);
    let whole_pointer = m.type_pointer(storage, vec4);
    let whole = m.variable(whole_pointer, storage);
    m.decorate(whole, decoration::Location, &[location]);
    let interpolation: Vec<u32> = m
        .decorations(parts[0].var)
        .iter()
        .map(|(d, _)| *d)
        .filter(|d| INTERPOLATION.contains(d))
        .collect();
    for d in interpolation {
        m.decorate(whole, d, &[]);
    }
    let zero = m.constant_null(scalar);
    let privates: Vec<u32> = parts
        .iter()
        .map(|p| {
            let pointer = m.type_pointer(storageclass::Private, p.ty);
            m.variable(pointer, storageclass::Private)
        })
        .collect();
    // The parts' uses made the private variables', and access chains of
    // them private pointers.
    let functions = m.functions_start()..=m.insts.len() - 1;
    for (p, &private) in parts.iter().zip(&privates) {
        m.replace_uses_in(p.var, private, functions.clone());
    }
    let mut private_pointers: Vec<u32> = privates.clone();
    let mut chains: Vec<(u32, u32)> = Vec::new();
    for i in &m.insts[m.functions_start()..] {
        if (i.op == op::OpAccessChain || i.op == op::OpInBoundsAccessChain)
            && private_pointers.contains(&i.operands[2])
        {
            chains.push((i.operands[1], i.operands[0]));
            private_pointers.push(i.operands[1]);
        }
    }
    let retyped: Vec<(u32, u32)> = chains
        .iter()
        .map(|&(id, old)| {
            let pointee = m.pointee(old).map_or(old, |(t, _)| t);
            (id, m.type_pointer(storageclass::Private, pointee))
        })
        .collect();
    for (id, ty) in retyped {
        if let Some(i) = m.insts.iter_mut().find(|i| i.result_id() == Some(id)) {
            i.operands[0] = ty;
        }
    }
    // The parts gone: their variables, names and decorations.
    let gone: Vec<u32> = parts.iter().map(|p| p.var).collect();
    let end = m.functions_start();
    let mut at = 0;
    let mut kept_end = end;
    while at < kept_end {
        let i = &m.insts[at];
        let names_gone = match i.op {
            op::OpVariable => i.operands.get(1).is_some_and(|v| gone.contains(v)),
            op::OpDecorate | op::OpName | op::OpDecorateString => {
                i.operands.first().is_some_and(|v| gone.contains(v))
            }
            _ => false,
        };
        if names_gone {
            m.insts.remove(at);
            kept_end -= 1;
        } else {
            at += 1;
        }
    }
    // The entry point's interface: the whole variable for the parts (and
    // the private ones, which SPIR-V 1.4 lists too).
    let listed_privates = m.header[1] >= 0x0001_0400;
    for i in &mut m.insts {
        if i.op != op::OpEntryPoint || i.operands.get(1) != Some(&entry.function) {
            continue;
        }
        let (_, used) = super::spirv::string(&i.operands[2..]);
        let head = i.operands[..2 + used].to_vec();
        let mut ids: Vec<u32> =
            i.operands[2 + used..].iter().copied().filter(|v| !gone.contains(v)).collect();
        ids.push(whole);
        if listed_privates {
            ids.extend(&privates);
        }
        i.operands = head.into_iter().chain(ids).collect();
    }
    // The copies.
    let load = |m: &mut Module, ty: u32, from: u32| {
        let id = m.id();
        (id, Inst::new(op::OpLoad, [ty, id, from]))
    };
    if storage == storageclass::Input {
        let Some(mut at) = m.function_entry(entry.function) else { return };
        let (all, inst) = load(m, vec4, whole);
        m.insts.insert(at, inst);
        at += 1;
        for (p, &private) in parts.iter().zip(&privates) {
            let value = m.id();
            let take = if p.count == 1 {
                Inst::new(op::OpCompositeExtract, [p.scalar, value, all, p.component])
            } else {
                let mut operands = vec![p.ty, value, all, all];
                operands.extend(p.component..p.component + p.count);
                Inst::new(op::OpVectorShuffle, operands)
            };
            m.insts.insert(at, take);
            m.insts.insert(at + 1, Inst::new(op::OpStore, [private, value]));
            at += 2;
        }
    } else {
        let Some(range) = m.function(entry.function) else { return };
        let returns: Vec<usize> = range.filter(|&k| m.insts[k].op == op::OpReturn).collect();
        for &ret in returns.iter().rev() {
            let mut code = Vec::new();
            let mut constituents = Vec::new();
            let mut component = 0;
            while component < 4 {
                match parts.iter().zip(&privates).find(|(p, _)| p.component == component) {
                    Some((p, &private)) => {
                        let (value, inst) = load(m, p.ty, private);
                        code.push(inst);
                        constituents.push(value);
                        component += p.count;
                    }
                    None => {
                        constituents.push(zero);
                        component += 1;
                    }
                }
            }
            let all = m.id();
            let mut operands = vec![vec4, all];
            operands.extend(constituents);
            code.push(Inst::new(op::OpCompositeConstruct, operands));
            code.push(Inst::new(op::OpStore, [whole, all]));
            for (k, inst) in code.into_iter().enumerate() {
                m.insts.insert(ret + k, inst);
            }
        }
    }
}

/// An element of an array an argument copy writes one by one: its indices
/// in the array (and as constants' ids), its type and the type of a
/// pointer to it in a function's variable.
struct Leaf {
    path: Vec<u32>,
    indices: Vec<u32>,
    ty: u32,
    pointer: u32,
}

/// The elements of array type `t` that are not themselves arrays (of a
/// constant length), each by its indices, with its type; `None` where `t`
/// is not an array of a constant length (one a specialization constant
/// sizes is copied whole).
fn array_leaves(m: &Module, t: u32) -> Option<Vec<(Vec<u32>, u32)>> {
    let def = m.def(t)?;
    if def.op != op::OpTypeArray {
        return None;
    }
    let (element, length) = (def.operands[1], def.operands[2]);
    let len = m.def(length).filter(|c| c.op == op::OpConstant)?.operands[2];
    let inner = array_leaves(m, element);
    let mut out = Vec::new();
    for i in 0..len {
        match &inner {
            Some(each) => out.extend(each.iter().map(|(p, ty)| ([&[i][..], p].concat(), *ty))),
            None => out.push((vec![i], element)),
        }
    }
    Some(out)
}

/// Every function call's composite arguments passed through a variable of
/// the calling function's (but those loaded from one already): whether any
/// was.
fn copy_composite_arguments(m: &mut Module) -> bool {
    let composite: Vec<u32> = m
        .insts
        .iter()
        .filter(|i| i.op == op::OpTypeArray || i.op == op::OpTypeStruct)
        .filter_map(Inst::result_id)
        .collect();
    let type_of: HashMap<u32, u32> =
        m.insts.iter().filter_map(|i| Some((i.result_id()?, i.result_type()?))).collect();
    // Function variables: loads from them are copies already.
    let locals: Vec<u32> = m
        .insts
        .iter()
        .filter(|i| i.op == op::OpVariable && i.operands.get(2) == Some(&storageclass::Function))
        .filter_map(Inst::result_id)
        .collect();
    let copied = |m: &Module, a: u32| {
        m.def(a).is_some_and(|i| i.op == op::OpLoad && locals.contains(&i.operands[2]))
    };
    // Each call's composite arguments: the call's result, the argument's
    // place among its operands (result type, result, function, then the
    // arguments) and its type.
    let mut args: Vec<(u32, usize, u32)> = Vec::new();
    for i in m.insts.iter().filter(|i| i.op == op::OpFunctionCall) {
        for (n, &a) in i.operands.iter().enumerate().skip(3) {
            if let Some(&t) = type_of.get(&a)
                && composite.contains(&t)
                && !copied(m, a)
            {
                args.push((i.operands[1], n, t));
            }
        }
    }
    if args.is_empty() {
        return false;
    }
    // The variables' pointer types, and for an array its elements' and
    // their indices, declared before any place is taken (a declaration
    // moves the functions).
    let pointers: HashMap<u32, u32> =
        args.iter().map(|&(_, _, t)| (t, m.type_pointer(storageclass::Function, t))).collect();
    let mut leaves: HashMap<u32, Vec<Leaf>> = HashMap::new();
    for &(_, _, t) in &args {
        if leaves.contains_key(&t) {
            continue;
        }
        let Some(paths) = array_leaves(m, t) else { continue };
        let each = paths
            .into_iter()
            .map(|(path, ty)| Leaf {
                indices: path.iter().map(|&i| m.constant_u32(i)).collect(),
                path,
                ty,
                pointer: m.type_pointer(storageclass::Function, ty),
            })
            .collect();
        leaves.insert(t, each);
    }
    let functions: Vec<u32> =
        m.insts.iter().filter(|i| i.op == op::OpFunction).filter_map(Inst::result_id).collect();
    for f in functions {
        let Some(range) = m.function(f) else { continue };
        let calls: Vec<(usize, usize, u32)> = range
            .filter_map(|at| {
                let i = &m.insts[at];
                (i.op == op::OpFunctionCall).then(|| i.operands[1]).map(|call| (at, call))
            })
            .flat_map(|(at, call)| {
                args.iter().filter(move |a| a.0 == call).map(move |&(_, n, t)| (at, n, t))
            })
            .collect();
        if calls.is_empty() {
            continue;
        }
        // From the last, so the places of those before stay; a call's
        // arguments after its first have it on by the copies put before
        // it.
        let mut variables = Vec::new();
        let mut before = (usize::MAX, 0);
        for &(at, n, t) in calls.iter().rev() {
            if before.0 != at {
                before = (at, 0);
            }
            let call = at + before.1;
            let pointer = pointers[&t];
            let (var, loaded) = (m.id(), m.id());
            let value = m.insts[call].operands[n];
            m.insts[call].operands[n] = loaded;
            // An array element by element, each from the composite the
            // value was taken from (through every extraction) and into the
            // variable: SPIRV-Cross takes an array that is a member of a
            // structure with explicit layout (a plain array in Metal) for
            // its own array type, whether copied whole
            // (`spvArrayCopyFromStackToStack(v, s._m4.elements)`) or kept
            // as a value (`spvUnsafeArray<T, 2> a = s._m4;`).
            let mut copy = Vec::new();
            match leaves.get(&t) {
                Some(each) => {
                    let (mut root, mut prefix) = (value, Vec::new());
                    while let Some(d) = m.def(root).filter(|d| d.op == op::OpCompositeExtract) {
                        prefix = [&d.operands[3..], &prefix[..]].concat();
                        root = d.operands[2];
                    }
                    for leaf in each {
                        let (element, place) = (m.id(), m.id());
                        let mut extract = vec![leaf.ty, element, root];
                        extract.extend(&prefix);
                        extract.extend(&leaf.path);
                        copy.push(Inst::new(op::OpCompositeExtract, extract));
                        let mut chain = vec![leaf.pointer, place, var];
                        chain.extend(&leaf.indices);
                        copy.push(Inst::new(op::OpAccessChain, chain));
                        copy.push(Inst::new(op::OpStore, [place, element]));
                    }
                }
                None => copy.push(Inst::new(op::OpStore, [var, value])),
            }
            copy.push(Inst::new(op::OpLoad, [t, loaded, var]));
            before.1 += copy.len();
            m.insts.splice(at..at, copy);
            variables.push(Inst::new(op::OpVariable, [pointer, var, storageclass::Function]));
        }
        // The variables among the first of the function's first block.
        let Some(entry) = m.function_entry(f) else { continue };
        for v in variables {
            m.insts.insert(entry, v);
        }
    }
    true
}

/// `vkCreateShaderModule(device, info, allocator, module)`: the module
/// rewritten where it needs it, then made as fwe makes modules for the
/// device.
pub(super) fn create_module(driver: &Driver, w: &[u64; MOST_ARGS]) -> Result<u64, i32> {
    let size: u64 = Copies::default().read(w[1] + 24)?;
    let code: u64 = Copies::default().read(w[1] + 32)?;
    let words = provoking::guest_words(code, size);
    let fixed = rewrite(&words);
    let kept = crate::trace::to_a_file().then(|| fixed.clone().unwrap_or_else(|| words.clone()));
    let r = if provoking::marked(w[0]) {
        provoking::create_module(driver, w, fixed.unwrap_or(words))
    } else {
        match fixed {
            Some(fixed) => create_from(driver, w, &fixed),
            None => plain(driver, cmd::vkCreateShaderModule, w),
        }
    }?;
    if let Some(kept) = kept
        && r as u32 as i32 == super::result::SUCCESS
        && let Ok(module) = Copies::default().read::<u64>(w[3])
    {
        write(&KEPT).get_or_insert_default().insert(module, kept);
    }
    Ok(r)
}

/// `vkDestroyShaderModule(device, module, allocator)`'s module forgotten.
pub(super) fn destroy_module(module: u64) {
    if let Some(kept) = write(&KEPT).as_mut() {
        kept.remove(&module);
    }
}

/// Note in the trace file that the driver refused the pipelines of
/// `count` create infos at `infos` (as it got them) with `r`: each
/// stage's entry point and code.
pub(super) fn refused(r: u64, infos: *const u8, count: usize, graphics: bool) {
    if !crate::trace::to_a_file() || r as u32 as i32 >= 0 {
        return;
    }
    let mut text = format!("vulkan: the driver refused pipelines (VkResult {})", r as u32 as i32);
    let copies = Copies::default();
    let kept = read(&KEPT);
    for i in 0..count {
        // Each pipeline's stages: a graphics pipeline's list, a compute
        // pipeline's one.
        let (stages, n) = if graphics {
            let info = infos as u64 + (i * GRAPHICS_INFO) as u64;
            let n = copies.read::<u32>(info + 20).unwrap_or(0).min(16) as usize;
            (copies.read::<u64>(info + 24).unwrap_or(0), n)
        } else {
            (infos as u64 + (i * COMPUTE_INFO) as u64 + 24, 1)
        };
        for k in 0..n {
            let stage = stages + (k * STAGE_INFO) as u64;
            let kind = copies.read::<u32>(stage + 20).unwrap_or(0);
            let module = copies.read::<u64>(stage + 24).unwrap_or(0);
            let name = copies.read::<u64>(stage + 32).ok().and_then(|p| {
                copies.read_bytes(p, 256).ok().or_else(|| crate::uaccess::read_cstr(p, 256).ok())
            });
            let name = name.map(|n| {
                let end = n.iter().position(|&b| b == 0).unwrap_or(n.len());
                String::from_utf8_lossy(&n[..end]).into_owned()
            });
            let words = if module != 0 {
                kept.as_ref().and_then(|m| m.get(&module).cloned())
            } else {
                inline_words(&copies, stage)
            };
            let _ =
                write!(text, "\n  pipeline {i} stage {kind:#x} {:?}:", name.unwrap_or_default());
            match words {
                Some(words) => {
                    for (j, w) in words.iter().enumerate() {
                        let _ = write!(text, "{}{w:08x}", if j % 16 == 0 { "\n    " } else { " " });
                    }
                }
                None => text.push_str(" (code not kept)"),
            }
        }
    }
    crate::trace::note_to_file(&text);
}

/// The code of stage create info `stage`'s inline module, if it has one.
fn inline_words(copies: &Copies, stage: u64) -> Option<Vec<u32>> {
    let mut at: u64 = copies.read(stage + 8).ok()?;
    for _ in 0..256 {
        if at == 0 {
            return None;
        }
        let header: [u64; 2] = copies.read(at).ok()?;
        if header[0] as u32 == MODULE_INFO {
            let size: u64 = copies.read(at + 24).ok()?;
            let code: u64 = copies.read(at + 32).ok()?;
            let bytes = copies.read_bytes(code, size.min(64 << 20) as usize).ok()?;
            return Some(bytes.as_chunks::<4>().0.iter().map(|c| u32::from_le_bytes(*c)).collect());
        }
        at = header[1];
    }
    None
}

/// `vkCreateShaderModule(device, info, allocator, module)` as the driver
/// has it, of `words` in place of the guest's code.
pub(super) fn create_from(
    driver: &Driver,
    w: &[u64; MOST_ARGS],
    words: &[u32],
) -> Result<u64, i32> {
    let mut copies = Copies::default();
    let info = copies.structure(w[1], MODULE_INFO_SIZE)?;
    // SAFETY: [ptr] `info` is fwe's copy of a `VkShaderModuleCreateInfo`;
    // `words` outlive the call.
    unsafe {
        info.add(24).cast::<u64>().write((words.len() * 4) as u64);
        info.add(32).cast::<u64>().write(words.as_ptr() as u64);
    }
    let mut c = *w;
    c[1] = info as u64;
    plain(driver, cmd::vkCreateShaderModule, &c)
}

/// `vkCreateGraphicsPipelines` and `vkCreateComputePipelines(device,
/// cache, count, infos, allocator, pipelines)`: the stages' inline modules
/// rewritten where they need it.
pub(super) fn create_pipelines(
    driver: &Driver,
    index: usize,
    w: &[u64; MOST_ARGS],
) -> Result<u64, i32> {
    let graphics = index == cmd::vkCreateGraphicsPipelines;
    if graphics && provoking::marked(w[0]) {
        return provoking::create_pipelines(driver, w);
    }
    let count = w[2] as usize;
    if count == 0 || count > 4096 {
        return plain(driver, index, w);
    }
    let size = if graphics { GRAPHICS_INFO } else { COMPUTE_INFO };
    let mut copies = Copies::default();
    let infos = copies.structure(w[3], size * count)?;
    let mut c = *w;
    if inline_modules(infos, count, graphics, &mut copies)? {
        c[3] = infos as u64;
    }
    let r = plain(driver, index, &c)?;
    refused(r, c[3] as *const u8, count, graphics);
    Ok(r)
}

/// The inline modules of `count` pipeline create infos at `infos` (fwe's
/// copies, graphics or compute) rewritten where they need it, in copies of
/// their stages and chains: whether any was.
pub(super) fn inline_modules(
    infos: *mut u8,
    count: usize,
    graphics: bool,
    copies: &mut Copies,
) -> Result<bool, i32> {
    let mut any = false;
    for i in 0..count {
        if graphics {
            // SAFETY: [ptr] `infos` holds `count` copies of graphics create
            // infos.
            let info = unsafe { infos.add(i * GRAPHICS_INFO) };
            // SAFETY: [ptr] as above.
            let (n, list) = unsafe {
                (
                    info.add(20).cast::<u32>().read().min(16) as usize,
                    info.add(24).cast::<u64>().read(),
                )
            };
            if n == 0 || list == 0 {
                continue;
            }
            let stages = copies.structure(list, STAGE_INFO * n)?;
            let mut changed = false;
            for k in 0..n {
                // SAFETY: [ptr] `stages` holds `n` copies of stage create
                // infos.
                changed |= inline_module(unsafe { stages.add(k * STAGE_INFO) }, copies)?;
            }
            if changed {
                // SAFETY: [ptr] as above.
                unsafe { info.add(24).cast::<u64>().write(stages as u64) };
                any = true;
            }
        } else {
            // SAFETY: [ptr] `infos` holds `count` copies of compute create
            // infos, each with its stage at 24.
            any |= inline_module(unsafe { infos.add(i * COMPUTE_INFO + 24) }, copies)?;
        }
    }
    Ok(any)
}

/// Stage create info `stage` (fwe's copy): its inline module rewritten, in
/// a copy of its chain, where it needs it.
fn inline_module(stage: *mut u8, copies: &mut Copies) -> Result<bool, i32> {
    // SAFETY: [ptr] `stage` is fwe's copy of a stage create info.
    let (next, module) =
        unsafe { (stage.add(8).cast::<u64>().read(), stage.add(24).cast::<u64>().read()) };
    if module != 0 || next == 0 {
        return Ok(false);
    }
    // The module's create info in the stage's chain.
    let mut at = next;
    let mut found = None;
    for _ in 0..256 {
        if at == 0 {
            break;
        }
        let header: [u64; 2] = copies.read(at)?;
        if header[0] as u32 == MODULE_INFO {
            found = Some(at);
            break;
        }
        at = header[1];
    }
    let Some(found) = found else { return Ok(false) };
    let size: u64 = copies.read(found + 24)?;
    let code: u64 = copies.read(found + 32)?;
    let bytes = copies.read_bytes(code, size.min(64 << 20) as usize)?;
    let words: Vec<u32> = bytes.as_chunks::<4>().0.iter().map(|c| u32::from_le_bytes(*c)).collect();
    let Some(fixed) = rewrite(&words) else { return Ok(false) };
    let chain = copies.chain(next, |_| true)?;
    let Some(info) = provoking::find_copy(chain, MODULE_INFO) else { return Ok(false) };
    let fixed: Vec<u8> = fixed.iter().flat_map(|w| w.to_ne_bytes()).collect();
    let kept = copies.bytes(&fixed);
    // SAFETY: [ptr] `info` is fwe's copy of the module's create info, `stage`
    // of the stage's; `kept` lives as long as `copies`.
    unsafe {
        info.add(24).cast::<u64>().write(fixed.len() as u64);
        info.add(32).cast::<u64>().write(kept as u64);
        stage.add(8).cast::<u64>().write(chain);
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assemble(source: &str) -> Vec<u32> {
        let dir = std::env::temp_dir();
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let src = dir.join(format!("fwe-fixes-asm-{}-{n}.spvasm", std::process::id()));
        let out = src.with_extension("spv");
        std::fs::write(&src, source).unwrap();
        let run = std::process::Command::new("spirv-as")
            .args(["--target-env", "vulkan1.1", "-o"])
            .arg(&out)
            .arg(&src)
            .output()
            .expect("spirv-as (Khronos' SPIRV-Tools) runs the SPIR-V tests");
        assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stderr));
        let bytes = std::fs::read(&out).unwrap();
        let _ = std::fs::remove_file(&src);
        let _ = std::fs::remove_file(&out);
        bytes.as_chunks::<4>().0.iter().map(|c| u32::from_le_bytes(*c)).collect()
    }

    /// spirv-val's verdict on `words`, and (where MoltenVK's converter is
    /// installed) whether Metal's compiler takes MoltenVK's translation.
    fn check(words: &[u32]) -> (bool, Option<bool>, String) {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("fwe-fixes-check-{}-{n}.spv", std::process::id()));
        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        std::fs::write(&path, bytes).unwrap();
        let val = std::process::Command::new("spirv-val")
            .args(["--target-env", "vulkan1.1"])
            .arg(&path)
            .output()
            .expect("spirv-val runs the SPIR-V tests");
        let said = String::from_utf8_lossy(&val.stderr).into_owned();
        // MoltenVK's converter, where it is installed (a Mac's Homebrew).
        let converted = std::process::Command::new("MoltenVKShaderConverter")
            .arg("-si")
            .arg(&path)
            .arg("-mo")
            .arg(path.with_extension("metal"))
            .output()
            .ok();
        let metal = converted
            .as_ref()
            .map(|o| o.status.success() && !String::from_utf8_lossy(&o.stdout).contains("failed"));
        let said = match converted {
            Some(o) => said + &String::from_utf8_lossy(&o.stdout),
            None => said,
        };
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("metal"));
        (val.status.success(), metal, said)
    }

    /// An array of a buffer's structure passed to a function that takes it
    /// by value, as naga writes it.
    const ARRAY_ARGUMENT: &str = "
               OpCapability Shader
               OpMemoryModel Logical GLSL450
               OpEntryPoint Vertex %main \"main\" %pos %vid
               OpDecorate %pos BuiltIn Position
               OpDecorate %vid BuiltIn VertexIndex
               OpDecorate %arr ArrayStride 16
               OpMemberDecorate %S 0 Offset 0
               OpDecorate %rt ArrayStride 32
               OpMemberDecorate %B 0 Offset 0
               OpDecorate %B Block
               OpDecorate %buf DescriptorSet 0
               OpDecorate %buf Binding 0
               OpDecorate %buf NonWritable
       %void = OpTypeVoid
     %fnvoid = OpTypeFunction %void
      %float = OpTypeFloat 32
         %v4 = OpTypeVector %float 4
       %uint = OpTypeInt 32 0
        %int = OpTypeInt 32 1
      %uint2 = OpConstant %uint 2
        %arr = OpTypeArray %v4 %uint2
          %S = OpTypeStruct %arr
         %rt = OpTypeRuntimeArray %S
          %B = OpTypeStruct %rt
      %ptr_B = OpTypePointer StorageBuffer %B
        %buf = OpVariable %ptr_B StorageBuffer
    %ptr_arr = OpTypePointer StorageBuffer %arr
    %ptr_out = OpTypePointer Output %v4
        %pos = OpVariable %ptr_out Output
     %ptr_in = OpTypePointer Input %int
        %vid = OpVariable %ptr_in Input
       %int0 = OpConstant %int 0
      %fnarr = OpTypeFunction %v4 %arr
          %f = OpFunction %v4 None %fnarr
          %x = OpFunctionParameter %arr
         %fl = OpLabel
         %x0 = OpCompositeExtract %v4 %x 0
         %x1 = OpCompositeExtract %v4 %x 1
          %r = OpFAdd %v4 %x0 %x1
               OpReturnValue %r
               OpFunctionEnd
       %main = OpFunction %void None %fnvoid
         %ml = OpLabel
          %i = OpLoad %int %vid
          %p = OpAccessChain %ptr_arr %buf %int0 %i %int0
          %a = OpLoad %arr %p
          %v = OpFunctionCall %v4 %f %a
               OpStore %pos %v
               OpReturn
               OpFunctionEnd
";

    /// The array argument goes through a variable of the caller's; the
    /// module stays valid, and Metal's compiler takes MoltenVK's
    /// translation of it, which it refuses without the rewrite.
    #[test]
    fn an_array_argument_goes_through_a_copy() {
        let words = assemble(ARRAY_ARGUMENT);
        let (valid, metal, said) = check(&words);
        assert!(valid, "{said}");
        assert_ne!(metal, Some(true), "MoltenVK translates the pattern now: {said}");
        let fixed = rewrite(&words).expect("rewritten");
        let (valid, metal, said) = check(&fixed);
        assert!(valid, "{said}");
        assert_ne!(metal, Some(false), "{said}");
        let m = Module::parse(&fixed).unwrap();
        let locals = m
            .insts
            .iter()
            .filter(|i| {
                i.op == op::OpVariable && i.operands.get(2) == Some(&storageclass::Function)
            })
            .count();
        assert_eq!(locals, 1);
        // Rewritten once: what it made needs no more.
        assert_eq!(rewrite(&fixed), None);
    }

    /// An array that is a member of a structure with explicit layout,
    /// taken from a value of the structure and passed by value (as naga
    /// writes Zed's `vs_quad`): the copy is made element by element, which
    /// Metal's compiler takes, where a whole array's copy (SPIRV-Cross's
    /// `spvArrayCopyFromStackToStack(v, s._m0.elements)`) it refuses.
    #[test]
    fn an_array_member_argument_is_copied_element_by_element() {
        let source = ARRAY_ARGUMENT
            .replace(
                "%p = OpAccessChain %ptr_arr %buf %int0 %i %int0\n          %a = OpLoad %arr %p",
                "%p = OpAccessChain %ptr_S %buf %int0 %i\n          %s = OpLoad %S %p\n          \
                 %a = OpCompositeExtract %arr %s 0",
            )
            .replace(
                "%ptr_arr = OpTypePointer StorageBuffer %arr",
                "%ptr_S = OpTypePointer StorageBuffer %S",
            );
        let words = assemble(&source);
        let fixed = rewrite(&words).expect("rewritten");
        let (valid, metal, said) = check(&fixed);
        assert!(valid, "{said}");
        assert_ne!(metal, Some(false), "{said}");
        let m = Module::parse(&fixed).unwrap();
        let stores = m.insts.iter().filter(|i| i.op == op::OpStore).count();
        // Two elements, and the shader's own output.
        assert_eq!(stores, 3);
        assert_eq!(rewrite(&fixed), None);
    }

    /// A call with two array arguments (as naga's shaders make: Zed's):
    /// each goes through a variable of its own.
    #[test]
    fn a_calls_array_arguments_each_go_through_a_copy() {
        let source = ARRAY_ARGUMENT
            .replace("%fnarr = OpTypeFunction %v4 %arr", "%fnarr = OpTypeFunction %v4 %arr %arr")
            .replace(
                "%x = OpFunctionParameter %arr",
                "%x = OpFunctionParameter %arr\n          %y = OpFunctionParameter %arr",
            )
            .replace("%x1 = OpCompositeExtract %v4 %x 1", "%x1 = OpCompositeExtract %v4 %y 1")
            .replace("%v = OpFunctionCall %v4 %f %a", "%v = OpFunctionCall %v4 %f %a %a");
        let words = assemble(&source);
        let fixed = rewrite(&words).expect("rewritten");
        let (valid, metal, said) = check(&fixed);
        assert!(valid, "{said}");
        assert_ne!(metal, Some(false), "{said}");
        let m = Module::parse(&fixed).unwrap();
        let locals = m
            .insts
            .iter()
            .filter(|i| {
                i.op == op::OpVariable && i.operands.get(2) == Some(&storageclass::Function)
            })
            .count();
        assert_eq!(locals, 2);
        let call = m.insts.iter().find(|i| i.op == op::OpFunctionCall).unwrap();
        assert_ne!(call.operands[2], call.operands[3], "each argument its own copy");
        assert_eq!(rewrite(&fixed), None);
    }

    /// A fragment shader reading location 1 as two components and its
    /// fourth (a projected texture lookup's coordinates, as Zink's
    /// shaders for Extreme Tux Racer read them).
    const SPLIT_INPUT: &str = "
               OpCapability Shader
               OpMemoryModel Logical GLSL450
               OpEntryPoint Fragment %main \"main\" %xy %q %col
               OpExecutionMode %main OriginUpperLeft
               OpDecorate %xy Location 1
               OpDecorate %q Location 1
               OpDecorate %q Component 3
               OpDecorate %col Location 0
       %void = OpTypeVoid
     %fnvoid = OpTypeFunction %void
      %float = OpTypeFloat 32
         %v2 = OpTypeVector %float 2
         %v4 = OpTypeVector %float 4
     %pin_v2 = OpTypePointer Input %v2
      %pin_f = OpTypePointer Input %float
    %pout_v4 = OpTypePointer Output %v4
         %xy = OpVariable %pin_v2 Input
          %q = OpVariable %pin_f Input
        %col = OpVariable %pout_v4 Output
       %uint = OpTypeInt 32 0
      %uint1 = OpConstant %uint 1
        %one = OpConstant %float 1
       %main = OpFunction %void None %fnvoid
          %l = OpLabel
         %py = OpAccessChain %pin_f %xy %uint1
          %y = OpLoad %float %py
          %a = OpLoad %v2 %xy
          %b = OpLoad %float %q
          %c = OpCompositeExtract %float %a 0
          %e = OpCompositeConstruct %v4 %c %y %b %one
               OpStore %col %e
               OpReturn
               OpFunctionEnd
";

    /// A vertex shader writing location 1 split: two components and its
    /// fourth.
    const SPLIT_OUTPUT: &str = "
               OpCapability Shader
               OpMemoryModel Logical GLSL450
               OpEntryPoint Vertex %main \"main\" %xy %q %pos
               OpDecorate %xy Location 1
               OpDecorate %q Location 1
               OpDecorate %q Component 3
               OpDecorate %pos BuiltIn Position
       %void = OpTypeVoid
     %fnvoid = OpTypeFunction %void
      %float = OpTypeFloat 32
         %v2 = OpTypeVector %float 2
         %v4 = OpTypeVector %float 4
    %pout_v2 = OpTypePointer Output %v2
     %pout_f = OpTypePointer Output %float
    %pout_v4 = OpTypePointer Output %v4
         %xy = OpVariable %pout_v2 Output
          %q = OpVariable %pout_f Output
        %pos = OpVariable %pout_v4 Output
       %uint = OpTypeInt 32 0
      %uint0 = OpConstant %uint 0
        %one = OpConstant %float 1
      %half = OpConstant %float 0.5
       %v2c = OpConstantComposite %v2 %one %half
       %v4c = OpConstantComposite %v4 %one %half %one %one
       %main = OpFunction %void None %fnvoid
          %l = OpLabel
               OpStore %xy %v2c
         %px = OpAccessChain %pout_f %xy %uint0
               OpStore %px %half
               OpStore %q %one
               OpStore %pos %v4c
               OpReturn
               OpFunctionEnd
";

    /// MoltenVK's Metal for `words`: what its converter wrote, where it is
    /// installed.
    fn metal_of(words: &[u32]) -> Option<String> {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("fwe-fixes-msl-{}-{n}.spv", std::process::id()));
        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        std::fs::write(&path, bytes).unwrap();
        let out = path.with_extension("metal");
        let ran = std::process::Command::new("MoltenVKShaderConverter")
            .arg("-si")
            .arg(&path)
            .arg("-mo")
            .arg(&out)
            .output()
            .ok();
        let metal = ran.and_then(|_| std::fs::read_to_string(&out).ok());
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&out);
        metal
    }

    /// A location split among a fragment shader's inputs is read whole,
    /// and its parts' values are the whole's components: Metal's
    /// translation names it by the location alone, as a vertex shader's
    /// whole output is.
    #[test]
    fn a_split_fragment_input_is_read_whole() {
        let words = assemble(SPLIT_INPUT);
        if let Some(msl) = metal_of(&words) {
            assert!(
                msl.contains("user(locn1_3)"),
                "MoltenVK names components apart no more: {msl}"
            );
        }
        let fixed = rewrite(&words).expect("rewritten");
        let (valid, metal, said) = check(&fixed);
        assert!(valid, "{said}");
        assert_ne!(metal, Some(false), "{said}");
        if let Some(msl) = metal_of(&fixed) {
            assert!(msl.contains("float4") && msl.contains("[[user(locn1)]]"), "{msl}");
            assert!(!msl.contains("locn1_"), "{msl}");
        }
        let m = Module::parse(&fixed).unwrap();
        let inputs = m.globals(storageclass::Input);
        assert_eq!(inputs.len(), 1, "one whole input");
        assert!(!m.decorated(inputs[0], decoration::Component));
        assert_eq!(rewrite(&fixed), None, "made whole once");
    }

    /// A location split among a vertex shader's outputs is written whole,
    /// from its parts' values, at the shader's end.
    #[test]
    fn a_split_vertex_output_is_written_whole() {
        let fixed = rewrite(&assemble(SPLIT_OUTPUT)).expect("rewritten");
        let (valid, metal, said) = check(&fixed);
        assert!(valid, "{said}");
        assert_ne!(metal, Some(false), "{said}");
        if let Some(msl) = metal_of(&fixed) {
            assert!(msl.contains("[[user(locn1)]]") && !msl.contains("locn1_"), "{msl}");
        }
        let m = Module::parse(&fixed).unwrap();
        let outputs: Vec<u32> = m
            .globals(storageclass::Output)
            .into_iter()
            .filter(|&v| !m.decorated(v, decoration::BuiltIn))
            .collect();
        assert_eq!(outputs.len(), 1, "one whole output");
        // Written at the end, from the parts: (0.5, 0.5, 0, 1).
        let main = m.entry_points()[0].function;
        let body = m.function(main).unwrap();
        let ret = body.clone().rfind(|&k| m.insts[k].op == op::OpReturn).unwrap();
        assert_eq!(m.insts[ret - 1].op, op::OpStore);
        assert_eq!(m.insts[ret - 1].operands[0], outputs[0]);
        assert_eq!(m.insts[ret - 2].op, op::OpCompositeConstruct);
        assert_eq!(m.insts[ret - 2].operands.len(), 5, "vec2, null, float");
    }

    /// A stage's inline module is found in its chain, past a structure of
    /// another type, and its code read from fwe's copies.
    #[test]
    fn a_stages_inline_code_is_found() {
        let mut copies = Copies::default();
        let words = [0x0723_0203u32, 0x0001_0000, 0, 5, 0];
        let code: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let code = copies.bytes(&code) as u64;
        let mut module = [0u64; 5];
        module[0] = u64::from(MODULE_INFO);
        module[3] = 20;
        module[4] = code;
        let module: Vec<u8> = module.iter().flat_map(|w| w.to_ne_bytes()).collect();
        let module = copies.bytes(&module) as u64;
        // Another structure (a subgroup size's) before it.
        let other: Vec<u8> =
            [1_000_225_001u64, module, 0].iter().flat_map(|w| w.to_ne_bytes()).collect();
        let other = copies.bytes(&other) as u64;
        let mut stage = [0u64; 6];
        stage[0] = 18;
        stage[1] = other;
        let stage: Vec<u8> = stage.iter().flat_map(|w| w.to_ne_bytes()).collect();
        let stage = copies.bytes(&stage) as u64;
        assert_eq!(inline_words(&copies, stage), Some(words.to_vec()));
        let mut bare = [0u64; 6];
        bare[0] = 18;
        let bare: Vec<u8> = bare.iter().flat_map(|w| w.to_ne_bytes()).collect();
        let bare = copies.bytes(&bare) as u64;
        assert_eq!(inline_words(&copies, bare), None);
    }

    /// A variable named `sampler` (Zink's sampled image) is renamed, the
    /// rest of the module as it was; one named otherwise is kept.
    #[test]
    fn a_name_that_hides_metals_sampler_is_renamed() {
        let source = "
               OpCapability Shader
               OpMemoryModel Logical GLSL450
               OpEntryPoint Fragment %main \"main\"
               OpExecutionMode %main OriginUpperLeft
               OpName %img \"sampler\"
               OpName %main \"main\"
       %void = OpTypeVoid
         %fn = OpTypeFunction %void
      %float = OpTypeFloat 32
        %tex = OpTypeImage %float 2D 0 0 0 1 Unknown
        %sim = OpTypeSampledImage %tex
        %ptr = OpTypePointer UniformConstant %sim
        %img = OpVariable %ptr UniformConstant
       %main = OpFunction %void None %fn
      %entry = OpLabel
               OpReturn
               OpFunctionEnd
";
        let words = rewrite(&assemble(source)).expect("renamed");
        let m = Module::parse(&words).unwrap();
        let names: Vec<String> = m
            .insts
            .iter()
            .filter(|i| i.op == op::OpName)
            .map(|i| super::super::spirv::string(&i.operands[1..]).0)
            .collect();
        assert_eq!(names, ["sampler_", "main"]);
        assert_eq!(rewrite(&assemble(&source.replace("\"sampler\"", "\"image\""))), None);
    }

    /// A module with no composite argument is left as it is.
    #[test]
    fn a_module_without_composite_arguments_is_kept() {
        let plain = ARRAY_ARGUMENT
            .replace("%fnarr = OpTypeFunction %v4 %arr", "%fnarr = OpTypeFunction %v4 %v4")
            .replace("%x = OpFunctionParameter %arr", "%x = OpFunctionParameter %v4")
            .replace("%x0 = OpCompositeExtract %v4 %x 0", "%x0 = OpCopyObject %v4 %x")
            .replace("%x1 = OpCompositeExtract %v4 %x 1", "%x1 = OpCopyObject %v4 %x")
            .replace(
                "%a = OpLoad %arr %p",
                "%a0 = OpLoad %arr %p\n%a = OpCompositeExtract %v4 %a0 0",
            );
        assert_eq!(rewrite(&assemble(&plain)), None);
    }
}
