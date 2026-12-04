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
//!   (Shaders whose functions take arrays by value: naga's, which wgpu's
//!   and blade's programs, such as Zed, make.)
//!
//! Modules are rewritten as they are made (`vkCreateShaderModule`) and
//! where a pipeline's stage has its module inline
//! (`VkShaderModuleCreateInfo` in its chain).

use super::chain::Copies;
use super::driver::Driver;
use super::generated::{MOST_ARGS, cmd};
use super::spirv::{Inst, Module};
use super::spirv_grammar::{op, storageclass};
use super::{plain, provoking};
use std::collections::HashMap;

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
    copy_composite_arguments(&mut m).then(|| m.words())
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
    // The variables' pointer types, declared before any place is taken
    // (a declaration moves the functions).
    let pointers: HashMap<u32, u32> =
        args.iter().map(|&(_, _, t)| (t, m.type_pointer(storageclass::Function, t))).collect();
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
        // From the last, so the places of those before stay.
        let mut variables = Vec::new();
        for &(at, n, t) in calls.iter().rev() {
            let pointer = pointers[&t];
            let (var, loaded) = (m.id(), m.id());
            let value = m.insts[at].operands[n];
            m.insts[at].operands[n] = loaded;
            m.insts.insert(at, Inst::new(op::OpLoad, [t, loaded, var]));
            m.insts.insert(at, Inst::new(op::OpStore, [var, value]));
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
    if provoking::marked(w[0]) {
        return provoking::create_module(driver, w, fixed.unwrap_or(words));
    }
    match fixed {
        Some(fixed) => create_from(driver, w, &fixed),
        None => plain(driver, cmd::vkCreateShaderModule, w),
    }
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
    // SAFETY: `info` is fwe's copy of a `VkShaderModuleCreateInfo`;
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
    if !inline_modules(infos, count, graphics, &mut copies)? {
        return plain(driver, index, w);
    }
    let mut c = *w;
    c[3] = infos as u64;
    plain(driver, index, &c)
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
            // SAFETY: `infos` holds `count` copies of graphics create infos.
            let info = unsafe { infos.add(i * GRAPHICS_INFO) };
            // SAFETY: as above.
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
                // SAFETY: `stages` holds `n` copies of stage create infos.
                changed |= inline_module(unsafe { stages.add(k * STAGE_INFO) }, copies)?;
            }
            if changed {
                // SAFETY: as above.
                unsafe { info.add(24).cast::<u64>().write(stages as u64) };
                any = true;
            }
        } else {
            // SAFETY: `infos` holds `count` copies of compute create infos,
            // each with its stage at 24.
            any |= inline_module(unsafe { infos.add(i * COMPUTE_INFO + 24) }, copies)?;
        }
    }
    Ok(any)
}

/// Stage create info `stage` (fwe's copy): its inline module rewritten, in
/// a copy of its chain, where it needs it.
fn inline_module(stage: *mut u8, copies: &mut Copies) -> Result<bool, i32> {
    // SAFETY: `stage` is fwe's copy of a stage create info.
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
    // SAFETY: `info` is fwe's copy of the module's create info, `stage` of
    // the stage's; `kept` lives as long as `copies`.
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
        let src = dir.join(format!("fwe-fixes-{}-{n}.spvasm", std::process::id()));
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
        let path = std::env::temp_dir().join(format!("fwe-fixes-{}-{n}.spv", std::process::id()));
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
