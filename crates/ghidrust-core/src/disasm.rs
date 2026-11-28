//! Program-aware disassembly wrappers over [`ghidrust_decode`].
//!
//! Pure byte decode lives in `ghidrust-decode`; this module reads from
//! [`crate::program::Program`] and maps errors into [`crate::Error`].

use crate::error::{Error, Result};
use crate::machine::{arch_mode_for_program, default_arch_mode};
use crate::program::Program;
pub use ghidrust_decode::{decode_one, Instruction};
use ghidrust_decode::{Arch, Mode};
use ghidrust_decode::{Engine, MnemOverride, Opt, SkipdataConfig, Syntax};
use serde::Serialize;
use std::collections::{HashSet, VecDeque};

/// Optional engine overrides for a disassembly pass.
#[derive(Debug, Clone, Default)]
pub struct DisasmEngineOpts {
    pub arch: Option<Arch>,
    pub mode: Option<Mode>,
    pub syntax: Option<Syntax>,
    pub detail: Option<bool>,
    pub detail_real: Option<bool>,
    pub skipdata: Option<bool>,
    pub skipdata_mnemonic: Option<String>,
    pub skipdata_size: Option<usize>,
    pub unsigned_imm: Option<bool>,
    pub only_offset_branch: Option<bool>,
    pub litbase: Option<u32>,
    pub mnem_overrides: Option<Vec<(u32, String)>>,
}

impl DisasmEngineOpts {
    pub fn open_engine(&self, prog: &Program) -> Result<Engine> {
        open_engine_for(prog, Some(self))
    }
}

fn open_engine_for(prog: &Program, opts: Option<&DisasmEngineOpts>) -> Result<Engine> {
    let (mut arch, mut mode) = arch_mode_for_program(prog).unwrap_or_else(default_arch_mode);
    if let Some(o) = opts {
        if let Some(a) = o.arch {
            arch = a;
        }
        if let Some(m) = o.mode {
            mode = m;
        }
    }
    let mut engine = Engine::open(arch, mode).map_err(|e| Error::Decode(e.to_string()))?;
    if let Some(o) = opts {
        apply_engine_opts(&mut engine, o)?;
    }
    Ok(engine)
}

/// Reusable default decoder for callers that disassemble many functions from one program.
/// The decoder is owned by its caller and should not be shared across worker threads.
pub struct DisasmSession {
    engine: Engine,
}

impl DisasmSession {
    pub fn new(prog: &Program) -> Result<Self> {
        Ok(Self {
            engine: open_engine_for(prog, None)?,
        })
    }

    /// Equivalent to [`disassemble_range`] while reusing the architecture decoder.
    pub fn disassemble_range(
        &mut self,
        prog: &Program,
        start: u64,
        max_insns: usize,
    ) -> Result<Vec<Instruction>> {
        Ok(disasm_linear(prog, &mut self.engine, start, max_insns, false)?.insns)
    }

    /// Keep the stop reason so callers can report instruction-limit truncation.
    ///
    /// Inferred function ends may be too short for a function whose control
    /// flow or seed analysis is incomplete, so those retain the same linear
    /// behavior as [`Self::disassemble_range`]. Exact PE `.pdata` ends are
    /// authoritative and safely bound the result to a known runtime function.
    pub fn disassemble_range_result(
        &mut self,
        prog: &Program,
        start: u64,
        max_insns: usize,
    ) -> Result<DisasmRangeResult> {
        if let Some(function) = prog.function_containing(start).filter(|f| {
            f.seed_kind == Some(crate::program::FunctionSeedKind::Pdata) && f.end > f.entry
        }) {
            return disasm_bounded(
                prog,
                &mut self.engine,
                start,
                max_insns,
                false,
                Some(function.end),
                Some(function.entry),
            );
        }
        // An IAT thunk is exactly one `jmp [rip+d]`; its end is exact, and a linear
        // walk would otherwise run through the whole thunk table to the section end.
        if let Some(function) = prog.function_containing(start).filter(|f| {
            f.seed_kind == Some(crate::program::FunctionSeedKind::ImportThunk) && f.end > f.entry
        }) {
            return disasm_bounded(
                prog,
                &mut self.engine,
                start,
                max_insns,
                false,
                Some(function.end),
                Some(function.entry),
            );
        }
        // Other non-.pdata functions have inferred ends that may be too short, so
        // they are not clamped to `end`; they still stop at the next discovered
        // function entry or int3 padding instead of decoding into adjacent data.
        if prog.function_containing(start).is_some_and(|f| {
            f.entry == start
                && matches!(
                    f.seed_kind,
                    Some(crate::program::FunctionSeedKind::CallTarget)
                )
        }) {
            return disasm_bounded(
                prog,
                &mut self.engine,
                start,
                max_insns,
                false,
                None,
                Some(start),
            );
        }
        disasm_linear(prog, &mut self.engine, start, max_insns, false)
    }
    /// Adaptive per-function decode: bounded by the real function end (stored
    /// `.pdata`/analysis end, else grown body bounded by the next function
    /// start), with strict safety ceilings. The returned note, when present,
    /// states why the result may be incomplete (a `LIMIT`).
    pub fn disassemble_function_adaptive(
        &mut self,
        prog: &Program,
        entry: u64,
        ceiling_insns: usize,
    ) -> Result<(DisasmRangeResult, Option<String>)> {
        let stored = prog
            .function_containing(entry)
            .filter(|f| f.end > entry)
            .map(|f| (f.end, f.seed_kind == Some(crate::program::FunctionSeedKind::Pdata)));
        let mut note = None;
        let end = match stored {
            Some((e, true)) => e,
            _ => {
                let g = crate::pe_functions::grow_function_report(
                    prog,
                    entry,
                    None,
                    &crate::pe_functions::GrowBudget::default(),
                );
                if g.stop.is_limit() {
                    note = Some(format!(
                        "function body growth stopped at safety ceiling ({:?}) after {} instructions",
                        g.stop, g.insns
                    ));
                }
                stored.map_or(g.end, |(e, _)| e.max(g.end))
            }
        };
        let cap = (end.saturating_sub(entry) as usize).clamp(1, ceiling_insns.max(1));
        let r = disasm_bounded(
            prog,
            &mut self.engine,
            entry,
            cap,
            false,
            Some(end),
            prog.function_containing(entry).map(|f| f.entry),
        )?;
        if r.stop_reason == DisasmStopReason::Count && r.insns.len() >= ceiling_insns {
            let m = format!("adaptive instruction ceiling {ceiling_insns} reached");
            note = Some(note.map_or(m.clone(), |n| format!("{n}; {m}")));
        }
        Ok((r, note))
    }
}

fn apply_engine_opts(engine: &mut Engine, opts: &DisasmEngineOpts) -> Result<()> {
    if let Some(v) = opts.syntax {
        engine
            .option(Opt::Syntax(v))
            .map_err(|e| Error::Decode(e.to_string()))?;
    }
    if let Some(v) = opts.detail {
        engine
            .option(Opt::Detail(v))
            .map_err(|e| Error::Decode(e.to_string()))?;
    }
    if let Some(v) = opts.detail_real {
        engine
            .option(Opt::DetailReal(v))
            .map_err(|e| Error::Decode(e.to_string()))?;
    }
    if let Some(v) = opts.skipdata {
        engine
            .option(Opt::Skipdata(v))
            .map_err(|e| Error::Decode(e.to_string()))?;
    }
    if opts.skipdata_mnemonic.is_some() || opts.skipdata_size.is_some() {
        let mut cfg = SkipdataConfig::default();
        if let Some(m) = &opts.skipdata_mnemonic {
            cfg.mnemonic = m.clone();
        }
        engine
            .option(Opt::SkipdataSetup(cfg))
            .map_err(|e| Error::Decode(e.to_string()))?;
    }
    if let Some(v) = opts.unsigned_imm {
        engine
            .option(Opt::Unsigned(v))
            .map_err(|e| Error::Decode(e.to_string()))?;
    }
    if let Some(v) = opts.only_offset_branch {
        engine
            .option(Opt::OnlyOffsetBranch(v))
            .map_err(|e| Error::Decode(e.to_string()))?;
    }
    if let Some(v) = opts.litbase {
        engine
            .option(Opt::Litbase(v))
            .map_err(|e| Error::Decode(e.to_string()))?;
    }
    if let Some(list) = &opts.mnem_overrides {
        for (id, mnemonic) in list {
            engine
                .option(Opt::Mnemonic(MnemOverride {
                    id: *id,
                    mnemonic: mnemonic.clone(),
                }))
                .map_err(|e| Error::Decode(e.to_string()))?;
        }
    }
    Ok(())
}

/// Disassembly walk strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DisasmMode {
    /// Linear count-walk clamped to `[start, bound_end)` when set; stop on int3 padding.
    Bounded,
    /// Follow fallthrough and branch targets; never leave `[start, bound_end)` when bound set.
    Flow,
    /// Legacy count-walk (no bound / int3 / seed stops).
    Linear,
}

/// Why a disassembly pass stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DisasmStopReason {
    Count,
    FunctionEnd,
    Int3,
    NextSeed,
    DecodeFail,
}

pub fn disassemble_at(prog: &Program, va: u64) -> Result<Instruction> {
    disassemble_at_opts(prog, va, None)
}

pub fn disassemble_at_opts(
    prog: &Program,
    va: u64,
    engine_opts: Option<&DisasmEngineOpts>,
) -> Result<Instruction> {
    let bytes = prog
        .read_va(va, 15)
        .ok_or_else(|| Error::OutOfBounds(format!("no bytes at {va:#x}")))?;
    let mut engine = open_engine_for(prog, engine_opts)?;
    engine
        .disasm_one(&bytes, va)
        .map_err(|e| Error::Decode(e.to_string()))
}

pub fn disassemble_range(prog: &Program, start: u64, max_insns: usize) -> Result<Vec<Instruction>> {
    disassemble_range_opts(prog, start, max_insns, false).map(|r| r.insns)
}

/// Result of a continuity-aware disassembly pass.
#[derive(Debug, Clone, Serialize)]
pub struct DisasmRangeResult {
    pub insns: Vec<Instruction>,
    /// Number of undecodable byte positions skipped (soft-fail holes).
    pub decode_gaps: usize,
    /// First gap VA when any gaps were skipped.
    pub first_gap_va: Option<u64>,
    /// Why the walk stopped.
    pub stop_reason: DisasmStopReason,
    /// First address that could not be decoded when `stop_reason` is `DecodeFail`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decode_error_va: Option<u64>,
    /// Decoder diagnostic for `decode_error_va`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decode_error: Option<String>,
    /// Containing / resolved function entry when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entry: Option<u64>,
    /// Function / bound end when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end: Option<u64>,
}

/// Disassemble up to `max_insns` instructions from `start`.
///
/// When `skip_bad` is true, undecodable bytes advance by one and continue
/// (listing continuity across sparse decode holes). `decode_gaps` counts skips.
/// Delegates to [`DisasmMode::Linear`].
pub fn disassemble_range_opts(
    prog: &Program,
    start: u64,
    max_insns: usize,
    skip_bad: bool,
) -> Result<DisasmRangeResult> {
    disassemble_range_ex(prog, start, max_insns, skip_bad, DisasmMode::Linear, None)
}

/// True when `va` begins an int3 padding run (`≥ 2` consecutive `0xCC` bytes).
pub fn int3_padding_at(prog: &Program, va: u64) -> bool {
    match prog.read_va(va, 2) {
        Some(b) if b.len() >= 2 && b[0] == 0xCC && b[1] == 0xCC => true,
        _ => false,
    }
}

/// Extended disassembly with mode + optional exclusive upper bound.
pub fn disassemble_range_ex(
    prog: &Program,
    start: u64,
    max_insns: usize,
    skip_bad: bool,
    mode: DisasmMode,
    bound_end: Option<u64>,
) -> Result<DisasmRangeResult> {
    disassemble_range_ex_opts(prog, start, max_insns, skip_bad, mode, bound_end, None)
}

/// Extended disassembly with optional engine overrides.
pub fn disassemble_range_ex_opts(
    prog: &Program,
    start: u64,
    max_insns: usize,
    skip_bad: bool,
    mode: DisasmMode,
    bound_end: Option<u64>,
    engine_opts: Option<&DisasmEngineOpts>,
) -> Result<DisasmRangeResult> {
    let meta_fn = prog.function_containing(start);
    let entry = meta_fn.map(|f| f.entry);
    let end = bound_end.or_else(|| meta_fn.map(|f| f.end));
    let self_entry = entry;

    let mut engine = open_engine_for(prog, engine_opts)?;

    let mut result = match mode {
        DisasmMode::Linear => disasm_linear(prog, &mut engine, start, max_insns, skip_bad)?,
        DisasmMode::Bounded => disasm_bounded(
            prog,
            &mut engine,
            start,
            max_insns,
            skip_bad,
            bound_end,
            self_entry,
        )?,
        DisasmMode::Flow => disasm_flow(
            prog,
            &mut engine,
            start,
            max_insns,
            skip_bad,
            bound_end,
            self_entry,
        )?,
    };
    result.entry = entry;
    result.end = end;
    Ok(result)
}

fn disasm_at_engine(prog: &Program, engine: &mut Engine, va: u64) -> Result<Instruction> {
    let bytes = prog
        .read_va(va, 15)
        .ok_or_else(|| Error::OutOfBounds(format!("no bytes at {va:#x}")))?;
    engine
        .disasm_one(&bytes, va)
        .map_err(|e| Error::Decode(e.to_string()))
}

fn disasm_linear(
    prog: &Program,
    engine: &mut Engine,
    start: u64,
    max_insns: usize,
    skip_bad: bool,
) -> Result<DisasmRangeResult> {
    let mut out = Vec::new();
    let mut va = start;
    let mut steps = 0usize;
    let mut decode_gaps = 0usize;
    let mut first_gap_va = None;
    let mut stop_reason = DisasmStopReason::Count;
    let mut decode_error_va = None;
    let mut decode_error = None;
    let max_steps = if skip_bad {
        max_insns.saturating_mul(8).max(max_insns)
    } else {
        max_insns
    };
    while out.len() < max_insns && steps < max_steps {
        steps += 1;
        match disasm_at_engine(prog, engine, va) {
            Ok(insn) => {
                let len = insn.length.max(1) as u64;
                va = va.wrapping_add(len);
                out.push(insn);
            }
            Err(error) => {
                if skip_bad {
                    if first_gap_va.is_none() {
                        first_gap_va = Some(va);
                    }
                    decode_gaps += 1;
                    va = va.wrapping_add(1);
                    continue;
                }
                stop_reason = DisasmStopReason::DecodeFail;
                decode_error_va = Some(va);
                decode_error = Some(error.to_string());
                break;
            }
        }
    }
    if out.is_empty() {
        return Err(Error::Decode(format!("no instructions at {start:#x}")));
    }
    if out.len() >= max_insns {
        stop_reason = DisasmStopReason::Count;
    }
    Ok(DisasmRangeResult {
        insns: out,
        decode_gaps,
        first_gap_va,
        stop_reason,
        decode_error_va,
        decode_error,
        entry: None,
        end: None,
    })
}

fn disasm_bounded(
    prog: &Program,
    engine: &mut Engine,
    start: u64,
    max_insns: usize,
    skip_bad: bool,
    bound_end: Option<u64>,
    self_entry: Option<u64>,
) -> Result<DisasmRangeResult> {
    let mut out = Vec::new();
    let seeds = seed_set(prog, self_entry);
    let mut max_target = 0u64;
    let mut va = start;
    let mut steps = 0usize;
    let mut decode_gaps = 0usize;
    let mut first_gap_va = None;
    let mut stop_reason = DisasmStopReason::Count;
    let mut decode_error_va = None;
    let mut decode_error = None;
    let max_steps = if skip_bad {
        max_insns.saturating_mul(8).max(max_insns)
    } else {
        max_insns
    };
    while out.len() < max_insns && steps < max_steps {
        if let Some(end) = bound_end {
            if va >= end {
                stop_reason = DisasmStopReason::FunctionEnd;
                break;
            }
        }
        if va != start && seeds.contains(&va) {
            stop_reason = DisasmStopReason::NextSeed;
            break;
        }
        if int3_padding_at(prog, va) {
            stop_reason = DisasmStopReason::Int3;
            break;
        }
        steps += 1;
        match disasm_at_engine(prog, engine, va) {
            Ok(insn) => {
                let next = va.wrapping_add(insn.length.max(1) as u64);
                if let Some(end) = bound_end {
                    // Instruction must start inside the bound; do not walk past end.
                    if va >= end {
                        stop_reason = DisasmStopReason::FunctionEnd;
                        break;
                    }
                }
                for t in flow_targets(&insn) {
                    // Only targets inside this function's own bound prove that code
                    // continues past a table (calls/tail jumps elsewhere do not).
                    if bound_end.is_some_and(|e| t < e) {
                        max_target = max_target.max(t);
                    }
                }
                let terminal = is_terminal_transfer(insn.mnemonic.as_str())
                    || matches!(insn.mnemonic.as_str(), "call" | "callq");
                out.push(insn);
                va = next;
                if terminal {
                    if let Some((tbl_start, tbl_end)) = embedded_table_after(prog, va, start, bound_end) {
                        if max_target >= tbl_start {
                            // Code is known to continue past the table: skip only the cells.
                            va = tbl_end;
                        } else {
                            // Table (plus index bytes) runs to the end of the function.
                            stop_reason = DisasmStopReason::FunctionEnd;
                            break;
                        }
                    }
                }
            }
            Err(error) => {
                if skip_bad {
                    if first_gap_va.is_none() {
                        first_gap_va = Some(va);
                    }
                    decode_gaps += 1;
                    va = va.wrapping_add(1);
                    continue;
                }
                stop_reason = DisasmStopReason::DecodeFail;
                decode_error_va = Some(va);
                decode_error = Some(error.to_string());
                break;
            }
        }
    }
    if out.is_empty() {
        return Err(Error::Decode(format!("no instructions at {start:#x}")));
    }
    if stop_reason == DisasmStopReason::Count {
        stop_reason = if bound_end.is_some_and(|end| va >= end) {
            DisasmStopReason::FunctionEnd
        } else {
            DisasmStopReason::Count
        };
    }
    Ok(DisasmRangeResult {
        insns: out,
        decode_gaps,
        first_gap_va,
        stop_reason,
        decode_error_va,
        decode_error,
        entry: None,
        end: None,
    })
}

/// Detect an inline absolute-RVA jump table placed right after a terminal
/// transfer or a (non-returning) call, optionally after up to 3 padding bytes.
/// Cells must be image-relative RVAs into executable memory and lie near the
/// table (a real table's targets are in the same function). Returns the
/// `[start, end)` range of the leading cell run (at least 2 cells).
fn embedded_table_after(
    prog: &Program,
    va: u64,
    func_start: u64,
    bound_end: Option<u64>,
) -> Option<(u64, u64)> {
    let limit = bound_end.unwrap_or(u64::MAX);
    for skip in 0..=3u64 {
        if skip > 0 {
            let b = prog.read_va(va + skip - 1, 1)?;
            if !matches!(b.first(), Some(0x66 | 0x90 | 0xCC | 0x0F | 0x1F | 0x00)) {
                return None;
            }
        }
        let p = va + skip;
        let mut run = crate::pe_functions::near_code_rva_cell_run(prog, p, limit.min(p + 4096));
        if let Some(end) = bound_end {
            // A real inline table's targets lie inside the same function. Real
            // code whose bytes merely read as small RVAs (e.g. a multi-byte nop
            // plus `mov eax, imm32`) points elsewhere and must stay code.
            let mut ok = 0u64;
            while ok + 4 <= run {
                let Some(b) = prog.read_va(p + ok, 4) else { break };
                let t = prog
                    .image_base
                    .wrapping_add(u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64);
                if t < func_start || t >= end {
                    break;
                }
                ok += 4;
            }
            run = ok;
        }
        if run >= 8 {
            return Some((p, p + run));
        }
    }
    None
}

fn disasm_flow(
    prog: &Program,
    engine: &mut Engine,
    start: u64,
    max_insns: usize,
    skip_bad: bool,
    bound_end: Option<u64>,
    self_entry: Option<u64>,
) -> Result<DisasmRangeResult> {
    let mut out = Vec::new();
    let mut decode_gaps = 0usize;
    let mut first_gap_va = None;
    let mut stop_reason = DisasmStopReason::Count;
    let mut decode_error_va = None;
    let mut decode_error = None;
    let mut visited = HashSet::new();
    let seeds = seed_set(prog, self_entry);
    let mut queue = VecDeque::new();
    queue.push_back(start);

    while out.len() < max_insns {
        let Some(va) = queue.pop_front() else {
            break;
        };
        if !visited.insert(va) {
            continue;
        }
        if let Some(end) = bound_end {
            if va < start || va >= end {
                continue;
            }
        }
        if va != start && seeds.contains(&va) {
            if out.is_empty() {
                // Should not happen for start; keep scanning other paths.
                continue;
            }
            stop_reason = DisasmStopReason::NextSeed;
            continue;
        }
        if int3_padding_at(prog, va) {
            stop_reason = DisasmStopReason::Int3;
            continue;
        }
        match disasm_at_engine(prog, engine, va) {
            Ok(insn) => {
                let fallthrough = va.wrapping_add(insn.length.max(1) as u64);
                let mnem = insn.mnemonic.clone();
                let targets = flow_targets(&insn);
                out.push(insn);

                for t in targets {
                    if in_flow_bounds(t, start, bound_end) {
                        queue.push_back(t);
                    }
                }
                if !is_terminal_transfer(mnem.as_str())
                    && in_flow_bounds(fallthrough, start, bound_end)
                {
                    queue.push_back(fallthrough);
                }
            }
            Err(error) => {
                if skip_bad {
                    if first_gap_va.is_none() {
                        first_gap_va = Some(va);
                    }
                    decode_gaps += 1;
                    let next = va.wrapping_add(1);
                    if in_flow_bounds(next, start, bound_end) {
                        queue.push_back(next);
                    }
                    continue;
                }
                stop_reason = DisasmStopReason::DecodeFail;
                decode_error_va = Some(va);
                decode_error = Some(error.to_string());
                if out.is_empty() {
                    break;
                }
            }
        }
    }

    if out.is_empty() {
        return Err(Error::Decode(format!("no instructions at {start:#x}")));
    }
    if out.len() >= max_insns {
        stop_reason = DisasmStopReason::Count;
    } else if bound_end.is_some()
        && queue
            .iter()
            .all(|&va| bound_end.map(|e| va >= e).unwrap_or(false))
        && stop_reason == DisasmStopReason::Count
    {
        stop_reason = DisasmStopReason::FunctionEnd;
    }
    // Stable address order for deterministic listings.
    out.sort_by_key(|i| i.address);
    out.dedup_by_key(|i| i.address);
    Ok(DisasmRangeResult {
        insns: out,
        decode_gaps,
        first_gap_va,
        stop_reason,
        decode_error_va,
        decode_error,
        entry: None,
        end: None,
    })
}

fn in_flow_bounds(va: u64, start: u64, bound_end: Option<u64>) -> bool {
    match bound_end {
        Some(end) => va >= start && va < end,
        None => true,
    }
}

fn seed_set(prog: &Program, self_entry: Option<u64>) -> HashSet<u64> {
    prog.analysis
        .functions
        .iter()
        .map(|f| f.entry)
        .filter(|e| Some(*e) != self_entry)
        .collect()
}

fn is_terminal_transfer(mnem: &str) -> bool {
    matches!(
        mnem,
        "jmp" | "jmpq" | "ret" | "retn" | "retq" | "iret" | "iretd" | "iretq"
    )
}

fn is_flow_mnemonic(mnem: &str) -> bool {
    matches!(
        mnem,
        "call"
            | "callq"
            | "jmp"
            | "jmpq"
            | "je"
            | "jne"
            | "jz"
            | "jnz"
            | "jl"
            | "jle"
            | "jg"
            | "jge"
            | "ja"
            | "jae"
            | "jb"
            | "jbe"
            | "jo"
            | "jno"
            | "js"
            | "jns"
            | "jp"
            | "jnp"
            | "jcxz"
            | "jecxz"
            | "jrcxz"
            | "loop"
            | "loope"
            | "loopne"
    )
}

pub(crate) fn flow_targets(insn: &Instruction) -> Vec<u64> {
    if !is_flow_mnemonic(&insn.mnemonic) {
        return Vec::new();
    }
    // Absolute hex / RIP-relative targets from operand text.
    let mut out = crate::xrefs::instruction_targets(insn);
    // Prefer direct control-flow immediates; drop self-address noise.
    out.retain(|t| *t != insn.address);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::program::{FunctionInfo, MemoryBlock, Program};

    #[test]
    fn decode_push_rbp_mov_rbp_rsp() {
        let b = [0x55, 0x48, 0x89, 0xe5];
        let i0 = decode_one(&b, 0x1000).unwrap();
        assert_eq!(i0.mnemonic, "push");
        assert_eq!(i0.operands, "rbp");
        assert_eq!(i0.length, 1);
        let i1 = decode_one(&b[1..], 0x1001).unwrap();
        assert_eq!(i1.mnemonic, "mov");
        assert_eq!(i1.operands, "rbp, rsp");
    }

    #[test]
    fn decode_xor_eax_eax_ret() {
        let b = [0x31, 0xc0, 0xc3];
        let i0 = decode_one(&b, 0).unwrap();
        assert_eq!(i0.mnemonic, "xor");
        assert_eq!(i0.operands, "eax, eax");
        let i1 = decode_one(&b[2..], 2).unwrap();
        assert_eq!(i1.mnemonic, "ret");
    }

    #[test]
    fn reusable_session_matches_independent_range_decoders() {
        let base = 0x1400_01000;
        let bytes = vec![0x31, 0xc0, 0xc3, 0xcc, 0x55, 0x48, 0x89, 0xe5, 0xc3];
        let mut prog = Program::new("session".into(), "PE32+");
        prog.blocks.push(MemoryBlock {
            name: ".text".into(),
            va: base,
            size: bytes.len() as u64,
            bytes,
            readable: true,
            writable: false,
            executable: true,
        });
        prog.analysis
            .functions
            .push(crate::program::FunctionInfo::new(base, base + 3, "tiny"));
        let mut session = DisasmSession::new(&prog).unwrap();
        for (entry, max) in [(base, 3), (base + 4, 4), (base, 3)] {
            let reusable = session.disassemble_range(&prog, entry, max).unwrap();
            let independent = disassemble_range(&prog, entry, max).unwrap();
            let shape = |list: &[Instruction]| {
                list.iter()
                    .map(|i| (i.address, i.length, i.mnemonic.clone(), i.operands.clone()))
                    .collect::<Vec<_>>()
            };
            assert_eq!(shape(&reusable), shape(&independent));
        }
        let truncated = session.disassemble_range_result(&prog, base, 1).unwrap();
        assert_eq!(truncated.stop_reason, DisasmStopReason::Count);

        // The metadata says this function ends at `base + 3`, but the result API
        // must preserve the same linear decoding semantics as the ordinary API.
        let result = session.disassemble_range_result(&prog, base, 8).unwrap();
        let linear = session.disassemble_range(&prog, base, 8).unwrap();
        assert_eq!(result.insns.len(), linear.len());
        assert_eq!(result.stop_reason, DisasmStopReason::DecodeFail);
    }

    #[test]
    fn result_honors_authoritative_pdata_end() {
        let base = 0x1400_02000;
        let bytes = vec![0x31, 0xc0, 0xc3, 0x90, 0xc3];
        let mut prog = Program::new("pdata-bound".into(), "PE32+");
        prog.blocks.push(MemoryBlock {
            name: ".text".into(),
            va: base,
            size: bytes.len() as u64,
            bytes,
            readable: true,
            writable: false,
            executable: true,
        });
        prog.analysis.functions.push(
            crate::program::FunctionInfo::new(base, base + 3, "pdata")
                .with_seed_kind(crate::program::FunctionSeedKind::Pdata),
        );
        let mut session = DisasmSession::new(&prog).unwrap();
        let result = session.disassemble_range_result(&prog, base, 8).unwrap();
        assert_eq!(result.insns.len(), 2);
        assert_eq!(result.stop_reason, DisasmStopReason::FunctionEnd);
    }

    fn table_prog(bytes: Vec<u8>, end_off: u64) -> (Program, u64) {
        let base = 0x1_4000_1000u64;
        let mut prog = Program::new("tbl".into(), "PE32+");
        prog.image_base = 0x1_4000_0000;
        prog.blocks.push(MemoryBlock {
            name: ".text".into(),
            va: base,
            size: bytes.len() as u64,
            bytes,
            readable: true,
            writable: false,
            executable: true,
        });
        prog.analysis.functions.push(
            crate::program::FunctionInfo::new(base, base + end_off, "pdata")
                .with_seed_kind(crate::program::FunctionSeedKind::Pdata),
        );
        (prog, base)
    }

    #[test]
    fn inline_jump_table_after_ret_is_data_not_code() {
        // xor eax,eax; ret; nop pad; 3 absolute-RVA cells (0x1000..0x1002); index bytes.
        let mut b = vec![0x31, 0xc0, 0xc3, 0x90];
        for rva in [0x1000u32, 0x1002, 0x1001] {
            b.extend_from_slice(&rva.to_le_bytes());
        }
        b.extend_from_slice(&[0x00, 0x01, 0x02, 0xcc]);
        let end = b.len() as u64;
        let (prog, base) = table_prog(b, end);
        let mut session = DisasmSession::new(&prog).unwrap();
        let r = session.disassemble_range_result(&prog, base, 64).unwrap();
        assert_eq!(r.stop_reason, DisasmStopReason::FunctionEnd, "{r:?}");
        assert_eq!(r.insns.len(), 2);
        assert!(r.decode_error_va.is_none());
    }

    #[test]
    fn inline_jump_table_followed_by_real_code_is_skipped() {
        // test eax,eax; jne -> code after table; ret; pad; 3 cells; xor eax,eax; ret
        let mut b = vec![0x85, 0xc0, 0x75, 0x10, 0xc3, 0xcc, 0xcc, 0xcc];
        for rva in [0x1000u32, 0x1002, 0x1004] {
            b.extend_from_slice(&rva.to_le_bytes());
        }
        b.extend_from_slice(&[0x31, 0xc0, 0xc3]);
        let end = b.len() as u64;
        let (prog, base) = table_prog(b, end);
        let mut session = DisasmSession::new(&prog).unwrap();
        let r = session.disassemble_range_result(&prog, base, 64).unwrap();
        let mn: Vec<_> = r.insns.iter().map(|i| i.mnemonic.as_str()).collect();
        assert_eq!(mn, ["test", "jne", "ret", "xor", "ret"], "{r:?}");
        assert_eq!(r.stop_reason, DisasmStopReason::FunctionEnd);
    }

    #[test]
    fn ret_followed_by_real_code_is_not_a_table() {
        // ret; 4-aligned real code (push rbx; sub rsp,0x20; ...) must still decode.
        let b = vec![0xc3, 0x90, 0x90, 0x90, 0x40, 0x53, 0x48, 0x83, 0xec, 0x20, 0x5b, 0xc3];
        let end = b.len() as u64;
        let (prog, base) = table_prog(b, end);
        let mut session = DisasmSession::new(&prog).unwrap();
        let r = session.disassemble_range_result(&prog, base, 64).unwrap();
        assert!(r.insns.len() >= 5, "{r:?}");
    }

    #[test]
    fn code_after_jmp_that_looks_like_small_rvas_is_not_a_table() {
        // Regression (rg.exe 0x14023c7ce): `jmp +0b` then 4-aligned
        // `mov byte [rax+8],0; mov qword [rax],0` whose bytes read as two small
        // RVAs. Far-away targets must not be taken as a jump table.
        let mut b = vec![0x31, 0xc0, 0xeb, 0x0b];
        b.extend_from_slice(&[0xc6, 0x40, 0x08, 0x00, 0x48, 0xc7, 0x00, 0x00, 0x00, 0x00, 0x00]);
        b.extend_from_slice(&[0x48, 0x83, 0xc4, 0x28, 0xc3]);
        let end = b.len() as u64;
        let (mut prog, base) = table_prog(b, end);
        prog.blocks[0].bytes.resize(0x10_0000, 0xcc);
        prog.blocks[0].size = prog.blocks[0].bytes.len() as u64;
        let mut session = DisasmSession::new(&prog).unwrap();
        let r = session.disassemble_range_result(&prog, base, 64).unwrap();
        assert_eq!(r.insns.len(), 6, "{:?}", r.insns);
        assert!(r.decode_error_va.is_none());
    }

    #[test]
    fn unaligned_table_after_noreturn_call_and_cc_pad_is_data() {
        // call; int3 pad; unaligned cells (rg.exe 0x140298ef0 shape).
        let mut b = vec![0xe8, 0x00, 0x00, 0x00, 0x00, 0xcc];
        for rva in [0x1000u32, 0x1005, 0x1002] {
            b.extend_from_slice(&rva.to_le_bytes());
        }
        let end = b.len() as u64;
        let (prog, base) = table_prog(b, end);
        let mut session = DisasmSession::new(&prog).unwrap();
        let r = session.disassemble_range_result(&prog, base, 64).unwrap();
        assert_eq!(r.stop_reason, DisasmStopReason::FunctionEnd, "{r:?}");
        assert_eq!(r.insns.len(), 1);
    }

    #[test]
    fn sqlite_fun_140007db0_nop_then_mov_is_code_not_a_table() {
        // Regression: real bytes of sqlite-release.exe FUN_140007db0 (pdata
        // [0x140007db0, 0x140007e72)). After `ret` at 0x140007e62 comes a 5-byte
        // nop (0f 1f 44 00 00) and `mov eax,0x2d; jmp` -- the `je 0x140007e68`
        // target. Read at offset +1 these bytes look like two small code RVAs
        // (0x441f, 0x2db8), but they point outside the function, so they must
        // not be skipped as a jump table.
        let func: [u8; 194] = [
            0x53, 0x48, 0x83, 0xec, 0x30, 0x48, 0x89, 0xcb, 0x49, 0x8b, 0x08, 0xe8,
            0x00, 0x8e, 0x04, 0x00, 0x41, 0x89, 0xc1, 0x25, 0x00, 0xf0, 0x00, 0x00,
            0x3d, 0x00, 0x80, 0x00, 0x00, 0x0f, 0x84, 0x95, 0x00, 0x00, 0x00, 0x3d,
            0x00, 0x40, 0x00, 0x00, 0xba, 0x3f, 0x00, 0x00, 0x00, 0xb8, 0x64, 0x00,
            0x00, 0x00, 0x0f, 0x45, 0xc2, 0x88, 0x44, 0x24, 0x20, 0x4c, 0x8d, 0x44,
            0x24, 0x20, 0xb9, 0x06, 0x00, 0x00, 0x00, 0x44, 0x89, 0xc8, 0xd3, 0xf8,
            0x89, 0xc2, 0x83, 0xe2, 0x04, 0x83, 0xfa, 0x01, 0x19, 0xd2, 0x83, 0xe2,
            0xbb, 0x83, 0xc2, 0x72, 0x41, 0x88, 0x50, 0x01, 0x89, 0xc2, 0x83, 0xe2,
            0x02, 0x83, 0xfa, 0x01, 0x19, 0xd2, 0x83, 0xe0, 0x01, 0x83, 0xe2, 0xb6,
            0x83, 0xc2, 0x77, 0x83, 0xf8, 0x01, 0x19, 0xc0, 0x83, 0xe9, 0x03, 0x41,
            0x88, 0x50, 0x02, 0x49, 0x83, 0xc0, 0x03, 0x83, 0xe0, 0xb5, 0x83, 0xc0,
            0x78, 0x41, 0x88, 0x00, 0x83, 0xf9, 0xfd, 0x75, 0xb6, 0x49, 0xc7, 0xc1,
            0xff, 0xff, 0xff, 0xff, 0x48, 0x8d, 0x54, 0x24, 0x20, 0x48, 0x89, 0xd9,
            0xc6, 0x44, 0x24, 0x2a, 0x00, 0x41, 0xb8, 0xff, 0xff, 0xff, 0xff, 0xe8,
            0x24, 0x9e, 0x06, 0x00, 0x90, 0x48, 0x83, 0xc4, 0x30, 0x5b, 0xc3, 0x0f,
            0x1f, 0x44, 0x00, 0x00, 0xb8, 0x2d, 0x00, 0x00, 0x00, 0xe9, 0x73, 0xff,
            0xff, 0xff,
        ];
        let image_base = 0x1_4000_0000u64;
        let text_va = image_base + 0x1000;
        let fva = image_base + 0x7db0;
        let mut bytes = vec![0xccu8; 0x10000];
        let off = (fva - text_va) as usize;
        bytes[off..off + func.len()].copy_from_slice(&func);
        let mut prog = Program::new("sqlite-7db0".into(), "PE32+");
        prog.image_base = image_base;
        prog.blocks.push(MemoryBlock {
            name: ".text".into(),
            va: text_va,
            size: bytes.len() as u64,
            bytes,
            readable: true,
            writable: false,
            executable: true,
        });
        prog.analysis.functions.push(
            crate::program::FunctionInfo::new(fva, fva + func.len() as u64, "FUN_140007db0")
                .with_seed_kind(crate::program::FunctionSeedKind::Pdata),
        );
        let mut session = DisasmSession::new(&prog).unwrap();
        let r = session.disassemble_range_result(&prog, fva, 256).unwrap();
        assert!(r.decode_error_va.is_none(), "{r:?}");
        assert_eq!(r.stop_reason, DisasmStopReason::FunctionEnd, "{r:?}");
        assert!(r.insns.iter().any(|i| i.address == fva + 0xb8), "mov eax,0x2d decoded");
        assert_eq!(r.insns.len(), 55, "{r:?}");
    }

    #[test]
    fn skip_bad_continues_after_hole() {
        let mut prog = Program::new("t".into(), "PE32+");
        // 0x06 is invalid in long mode; then xor eax,eax; ret
        let bytes = vec![0x06, 0x31, 0xc0, 0xc3];
        prog.blocks.push(MemoryBlock {
            name: ".text".into(),
            va: 0x1000,
            size: bytes.len() as u64,
            bytes,
            readable: true,
            writable: false,
            executable: true,
        });
        let listing = disassemble_range_opts(&prog, 0x1000, 8, true).unwrap();
        assert!(listing.decode_gaps >= 1);
        assert_eq!(listing.first_gap_va, Some(0x1000));
        assert!(
            listing.insns.iter().any(|i| i.mnemonic == "xor"),
            "{:?}",
            listing.insns
        );
        assert!(listing.insns.iter().any(|i| i.mnemonic == "ret"));
        assert_eq!(listing.stop_reason, DisasmStopReason::Count);
    }

    #[test]
    fn bounded_excludes_adjacent_sibling_function() {
        // fn_a: push rbp; mov rbp, rsp; ret; int3; int3
        // fn_b: xor eax, eax; ret
        let mut bytes = vec![0x55, 0x48, 0x89, 0xe5, 0xc3, 0xcc, 0xcc, 0x31, 0xc0, 0xc3];
        let base = 0x140001000u64;
        let fn_a_entry = base;
        let fn_a_end = base + 7; // exclusive end at int3 padding start
        let fn_b_entry = base + 7;
        let fn_b_end = base + bytes.len() as u64;

        let mut prog = Program::new("t".into(), "PE32+");
        prog.blocks.push(MemoryBlock {
            name: ".text".into(),
            va: base,
            size: bytes.len() as u64,
            bytes: std::mem::take(&mut bytes),
            readable: true,
            writable: false,
            executable: true,
        });
        prog.analysis
            .functions
            .push(FunctionInfo::new(fn_a_entry, fn_a_end, "fn_a"));
        prog.analysis
            .functions
            .push(FunctionInfo::new(fn_b_entry, fn_b_end, "fn_b"));

        let listing = disassemble_range_ex(
            &prog,
            fn_a_entry,
            64,
            false,
            DisasmMode::Bounded,
            Some(fn_a_end),
        )
        .unwrap();

        assert!(
            listing.insns.iter().all(|i| i.address < fn_b_entry),
            "bounded listing leaked into sibling: {:?}",
            listing.insns
        );
        assert!(
            !listing.insns.iter().any(|i| i.mnemonic == "xor"),
            "sibling xor must be excluded: {:?}",
            listing.insns
        );
        assert!(listing.insns.iter().any(|i| i.mnemonic == "ret"));
        assert!(
            matches!(
                listing.stop_reason,
                DisasmStopReason::FunctionEnd | DisasmStopReason::Int3 | DisasmStopReason::NextSeed
            ),
            "stop_reason={:?}",
            listing.stop_reason
        );
        assert_eq!(listing.entry, Some(fn_a_entry));
        assert_eq!(listing.end, Some(fn_a_end));
    }

    #[test]
    fn int3_padding_helper() {
        let mut prog = Program::new("t".into(), "PE32+");
        prog.blocks.push(MemoryBlock {
            name: ".text".into(),
            va: 0x1000,
            size: 4,
            bytes: vec![0xcc, 0xcc, 0xc3, 0x90],
            readable: true,
            writable: false,
            executable: true,
        });
        assert!(int3_padding_at(&prog, 0x1000));
        assert!(!int3_padding_at(&prog, 0x1002));
    }
}
