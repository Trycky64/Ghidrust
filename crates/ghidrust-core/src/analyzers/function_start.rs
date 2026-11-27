//! Function Start Search — PE pdata/exports first, then entry, symbols, prologues.

use super::AnalyzerOutput;
use crate::error::Result;
use crate::function_flow::{trace_function, FlowTrace};
use crate::pe_functions::{
    grow_function, grow_function_report, parse_export_code_vas, parse_runtime_functions_report,
    GrowBudget, RuntimeFunction,
};
use crate::program::{FunctionInfo, FunctionSeedKind, Program};
use std::collections::{BTreeSet, HashMap};

pub fn run(prog: &mut Program) -> Result<AnalyzerOutput> {
    let mut seeds: Vec<(u64, FunctionSeedKind, Option<u64>, Option<String>)> = Vec::new();

    // 1) PE Exception Directory — authoritative begins/ends (mandatory PE64 pass).
    let runtime_report = parse_runtime_functions_report(prog);
    let runtime: Vec<RuntimeFunction> = runtime_report.functions;
    let rejected_jump_tables = runtime_report.rejected_jump_tables;
    for rf in &runtime {
        seeds.push((rf.begin_va, FunctionSeedKind::Pdata, Some(rf.end_va), None));
    }

    // 2) PE exports that land in executable memory.
    for (va, name) in parse_export_code_vas(prog) {
        seeds.push((va, FunctionSeedKind::Export, None, Some(name)));
    }

    // 3) Image entry.
    if let Some(e) = prog.entry {
        seeds.push((e, FunctionSeedKind::Prologue, None, None));
    }

    // 4) Symbol VAs that look like code entries.
    for s in &prog.analysis.symbols {
        if !prog.contains_va(s.va) {
            continue;
        }
        if !prog
            .blocks
            .iter()
            .any(|b| b.executable && s.va >= b.va && s.va < b.va + b.size)
        {
            continue;
        }
        if s.name.starts_with("FUN_") || s.name.starts_with("Lab") || s.name.starts_with("synth_") {
            seeds.push((s.va, FunctionSeedKind::Prologue, None, Some(s.name.clone())));
        }
    }

    // 5) Prologue scan: push rbp; mov rbp, rsp — and standalone sub rsp, imm.
    for block in prog.exec_blocks() {
        let b = &block.bytes;
        let mut i = 0;
        while i + 4 <= b.len() {
            let at_push_rbp_mov =
                b[i] == 0x55 && b[i + 1] == 0x48 && b[i + 2] == 0x89 && b[i + 3] == 0xE5;
            if at_push_rbp_mov {
                seeds.push((block.va + i as u64, FunctionSeedKind::Prologue, None, None));
                i += 4;
                continue;
            }
            if b[i] == 0x48 && b[i + 1] == 0x83 && b[i + 2] == 0xEC {
                let mid_frame = i >= 4
                    && b[i - 4] == 0x55
                    && b[i - 3] == 0x48
                    && b[i - 2] == 0x89
                    && b[i - 1] == 0xE5;
                if !mid_frame {
                    let start = push_run_start(b, i);
                    seeds.push((block.va + start as u64, FunctionSeedKind::Prologue, None, None));
                }
            }
            i += 1;
        }
    }

    // A proven jump-table range is data even though PE marked its containing
    // section executable. Do not reintroduce it through weaker prologue/export
    // seeds after the authoritative pdata record was classified.
    seeds.retain(|(va, _, _, _)| {
        !rejected_jump_tables
            .iter()
            .any(|rejection| *va >= rejection.function.begin_va && *va < rejection.function.end_va)
    });

    // Prefer pdata / export over weaker seeds at the same VA.
    seeds.sort_by(|(a, ka, _, _), (b, kb, _, _)| {
        a.cmp(b)
            .then_with(|| seed_priority(ka).cmp(&seed_priority(kb)))
    });
    let mut merged: Vec<(u64, FunctionSeedKind, Option<u64>, Option<String>)> = Vec::new();
    for (va, kind, pdata_end, name) in seeds {
        if let Some(last) = merged.last_mut() {
            if last.0 == va {
                if seed_priority(&kind) < seed_priority(&last.1) {
                    last.1 = kind;
                }
                if last.2.is_none() {
                    last.2 = pdata_end;
                }
                if last.3.is_none() {
                    last.3 = name;
                }
                continue;
            }
        }
        merged.push((va, kind, pdata_end, name));
    }
    let mut seeds = merged;
    let pdata_ranges: Vec<(u64, u64)> = runtime.iter().map(|rf| (rf.begin_va, rf.end_va)).collect();
    // `jmp [rip+disp]` whose slot is a real IAT entry is an import thunk; the
    // IAT membership is the evidence, so these are exact entries.
    let iat: HashMap<u64, String> = prog
        .imports
        .iter()
        .map(|i| {
            let n = i
                .name
                .clone()
                .unwrap_or_else(|| format!("ord{}", i.ordinal.unwrap_or(0)));
            (i.iat_va, n)
        })
        .collect();
    let mut thunk_seeds = Vec::new();
    if !iat.is_empty() {
        for block in prog.exec_blocks() {
            let b = &block.bytes;
            let mut i = 0;
            while i + 6 <= b.len() {
                if b[i] == 0xFF && b[i + 1] == 0x25 {
                    let disp = i32::from_le_bytes(b[i + 2..i + 6].try_into().unwrap());
                    let jmp_va = block.va + i as u64;
                    let slot = (jmp_va + 6).wrapping_add_signed(disp as i64);
                    // `48 ff 25` is the REX.W form; the thunk starts at the prefix.
                    let rex = i > 0 && b[i - 1] == 0x48;
                    let va = jmp_va - u64::from(rex);
                    if let Some(name) = iat.get(&slot) {
                        if !pdata_ranges.iter().any(|(s, e)| va > *s && va < *e) {
                            thunk_seeds.push((va, jmp_va + 6, name.clone()));
                        }
                    }
                    i += 6;
                    continue;
                }
                i += 1;
            }
        }
    }
    let mut thunk_ends: HashMap<u64, u64> = HashMap::new();
    for (va, end, name) in thunk_seeds {
        thunk_ends.insert(va, end);
        if !seeds.iter().any(|s| s.0 == va) {
            seeds.push((
                va,
                FunctionSeedKind::ImportThunk,
                None,
                Some(format!("thunk_{name}")),
            ));
        }
    }
    seeds.sort_by_key(|s| s.0);
    let mut known: BTreeSet<u64> = seeds
        .iter()
        .filter(|s| s.1 != FunctionSeedKind::Prologue || Some(s.0) == prog.entry)
        .map(|s| s.0)
        .collect();
    let mut flow: HashMap<u64, FlowTrace> = HashMap::new();
    let mut queue: Vec<u64> = seeds.iter().map(|s| s.0).collect();
    let mut discovered = 0usize;
    let mut tail_targets = 0usize;
    let mut rejected_targets = 0usize;
    while let Some(entry) = queue.pop() {
        let hard_end = seeds.iter().find(|s| s.0 == entry).and_then(|s| s.2);
        let trace = trace_function(prog, entry, &known, hard_end);
        let targets: Vec<(u64, bool)> = trace
            .calls
            .iter()
            .map(|t| (*t, false))
            .chain(trace.tail_jumps.iter().map(|t| (*t, true)))
            .collect();
        flow.insert(entry, trace);
        for (t, is_tail) in targets {
            if known.contains(&t) {
                continue;
            }
            let inside_pdata = pdata_ranges.iter().any(|(b, e)| t > *b && t < *e);
            let inside_rejected = rejected_jump_tables
                .iter()
                .any(|r| t >= r.function.begin_va && t < r.function.end_va);
            let ok = !inside_pdata
                && !inside_rejected
                && prog
                    .blocks
                    .iter()
                    .any(|b| b.executable && t >= b.va && t < b.va + b.size)
                && prog
                    .read_va(t, 15)
                    .is_some_and(|b| crate::disasm::decode_one(&b, t).is_ok());
            if !ok {
                rejected_targets += 1;
                continue;
            }
            known.insert(t);
            if let Some(existing) = seeds.iter_mut().find(|s| s.0 == t) {
                existing.1 = FunctionSeedKind::CallTarget;
            } else {
                seeds.push((t, FunctionSeedKind::CallTarget, None, None));
            }
            queue.push(t);
            discovered += 1;
            tail_targets += usize::from(is_tail);
        }
    }
    seeds.sort_by_key(|s| s.0);

    // Grow: end = min(pdata.end, next_seed, first_ret, int3_run>=2, decode_bail)
    let mut raw: Vec<FunctionInfo> = Vec::new();
    let mut limits: Vec<String> = Vec::new();
    let mut sym_names: std::collections::HashMap<u64, &str> = std::collections::HashMap::new();
    for s in &prog.analysis.symbols {
        sym_names.entry(s.va).or_insert(s.name.as_str());
    }
    for (i, (entry, kind, pdata_end, name_opt)) in seeds.iter().enumerate() {
        let next_seed = seeds.get(i + 1).map(|(v, _, _, _)| *v);
        // PE runtime-function ends are authoritative metadata. `grow_function`
        // intentionally stops at the first `ret`, which truncates functions with
        // multiple return sites or hot/cold fragments when applied to `.pdata`.
        let mut end = resolved_function_end(prog, *entry, kind, *pdata_end, next_seed, &mut limits);
        if let Some(thunk_end) = thunk_ends.get(entry) {
            end = *thunk_end;
        } else if pdata_end.is_none() {
            if let Some(trace) = flow.get(entry) {
                let strong_next = known.range(*entry + 1..).next().copied();
                let mut traced = trace.end;
                if let Some(k) = strong_next {
                    traced = traced.min(k);
                }
                end = end.max(traced.max(*entry + 1));
            }
        }
        let name = name_opt
            .clone()
            .or_else(|| sym_names.get(entry).map(|n| n.to_string()))
            .unwrap_or_else(|| format!("FUN_{entry:08x}"));
        raw.push(FunctionInfo::new(*entry, end, name).with_seed_kind(*kind));
    }

    // Prefer earlier starts: discard any start strictly inside a previous [entry,end)
    raw.sort_by_key(|f| f.entry);
    let mut functions = Vec::new();
    for f in raw {
        if is_covered_by_prior(&functions, &f) {
            continue;
        }
        functions.push(f);
    }
    if functions.is_empty() {
        if let Some(e) = prog.entry {
            functions.push(
                FunctionInfo::new(e, grow_function(prog, e, None), format!("FUN_{e:08x}"))
                    .with_seed_kind(FunctionSeedKind::Prologue),
            );
        }
    }
    let n = functions.len();
    let pdata_n = functions
        .iter()
        .filter(|f| f.seed_kind == Some(FunctionSeedKind::Pdata))
        .count();
    prog.analysis.functions = functions.clone();
    let tables: usize = flow.values().map(|t| t.tables.len()).sum();
    let unresolved: usize = flow
        .values()
        .map(|t| t.unresolved_indirect_jumps.len())
        .sum();
    let mut message =
        format!("identified {n} function start(s) ({pdata_n} from PE Exception Directory)");
    message.push_str(&format!(
        "; {discovered} entr(ies) from direct call/tail-jump targets ({tail_targets} tail), {rejected_targets} target(s) rejected, {tables} switch table(s) resolved, {unresolved} indirect jump(s) unresolved"
    ));
    if !rejected_jump_tables.is_empty() {
        let addresses = rejected_jump_tables
            .iter()
            .map(|rejection| format!("{:#x}", rejection.function.begin_va))
            .collect::<Vec<_>>()
            .join(", ");
        message.push_str(&format!(
            "; excluded {} verified CHAININFO jump-table data range(s) at {addresses}",
            rejected_jump_tables.len()
        ));
    }
    if !limits.is_empty() {
        message.push_str(&format!(
            "; LIMIT: {} function(s) hit a growth safety ceiling and may be truncated: {}",
            limits.len(),
            limits
                .iter()
                .take(8)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    Ok(AnalyzerOutput {
        name: "Function Start Search".into(),
        status: "ok".into(),
        message,
        functions: Some(functions),
        ..Default::default()
    })
}

/// A standalone `sub rsp, imm` found after callee-saved `push`/register-move/
/// spill instructions is the tail of a prologue: back up over the contiguous run
/// (`push` 50..57 optionally 41-prefixed, `mov r64,r64`, `mov [rsp+d8],r64`) when the run itself starts right after padding or a
/// terminator (ret, int3, nop padding, zero fill or an unconditional jmp), so
/// the seed lands on the real function entry.
fn push_run_start(b: &[u8], sub_at: usize) -> usize {
    let mut i = sub_at;
    loop {
        if i >= 2 && b[i - 2] == 0x41 && (0x50..=0x57).contains(&b[i - 1]) {
            i -= 2;
        } else if i >= 1 && (0x50..=0x57).contains(&b[i - 1]) {
            i -= 1;
        } else if i >= 3
            && matches!(b[i - 3], 0x48 | 0x49 | 0x4C | 0x4D)
            && matches!(b[i - 2], 0x89 | 0x8B)
            && b[i - 1] & 0xC0 == 0xC0
        {
            // mov r64, r64
            i -= 3;
        } else if i >= 2 && matches!(b[i - 2], 0x89 | 0x8B) && b[i - 1] & 0xC0 == 0xC0 {
            // mov r32, r32
            i -= 2;
        } else if i >= 5
            && matches!(b[i - 5], 0x48 | 0x4C)
            && b[i - 4] == 0x89
            && b[i - 3] & 0xC7 == 0x44
            && b[i - 2] == 0x24
        {
            // mov [rsp+disp8], r64 (home-space spill)
            i -= 5;
        } else {
            break;
        }
    }
    if i == sub_at {
        return sub_at;
    }
    let after_jmp = (i >= 5 && b[i - 5] == 0xE9) || (i >= 2 && b[i - 2] == 0xEB);
    match i.checked_sub(1).map(|p| b[p]) {
        None | Some(0xCC) | Some(0x90) | Some(0xC3) | Some(0x00) => i,
        _ if after_jmp => i,
        _ => sub_at,
    }
}

fn resolved_function_end(
    prog: &Program,
    entry: u64,
    kind: &FunctionSeedKind,
    pdata_end: Option<u64>,
    next_seed: Option<u64>,
    limits: &mut Vec<String>,
) -> u64 {
    if *kind == FunctionSeedKind::Pdata {
        if let Some(end) = pdata_end.filter(|end| *end > entry) {
            return end;
        }
    }
    let g = grow_function_report(prog, entry, next_seed, &GrowBudget::default());
    if g.stop.is_limit() {
        limits.push(format!("{entry:#x}:{:?}@{}insns", g.stop, g.insns));
    }
    g.end
}

fn is_covered_by_prior(functions: &[FunctionInfo], candidate: &FunctionInfo) -> bool {
    // Preserve every authoritative `.pdata` record, including overlapping
    // chained fragments. An inferred interval must not silently discard one.
    if candidate.seed_kind == Some(FunctionSeedKind::Pdata) {
        return false;
    }
    functions
        .iter()
        .any(|prev| candidate.entry > prev.entry && candidate.entry < prev.end)
}

fn seed_priority(k: &FunctionSeedKind) -> u8 {
    match k {
        FunctionSeedKind::Pdata => 0,
        FunctionSeedKind::Export => 1,
        FunctionSeedKind::MethodPointer => 2,
        FunctionSeedKind::CallTarget | FunctionSeedKind::ImportThunk => 3,
        FunctionSeedKind::Prologue => 4,
        FunctionSeedKind::Manual => 5,
        FunctionSeedKind::Synthesized => 6,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::program::MemoryBlock;

    #[test]
    fn sub_rsp_seed_backs_up_over_prologue_saves_after_padding() {
        // ret; push r15; push rbx; mov rbx,rcx; mov ebp,edx; sub rsp,0x28
        let b = [
            0xC3, 0x41, 0x57, 0x53, 0x48, 0x89, 0xCB, 0x89, 0xD5, 0x48, 0x83, 0xEC, 0x28,
        ];
        assert_eq!(push_run_start(&b, 9), 1);
        // preceded by an arbitrary instruction byte: keep the weak seed in place
        let c = [0x8B, 0x45, 0x53, 0x48, 0x83, 0xEC, 0x28];
        assert_eq!(push_run_start(&c, 3), 3);
        // no pushes at all
        let d = [0xCC, 0x48, 0x83, 0xEC, 0x28];
        assert_eq!(push_run_start(&d, 1), 1);
        // after a jmp rel32 the push run starts a new function
        let e = [0xE9, 1, 0, 0, 0, 0x55, 0x48, 0x83, 0xEC, 0x20];
        assert_eq!(push_run_start(&e, 6), 5);
    }

    fn program_with_early_return() -> Program {
        let mut prog = Program::new("pdata-span".into(), "PE32+");
        let bytes = vec![0xC3, 0x90, 0xC3];
        prog.blocks.push(MemoryBlock {
            name: ".text".into(),
            va: 0x1000,
            size: bytes.len() as u64,
            bytes,
            readable: true,
            writable: false,
            executable: true,
        });
        prog
    }

    #[test]
    fn pdata_end_is_preserved_past_first_return() {
        let prog = program_with_early_return();
        let end = resolved_function_end(
            &prog,
            0x1000,
            &FunctionSeedKind::Pdata,
            Some(0x1003),
            Some(0x1003),
            &mut Vec::new(),
        );
        assert_eq!(grow_function(&prog, 0x1000, Some(0x1003)), 0x1001);
        assert_eq!(end, 0x1003);
    }

    #[test]
    fn overlapping_pdata_entries_are_retained_but_inferred_seed_is_dropped() {
        let pdata_a =
            FunctionInfo::new(0x1000, 0x1010, "pdata_a").with_seed_kind(FunctionSeedKind::Pdata);
        let pdata_b =
            FunctionInfo::new(0x1008, 0x1018, "pdata_b").with_seed_kind(FunctionSeedKind::Pdata);
        let inferred = FunctionInfo::new(0x1009, 0x100c, "inferred")
            .with_seed_kind(FunctionSeedKind::Prologue);
        assert!(!is_covered_by_prior(
            std::slice::from_ref(&pdata_a),
            &pdata_b
        ));
        assert!(is_covered_by_prior(
            std::slice::from_ref(&pdata_a),
            &inferred
        ));
    }
}
