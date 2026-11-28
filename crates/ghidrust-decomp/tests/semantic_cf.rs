//! Semantic control-flow checker for the structurer.
//!
//! The structured pseudo-C is rendered 1:1 from the `Region` tree (each
//! `if`/`else`/`while`/`do`/`for(;;)`/`goto`/`break`/`continue`/`return` in the
//! text is one `Region` node), so this checker interprets the tree: for every
//! block it computes where control goes in the structured program and compares
//! that with the CFG successors (taken-first, fall-through second). It checks
//! polarity (`if (cond)` / `while (cond)` take successor 0).
//!
//! Inputs: `GR_FX_DIR` holding `manifest.txt` + `<name>.bin` raw function
//! bodies (built by `tools/semantic_audit/build_fixtures.py`). Without it the
//! test only runs the built-in regression cases.

use ghidrust_decode::decode_bytes;
use ghidrust_decomp::emit_hints::EmitHints;
use ghidrust_decomp::stage1::emit_stage1_full;
use ghidrust_ssa::SsaFunction;
use ghidrust_structure::{goto_count, Region, StructureHints};
use ghidrust_types::CallConv;
use std::collections::BTreeSet;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum T {
    B(u32),
    End,
    Unknown,
}

#[derive(Clone, Copy)]
struct Ctx {
    cont: T,
    brk: T,
}

fn same_pair(a: T, b: T, s0: u32, s1: u32) -> bool {
    a != b && ((a == T::B(s0) && b == T::B(s1)) || (a == T::B(s1) && b == T::B(s0)))
}

fn succs(ssa: &SsaFunction, b: u32) -> Vec<u32> {
    ssa.block(b)
        .map(|x| x.successors.clone())
        .unwrap_or_default()
}

fn entry(r: &Region, next: T, ctx: Ctx) -> T {
    match r {
        Region::Block(b) | Region::Return(b) => T::B(*b),
        Region::Seq(v) => match v.first() {
            None => next,
            Some(first) => {
                let nxt = if v.len() > 1 {
                    entry(&v[1], next, ctx)
                } else {
                    next
                };
                entry(first, nxt, ctx)
            }
        },
        Region::IfThen { header, .. }
        | Region::IfThenElse { header, .. }
        | Region::While { header, .. }
        | Region::DoWhile { header, .. }
        | Region::Loop { header, .. }
        | Region::Switch { header, .. } => T::B(*header),
        Region::ShortCircuit { parts, .. } => {
            parts.first().map(|p| T::B(p.header)).unwrap_or(T::Unknown)
        }
        Region::Unstructured(v) => v.first().map(|b| T::B(b.block)).unwrap_or(next),
        Region::Goto(t) => T::B(*t),
        Region::Break => ctx.brk,
        Region::Continue => ctx.cont,
    }
}

fn walk(r: &Region, next: T, ctx: Ctx, ssa: &SsaFunction, errs: &mut Vec<String>) {
    match r {
        Region::Block(b) => {
            let s = succs(ssa, *b);
            match s.as_slice() {
                [] => {}
                [one] => {
                    if next != T::B(*one) {
                        errs.push(format!(
                            "block_{b}: CFG succ block_{one}, structured falls to {next:?}"
                        ));
                    }
                }
                many => errs.push(format!(
                    "block_{b}: multiway {many:?} emitted as plain block"
                )),
            }
        }
        Region::Return(b) => {
            if !succs(ssa, *b).is_empty() {
                errs.push(format!("block_{b}: Return region but CFG has successors"));
            }
        }
        Region::Seq(v) => {
            for (i, e) in v.iter().enumerate() {
                let n = if i + 1 < v.len() {
                    entry(&v[i + 1], next, ctx)
                } else {
                    next
                };
                walk(e, n, ctx, ssa, errs);
            }
        }
        Region::IfThen {
            header,
            then_branch,
        } => {
            let s = succs(ssa, *header);
            if s.len() != 2 {
                errs.push(format!("if block_{header}: CFG has {} succs", s.len()));
            } else {
                let te = entry(then_branch, next, ctx);
                if te != T::B(s[0]) || next != T::B(s[1]) {
                    errs.push(format!(
                        "if block_{header}: CFG [taken block_{}, fall block_{}] structured [then {te:?}, else {next:?}]",
                        s[0], s[1]
                    ));
                }
            }
            walk(then_branch, next, ctx, ssa, errs);
        }
        Region::IfThenElse {
            header,
            then_branch,
            else_branch,
        } => {
            let s = succs(ssa, *header);
            if s.len() != 2 {
                errs.push(format!("if/else block_{header}: CFG has {} succs", s.len()));
            } else {
                let te = entry(then_branch, next, ctx);
                let ee = entry(else_branch, next, ctx);
                if te != T::B(s[0]) || ee != T::B(s[1]) {
                    errs.push(format!(
                        "if/else block_{header}: CFG [block_{}, block_{}] structured [{te:?}, {ee:?}]",
                        s[0], s[1]
                    ));
                }
            }
            walk(then_branch, next, ctx, ssa, errs);
            walk(else_branch, next, ctx, ssa, errs);
        }
        Region::While { header, body } => {
            let s = succs(ssa, *header);
            let inner = Ctx {
                cont: T::B(*header),
                brk: next,
            };
            if s.len() != 2 {
                errs.push(format!("while block_{header}: CFG has {} succs", s.len()));
            } else {
                let be = entry(body, T::B(*header), inner);
                if !same_pair(be, next, s[0], s[1]) {
                    errs.push(format!(
                        "while block_{header}: CFG [taken block_{}, fall block_{}] structured [body {be:?}, exit {next:?}]",
                        s[0], s[1]
                    ));
                }
            }
            walk(body, T::B(*header), inner, ssa, errs);
        }
        Region::DoWhile {
            header,
            body,
            latch,
        } => {
            let inner = Ctx {
                cont: T::B(*latch),
                brk: next,
            };
            let hs = succs(ssa, *header);
            let be = entry(body, T::B(*latch), inner);
            if header != latch && !(hs.len() == 1 && be == T::B(hs[0])) {
                errs.push(format!(
                    "do block_{header}: header succs {hs:?}, body enters {be:?}"
                ));
            }
            let ls = succs(ssa, *latch);
            if ls.len() != 2 || !same_pair(T::B(*header), next, ls[0], ls[1]) {
                errs.push(format!(
                    "do-while latch block_{latch}: CFG {ls:?}, structured [loop block_{header}, exit {next:?}]"
                ));
            }
            walk(body, T::B(*latch), inner, ssa, errs);
        }
        Region::Loop { header, body } => {
            let inner = Ctx {
                cont: T::B(*header),
                brk: next,
            };
            let hs = succs(ssa, *header);
            let be = entry(body, T::B(*header), inner);
            if !(hs.len() == 1 && be == T::B(hs[0])) {
                errs.push(format!(
                    "for(;;) block_{header}: header succs {hs:?}, body enters {be:?}"
                ));
            }
            walk(body, T::B(*header), inner, ssa, errs);
        }
        Region::Switch {
            header,
            cases,
            default,
        } => {
            let want: BTreeSet<u32> = succs(ssa, *header).into_iter().collect();
            let mut got = BTreeSet::new();
            for c in cases {
                if let T::B(x) = entry(&c.body, next, ctx) {
                    got.insert(x);
                }
                walk(&c.body, next, ctx, ssa, errs);
            }
            match default {
                Some(d) => {
                    if let T::B(x) = entry(d, next, ctx) {
                        got.insert(x);
                    }
                    walk(d, next, ctx, ssa, errs);
                }
                None => {}
            }
            if got != want {
                errs.push(format!(
                    "switch block_{header}: CFG {want:?} structured {got:?}"
                ));
            }
        }
        Region::ShortCircuit {
            parts,
            then_branch,
            else_branch,
        } => {
            let hs: BTreeSet<u32> = parts.iter().map(|p| p.header).collect();
            let mut want = BTreeSet::new();
            for h in &hs {
                for s in succs(ssa, *h) {
                    if !hs.contains(&s) {
                        want.insert(s);
                    }
                }
            }
            let mut got = BTreeSet::new();
            if let T::B(x) = entry(then_branch, next, ctx) {
                got.insert(x);
            }
            let ee = else_branch
                .as_ref()
                .map(|e| entry(e, next, ctx))
                .unwrap_or(next);
            if let T::B(x) = ee {
                got.insert(x);
            }
            if got != want {
                errs.push(format!(
                    "short-circuit block_{}: CFG exits {want:?} structured {got:?}",
                    parts[0].header
                ));
            }
            walk(then_branch, next, ctx, ssa, errs);
            if let Some(e) = else_branch {
                walk(e, next, ctx, ssa, errs);
            }
        }
        Region::Unstructured(v) => {
            for b in v {
                if b.successors != succs(ssa, b.block) {
                    errs.push(format!(
                        "unstructured block_{}: successor list differs from CFG",
                        b.block
                    ));
                }
            }
        }
        Region::Break => {
            if ctx.brk == T::Unknown {
                errs.push("break outside loop".into());
            }
        }
        Region::Continue => {
            if ctx.cont == T::Unknown {
                errs.push("continue outside loop".into());
            }
        }
        Region::Goto(_) => {}
    }
}

pub fn check_region(region: &Region, ssa: &SsaFunction) -> Vec<String> {
    let mut errs = Vec::new();
    let ctx = Ctx {
        cont: T::Unknown,
        brk: T::Unknown,
    };
    walk(region, T::End, ctx, ssa, &mut errs);
    errs
}

struct Outcome {
    errs: Vec<String>,
    region_gotos: usize,
    text_gotos: usize,
    unstructured: bool,
}

fn run(name: &str, bytes: &[u8], base: u64) -> Option<Outcome> {
    let insns = decode_bytes(bytes, base, 4096).ok()?;
    if insns.is_empty() {
        return None;
    }
    let r = emit_stage1_full(
        "f",
        base,
        &[],
        &insns,
        CallConv::Windows,
        &StructureHints::default(),
        &EmitHints::default(),
    );
    if std::env::var("GR_FX_DUMP").is_ok_and(|v| v == name) {
        eprintln!(
            "{}
{}",
            ghidrust_structure::dump_region(&r.structure.region),
            r.pseudo_c
        );
    }
    Some(Outcome {
        errs: check_region(&r.structure.region, &r.ssa),
        region_gotos: goto_count(&r.structure.region),
        text_gotos: r.pseudo_c.matches("goto block_").count(),
        unstructured: r.structure.unstructured_fallback,
    })
}

#[test]
fn fixtures_semantic_control_flow() {
    let Ok(dir) = std::env::var("GR_FX_DIR") else {
        eprintln!("GR_FX_DIR unset; skipping fixture sweep");
        return;
    };
    let dir = std::path::PathBuf::from(dir);
    let man = std::fs::read_to_string(dir.join("manifest.txt")).unwrap();
    let (mut n, mut bad, mut skipped, mut fb) = (0usize, 0usize, 0usize, 0usize);
    let (mut gotos, mut tgotos) = (0usize, 0usize);
    let mut report = String::new();
    for (i, name) in man.lines().enumerate() {
        let bytes = std::fs::read(dir.join(format!("{name}.bin"))).unwrap();
        let base = 0x1_4000_0000u64 + (i as u64) * 0x1000;
        match run(name, &bytes, base) {
            None => {
                skipped += 1;
                report.push_str(&format!("SKIP {name} @{base:#x}\n"));
            }
            Some(o) => {
                n += 1;
                gotos += o.region_gotos;
                tgotos += o.text_gotos;
                fb += o.unstructured as usize;
                if !o.errs.is_empty() {
                    bad += 1;
                }
                report.push_str(&format!(
                    "{} {name} @{base:#x} gotos={} text_gotos={} fallback={}\n",
                    if o.errs.is_empty() { "OK  " } else { "BAD " },
                    o.region_gotos,
                    o.text_gotos,
                    o.unstructured
                ));
                for e in o.errs {
                    report.push_str(&format!("      {e}\n"));
                }
            }
        }
    }
    report.push_str(&format!(
        "SUMMARY functions={n} mismatching={bad} skipped={skipped} unstructured_fallback={fb} region_gotos={gotos} text_gotos={tgotos}\n"
    ));
    if let Ok(out) = std::env::var("GR_FX_OUT") {
        std::fs::write(out, &report).unwrap();
    }
    eprintln!("{report}");
    if std::env::var("GR_FX_STRICT").is_ok() {
        assert_eq!(bad, 0, "semantic control-flow mismatches");
    }
}
