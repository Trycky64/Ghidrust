//! Control-flow verifier for structured regions.
//!
//! Interprets a [`Region`] tree the way the Stage-1 emitter renders it and
//! checks that every transfer (fall-through, `if`/`else` arm, loop back edge
//! and exit, `break`, `continue`, `goto`, switch case) reaches the same
//! successor block as the SSA/CFG edge it stands for. `if` arms take
//! successor 0 (the taken branch) then successor 1; the emitter negates a
//! loop condition when the loop body is entered through successor 1, so loops
//! are compared as unordered pairs. Used by the structurer to reject any
//! region tree it cannot prove edge-preserving.

use crate::Region;
use ghidrust_ssa::SsaFunction;
use std::collections::BTreeSet;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum T {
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

pub fn verify_control_flow(region: &Region, ssa: &SsaFunction) -> Vec<String> {
    let mut errs = Vec::new();
    let ctx = Ctx {
        cont: T::Unknown,
        brk: T::Unknown,
    };
    walk(region, T::End, ctx, ssa, &mut errs);
    errs
}

/// First block control reaches when entering `r`, or `None` when it is not a
/// fixed block (`break`, `continue`, empty sequence, nothing emitted).
pub fn region_entry(r: &Region) -> Option<u32> {
    match r {
        Region::Block(b) | Region::Return(b) | Region::Goto(b) => Some(*b),
        Region::Seq(v) => v.first().and_then(region_entry),
        Region::IfThen { header, .. }
        | Region::IfThenElse { header, .. }
        | Region::While { header, .. }
        | Region::DoWhile { header, .. }
        | Region::Loop { header, .. }
        | Region::Switch { header, .. } => Some(*header),
        Region::ShortCircuit { parts, .. } => parts.first().map(|p| p.header),
        Region::Unstructured(v) => v.first().map(|b| b.block),
        Region::Break | Region::Continue => None,
    }
}
