//! Classify direct call/tail-jump targets that function discovery rejects because
//! they fall strictly inside an existing .pdata range.
//!
//! Usage: reject_audit <pe> [sample_count]
use ghidrust_core::disasm::decode_one;
use ghidrust_core::function_flow::trace_function;
use ghidrust_core::{load_path, parse_runtime_functions_report};
use std::collections::{BTreeMap, BTreeSet};

fn main() {
    let mut args = std::env::args().skip(1);
    let path = args.next().expect("pe path");
    let samples: usize = args.next().and_then(|s| s.parse().ok()).unwrap_or(5);
    let prog = load_path(&path).unwrap();
    let rep = parse_runtime_functions_report(&prog);
    let rts = &rep.functions;
    let known: BTreeSet<u64> = rts.iter().map(|r| r.begin_va).collect();
    // target -> (callers, is_tail)
    let mut targets: BTreeMap<u64, (Vec<u64>, bool)> = BTreeMap::new();
    let mut total_refs = 0usize;
    for rf in rts {
        let tr = trace_function(&prog, rf.begin_va, &known, Some(rf.end_va));
        for (t, tail) in tr
            .calls
            .iter()
            .map(|t| (*t, false))
            .chain(tr.tail_jumps.iter().map(|t| (*t, true)))
        {
            if known.contains(&t) {
                continue;
            }
            let inside = rts.iter().any(|r| t > r.begin_va && t < r.end_va);
            if !inside {
                continue;
            }
            total_refs += 1;
            let e = targets.entry(t).or_insert((Vec::new(), tail));
            e.0.push(rf.begin_va);
        }
    }
    println!(
        "pdata={} refs_inside_pdata={} unique_targets={}",
        rts.len(),
        total_refs,
        targets.len()
    );
    let mut cats: BTreeMap<&str, Vec<u64>> = BTreeMap::new();
    for (&t, (callers, _tail)) in &targets {
        let owner = rts
            .iter()
            .find(|r| t > r.begin_va && t < r.end_va)
            .unwrap();
        // Linear decode of owner from its entry: is t an instruction boundary?
        let mut va = owner.begin_va;
        let mut prev_mn = String::new();
        let mut boundary = false;
        let mut undecodable_before = false;
        while va < owner.end_va {
            if va == t {
                boundary = true;
                break;
            }
            if va > t {
                break;
            }
            match prog.read_va(va, 15).map(|b| decode_one(&b, va)) {
                Some(Ok(i)) => {
                    prev_mn = i.mnemonic.clone();
                    va += i.length as u64;
                }
                _ => {
                    undecodable_before = true;
                    break;
                }
            }
        }
        let decodes = prog
            .read_va(t, 15)
            .is_some_and(|b| decode_one(&b, t).is_ok());
        let self_call = callers.contains(&owner.begin_va);
        let prev_term = matches!(prev_mn.as_str(), "ret" | "jmp" | "int3" | "ud2" | "retn");
        let cat = if !decodes {
            "undecodable target"
        } else if undecodable_before {
            "owner linear decode lost sync before target (cannot tell)"
        } else if !boundary {
            "mid-instruction of owner (not an entry)"
        } else if self_call {
            "instruction boundary, called from owner itself (internal label/recursion into body)"
        } else if prev_term {
            "boundary after ret/jmp/int3 (candidate separate entry)"
        } else {
            "boundary inside owner body, called from other function (candidate mid-function entry)"
        };
        cats.entry(cat).or_default().push(t);
    }
    for (c, v) in &cats {
        println!("{:6}  {}", v.len(), c);
        for t in v.iter().take(samples) {
            let (callers, tail) = &targets[t];
            let owner = rts.iter().find(|r| *t > r.begin_va && *t < r.end_va).unwrap();
            let bytes = prog
                .read_va(*t, 10)
                .map(|b| {
                    b.iter()
                        .map(|x| format!("{x:02x}"))
                        .collect::<Vec<_>>()
                        .join(" ")
                })
                .unwrap_or_default();
            println!(
                "    {t:#x} owner {:#x}-{:#x} chained={} callers={} tail={} first caller {:#x}: {bytes}",
                owner.begin_va,
                owner.end_va,
                owner.chained,
                callers.len(),
                tail,
                callers[0]
            );
        }
    }
}
