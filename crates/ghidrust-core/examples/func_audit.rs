use ghidrust_core::{load_path, parse_runtime_functions_report, run_analyzers};
use std::collections::BTreeSet;

fn main() {
    let mut args = std::env::args().skip(1);
    let path = args.next().expect("pe path");
    let truth: BTreeSet<u64> = args
        .next()
        .map(|p| {
            std::fs::read_to_string(p)
                .unwrap()
                .lines()
                .filter_map(|l| u64::from_str_radix(l.trim().trim_start_matches("0x"), 16).ok())
                .collect()
        })
        .unwrap_or_default();
    let mut prog = load_path(&path).unwrap();
    let report = parse_runtime_functions_report(&prog);
    println!(
        "pdata accepted={} rejected_jt={} rejected_invalid={}",
        report.functions.len(),
        report.rejected_jump_tables.len(),
        report.rejected_invalid.len()
    );
    for r in &report.rejected_invalid {
        println!(
            "  invalid {:#x}-{:#x}: {}",
            r.begin_rva, r.end_rva, r.reason
        );
    }
    let mut bad_unwind = 0;
    for f in &report.functions {
        if let Some(why) = f.unwind_issue {
            bad_unwind += 1;
            println!("  unwind problem {:#x}: {why:?}", f.begin_va);
        }
    }
    println!("unwind problems: {bad_unwind}");
    let rep = run_analyzers(&mut prog, &["Function Start Search"]).unwrap();
    for r in &rep.results {
        println!("{}", r.message);
    }
    let fs = &prog.analysis.functions;
    println!("functions={}", fs.len());
    let mut close = 0;
    let mut overlaps = 0;
    for w in fs.windows(2) {
        if w[1].entry - w[0].entry <= 1 {
            close += 1;
            println!("  <=1 apart: {:#x} {:#x}", w[0].entry, w[1].entry);
        }
        if w[1].entry < w[0].end {
            overlaps += 1;
            if overlaps <= 10 {
                println!(
                    "  overlap {:#x}-{:#x} {:?} / {:#x}-{:#x} {:?}",
                    w[0].entry, w[0].end, w[0].seed_kind, w[1].entry, w[1].end, w[1].seed_kind
                );
            }
        }
    }
    println!("close(<=1)={close} overlaps={overlaps}");
    let mut by_kind = std::collections::BTreeMap::new();
    for f in fs {
        *by_kind.entry(format!("{:?}", f.seed_kind)).or_insert(0) += 1;
    }
    println!("by seed kind: {by_kind:?}");
    let bytes_at = |va: u64| {
        prog.read_va(va, 8)
            .map(|b| {
                b.iter()
                    .map(|x| format!("{x:02x}"))
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .unwrap_or_default()
    };
    for f in &report.functions {
        if f.unwind_issue == Some(ghidrust_core::UnwindIssue::EntryUndecodable) {
            println!(
                "  undecodable entry {:#x}: {}",
                f.begin_va,
                bytes_at(f.begin_va)
            );
        }
    }
    let tiny: Vec<_> = fs.iter().filter(|f| f.end - f.entry <= 2).collect();
    println!("tiny(<=2 bytes)={}", tiny.len());
    for f in tiny.iter().take(8) {
        println!(
            "  tiny {:#x}-{:#x} {:?}: {}",
            f.entry,
            f.end,
            f.seed_kind,
            bytes_at(f.entry)
        );
    }
    let nonp: Vec<_> = fs
        .iter()
        .filter(|f| f.seed_kind != Some(ghidrust_core::FunctionSeedKind::Pdata))
        .collect();
    for f in nonp.iter().take(12) {
        println!(
            "  nonpdata {:#x}-{:#x} {:?}: {}",
            f.entry,
            f.end,
            f.seed_kind,
            bytes_at(f.entry)
        );
    }
    if !truth.is_empty() {
        let found: BTreeSet<u64> = fs.iter().map(|f| f.entry).collect();
        let missing: Vec<_> = truth.difference(&found).collect();
        println!("truth={} missing={}", truth.len(), missing.len());
        for m in missing.iter().take(20) {
            println!("  missing {m:#x}");
        }
        let extra: Vec<_> = found.difference(&truth).collect();
        println!("extra(not in symbols)={}", extra.len());
        for m in extra.iter().take(40) {
            let f = fs.iter().find(|f| f.entry == **m).unwrap();
            println!("  extra {:#x}-{:#x} {:?}", f.entry, f.end, f.seed_kind);
        }
    }
}
