//! Decode-vs-lift audit over the decoder's nasm/objdump corpus plus the lift validation fixtures: per mnemonic, how many corpus
//! rows decode and how many lift without `Unimplemented`. Set GHIDRUST_AUDIT=<path> to dump a TSV.

use ghidrust_decode::decode_one;
use ghidrust_ir::OpCode;
use ghidrust_lift::lift_instruction;
use std::collections::BTreeMap;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

#[test]
fn decode_vs_lift_audit() {
    let mut per: BTreeMap<String, (usize, usize, usize)> = BTreeMap::new();
    let all = [
        include_str!("../../ghidrust-decode/tests/fixtures/x86_ext_corpus.tsv"),
        include_str!("fixtures/vector_cases.tsv"),
        include_str!("fixtures/x87_cases.tsv"),
        include_str!("fixtures/ext2_cases.tsv"),
        include_str!("fixtures/evex_cases.tsv"),
        include_str!("fixtures/evex2_cases.tsv"),
    ];
    for line in all
        .iter()
        .flat_map(|s| s.lines())
        .filter(|l| !l.starts_with('#'))
    {
        let f: Vec<&str> = line.split('\t').collect();
        let bytes = hex(f[0]);
        let Ok(insn) = decode_one(&bytes, 0x1000) else {
            let e = per.entry(format!("?{}", f[1])).or_default();
            e.0 += 1;
            e.2 += 1;
            continue;
        };
        let e = per.entry(insn.mnemonic.clone()).or_default();
        e.0 += 1;
        let ops = lift_instruction(&insn);
        if ops.iter().any(|o| o.opcode == OpCode::Unimplemented) {
            e.1 += 1;
        }
    }
    let (total, unlifted, undecoded): (usize, usize, usize) = per
        .values()
        .fold((0, 0, 0), |a, v| (a.0 + v.0, a.1 + v.1, a.2 + v.2));
    eprintln!(
        "audit: mnemonics={} rows={total} unlifted_rows={unlifted} undecoded_rows={undecoded}",
        per.len()
    );
    if let Ok(p) = std::env::var("GHIDRUST_AUDIT") {
        let s: String = per
            .iter()
            .map(|(k, v)| format!("{k}\t{}\t{}\t{}\n", v.0, v.1, v.2))
            .collect();
        std::fs::write(p, s).unwrap();
    }
}
