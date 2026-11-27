//! Semantic validation: decode -> lift -> interpret IR, compared with native execution of the
//! same bytes on this CPU (only when CPUID reports the needed feature). Windows x86-64 only.
#![cfg(all(windows, target_arch = "x86_64"))]

use ghidrust_decode::decode_one;
use ghidrust_ir::OpCode;
use ghidrust_lift::lift_instruction;
use std::collections::HashMap;

mod interp;
use interp::{hex, Interp};

const MEM_BASE: u64 = interp::MEM_BASE;

const PRE: &str = "4989ca4d8d82a0000000c4c17e6f02c4c17e6f4a20c4c17e6f5240c4c17e6f5a60498b8280000000498b8a88000000498b92900000004d8b9a98000000";
const SUF: &str = "4989828000000049898a88000000498992900000004d899a98000000c4c17e7f02c4c17e7f4a20c4c17e7f5240c4c17e7f5a60c5f877c3";

#[repr(C, align(64))]
#[derive(Clone)]
struct Ctx {
    v: [u8; 128],
    g: [u64; 4],
    mem: [u8; 64],
    _pad: [u8; 32],
}

#[link(name = "kernel32")]
extern "system" {
    fn VirtualAlloc(addr: *mut u8, size: usize, ty: u32, prot: u32) -> *mut u8;
    fn VirtualFree(addr: *mut u8, size: usize, ty: u32) -> i32;
}

fn run_native(insn: &[u8], ctx: &mut Ctx) {
    let mut code = hex(PRE);
    code.extend_from_slice(insn);
    code.extend(hex(SUF));
    unsafe {
        let p = VirtualAlloc(std::ptr::null_mut(), 4096, 0x3000, 0x40);
        assert!(!p.is_null());
        std::ptr::copy_nonoverlapping(code.as_ptr(), p, code.len());
        let f: extern "system" fn(*mut Ctx) = std::mem::transmute(p);
        f(ctx as *mut Ctx);
        VirtualFree(p, 0, 0x8000);
    }
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn fill(ctx: &mut Ctx, rng: &mut Rng, kind: &str, round: usize) {
    let f32s = kind == "fpps";
    let f64s = kind == "fppd";
    let fillv = |buf: &mut [u8], rng: &mut Rng| {
        if f32s {
            for c in buf.chunks_mut(4) {
                let v = 0.5f32 + (rng.next() % 100000) as f32 / 997.0;
                c.copy_from_slice(&v.to_le_bytes());
            }
        } else if f64s {
            for c in buf.chunks_mut(8) {
                let v = 0.5f64 + (rng.next() % 1000000) as f64 / 9973.0;
                c.copy_from_slice(&v.to_le_bytes());
            }
        } else {
            for c in buf.chunks_mut(8) {
                let r = rng.next();
                let r = match round {
                    0 => 0,
                    1 => u64::MAX,
                    2 => 0x8000_8000_8000_8000,
                    3 => r & 0x0000_00FF_00FF_00FF,
                    _ => r,
                };
                c.copy_from_slice(&r.to_le_bytes());
            }
        }
    };
    fillv(&mut ctx.v, rng);
    fillv(&mut ctx.mem, rng);
    for g in ctx.g.iter_mut() {
        *g = match round {
            0 => 0,
            1 => u64::MAX,
            _ => rng.next(),
        };
        if round % 3 == 2 {
            *g &= 0xFF;
        }
    }
}

fn has(feat: &str) -> bool {
    use std::arch::is_x86_feature_detected as d;
    match feat {
        "sse" => d!("sse"),
        "sse2" => d!("sse2"),
        "ssse3" => d!("ssse3"),
        "sse4.1" => d!("sse4.1"),
        "sse4.2" => d!("sse4.2"),
        "avx" => d!("avx"),
        "avx2" => d!("avx2"),
        "bmi1" => d!("bmi1"),
        "bmi2" => d!("bmi2"),
        _ => false,
    }
}

#[test]
fn lifted_ir_matches_native_cpu() {
    let mut total = 0;
    let mut skipped_cpu = 0;
    let mut not_lifted: Vec<String> = Vec::new();
    let mut mismatches: Vec<String> = Vec::new();
    let mut lifted_cases = 0;
    for line in include_str!("fixtures/vector_cases.tsv").lines() {
        let f: Vec<&str> = line.split('\t').collect();
        let (bytes, src, feat, kind) = (hex(f[0]), f[1], f[2], f[3]);
        total += 1;
        if !has(feat) {
            skipped_cpu += 1;
            continue;
        }
        let insn = decode_one(&bytes, 0x1000).unwrap_or_else(|e| panic!("decode {src}: {e}"));
        assert_eq!(insn.length as usize, bytes.len(), "{src}");
        let ops = lift_instruction(&insn);
        if ops.iter().any(|o| o.opcode == OpCode::Unimplemented) {
            not_lifted.push(src.to_string());
            continue;
        }
        lifted_cases += 1;
        let mut rng = Rng(0x9E3779B97F4A7C15 ^ (src.len() as u64) << 7);
        for round in 0..10 {
            let mut ctx = Ctx {
                v: [0; 128],
                g: [0; 4],
                mem: [0; 64],
                _pad: [0; 32],
            };
            fill(&mut ctx, &mut rng, kind, round);
            let mut it = Interp {
                regs: HashMap::new(),
                mem: ctx.mem.to_vec(),
            };
            for n in 0..4u64 {
                it.regs.insert(
                    (1, 0x2000 + n),
                    ctx.v[(n * 32) as usize..(n * 32 + 16) as usize].to_vec(),
                );
                it.regs.insert(
                    (1, 0x2100 + n),
                    ctx.v[(n * 32 + 16) as usize..(n * 32 + 32) as usize].to_vec(),
                );
                it.regs.insert((1, 0x2200 + n), vec![0xEE; 32]);
            }
            for (slot, id) in [0u64, 1, 2, 11].iter().enumerate() {
                it.regs.insert((1, *id), ctx.g[slot].to_le_bytes().to_vec());
            }
            it.regs.insert((1, 8), MEM_BASE.to_le_bytes().to_vec());
            it.run(&ops);
            run_native(&bytes, &mut ctx);
            let mut got = Vec::new();
            for n in 0..4u64 {
                got.extend(it.regs[&(1, 0x2000 + n)].clone());
                got.extend(it.regs[&(1, 0x2100 + n)].clone());
            }
            let mut want = ctx.v.to_vec();
            let mut gg = Vec::new();
            for (slot, id) in [0u64, 1, 2, 11].iter().enumerate() {
                let g = it.regs[&(1, *id)].clone();
                gg.extend(g);
                want.extend(ctx.g[slot].to_le_bytes());
            }
            got.extend(gg);
            got.extend(it.mem.clone());
            want.extend(ctx.mem);
            if got != want {
                mismatches.push(format!("{src} round {round}"));
                break;
            }
        }
    }
    eprintln!(
        "vector native: total={total} cpu-skipped={skipped_cpu} lifted+compared={lifted_cases} not-lifted={} mismatches={}",
        not_lifted.len(),
        mismatches.len()
    );
    for m in mismatches.iter().take(40) {
        eprintln!("MISMATCH {m}");
    }
    if let Ok(p) = std::env::var("GHIDRUST_NOTLIFTED") {
        std::fs::write(p, not_lifted.join("\n")).unwrap();
    }
    assert!(mismatches.is_empty());
}
