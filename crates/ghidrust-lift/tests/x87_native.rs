//! x87 semantic validation: decode -> lift -> interpret IR (explicit stack state, software 80-bit
//! float) versus native execution on this CPU's x87. Compares memory, valid stack registers, TOP,
//! C0/C2/C3, AX and EFLAGS CF/PF/AF/ZF/SF/OF. Not compared: C1, exception flags, tag word.
#![cfg(all(windows, target_arch = "x86_64"))]

use ghidrust_decode::decode_one;
use ghidrust_ir::OpCode;
use ghidrust_lift::lift_instruction;
use std::collections::HashMap;

mod interp;
use interp::{hex, Interp};

#[repr(C, align(64))]
struct Ctx {
    mem: [u8; 192],
    g: [u64; 4],
    fsave: [u8; 112],
}

#[link(name = "kernel32")]
extern "system" {
    fn VirtualAlloc(addr: *mut u8, size: usize, ty: u32, prot: u32) -> *mut u8;
    fn VirtualFree(addr: *mut u8, size: usize, ty: u32) -> i32;
}

fn run_native(pre: &[u8], insn: &[u8], suf: &[u8], ctx: &mut Ctx) {
    let mut code = pre.to_vec();
    code.extend_from_slice(insn);
    code.extend_from_slice(suf);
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

fn ext(sign: bool, exp: u16, mant: u64) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&mant.to_le_bytes());
    b[8..10].copy_from_slice(&(((sign as u16) << 15) | exp).to_le_bytes());
    b
}

fn from_f64(x: f64) -> [u8; 16] {
    let b = x.to_bits();
    if x == 0.0 {
        return ext(b >> 63 == 1, 0, 0);
    }
    let e = ((b >> 52) & 0x7FF) as u16 + (16383 - 1023);
    ext(b >> 63 == 1, e, (1 << 63) | ((b & ((1 << 52) - 1)) << 11))
}

fn fill(ctx: &mut Ctx, rng: &mut Rng, kind: &str) {
    ctx.mem = [0xCC; 192];
    let mut vals = [[0u8; 16]; 4];
    for v in vals.iter_mut() {
        *v = match kind {
            "int" => from_f64(((rng.next() % 41) as f64) - 20.0),
            "frac" => from_f64(((rng.next() % 4000) as f64 - 2000.0) / 8.0),
            _ => ext(
                rng.next() & 1 == 1,
                0x3FF0 + (rng.next() % 32) as u16,
                (1 << 63) | rng.next(),
            ),
        };
    }
    if kind == "eq" {
        vals[1] = vals[0];
    }
    if kind == "nan" {
        vals[1] = ext(false, 0x7FFF, 0xC000_0000_0000_0000);
    }
    for (i, v) in vals.iter().enumerate() {
        ctx.mem[i * 16..i * 16 + 16].copy_from_slice(v);
    }
    let d = match kind {
        "int" => ((rng.next() % 41) as f64) - 20.0,
        "frac" => ((rng.next() % 4000) as f64 - 2000.0) / 8.0,
        _ => 1.0 + (rng.next() % 1_000_000) as f64 / 1237.0,
    };
    ctx.mem[0x40..0x48].copy_from_slice(&d.to_le_bytes());
    let f = (d as f32) + 0.25;
    ctx.mem[0x48..0x4C].copy_from_slice(&f.to_le_bytes());
    let i32v = (rng.next() % 200_000) as i32 - 100_000;
    ctx.mem[0x4C..0x50].copy_from_slice(&i32v.to_le_bytes());
    let t = from_f64(d * 3.5 - 1.0);
    ctx.mem[0x50..0x5A].copy_from_slice(&t[..10]);
    let i16v = (rng.next() % 400) as i16 - 200;
    ctx.mem[0x5A..0x5C].copy_from_slice(&i16v.to_le_bytes());
    let i64v = (rng.next() % 2_000_000_000) as i64 - 1_000_000_000;
    ctx.mem[0x5C..0x64].copy_from_slice(&i64v.to_le_bytes());
    ctx.g[0] = 0x202 | (rng.next() & 0x8D5);
}

const FL: [(u64, u32); 6] = [
    (0x100, 0),
    (0x101, 2),
    (0x102, 4),
    (0x103, 6),
    (0x104, 7),
    (0x105, 11),
];

#[test]
fn x87_ir_matches_native_cpu() {
    let mut pre = Vec::new();
    let mut suf = Vec::new();
    let mut cases = Vec::new();
    for line in include_str!("fixtures/x87_cases.tsv").lines() {
        let f: Vec<&str> = line.split('\t').collect();
        match f[0] {
            "#PRE" => pre = hex(f[1]),
            "#SUF" => suf = hex(f[1]),
            _ => cases.push((hex(f[0]), f[1], f[2])),
        }
    }
    let (mut lifted, mut not_lifted, mut mism) = (0, Vec::new(), Vec::new());
    let mut compares = 0usize;
    for (bytes, src, kind) in &cases {
        let insn = decode_one(bytes, 0x1000).unwrap_or_else(|e| panic!("decode {src}: {e}"));
        assert_eq!(insn.length as usize, bytes.len(), "{src}");
        let ops = lift_instruction(&insn);
        if ops.iter().any(|o| o.opcode == OpCode::Unimplemented) {
            not_lifted.push(format!("{src} => {} {}", insn.mnemonic, insn.operands));
            continue;
        }
        lifted += 1;
        let mut rng = Rng(0x1234_5678_9ABC_DEF1 ^ ((src.len() as u64) << 9) ^ (*kind).len() as u64);
        let rounds = if *kind == "rand" { 12 } else { 6 };
        for round in 0..rounds {
            let mut ctx = Ctx {
                mem: [0; 192],
                g: [0; 4],
                fsave: [0; 112],
            };
            fill(&mut ctx, &mut rng, kind);
            let mut it = Interp {
                regs: HashMap::new(),
                mem: ctx.mem.to_vec(),
            };
            for p in 0..8u64 {
                it.regs.insert((1, 0x3000 + 16 * p), vec![0; 10]);
            }
            for i in 0..4usize {
                it.regs.insert(
                    (1, 0x3000 + 16 * (4 + i as u64)),
                    ctx.mem[i * 16..i * 16 + 10].to_vec(),
                );
            }
            it.regs.insert((1, 0x3100), vec![4]);
            for c in 0..4u64 {
                it.regs.insert((1, 0x3110 + c), vec![0]);
            }
            for (off, bit) in FL {
                it.regs
                    .insert((1, off), vec![((ctx.g[0] >> bit) & 1) as u8]);
            }
            it.regs.insert((1, 0), vec![0; 8]);
            it.regs
                .insert((1, 8), interp::MEM_BASE.to_le_bytes().to_vec());
            it.run(&ops);
            run_native(&pre, bytes, &suf, &mut ctx);
            compares += 1;
            let mut errs = Vec::new();
            if it.mem != ctx.mem.to_vec() {
                errs.push("mem".to_string());
            }
            let mut want_fl = 0u64;
            let mut got_fl = 0u64;
            for (off, bit) in FL {
                got_fl |= (it.regs[&(1, off)][0] as u64 & 1) << bit;
                want_fl |= ctx.g[1] & (1 << bit);
            }
            if got_fl != want_fl {
                errs.push(format!("eflags got {got_fl:#x} want {want_fl:#x}"));
            }
            let fsw = u16::from_le_bytes([ctx.fsave[4], ctx.fsave[5]]);
            let top = it.regs[&(1, 0x3100)][0] as u16;
            let mut sw = top << 11;
            for (c, sh) in [(0u64, 8), (2, 10), (3, 14)] {
                sw |= (it.regs[&(1, 0x3110 + c)][0] as u16 & 1) << sh;
            }
            if sw != fsw & 0x7D00 {
                errs.push(format!("fsw got {sw:#x} want {:#x}", fsw & 0x7D00));
            }
            let ax = ctx.g[2] as u16 & 0x7D00;
            let iax = u16::from_le_bytes([it.regs[&(1, 0)][0], it.regs[&(1, 0)][1]]);
            if ax != iax & 0x7D00 {
                errs.push(format!("ax got {iax:#x} want {ax:#x}"));
            }
            let ftw = u16::from_le_bytes([ctx.fsave[8], ctx.fsave[9]]);
            let ntop = ((fsw >> 11) & 7) as usize;
            if ntop as u16 != top {
                errs.push("top".into());
            }
            for i in 0..8usize {
                let p = (ntop + i) & 7;
                if (ftw >> (2 * p)) & 3 == 3 {
                    continue;
                }
                let want = &ctx.fsave[28 + 10 * i..38 + 10 * i];
                let got = &it.regs[&(1, 0x3000 + 16 * p as u64)];
                if got.as_slice() != want {
                    errs.push(format!("st({i}) got {got:02x?} want {want:02x?}"));
                }
            }
            if !errs.is_empty() {
                mism.push(format!("{src} [{kind}] round {round}: {}", errs.join("; ")));
                break;
            }
        }
    }
    eprintln!(
        "x87 native: cases={} lifted={} not-lifted={} native-comparisons={} mismatches={}",
        cases.len(),
        lifted,
        not_lifted.len(),
        compares,
        mism.len()
    );
    for m in mism.iter().take(30) {
        eprintln!("MISMATCH {m}");
    }
    for m in not_lifted.iter().take(30) {
        eprintln!("NOTLIFTED {m}");
    }
    assert!(mism.is_empty());
    assert!(not_lifted.is_empty());
}
