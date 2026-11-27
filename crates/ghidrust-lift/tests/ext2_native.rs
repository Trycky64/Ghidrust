//! AES-NI/VAES, PCLMULQDQ/VPCLMULQDQ, SHA and BMI1/BMI2 semantic validation: decode -> lift ->
//! interpret IR versus native execution, each case gated on CPUID. AES/SHA IR ops are evaluated
//! by independent software references (tests/interp/crypto_ref.rs), CLMUL by the lifted shift/xor
//! IR itself. Flags compared: CF/PF/AF/ZF/SF/OF except flags the SDM leaves undefined.
#![cfg(all(windows, target_arch = "x86_64"))]

use ghidrust_decode::decode_one;
use ghidrust_ir::OpCode;
use ghidrust_lift::lift_instruction;
use std::collections::HashMap;

mod interp;
use interp::{hex, Interp};

#[repr(C, align(64))]
struct Ctx {
    v: [u8; 128],
    mem: [u8; 64],
    g: [u64; 5],
    fin: u64,
    fout: u64,
    gout: [u64; 5],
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

fn has(feat: &str) -> bool {
    use std::arch::is_x86_feature_detected as d;
    use std::arch::x86_64::__cpuid_count;
    let l7 = __cpuid_count(7, 0);
    let avx = d!("avx");
    match feat {
        "sse4.1" => d!("sse4.1"),
        "avx" => avx,
        "avx2" => avx && d!("avx2"),
        "aes" => d!("aes"),
        "aesavx" => d!("aes") && avx,
        "vaes" => avx && d!("avx2") && (l7.ecx >> 9) & 1 == 1,
        "pclmul" => d!("pclmulqdq"),
        "pclmulavx" => d!("pclmulqdq") && avx,
        "vpclmul" => avx && d!("avx2") && (l7.ecx >> 10) & 1 == 1,
        "sha" => d!("sha"),
        "bmi1" => d!("bmi1"),
        "bmi2" => d!("bmi2"),
        _ => false,
    }
}

const FL: [(u64, u32); 6] = [
    (0x100, 0),
    (0x101, 2),
    (0x102, 4),
    (0x103, 6),
    (0x104, 7),
    (0x105, 11),
];

fn flag_mask(mn: &str) -> u64 {
    let all = 0x8D5u64;
    let (zf, sf, cf, of) = (1 << 6, 1 << 7, 1, 1 << 11);
    match mn {
        "andn" | "blsr" | "blsmsk" | "blsi" | "bzhi" => zf | sf | cf | of,
        "bextr" => zf | cf | of,
        _ => all,
    }
}

#[test]
fn aes_clmul_sha_bmi_ir_matches_native_cpu() {
    let mut pre = Vec::new();
    let mut suf = Vec::new();
    let mut cases = Vec::new();
    for line in include_str!("fixtures/ext2_cases.tsv").lines() {
        let f: Vec<&str> = line.split('\t').collect();
        match f[0] {
            "#PRE" => pre = hex(f[1]),
            "#SUF" => suf = hex(f[1]),
            _ => cases.push((hex(f[0]), f[1], f[2], f[3])),
        }
    }
    let (mut skipped, mut lifted, mut compares) = (0, 0, 0);
    let mut not_lifted = Vec::new();
    let mut mism = Vec::new();
    let mut per: HashMap<String, (usize, usize)> = HashMap::new();
    for (bytes, src, feat, kind) in &cases {
        if !has(feat) {
            skipped += 1;
            continue;
        }
        let insn = decode_one(bytes, 0x1000).unwrap_or_else(|e| panic!("decode {src}: {e}"));
        assert_eq!(insn.length as usize, bytes.len(), "{src}");
        let ops = lift_instruction(&insn);
        if ops.iter().any(|o| o.opcode == OpCode::Unimplemented) {
            not_lifted.push(src.to_string());
            continue;
        }
        lifted += 1;
        let fam = src
            .split(' ')
            .next()
            .unwrap()
            .trim_start_matches('v')
            .to_string();
        let mut rng =
            Rng(0x9E37_79B9_7F4A_7C15 ^ ((src.len() as u64) << 7) ^ bytes[bytes.len() - 1] as u64);
        let rounds = if *kind == "bmi" { 16 } else { 8 };
        for round in 0..rounds {
            let mut ctx = Ctx {
                v: [0; 128],
                mem: [0; 64],
                g: [0; 5],
                fin: 0,
                fout: 0,
                gout: [0; 5],
            };
            for c in ctx.v.chunks_mut(8).chain(ctx.mem.chunks_mut(8)) {
                let r = rng.next();
                let r = match (kind, round) {
                    (&"vec", 0) => 0,
                    (&"vec", 1) => u64::MAX,
                    _ => r,
                };
                c.copy_from_slice(&r.to_le_bytes());
            }
            for g in ctx.g.iter_mut() {
                let r = rng.next();
                *g = match round {
                    0 => 0,
                    1 => u64::MAX,
                    2 => 1,
                    3 => 0x8000_0000_0000_0000,
                    r2 if r2 % 2 == 0 => (r & !0xFFFF) | (r % 72) | ((rng.next() % 72) << 8),
                    _ => r,
                };
            }
            ctx.fin = 0x202 | (rng.next() & 0x8D5);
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
            let ids = [0u64, 1, 2, 9, 11];
            for (s, id) in ids.iter().enumerate() {
                it.regs.insert((1, *id), ctx.g[s].to_le_bytes().to_vec());
            }
            it.regs
                .insert((1, 8), interp::MEM_BASE.to_le_bytes().to_vec());
            for (off, bit) in FL {
                it.regs.insert((1, off), vec![((ctx.fin >> bit) & 1) as u8]);
            }
            it.run(&ops);
            run_native(&pre, bytes, &suf, &mut ctx);
            compares += 1;
            let mut errs = Vec::new();
            let mut got = Vec::new();
            for n in 0..4u64 {
                got.extend(it.regs[&(1, 0x2000 + n)].clone());
                got.extend(it.regs[&(1, 0x2100 + n)].clone());
            }
            if got != ctx.v.to_vec() {
                errs.push("vec".to_string());
            }
            if it.mem != ctx.mem.to_vec() {
                errs.push("mem".into());
            }
            for (s, id) in ids.iter().enumerate() {
                let g = u64::from_le_bytes(it.regs[&(1, *id)][..8].try_into().unwrap());
                if g != ctx.gout[s] {
                    errs.push(format!("gpr{id} got {g:#x} want {:#x}", ctx.gout[s]));
                }
            }
            let mask = flag_mask(insn.mnemonic.trim_start_matches('v'));
            let mut gf = 0u64;
            for (off, bit) in FL {
                gf |= (it.regs[&(1, off)][0] as u64 & 1) << bit;
            }
            if gf & mask != ctx.fout & mask {
                errs.push(format!(
                    "flags got {:#x} want {:#x}",
                    gf & mask,
                    ctx.fout & mask
                ));
            }
            let e = per.entry(fam.clone()).or_insert((0, 0));
            e.0 += 1;
            if !errs.is_empty() {
                e.1 += 1;
                mism.push(format!("{src} round {round}: {}", errs.join("; ")));
                break;
            }
        }
    }
    let mut fams: Vec<_> = per.iter().collect();
    fams.sort();
    eprintln!(
        "ext2 native: cases={} cpu-skipped={skipped} lifted={lifted} not-lifted={} native-comparisons={compares} mismatches={}",
        cases.len(),
        not_lifted.len(),
        mism.len()
    );
    eprintln!("per-family comparisons/mismatching-cases: {fams:?}");
    for m in mism.iter().take(30) {
        eprintln!("MISMATCH {m}");
    }
    for m in not_lifted.iter().take(30) {
        eprintln!("NOTLIFTED {m}");
    }
    assert!(mism.is_empty());
    assert!(not_lifted.is_empty());
}

#[test]
fn aes128_fips197_vector_through_lifted_ir() {
    // FIPS-197 Appendix C.1: AES-128 key 000102..0f, plaintext 00112233..ff.
    let key = hex("000102030405060708090a0b0c0d0e0f");
    let pt = hex("00112233445566778899aabbccddeeff");
    let want = hex("69c4e0d86a7b0430d8cdb78070b4c55a");
    let rcon = [0x01u8, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];
    let run = |text: &str, regs: &HashMap<u64, Vec<u8>>| -> Vec<u8> {
        let b = ghidrust_decode::decode_one(&hex(text), 0).unwrap();
        let ops = lift_instruction(&b);
        let mut it = Interp {
            regs: HashMap::new(),
            mem: vec![],
        };
        for n in 0..4u64 {
            let v = regs.get(&n).cloned().unwrap_or(vec![0; 16]);
            it.regs.insert((1, 0x2000 + n), v);
            it.regs.insert((1, 0x2100 + n), vec![0; 16]);
            it.regs.insert((1, 0x2200 + n), vec![0; 32]);
        }
        it.run(&ops);
        it.regs[&(1, 0x2000)].clone()
    };
    // key schedule via aeskeygenassist (66 0f 3a df c1 imm: xmm0 <- assist(xmm1)), then xor chain in software
    let mut rks = vec![key.clone()];
    for r in rcon {
        let prev = rks.last().unwrap().clone();
        let mut regs = HashMap::new();
        regs.insert(1u64, prev.clone());
        let t = run(&format!("660f3adfc1{r:02x}"), &regs);
        let w = &t[12..16];
        let mut next = Vec::new();
        let mut acc = [w[0], w[1], w[2], w[3]];
        for i in 0..4 {
            for j in 0..4 {
                acc[j] ^= prev[4 * i + j];
            }
            next.extend_from_slice(&acc);
        }
        rks.push(next);
    }
    let mut state: Vec<u8> = pt.iter().zip(&rks[0]).map(|(a, b)| a ^ b).collect();
    for (i, rk) in rks.iter().enumerate().skip(1) {
        let mut regs = HashMap::new();
        regs.insert(0u64, state.clone());
        regs.insert(1u64, rk.clone());
        let opc = if i == 10 { "660f38dd" } else { "660f38dc" };
        state = run(&format!("{opc}c1"), &regs);
    }
    assert_eq!(state, want);
}

#[test]
fn clmul_known_vector() {
    // x^1 * x^1 = x^2 ; (x^64-1 bit pattern): 0xFFFF_FFFF_FFFF_FFFF clmul 3 = (x+1)*all-ones
    let b = ghidrust_decode::decode_one(&hex("660f3a44c100"), 0).unwrap();
    let ops = lift_instruction(&b);
    let mut it = Interp {
        regs: HashMap::new(),
        mem: vec![],
    };
    let mut a = vec![0u8; 16];
    a[..8].copy_from_slice(&u64::MAX.to_le_bytes());
    let mut c = vec![0u8; 16];
    c[..8].copy_from_slice(&3u64.to_le_bytes());
    for n in 0..4u64 {
        it.regs.insert(
            (1, 0x2000 + n),
            if n == 0 {
                a.clone()
            } else if n == 1 {
                c.clone()
            } else {
                vec![0; 16]
            },
        );
        it.regs.insert((1, 0x2100 + n), vec![0; 16]);
        it.regs.insert((1, 0x2200 + n), vec![0; 32]);
    }
    it.run(&ops);
    let got = u128::from_le_bytes(it.regs[&(1, 0x2000)][..16].try_into().unwrap());
    let mut want = 0u128;
    for i in 0..64 {
        want ^= 3u128 << i;
    }
    assert_eq!(got, want);
    assert_eq!(got >> 64, 1);
}
