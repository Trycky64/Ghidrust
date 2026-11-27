//! EVEX / AVX-512 lifting checked against an independent per-lane reference model written
//! straight from the Intel SDM pseudo-code (masking, zeroing, broadcast). No native execution:
//! the CPU running these tests may lack AVX-512.

use ghidrust_decode::decode_one;
use ghidrust_ir::OpCode;
use ghidrust_lift::lift_instruction;
use std::collections::HashMap;

mod interp;
use interp::{hex, Interp, MEM_BASE};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

#[derive(Clone)]
struct St {
    z: Vec<[u8; 64]>,
    k: [u64; 8],
    mem: [u8; 64],
}

fn lanes(v: &[u8], e: usize) -> Vec<u64> {
    v.chunks(e)
        .map(|c| {
            c.iter()
                .enumerate()
                .fold(0u64, |a, (i, b)| a | (*b as u64) << (8 * i))
        })
        .collect()
}
fn unlanes(l: &[u64], e: usize) -> Vec<u8> {
    l.iter()
        .flat_map(|v| (0..e).map(move |i| (v >> (8 * i)) as u8))
        .collect()
}
fn mask_for(e: usize) -> u64 {
    if e == 8 {
        u64::MAX
    } else {
        (1u64 << (8 * e)) - 1
    }
}

fn reg(s: &str) -> (usize, usize) {
    let s = s.split('{').next().unwrap().trim();
    let (b, n) = if let Some(n) = s.strip_prefix("zmm") {
        (64, n)
    } else if let Some(n) = s.strip_prefix("ymm") {
        (32, n)
    } else {
        (16, s.strip_prefix("xmm").unwrap())
    };
    (n.parse().unwrap(), b)
}

fn deco(s: &str) -> (usize, bool) {
    let k = s
        .find("{k")
        .map_or(0, |i| (s.as_bytes()[i + 2] - b'0') as usize);
    (k, s.contains("{z}"))
}

/// Source operand bytes (width `w`): register, [r8(+d)] memory or broadcast memory.
fn src(s: &str, st: &St, w: usize, e: usize) -> Vec<u8> {
    let s = s.split('{').next().unwrap().trim();
    let bc = s.contains("dword") || s.contains("qword");
    let _ = bc;
    if s.contains('[') {
        let inner = s.split('[').nth(1).unwrap().trim_end_matches(']');
        let off = inner.split('+').nth(1).map_or(0, |d| {
            usize::from_str_radix(d.trim_start_matches("0x"), 16).unwrap()
        });
        s_mem(st, off, w)
    } else {
        let (n, _) = reg(s);
        st.z[n][..w].to_vec()
    }
}

fn s_mem(st: &St, off: usize, w: usize) -> Vec<u8> {
    st.mem[off..off + w].to_vec()
}

fn main_model(line: &str, st: &St) -> Option<(St, bool)> {
    let line = line.replace("{1to16}", "{B}").replace("{1to4}", "{B}");
    let (mn, rest) = line.split_once(' ')?;
    let ops: Vec<&str> = rest.split(", ").collect();
    let mut o = st.clone();
    let bcast = rest.contains("{B}");
    let write = |o: &mut St, d: &str, mut res: Vec<u8>, e: usize| {
        let (n, w) = reg(d);
        let (k, z) = deco(d);
        let old = o.z[n][..w].to_vec();
        if k != 0 {
            let ol = lanes(&old, e);
            let rl = lanes(&res, e);
            let l: Vec<u64> = (0..rl.len())
                .map(|i| {
                    if (o.k[k] >> i) & 1 == 1 {
                        rl[i]
                    } else if z {
                        0
                    } else {
                        ol[i]
                    }
                })
                .collect();
            res = unlanes(&l, e);
        }
        o.z[n] = [0; 64];
        o.z[n][..w].copy_from_slice(&res);
    };
    let (dw, e) = match mn {
        "vpaddd" | "vpsubd" | "vpandd" | "vpord" | "vpslld" | "vpsrad" | "vpshufd"
        | "vpunpckldq" | "vpbroadcastd" | "vaddps" | "vsubps" | "vmovdqu32" | "vmovdqa32" => (0, 4),
        "vpaddq" | "vpxorq" | "vpandnq" | "vpsllq" | "vpermq" | "vpbroadcastq" | "vmulpd"
        | "vmovdqu64" => (0, 8),
        "vpsubb" | "vmovdqu8" | "vpbroadcastb" => (0, 1),
        "vpsubw" => (0, 2),
        _ => (0, 4),
    };
    let _ = dw;
    match mn {
        "vpaddd" | "vpaddq" | "vpsubb" | "vpsubw" | "vpandd" | "vpxorq" | "vpord" | "vpandnq"
        | "vaddps" | "vmulpd" | "vsubps" | "vpunpckldq" => {
            let (_, w) = reg(ops[0]);
            let a = lanes(&st.z[reg(ops[1]).0][..w], e);
            let b = if bcast {
                let m = s_mem(
                    st,
                    ops[2].split('+').nth(1).map_or(0, |d| {
                        usize::from_str_radix(
                            d.split(']').next().unwrap().trim_start_matches("0x"),
                            16,
                        )
                        .unwrap()
                    }),
                    e,
                );
                vec![lanes(&m, e)[0]; w / e]
            } else {
                lanes(&src(ops[2], st, w, e), e)
            };
            let res: Vec<u64> =
                if mn == "vpunpckldq" {
                    let mut r = Vec::new();
                    for l in 0..w / 16 {
                        for i in 0..2 {
                            r.push(a[l * 4 + i]);
                            r.push(b[l * 4 + i]);
                        }
                    }
                    r
                } else {
                    a.iter()
                        .zip(&b)
                        .map(|(x, y)| match mn {
                            "vpaddd" | "vpaddq" => x.wrapping_add(*y) & mask_for(e),
                            "vpsubb" | "vpsubw" => x.wrapping_sub(*y) & mask_for(e),
                            "vpandd" => x & y,
                            "vpxorq" => x ^ y,
                            "vpord" => x | y,
                            "vpandnq" => !x & y,
                            "vaddps" => (f32::from_bits(*x as u32) + f32::from_bits(*y as u32))
                                .to_bits() as u64,
                            "vsubps" => (f32::from_bits(*x as u32) - f32::from_bits(*y as u32))
                                .to_bits() as u64,
                            _ => (f64::from_bits(*x) * f64::from_bits(*y)).to_bits(),
                        })
                        .collect()
                };
            write(&mut o, ops[0], unlanes(&res, e), e);
        }
        "vpcmpeqd" | "vpcmpeqb" | "vpcmpeqq" | "vpcmpgtd" | "vpcmpgtw" => {
            let e = match mn {
                "vpcmpeqb" => 1,
                "vpcmpgtw" => 2,
                "vpcmpeqq" => 8,
                _ => 4,
            };
            let (kd, _) = (
                ops[0]
                    .trim_start_matches('k')
                    .split('{')
                    .next()
                    .unwrap()
                    .parse::<usize>()
                    .unwrap(),
                0,
            );
            let km = deco(ops[0]).0;
            let (_, w) = reg(ops[1]);
            let a = lanes(&st.z[reg(ops[1]).0][..w], e);
            let b = lanes(&src(ops[2], st, w, e), e);
            let mut bits = 0u64;
            for i in 0..a.len() {
                let sx = |v: u64| ((v << (64 - 8 * e)) as i64) >> (64 - 8 * e);
                let t = if mn.contains("eq") {
                    a[i] == b[i]
                } else {
                    sx(a[i]) > sx(b[i])
                };
                bits |= (t as u64) << i;
            }
            if km != 0 {
                bits &= st.k[km];
            }
            o.k[kd] = bits;
        }
        "vmovdqu8" | "vmovdqu32" | "vmovdqa32" | "vmovdqu64" if ops[0].contains('[') => {
            let (n, w) = reg(ops[1]);
            let k = deco(ops[0]).0;
            let off = 0usize;
            let sl = lanes(&st.z[n][..w], e);
            let ml = lanes(&st.mem[off..off + w], e);
            let l: Vec<u64> = (0..sl.len())
                .map(|i| {
                    if k == 0 || (st.k[k] >> i) & 1 == 1 {
                        sl[i]
                    } else {
                        ml[i]
                    }
                })
                .collect();
            o.mem[off..off + w].copy_from_slice(&unlanes(&l, e));
        }
        "vmovdqu8" | "vmovdqu32" | "vmovdqa32" | "vmovdqu64" => {
            let (_, w) = reg(ops[0]);
            let r = src(ops[1], st, w, e);
            write(&mut o, ops[0], r, e);
        }
        "vpslld" | "vpsrad" | "vpsllq" => {
            let (_, w) = reg(ops[0]);
            let imm: u64 = ops[2].parse().unwrap();
            let a = lanes(&st.z[reg(ops[1]).0][..w], e);
            let bits = 8 * e as u64;
            let res: Vec<u64> = a
                .iter()
                .map(|x| match mn {
                    "vpsrad" => (((*x as u32 as i32) >> imm.min(31)) as u32) as u64,
                    _ if imm >= bits => 0,
                    _ => (x << imm) & mask_for(e),
                })
                .collect();
            write(&mut o, ops[0], unlanes(&res, e), e);
        }
        "vpbroadcastd" | "vpbroadcastq" | "vpbroadcastb" => {
            let (_, w) = reg(ops[0]);
            let el = if ops[1].contains('[') {
                s_mem(st, 0, e)
            } else {
                st.z[reg(ops[1]).0][..e].to_vec()
            };
            let r: Vec<u8> = (0..w / e).flat_map(|_| el.clone()).collect();
            write(&mut o, ops[0], r, e);
        }
        "vpermq" | "vpshufd" => {
            let (_, w) = reg(ops[0]);
            let imm = u64::from_str_radix(ops[2].trim_start_matches("0x"), 16).unwrap();
            let a = lanes(&st.z[reg(ops[1]).0][..w], e);
            let per = if mn == "vpermq" { 4 } else { 4 };
            let mut r = Vec::new();
            for blk in 0..a.len() / per {
                for i in 0..per {
                    r.push(a[blk * per + ((imm >> (2 * i)) & 3) as usize]);
                }
            }
            write(&mut o, ops[0], unlanes(&r, e), e);
        }
        _ => return None,
    }
    Some((o, true))
}

#[test]
fn evex_lifting_matches_reference_model() {
    let mut rng = Rng(0xDEADBEEFCAFEF00D);
    let (mut checked, mut honest_unlifted, mut bad) = (0, Vec::new(), Vec::new());
    for line in include_str!("fixtures/evex_cases.tsv").lines() {
        let f: Vec<&str> = line.split('\t').collect();
        let (bytes, srcl) = (hex(f[0]), f[1]);
        let insn = decode_one(&bytes, 0x1000).unwrap_or_else(|e| panic!("decode {srcl}: {e}"));
        assert_eq!(insn.length as usize, bytes.len(), "{srcl}");
        let ops = lift_instruction(&insn);
        if ops.iter().any(|o| o.opcode == OpCode::Unimplemented) {
            honest_unlifted.push(srcl.to_string());
            continue;
        }
        for round in 0..12 {
            let mut st = St {
                z: vec![[0; 64]; 32],
                k: [0; 8],
                mem: [0; 64],
            };
            for r in st.z.iter_mut() {
                for c in r.chunks_mut(8) {
                    let v = rng.next();
                    let v = if srcl.contains("ps") || srcl.contains("pd") {
                        let a = 0.5f32 + (v % 1000) as f32 / 7.0;
                        let b = 0.25f32 + ((v >> 20) % 1000) as f32 / 11.0;
                        if srcl.contains("pd") {
                            (0.5f64 + (v % 1000) as f64 / 7.0).to_bits()
                        } else {
                            (a.to_bits() as u64) | (b.to_bits() as u64) << 32
                        }
                    } else {
                        v
                    };
                    c.copy_from_slice(&v.to_le_bytes());
                }
            }
            for k in st.k.iter_mut() {
                *k = match round {
                    0 => 0,
                    1 => u64::MAX,
                    _ => rng.next(),
                };
            }
            for c in st.mem.chunks_mut(8) {
                let v = rng.next();
                let v = if srcl.contains("ps") {
                    (1.5f32.to_bits() as u64) | (2.25f32.to_bits() as u64) << 32
                } else if srcl.contains("pd") {
                    3.5f64.to_bits()
                } else {
                    v
                };
                c.copy_from_slice(&v.to_le_bytes());
            }
            let Some((want, _)) = main_model(srcl, &st) else {
                panic!("no reference model for {srcl}");
            };
            let mut it = Interp {
                regs: HashMap::new(),
                mem: st.mem.to_vec(),
            };
            for n in 0..32usize {
                it.regs
                    .insert((1, 0x2000 + n as u64), st.z[n][0..16].to_vec());
                it.regs
                    .insert((1, 0x2100 + n as u64), st.z[n][16..32].to_vec());
                it.regs
                    .insert((1, 0x2200 + n as u64), st.z[n][32..64].to_vec());
            }
            for n in 0..8usize {
                it.regs
                    .insert((1, 0x2400 + n as u64), st.k[n].to_le_bytes().to_vec());
            }
            it.regs.insert((1, 8), MEM_BASE.to_le_bytes().to_vec());
            it.run(&ops);
            let mut ok = it.mem == want.mem.to_vec();
            for n in 0..32usize {
                let mut got = it.regs[&(1, 0x2000 + n as u64)].clone();
                got.extend(&it.regs[&(1, 0x2100 + n as u64)]);
                got.extend(&it.regs[&(1, 0x2200 + n as u64)]);
                ok &= got == want.z[n].to_vec();
            }
            for n in 1..8usize {
                ok &= it.regs[&(1, 0x2400 + n as u64)] == want.k[n].to_le_bytes().to_vec();
            }
            if !ok {
                bad.push(format!("{srcl} round {round}"));
                break;
            }
        }
        checked += 1;
    }
    eprintln!(
        "evex: modelled+compared={checked} not-lifted={honest_unlifted:?} mismatches={bad:?}"
    );
    assert!(bad.is_empty());
    assert!(
        honest_unlifted.iter().any(|s| s.contains("rn-sae")),
        "embedded rounding must stay unlifted"
    );
}
