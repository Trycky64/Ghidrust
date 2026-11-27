//! EVEX embedded rounding ({rn,rd,ru,rz}-sae), VPTERNLOG and VPMOVZX/SX lifting checked against
//! an independent reference model (exact integer comparison for directed rounding, per-bit
//! ternary logic table, per-element extension). The host CPU has no AVX-512, so no native run.

use ghidrust_decode::decode_one;
use ghidrust_ir::OpCode;
use ghidrust_lift::lift_instruction;
use std::cmp::Ordering;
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

#[derive(Clone, PartialEq, Debug)]
struct St {
    z: Vec<[u8; 64]>,
    k: [u64; 8],
    mem: Vec<u8>,
}

enum P {
    V {
        n: usize,
        w: usize,
        k: usize,
        z: bool,
    },
    M {
        off: usize,
        bc: bool,
    },
    I(u64),
    R(u8),
}

fn pr(s: &str) -> P {
    let s = s.trim();
    if let Some(m) = s.strip_suffix("-sae}") {
        return P::R(match &m[1..] {
            "rn" => 0,
            "rd" => 1,
            "ru" => 2,
            _ => 3,
        });
    }
    if s.contains('[') {
        let inner = s.split('[').nth(1).unwrap().split(']').next().unwrap();
        let off = inner.split('+').nth(1).map_or(0, |d| {
            usize::from_str_radix(d.trim_start_matches("0x"), 16).unwrap()
        });
        return P::M {
            off,
            bc: s.contains("{1to"),
        };
    }
    let base = s.split('{').next().unwrap();
    for (pfx, w) in [("zmm", 64), ("ymm", 32), ("xmm", 16)] {
        if let Some(n) = base.strip_prefix(pfx) {
            let k = s
                .find("{k")
                .map_or(0, |i| (s.as_bytes()[i + 2] - b'0') as usize);
            return P::V {
                n: n.parse().unwrap(),
                w,
                k,
                z: s.contains("{z}"),
            };
        }
    }
    P::I(if let Some(h) = base.strip_prefix("0x") {
        u64::from_str_radix(h, 16).unwrap()
    } else {
        base.parse().unwrap()
    })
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

fn dec(x: f64) -> (i128, i32) {
    let b = x.to_bits();
    let ex = ((b >> 52) & 0x7FF) as i32;
    if ex == 0 {
        return (0, 0);
    }
    let m = ((1u64 << 52) | (b & ((1 << 52) - 1))) as i128;
    (if b >> 63 == 1 { -m } else { m }, ex - 1075)
}

fn cmp_val(a: (i128, i32), b: (i128, i32)) -> Ordering {
    if a.0 == 0 || b.0 == 0 {
        return a.0.signum().cmp(&b.0.signum());
    }
    let emin = a.1.min(b.1);
    let sh = |m: i128, e: i32| {
        let d = (e - emin) as u32;
        assert!(128 - m.unsigned_abs().leading_zeros() + d < 126, "range");
        m << d
    };
    sh(a.0, a.1).cmp(&sh(b.0, b.1))
}

/// Which side of `r` the exact result of `kind` (0 add,1 sub,2 mul,3 div,4 sqrt) lies on.
fn exact_vs(kind: u8, x: f64, y: f64, r: f64) -> Ordering {
    let (dx, dy, dr) = (dec(x), dec(y), dec(r));
    match kind {
        0 | 1 => {
            let my = if kind == 1 { -dy.0 } else { dy.0 };
            let (ex, ey) = (
                if dx.0 == 0 { dy.1 } else { dx.1 },
                if my == 0 { dx.1 } else { dy.1 },
            );
            let emin = ex.min(ey);
            let s = (dx.0 << (ex - emin)) + (my << (ey - emin));
            cmp_val((s, emin), dr)
        }
        2 => cmp_val((dx.0 * dy.0, dx.1 + dy.1), dr),
        3 => {
            let o = cmp_val(dx, (dr.0 * dy.0, dr.1 + dy.1));
            if dy.0 < 0 {
                o.reverse()
            } else {
                o
            }
        }
        _ => cmp_val(dx, (dr.0 * dr.0, 2 * dr.1)),
    }
}

fn ref_op(kind: u8, xb: u64, yb: u64, mode: u8, f32m: bool) -> u64 {
    macro_rules! go {
        ($t:ty, $from:expr, $bits:expr) => {{
            let x: $t = $from(xb);
            let y: $t = $from(yb);
            let r: $t = match kind {
                0 => x + y,
                1 => x - y,
                2 => x * y,
                3 => x / y,
                _ => x.sqrt(),
            };
            let ord = exact_vs(kind, x as f64, y as f64, r as f64);
            let out = match (mode, ord) {
                (1, Ordering::Less) => r.next_down(),
                (2, Ordering::Greater) => r.next_up(),
                (3, Ordering::Less) if r > 0.0 => r.next_down(),
                (3, Ordering::Greater) if r < 0.0 => r.next_up(),
                _ => r,
            };
            $bits(out)
        }};
    }
    if f32m {
        go!(f32, |b: u64| f32::from_bits(b as u32), |v: f32| v.to_bits()
            as u64)
    } else {
        go!(f64, f64::from_bits, |v: f64| v.to_bits())
    }
}

fn mem_bytes(st: &St, off: usize, n: usize) -> Vec<u8> {
    st.mem[off..off + n].to_vec()
}

fn commit(o: &mut St, d: &P, res: Vec<u8>, e: usize, st: &St) {
    let P::V { n, w, k, z } = d else { panic!() };
    let mut res = res;
    if *k != 0 {
        let old = lanes(&st.z[*n][..*w], e);
        let rl = lanes(&res, e);
        let l: Vec<u64> = (0..rl.len())
            .map(|i| {
                if (st.k[*k] >> i) & 1 == 1 {
                    rl[i]
                } else if *z {
                    0
                } else {
                    old[i]
                }
            })
            .collect();
        res = unlanes(&l, e);
    }
    o.z[*n] = [0; 64];
    o.z[*n][..*w].copy_from_slice(&res);
}

fn model(line: &str, st: &St) -> St {
    let (mn, rest) = line.split_once(' ').unwrap();
    let ops: Vec<P> = rest.split(", ").map(pr).collect();
    let mut o = st.clone();
    let f = &mn[1..];
    let arith = [
        "addp", "subp", "mulp", "divp", "sqrtp", "adds", "subs", "muls", "divs", "sqrts",
    ];
    if let Some(pos) = arith.iter().position(|a| f.starts_with(a)) {
        let kind = [0, 1, 2, 3, 4][pos % 5] as u8;
        let f32m = f.ends_with('s');
        let e = if f32m { 4 } else { 8 };
        let mode = match ops.last() {
            Some(P::R(m)) => *m,
            _ => 0,
        };
        let P::V { w, .. } = ops[0] else { panic!() };
        let get = |p: &P, w: usize| match p {
            P::V { n, .. } => st.z[*n][..w].to_vec(),
            P::M { .. } | P::I(_) | P::R(_) => unreachable!(),
        };
        let scalar = pos >= 5;
        if scalar {
            let a = get(&ops[1], 16);
            let b = get(&ops[2], 16);
            let x = lanes(&a[..e], e)[0];
            let y = lanes(&b[..e], e)[0];
            let r = if kind == 4 {
                ref_op(4, y, 0, mode, f32m)
            } else {
                ref_op(kind, x, y, mode, f32m)
            };
            let mut out = a.clone();
            out[..e].copy_from_slice(&unlanes(&[r], e));
            commit(&mut o, &ops[0], out, e, st);
        } else {
            let a = lanes(&get(&ops[1], w), e);
            let res: Vec<u64> = if kind == 4 {
                a.iter().map(|x| ref_op(4, *x, 0, mode, f32m)).collect()
            } else {
                let b = lanes(&get(&ops[2], w), e);
                a.iter()
                    .zip(&b)
                    .map(|(x, y)| ref_op(kind, *x, *y, mode, f32m))
                    .collect()
            };
            commit(&mut o, &ops[0], unlanes(&res, e), e, st);
        }
        return o;
    }
    if f.starts_with("pternlog") {
        let e = if f.ends_with('d') { 4 } else { 8 };
        let P::V { n: dn, w, .. } = ops[0] else {
            panic!()
        };
        let P::V { n: sn, .. } = ops[1] else { panic!() };
        let P::I(imm) = ops[3] else { panic!() };
        let c = match &ops[2] {
            P::V { n, .. } => st.z[*n][..w].to_vec(),
            P::M { off, bc: false } => mem_bytes(st, *off, w),
            P::M { off, bc: true } => {
                let el = mem_bytes(st, *off, e);
                (0..w / e).flat_map(|_| el.clone()).collect()
            }
            _ => unreachable!(),
        };
        let a = &st.z[dn][..w];
        let b = &st.z[sn][..w];
        let mut res = vec![0u8; w];
        for i in 0..w {
            for bit in 0..8 {
                let idx =
                    (((a[i] >> bit) & 1) << 2) | (((b[i] >> bit) & 1) << 1) | ((c[i] >> bit) & 1);
                res[i] |= (((imm >> idx) & 1) as u8) << bit;
            }
        }
        commit(&mut o, &ops[0], res, e, st);
        return o;
    }
    // vpmovzx/sx
    let signed = f.starts_with("pmovsx");
    let pair = &f[6..];
    let sz = |c: u8| 1usize << "bwdq".find(c as char).unwrap();
    let (se, de) = (sz(pair.as_bytes()[0]), sz(pair.as_bytes()[1]));
    let P::V { w, .. } = ops[0] else { panic!() };
    let n = w / de;
    let raw = match &ops[1] {
        P::V { n: r, .. } => st.z[*r][..n * se].to_vec(),
        P::M { off, .. } => mem_bytes(st, *off, n * se),
        _ => unreachable!(),
    };
    let res: Vec<u64> = lanes(&raw, se)
        .iter()
        .map(|v| {
            if signed {
                let sx = ((*v << (64 - 8 * se)) as i64) >> (64 - 8 * se);
                (sx as u64)
                    & if de == 8 {
                        u64::MAX
                    } else {
                        (1u64 << (8 * de)) - 1
                    }
            } else {
                *v
            }
        })
        .collect();
    commit(&mut o, &ops[0], unlanes(&res, de), de, st);
    o
}

fn fill_state(rng: &mut Rng, mn: &str) -> St {
    let mut st = St {
        z: vec![[0; 64]; 8],
        k: [0; 8],
        mem: vec![0; 128],
    };
    let fp = ["vadd", "vsub", "vmul", "vdiv", "vsqrt"]
        .iter()
        .any(|p| mn.starts_with(p));
    let f32m = mn.ends_with('s');
    let sqrt = mn.starts_with("vsqrt");
    let buf = |b: &mut [u8], rng: &mut Rng| {
        if fp {
            let step = if f32m { 4 } else { 8 };
            for c in b.chunks_mut(step) {
                let mag = 1.0 + (rng.next() % 1_000_000) as f64 / 997.0;
                let v = if !sqrt && rng.next() & 1 == 1 {
                    -mag
                } else {
                    mag
                };
                if f32m {
                    c.copy_from_slice(&(v as f32).to_le_bytes());
                } else {
                    c.copy_from_slice(&v.to_le_bytes());
                }
            }
        } else {
            for c in b.chunks_mut(8) {
                c.copy_from_slice(&rng.next().to_le_bytes());
            }
        }
    };
    for r in st.z.iter_mut() {
        buf(&mut r[..], rng);
    }
    buf(&mut st.mem[..], rng);
    for k in st.k.iter_mut() {
        *k = rng.next();
    }
    st
}

#[test]
fn evex_rounding_ternlog_pmov_match_reference() {
    let (mut total, mut lifted, mut cmps) = (0, 0, 0);
    let mut not_lifted = Vec::new();
    let mut mism = Vec::new();
    let mut fam: HashMap<&str, (usize, usize)> = HashMap::new();
    for line in include_str!("fixtures/evex2_cases.tsv").lines() {
        let (h, src) = line.split_once('\t').unwrap();
        let bytes = hex(h);
        total += 1;
        let insn = decode_one(&bytes, 0x1000).unwrap_or_else(|e| panic!("decode {src}: {e}"));
        assert_eq!(insn.length as usize, bytes.len(), "{src}");
        let ops = lift_instruction(&insn);
        if ops.iter().any(|o| o.opcode == OpCode::Unimplemented) {
            not_lifted.push(src.to_string());
            continue;
        }
        lifted += 1;
        let family = if src.contains("-sae") {
            "rounding"
        } else if src.starts_with("vpternlog") {
            "vpternlog"
        } else {
            "vpmovzx/sx"
        };
        let mut rng = Rng(0xC0FFEE
            ^ ((src.len() as u64) << 5)
            ^ bytes.iter().map(|b| *b as u64).sum::<u64>());
        for round in 0..6 {
            let st = fill_state(&mut rng, src.split(' ').next().unwrap());
            let want = model(src, &st);
            let mut it = Interp {
                regs: HashMap::new(),
                mem: st.mem.clone(),
            };
            for n in 0..8u64 {
                let z = &st.z[n as usize];
                it.regs.insert((1, 0x2000 + n), z[0..16].to_vec());
                it.regs.insert((1, 0x2100 + n), z[16..32].to_vec());
                it.regs.insert((1, 0x2200 + n), z[32..64].to_vec());
            }
            for k in 0..8u64 {
                it.regs
                    .insert((1, 0x2400 + k), st.k[k as usize].to_le_bytes().to_vec());
            }
            it.regs.insert((1, 8), MEM_BASE.to_le_bytes().to_vec());
            it.run(&ops);
            cmps += 1;
            let mut got = st.clone();
            for n in 0..8u64 {
                let z = &mut got.z[n as usize];
                z[0..16].copy_from_slice(&it.regs[&(1, 0x2000 + n)]);
                z[16..32].copy_from_slice(&it.regs[&(1, 0x2100 + n)]);
                z[32..64].copy_from_slice(&it.regs[&(1, 0x2200 + n)]);
            }
            for k in 0..8u64 {
                got.k[k as usize] =
                    u64::from_le_bytes(it.regs[&(1, 0x2400 + k)][..8].try_into().unwrap());
            }
            got.mem = it.mem.clone();
            let e = fam.entry(family).or_default();
            e.0 += 1;
            if got != want {
                e.1 += 1;
                mism.push(format!("{src} round {round}"));
                break;
            }
        }
    }
    eprintln!(
        "evex2 reference: cases={total} lifted={lifted} not-lifted={} comparisons={cmps} mismatches={} per-family(cmp,bad)={fam:?}",
        not_lifted.len(),
        mism.len()
    );
    for m in mism.iter().take(20) {
        eprintln!("MISMATCH {m}");
    }
    for m in not_lifted.iter().take(20) {
        eprintln!("NOTLIFTED {m}");
    }
    assert!(mism.is_empty());
    assert!(not_lifted.is_empty());
}
