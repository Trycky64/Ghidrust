use ghidrust_ir::{AddrSpace, OpCode, PcodeOp, Varnode};
use std::collections::HashMap;

pub mod crypto_ref;
pub mod f80;
use f80::F80;

pub const MEM_BASE: u64 = 0xA000;

pub fn hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

pub type Key = (u8, u64);
pub struct Interp {
    pub regs: HashMap<Key, Vec<u8>>,
    pub mem: Vec<u8>,
}

fn sp(s: &AddrSpace) -> u8 {
    match s {
        AddrSpace::Register => 1,
        AddrSpace::Unique => 2,
        AddrSpace::Ram => 3,
        _ => 4,
    }
}

fn to_u128(b: &[u8]) -> u128 {
    let mut v = 0u128;
    for (i, x) in b.iter().take(16).enumerate() {
        v |= (*x as u128) << (8 * i);
    }
    v
}

fn from_u128(v: u128, n: usize) -> Vec<u8> {
    (0..n)
        .map(|i| if i < 16 { (v >> (8 * i)) as u8 } else { 0 })
        .collect()
}

macro_rules! rounded_fn {
    ($name:ident, $t:ty) => {
        /// Float op with optional directed rounding (0 rn, 1 rd, 2 ru, 3 rz) using error-free
        /// transformations (two-sum, fused multiply-add residuals) to find the exact-result side.
        fn $name(kind: u8, x: $t, y: $t, mode: Option<u8>) -> $t {
            let r = match kind {
                0 => x + y,
                1 => x - y,
                2 => x * y,
                3 => x / y,
                _ => x.sqrt(),
            };
            let mode = match mode {
                None | Some(0) => return r,
                Some(m) => m,
            };
            if !r.is_finite() {
                return r;
            }
            let err: $t = match kind {
                0 | 1 => {
                    let y = if kind == 1 { -y } else { y };
                    let bb = r - x;
                    (x - (r - bb)) + (y - bb)
                }
                2 => x.mul_add(y, -r),
                3 => {
                    let rem = (-r).mul_add(y, x);
                    if y < 0.0 {
                        -rem
                    } else {
                        rem
                    }
                }
                _ => (-r).mul_add(r, x),
            };
            let up = err > 0.0;
            let down = err < 0.0;
            match mode {
                1 if down => r.next_down(),
                2 if up => r.next_up(),
                3 if r > 0.0 && down => r.next_down(),
                3 if r < 0.0 && up => r.next_up(),
                _ => r,
            }
        }
    };
}
rounded_fn!(rounded_f32, f32);
rounded_fn!(rounded_f64, f64);

fn fl(b: &[u8]) -> F80 {
    match b.len() {
        4 => F80::from_f64(f32::from_le_bytes(b.try_into().unwrap()) as f64),
        8 => F80::from_f64(f64::from_le_bytes(b.try_into().unwrap())),
        _ => F80::decode(b),
    }
}

impl Interp {
    fn read(&self, v: &Varnode) -> Vec<u8> {
        let n = v.size as usize;
        match v.space {
            AddrSpace::Constant => from_u128(v.offset as u128, n),
            AddrSpace::Register if v.offset < 16 => {
                let full = self.regs.get(&(1, v.offset)).cloned().unwrap_or(vec![0; 8]);
                full[..n.min(8)].to_vec()
            }
            _ => {
                let b = self
                    .regs
                    .get(&(sp(&v.space), v.offset))
                    .unwrap_or_else(|| panic!("read of unset varnode {v:?}"));
                assert_eq!(b.len(), n, "size mismatch reading {v:?}");
                b.clone()
            }
        }
    }
    fn write(&mut self, v: &Varnode, val: Vec<u8>) {
        assert_eq!(val.len(), v.size as usize, "write size mismatch {v:?}");
        if v.space == AddrSpace::Register && v.offset < 16 {
            let e = self.regs.entry((1, v.offset)).or_insert(vec![0; 8]);
            e[..val.len()].copy_from_slice(&val);
            return;
        }
        self.regs.insert((sp(&v.space), v.offset), val);
    }
    pub fn run(&mut self, ops: &[PcodeOp]) {
        for op in ops {
            let inp: Vec<Vec<u8>> = op.inputs.iter().map(|i| self.read(i)).collect();
            let osz = op.output.as_ref().map(|o| o.size as usize).unwrap_or(0);
            let mask = |v: u128| {
                if osz >= 16 {
                    v
                } else {
                    v & ((1u128 << (8 * osz)) - 1)
                }
            };
            let a = inp.first().map(|b| to_u128(b)).unwrap_or(0);
            let b = inp.get(1).map(|b| to_u128(b)).unwrap_or(0);
            let sext = |v: u128, n: usize| -> i128 {
                if n >= 16 {
                    v as i128
                } else {
                    ((v << (128 - 8 * n)) as i128) >> (128 - 8 * n)
                }
            };
            let isz = op.inputs.first().map(|i| i.size as usize).unwrap_or(0);
            let res: Option<Vec<u8>> = match op.opcode {
                OpCode::Copy => Some(inp[0].clone()),
                OpCode::IntZExt => Some(from_u128(a, osz)),
                OpCode::IntSExt => Some(from_u128(mask(sext(a, isz) as u128), osz)),
                OpCode::IntAdd | OpCode::Ptradd => Some(from_u128(mask(a.wrapping_add(b)), osz)),
                OpCode::IntSub => Some(from_u128(mask(a.wrapping_sub(b)), osz)),
                OpCode::IntMult => Some(from_u128(mask(a.wrapping_mul(b)), osz)),
                OpCode::IntAnd => Some(inp[0].iter().zip(&inp[1]).map(|(x, y)| x & y).collect()),
                OpCode::IntOr => Some(inp[0].iter().zip(&inp[1]).map(|(x, y)| x | y).collect()),
                OpCode::IntXor => Some(inp[0].iter().zip(&inp[1]).map(|(x, y)| x ^ y).collect()),
                OpCode::IntNot => Some(inp[0].iter().map(|x| !x).collect()),
                OpCode::IntNegate => Some(from_u128(mask(a.wrapping_neg()), osz)),
                OpCode::IntLeft => Some(from_u128(
                    if b >= 8 * osz as u128 {
                        0
                    } else {
                        mask(a << b)
                    },
                    osz,
                )),
                OpCode::IntRight => Some(from_u128(
                    if b >= 8 * osz as u128 { 0 } else { a >> b },
                    osz,
                )),
                OpCode::IntSRight => {
                    let s = sext(a, isz);
                    let sh = b.min(127) as u32;
                    Some(from_u128(mask((s >> sh) as u128), osz))
                }
                OpCode::IntEqual => Some(vec![(a == b) as u8]),
                OpCode::IntLess => Some(vec![(a < b) as u8]),
                OpCode::IntSLess => Some(vec![
                    (sext(a, isz) < sext(b, op.inputs[1].size as usize)) as u8,
                ]),
                OpCode::Piece => {
                    let mut v = inp[1].clone();
                    v.extend(&inp[0]);
                    Some(v)
                }
                OpCode::Subpiece => {
                    let off = b as usize;
                    Some(inp[0][off..off + osz].to_vec())
                }
                OpCode::Load => {
                    let addr = (a as u64 - MEM_BASE) as usize;
                    Some(self.mem[addr..addr + osz].to_vec())
                }
                OpCode::Store => {
                    let addr = (a as u64 - MEM_BASE) as usize;
                    let val = &inp[1];
                    self.mem[addr..addr + val.len()].copy_from_slice(val);
                    None
                }
                OpCode::Nop => None,
                OpCode::BoolOr => Some(vec![(inp[0][0] | inp[1][0]) & 1]),
                OpCode::BoolAnd => Some(vec![inp[0][0] & inp[1][0] & 1]),
                OpCode::BoolNegate => Some(vec![(inp[0][0] ^ 1) & 1]),
                OpCode::IntNotEqual => Some(vec![(a != b) as u8]),
                OpCode::FloatNan => {
                    let v = fl(&inp[0]);
                    Some(vec![v.is_nan() as u8])
                }
                OpCode::FloatEqual => Some(vec![
                    (fl(&inp[0]).cmp(&fl(&inp[1])) == Some(std::cmp::Ordering::Equal)) as u8,
                ]),
                OpCode::FloatLess => Some(vec![
                    (fl(&inp[0]).cmp(&fl(&inp[1])) == Some(std::cmp::Ordering::Less)) as u8,
                ]),
                OpCode::Int2Float => {
                    let v = sext(a, isz) as i64;
                    Some(F80::from_int(v).encode())
                }
                OpCode::Float2Float => {
                    let v = fl(&inp[0]);
                    Some(match osz {
                        10 => v.encode(),
                        8 => v.as_f64().to_le_bytes().to_vec(),
                        _ => v.as_f32().to_le_bytes().to_vec(),
                    })
                }
                OpCode::FloatTrunc => Some(fl(&inp[0]).trunc_int(osz)),
                OpCode::FloatRound if osz == 10 => Some(fl(&inp[0]).round_int().encode()),
                OpCode::FloatNeg if osz == 10 => Some(fl(&inp[0]).neg().encode()),
                OpCode::FloatAbs if osz == 10 => Some(fl(&inp[0]).abs().encode()),
                OpCode::FloatSqrt if osz == 10 => Some(fl(&inp[0]).sqrt().encode()),
                OpCode::FloatAdd | OpCode::FloatSub | OpCode::FloatMult | OpCode::FloatDiv
                    if osz == 10 =>
                {
                    let (x, y) = (fl(&inp[0]), fl(&inp[1]));
                    Some(
                        match op.opcode {
                            OpCode::FloatAdd => x.add(&y),
                            OpCode::FloatSub => x.sub(&y),
                            OpCode::FloatMult => x.mul(&y),
                            _ => x.div(&y),
                        }
                        .encode(),
                    )
                }
                OpCode::AesEnc => Some(crypto_ref::aes_round("enc", &inp[0], &inp[1])),
                OpCode::AesEncLast => Some(crypto_ref::aes_round("enclast", &inp[0], &inp[1])),
                OpCode::AesDec => Some(crypto_ref::aes_round("dec", &inp[0], &inp[1])),
                OpCode::AesDecLast => Some(crypto_ref::aes_round("declast", &inp[0], &inp[1])),
                OpCode::AesImc => Some(crypto_ref::aes_imc(&inp[0])),
                OpCode::AesKeygenAssist => Some(crypto_ref::aes_keygen(&inp[0], inp[1][0])),
                OpCode::Sha1NextE => Some(crypto_ref::sha1nexte(&inp[0], &inp[1])),
                OpCode::Sha1Msg1 => Some(crypto_ref::sha1msg1(&inp[0], &inp[1])),
                OpCode::Sha1Msg2 => Some(crypto_ref::sha1msg2(&inp[0], &inp[1])),
                OpCode::Sha1Rnds4 => Some(crypto_ref::sha1rnds4(&inp[0], &inp[1], inp[2][0])),
                OpCode::Sha256Msg1 => Some(crypto_ref::sha256msg1(&inp[0], &inp[1])),
                OpCode::Sha256Msg2 => Some(crypto_ref::sha256msg2(&inp[0], &inp[1])),
                OpCode::Sha256Rnds2 => Some(crypto_ref::sha256rnds2(&inp[0], &inp[1], &inp[2])),
                OpCode::FloatAdd
                | OpCode::FloatSub
                | OpCode::FloatMult
                | OpCode::FloatDiv
                | OpCode::FloatSqrt => {
                    let mode = inp
                        .get(if op.opcode == OpCode::FloatSqrt { 1 } else { 2 })
                        .map(|m| m[0]);
                    let kind = match op.opcode {
                        OpCode::FloatAdd => 0,
                        OpCode::FloatSub => 1,
                        OpCode::FloatMult => 2,
                        OpCode::FloatDiv => 3,
                        _ => 4,
                    };
                    if osz == 4 {
                        let x = f32::from_le_bytes(inp[0][..4].try_into().unwrap());
                        let y = inp
                            .get(1)
                            .filter(|_| kind != 4)
                            .map_or(0.0, |v| f32::from_le_bytes(v[..4].try_into().unwrap()));
                        Some(rounded_f32(kind, x, y, mode).to_le_bytes().to_vec())
                    } else {
                        let x = f64::from_le_bytes(inp[0][..8].try_into().unwrap());
                        let y = inp
                            .get(1)
                            .filter(|_| kind != 4)
                            .map_or(0.0, |v| f64::from_le_bytes(v[..8].try_into().unwrap()));
                        Some(rounded_f64(kind, x, y, mode).to_le_bytes().to_vec())
                    }
                }
                other => panic!("interpreter: unsupported {other:?}"),
            };
            if let (Some(r), Some(o)) = (res, &op.output) {
                self.write(o, r);
            }
        }
    }
}
