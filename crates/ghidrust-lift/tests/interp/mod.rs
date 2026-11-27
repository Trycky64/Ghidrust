use ghidrust_ir::{AddrSpace, OpCode, PcodeOp, Varnode};
use std::collections::HashMap;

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
                OpCode::FloatAdd
                | OpCode::FloatSub
                | OpCode::FloatMult
                | OpCode::FloatDiv
                | OpCode::FloatSqrt => {
                    let f = |x: f64, y: f64| match op.opcode {
                        OpCode::FloatAdd => x + y,
                        OpCode::FloatSub => x - y,
                        OpCode::FloatMult => x * y,
                        OpCode::FloatDiv => x / y,
                        _ => x.sqrt(),
                    };
                    if osz == 4 {
                        let x = f32::from_le_bytes(inp[0][..4].try_into().unwrap());
                        let y = inp
                            .get(1)
                            .map_or(0.0, |v| f32::from_le_bytes(v[..4].try_into().unwrap()));
                        let r = match op.opcode {
                            OpCode::FloatAdd => x + y,
                            OpCode::FloatSub => x - y,
                            OpCode::FloatMult => x * y,
                            OpCode::FloatDiv => x / y,
                            _ => x.sqrt(),
                        };
                        Some(r.to_le_bytes().to_vec())
                    } else {
                        let x = f64::from_le_bytes(inp[0][..8].try_into().unwrap());
                        let y = inp
                            .get(1)
                            .map_or(0.0, |v| f64::from_le_bytes(v[..8].try_into().unwrap()));
                        Some(f(x, y).to_le_bytes().to_vec())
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
