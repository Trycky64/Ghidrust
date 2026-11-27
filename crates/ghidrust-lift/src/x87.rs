//! x87 FPU lifting with the register stack as explicit IR state.
//!
//! State (register space): physical registers R0..R7 are 10-byte extended values at
//! `0x3000 + 16*p`; TOP (0..7) is a 1-byte value at `0x3100`; status condition bits C0..C3 are
//! 1-byte values at `0x3110..0x3113`. ST(i) is physical register `(TOP + i) & 7`, selected with
//! masks so each instruction lifts without knowing TOP. Not modeled: tag word, stack
//! overflow/underflow, exception flags, C1, control word (round-to-nearest, 64-bit precision).

use super::{cf, load_from, parse_mem, pf, store_to, zf, LiftCtx, MemOperand, X86Reg};
use ghidrust_decode::Instruction;
use ghidrust_ir::{OpCode, PcodeOp, Varnode};

pub const ST_BASE: u64 = 0x3000;
pub const TOP: u64 = 0x3100;
pub const C0: u64 = 0x3110;

fn phys(p: u64) -> Varnode {
    Varnode::register(ST_BASE + 16 * p, 10)
}

fn flag(off: u64) -> Varnode {
    Varnode::register(off, 1)
}

enum Op {
    St(u64),
    StZero,
    M(MemOperand, u32),
}

struct X<'a> {
    ctx: &'a mut LiftCtx,
    ops: Vec<PcodeOp>,
    addr: u64,
    len: u8,
    note: String,
}

impl X<'_> {
    fn emit(&mut self, op: OpCode, out: Option<Varnode>, ins: Vec<Varnode>) {
        let n = self.note.clone();
        self.ops.push(PcodeOp::new(op, out, ins).with_note(n));
    }
    fn un(&mut self, op: OpCode, size: u32, ins: Vec<Varnode>) -> Varnode {
        let o = self.ctx.take_unique(size);
        self.emit(op, Some(o.clone()), ins);
        o
    }
    fn c(&self, v: u64, size: u32) -> Varnode {
        Varnode::constant(v, size)
    }
    fn c80(&mut self, hi: u64, lo: u64) -> Varnode {
        self.un(OpCode::Piece, 10, vec![self.c(hi, 2), self.c(lo, 8)])
    }
    fn top() -> Varnode {
        Varnode::register(TOP, 1)
    }

    fn idx(&mut self, i: u64) -> Varnode {
        let s = self.un(OpCode::IntAdd, 1, vec![Self::top(), self.c(i, 1)]);
        self.un(OpCode::IntAnd, 1, vec![s, self.c(7, 1)])
    }
    fn masks(&mut self, i: u64) -> Vec<Varnode> {
        let ix = self.idx(i);
        (0..8u64)
            .map(|p| {
                let e = self.un(OpCode::IntEqual, 1, vec![ix.clone(), self.c(p, 1)]);
                let z = self.un(OpCode::IntZExt, 10, vec![e]);
                self.un(OpCode::IntNegate, 10, vec![z])
            })
            .collect()
    }
    fn st_read(&mut self, i: u64) -> Varnode {
        let m = self.masks(i);
        let mut acc: Option<Varnode> = None;
        for (p, mk) in m.into_iter().enumerate() {
            let t = self.un(OpCode::IntAnd, 10, vec![phys(p as u64), mk]);
            acc = Some(match acc {
                None => t,
                Some(a) => self.un(OpCode::IntOr, 10, vec![a, t]),
            });
        }
        acc.unwrap()
    }
    fn st_write(&mut self, i: u64, val: Varnode) {
        let m = self.masks(i);
        for (p, mk) in m.into_iter().enumerate() {
            let nm = self.un(OpCode::IntNot, 10, vec![mk.clone()]);
            let a = self.un(OpCode::IntAnd, 10, vec![val.clone(), mk]);
            let b = self.un(OpCode::IntAnd, 10, vec![phys(p as u64), nm]);
            let r = self.un(OpCode::IntOr, 10, vec![a, b]);
            self.emit(OpCode::Copy, Some(phys(p as u64)), vec![r]);
        }
    }
    fn dec_top(&mut self) {
        let t = self.un(OpCode::IntSub, 1, vec![Self::top(), self.c(1, 1)]);
        let t = self.un(OpCode::IntAnd, 1, vec![t, self.c(7, 1)]);
        self.emit(OpCode::Copy, Some(Self::top()), vec![t]);
    }
    fn inc_top(&mut self) {
        let t = self.un(OpCode::IntAdd, 1, vec![Self::top(), self.c(1, 1)]);
        let t = self.un(OpCode::IntAnd, 1, vec![t, self.c(7, 1)]);
        self.emit(OpCode::Copy, Some(Self::top()), vec![t]);
    }
    fn push(&mut self, v: Varnode) {
        self.dec_top();
        self.st_write(0, v);
    }

    fn load_f(&mut self, m: &MemOperand, bytes: u32, int: bool) -> Varnode {
        let (ops, v) = load_from(self.ctx, m, bytes, self.addr, self.len);
        let n = self.note.clone();
        self.ops
            .extend(ops.into_iter().map(|o| o.with_note(n.clone())));
        match (bytes, int) {
            (10, _) => v,
            (_, true) => self.un(OpCode::Int2Float, 10, vec![v]),
            _ => self.un(OpCode::Float2Float, 10, vec![v]),
        }
    }
    fn store(&mut self, m: &MemOperand, v: Varnode) {
        let ops = store_to(self.ctx, m, v, self.addr, self.len);
        let n = self.note.clone();
        self.ops
            .extend(ops.into_iter().map(|o| o.with_note(n.clone())));
    }

    fn operand(&mut self, o: &Op, int: bool) -> Varnode {
        match o {
            Op::St(i) => self.st_read(*i),
            Op::StZero => self.st_read(0),
            Op::M(m, b) => self.load_f(m, *b, int),
        }
    }

    fn compare(&mut self, a: Varnode, b: Varnode) -> (Varnode, Varnode, Varnode) {
        let na = self.un(OpCode::FloatNan, 1, vec![a.clone()]);
        let nb = self.un(OpCode::FloatNan, 1, vec![b.clone()]);
        let un = self.un(OpCode::BoolOr, 1, vec![na, nb]);
        let lt = self.un(OpCode::FloatLess, 1, vec![a.clone(), b.clone()]);
        let eq = self.un(OpCode::FloatEqual, 1, vec![a, b]);
        let less = self.un(OpCode::BoolOr, 1, vec![un.clone(), lt]);
        let equal = self.un(OpCode::BoolOr, 1, vec![un.clone(), eq]);
        (less, equal, un)
    }

    fn status_word(&mut self) -> Varnode {
        let mut acc = self.un(OpCode::IntZExt, 2, vec![Self::top()]);
        acc = self.un(OpCode::IntLeft, 2, vec![acc, self.c(11, 1)]);
        for (off, sh) in [(0u64, 8u64), (2, 10), (3, 14)] {
            let z = self.un(OpCode::IntZExt, 2, vec![flag(C0 + off)]);
            let s = self.un(OpCode::IntLeft, 2, vec![z, self.c(sh, 1)]);
            acc = self.un(OpCode::IntOr, 2, vec![acc, s]);
        }
        acc
    }
}

fn parse_op(s: &str) -> Option<Op> {
    let s = s.trim().to_ascii_lowercase();
    if s == "st" {
        return Some(Op::StZero);
    }
    if let Some(n) = s.strip_prefix("st(").and_then(|r| r.strip_suffix(')')) {
        return n.parse().ok().map(Op::St);
    }
    let (sz, rest) = s.split_once(" ptr ")?;
    let b = match sz {
        "word" => 2,
        "dword" => 4,
        "qword" => 8,
        "tbyte" => 10,
        _ => return None,
    };
    parse_mem(rest).map(|m| Op::M(m, b))
}

pub(crate) fn try_lift(ctx: &mut LiftCtx, insn: &Instruction) -> Option<Vec<PcodeOp>> {
    let m = insn.mnemonic.as_str();
    if !m.starts_with('f') {
        return None;
    }
    let mut ops: Vec<Op> = Vec::new();
    for p in insn
        .operands
        .split(", ")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if p == "ax" {
            continue;
        }
        ops.push(parse_op(p)?);
    }
    let ax = insn.operands.trim() == "ax";
    let mut x = X {
        ctx,
        ops: Vec::new(),
        addr: insn.address,
        len: insn.length,
        note: format!("{} {}", insn.mnemonic, insn.operands),
    };
    lift(&mut x, m, &ops, ax)?;
    Some(x.ops)
}

fn arith_kind(base: &str) -> Option<&'static str> {
    Some(match base {
        "add" => "add",
        "sub" => "sub",
        "subr" => "subr",
        "mul" => "mul",
        "div" => "div",
        "divr" => "divr",
        _ => return None,
    })
}

fn lift(x: &mut X<'_>, m: &str, o: &[Op], ax: bool) -> Option<()> {
    match m {
        "fnop" => {
            x.emit(OpCode::Nop, None, vec![]);
            return Some(());
        }
        "fninit" => {
            x.emit(OpCode::Copy, Some(X::top()), vec![x.c(0, 1)]);
            for k in 0..4 {
                x.emit(OpCode::Copy, Some(flag(C0 + k)), vec![x.c(0, 1)]);
            }
            return Some(());
        }
        "fnclex" => {
            x.emit(OpCode::Nop, None, vec![]);
            return Some(());
        }
        "fincstp" => {
            x.inc_top();
            return Some(());
        }
        "fdecstp" => {
            x.dec_top();
            return Some(());
        }
        "fldz" | "fld1" | "fldpi" | "fldl2e" | "fldl2t" | "fldlg2" | "fldln2" => {
            let (hi, lo) = match m {
                "fldz" => (0, 0),
                "fld1" => (0x3FFF, 0x8000_0000_0000_0000),
                "fldpi" => (0x4000, 0xC90F_DAA2_2168_C235),
                "fldl2e" => (0x3FFF, 0xB8AA_3B29_5C17_F0BC),
                "fldl2t" => (0x4000, 0xD49A_784B_CD1B_8AFE),
                "fldlg2" => (0x3FFD, 0x9A20_9A84_FBCF_F799),
                _ => (0x3FFE, 0xB172_17F7_D1CF_79AC),
            };
            let v = x.c80(hi, lo);
            x.push(v);
            return Some(());
        }
        "fchs" | "fabs" | "fsqrt" | "frndint" => {
            let a = x.st_read(0);
            let op = match m {
                "fchs" => OpCode::FloatNeg,
                "fabs" => OpCode::FloatAbs,
                "fsqrt" => OpCode::FloatSqrt,
                _ => OpCode::FloatRound,
            };
            let r = x.un(op, 10, vec![a]);
            x.st_write(0, r);
            return Some(());
        }
        "ftst" => {
            let a = x.st_read(0);
            let z = x.c80(0, 0);
            let (l, e, u) = x.compare(a, z);
            x.emit(OpCode::Copy, Some(flag(C0)), vec![l]);
            x.emit(OpCode::Copy, Some(flag(C0 + 2)), vec![u]);
            x.emit(OpCode::Copy, Some(flag(C0 + 3)), vec![e]);
            return Some(());
        }
        "fxch" => {
            let i = match o.first()? {
                Op::St(i) => *i,
                _ => return None,
            };
            let a = x.st_read(0);
            let b = x.st_read(i);
            x.st_write(0, b);
            x.st_write(i, a);
            return Some(());
        }
        "fnstsw" => {
            let w = x.status_word();
            if ax {
                x.emit(OpCode::Copy, Some(X86Reg::Rax.as_varnode(2)), vec![w]);
            } else if let Some(Op::M(mem, _)) = o.first() {
                x.store(mem, w);
            } else {
                return None;
            }
            return Some(());
        }
        _ => {}
    }
    if let Some(cc) = m.strip_prefix("fcmov") {
        let i = match o.get(1)? {
            Op::St(i) => *i,
            _ => return None,
        };
        let c = match cc {
            "b" => cf(),
            "e" => zf(),
            "be" => x.un(OpCode::BoolOr, 1, vec![cf(), zf()]),
            "u" => pf(),
            "nb" | "ne" | "nbe" | "nu" => {
                let base = match cc {
                    "nb" => cf(),
                    "ne" => zf(),
                    "nbe" => x.un(OpCode::BoolOr, 1, vec![cf(), zf()]),
                    _ => pf(),
                };
                x.un(OpCode::BoolNegate, 1, vec![base])
            }
            _ => return None,
        };
        let src = x.st_read(i);
        let dst = x.st_read(0);
        let z = x.un(OpCode::IntZExt, 10, vec![c]);
        let mk = x.un(OpCode::IntNegate, 10, vec![z]);
        let nm = x.un(OpCode::IntNot, 10, vec![mk.clone()]);
        let a = x.un(OpCode::IntAnd, 10, vec![src, mk]);
        let b = x.un(OpCode::IntAnd, 10, vec![dst, nm]);
        let r = x.un(OpCode::IntOr, 10, vec![a, b]);
        x.st_write(0, r);
        return Some(());
    }
    match m {
        "fld" => {
            let v = x.operand(o.first()?, false);
            x.push(v);
            Some(())
        }
        "fild" => {
            let v = x.operand(o.first()?, true);
            x.push(v);
            Some(())
        }
        "fst" | "fstp" => {
            let v = x.st_read(0);
            match o.first()? {
                Op::St(i) => x.st_write(*i, v),
                Op::M(mem, b) => {
                    let w = if *b == 10 {
                        v
                    } else {
                        x.un(OpCode::Float2Float, *b, vec![v])
                    };
                    x.store(mem, w);
                }
                Op::StZero => return None,
            }
            if m == "fstp" {
                x.inc_top();
            }
            Some(())
        }
        "fist" | "fistp" | "fisttp" => {
            let (mem, b) = match o.first()? {
                Op::M(mem, b) => (mem, *b),
                _ => return None,
            };
            let v = x.st_read(0);
            let r = if m == "fisttp" {
                v
            } else {
                x.un(OpCode::FloatRound, 10, vec![v])
            };
            let i = x.un(OpCode::FloatTrunc, b, vec![r]);
            x.store(mem, i);
            if m != "fist" {
                x.inc_top();
            }
            Some(())
        }
        "fcom" | "fcomp" | "fucom" | "fucomp" | "ficom" | "ficomp" | "fcompp" | "fucompp" => {
            let int = m.starts_with("fi");
            let a = x.st_read(0);
            let b = if matches!(m, "fcompp" | "fucompp") {
                x.st_read(1)
            } else {
                x.operand(o.first()?, int)
            };
            let (l, e, u) = x.compare(a, b);
            x.emit(OpCode::Copy, Some(flag(C0)), vec![l]);
            x.emit(OpCode::Copy, Some(flag(C0 + 2)), vec![u]);
            x.emit(OpCode::Copy, Some(flag(C0 + 3)), vec![e]);
            let pops = if m.ends_with("pp") {
                2
            } else {
                m.ends_with('p') as u32
            };
            for _ in 0..pops {
                x.inc_top();
            }
            Some(())
        }
        "fcomi" | "fcomip" | "fucomi" | "fucomip" => {
            let b = x.operand(o.get(1)?, false);
            let a = x.st_read(0);
            let (l, e, u) = x.compare(a, b);
            x.emit(OpCode::Copy, Some(cf()), vec![l]);
            x.emit(OpCode::Copy, Some(zf()), vec![e]);
            x.emit(OpCode::Copy, Some(pf()), vec![u]);
            for off in [
                super::flag_off::OF,
                super::flag_off::SF,
                super::flag_off::AF,
            ] {
                x.emit(OpCode::Copy, Some(flag(off)), vec![x.c(0, 1)]);
            }
            if m.ends_with('p') {
                x.inc_top();
            }
            Some(())
        }
        _ => {
            let mut base = &m[1..];
            let mut int = false;
            let mut pop = false;
            if let Some(r) = base.strip_prefix('i') {
                int = true;
                base = r;
            }
            if let Some(r) = base.strip_suffix('p') {
                if arith_kind(r).is_some() {
                    base = r;
                    pop = true;
                }
            }
            let kind = arith_kind(base)?;
            let (dst_i, src) = match o {
                [Op::M(..)] => (0u64, x.operand(&o[0], int)),
                [Op::StZero, Op::St(i)] => (0, x.st_read(*i)),
                [Op::St(i), Op::StZero] => (*i, x.st_read(0)),
                _ => return None,
            };
            let dst = x.st_read(dst_i);
            let (p, q) = match kind {
                "subr" | "divr" => (src, dst),
                _ => (dst, src),
            };
            let opc = match kind {
                "add" => OpCode::FloatAdd,
                "sub" | "subr" => OpCode::FloatSub,
                "mul" => OpCode::FloatMult,
                _ => OpCode::FloatDiv,
            };
            let r = x.un(opc, 10, vec![p, q]);
            x.st_write(dst_i, r);
            if pop {
                x.inc_top();
            }
            Some(())
        }
    }
}
