//! Lifting for SSE/AVX/AVX-512 integer, logic, move, shuffle and basic float ops, plus BMI.
//!
//! Register file (register space): xmm bits 0..127 at 0x2000+n, bits 128..255 at 0x2100+n,
//! bits 256..511 (32 bytes) at 0x2200+n; mask registers k0..k7 at 0x2400+n (8 bytes).
//! Legacy SSE writes keep upper bits; VEX/EVEX writes zero everything above the written width.

use super::{load_from, parse_imm, parse_mem, parse_reg, store_to, LiftCtx, MemOperand, X86Reg};
use ghidrust_decode::Instruction;
use ghidrust_ir::{OpCode, PcodeOp, Varnode};

#[derive(Clone)]
enum Opd {
    V {
        n: u8,
        bytes: u32,
        k: u8,
        z: bool,
    },
    M {
        m: MemOperand,
        bc: u32,
        k: u8,
        z: bool,
    },
    G {
        reg: X86Reg,
        size: u32,
    },
    I(u64),
    K(u8, u8),
    /// EVEX embedded rounding/SAE: Some(0..3) = rn/rd/ru/rz, None = plain {sae}.
    R(Option<u8>),
}

fn deco(s: &str) -> (&str, u8, bool, u32) {
    let (base, rest) = match s.find('{') {
        Some(i) => (s[..i].trim(), &s[i..]),
        None => (s.trim(), ""),
    };
    let mut k = 0;
    let mut z = false;
    let mut bc = 0;
    for part in rest.split('{').filter(|p| !p.is_empty()) {
        let p = part.trim_end_matches('}');
        if p == "z" {
            z = true;
        } else if let Some(n) = p.strip_prefix("1to") {
            bc = n.parse().unwrap_or(0);
        } else if let Some(n) = p.strip_prefix('k') {
            k = n.parse().unwrap_or(0);
        }
    }
    (base, k, z, bc)
}

fn parse_opd(s: &str) -> Option<Opd> {
    match s.trim() {
        "{rn-sae}" => return Some(Opd::R(Some(0))),
        "{rd-sae}" => return Some(Opd::R(Some(1))),
        "{ru-sae}" => return Some(Opd::R(Some(2))),
        "{rz-sae}" => return Some(Opd::R(Some(3))),
        "{sae}" => return Some(Opd::R(None)),
        _ => {}
    }
    let (base, k, z, bc) = deco(s);
    for (pfx, bytes) in [("xmm", 16u32), ("ymm", 32), ("zmm", 64)] {
        if let Some(num) = base.strip_prefix(pfx) {
            if let Ok(n) = num.parse::<u8>() {
                return Some(Opd::V { n, bytes, k, z });
            }
        }
    }
    if base.contains('[') {
        let lower = base.to_ascii_lowercase();
        let (_bytes, rest) = match lower.split_once(" ptr ") {
            Some((sz, r)) => (
                match sz {
                    "byte" => 1,
                    "word" => 2,
                    "dword" => 4,
                    "qword" => 8,
                    "tbyte" => 10,
                    "xmmword" => 16,
                    "ymmword" => 32,
                    "zmmword" => 64,
                    _ => return None,
                },
                r.to_string(),
            ),
            None => (0, lower.clone()),
        };
        let m = parse_mem(&rest)?;
        return Some(Opd::M { m, bc, k, z });
    }
    if let Some(n) = base.strip_prefix('k') {
        if let Ok(n) = n.parse::<u8>() {
            return Some(Opd::K(n, k));
        }
    }
    if let Some((reg, size)) = parse_reg(base) {
        return Some(Opd::G { reg, size });
    }
    parse_imm(base).map(Opd::I)
}

struct B<'a> {
    ctx: &'a mut LiftCtx,
    ops: Vec<PcodeOp>,
    addr: u64,
    len: u8,
    legacy: bool,
    rnd: Option<u8>,
    note: String,
}

fn vreg(n: u8, part: u8) -> Varnode {
    match part {
        0 => Varnode::register(0x2000 + n as u64, 16),
        1 => Varnode::register(0x2100 + n as u64, 16),
        _ => Varnode::register(0x2200 + n as u64, 32),
    }
}

fn kreg(n: u8) -> Varnode {
    Varnode::register(0x2400 + n as u64, 8)
}

fn ones(e: u32) -> u64 {
    if e >= 8 {
        u64::MAX
    } else {
        (1u64 << (8 * e)) - 1
    }
}

impl B<'_> {
    fn u(&mut self, size: u32) -> Varnode {
        self.ctx.take_unique(size)
    }
    fn emit(&mut self, op: OpCode, out: Option<Varnode>, ins: Vec<Varnode>) {
        let note = self.note.clone();
        self.ops.push(PcodeOp::new(op, out, ins).with_note(note));
    }
    fn un(&mut self, op: OpCode, size: u32, ins: Vec<Varnode>) -> Varnode {
        let o = self.u(size);
        self.emit(op, Some(o.clone()), ins);
        o
    }
    fn c(&self, v: u64, size: u32) -> Varnode {
        Varnode::constant(v, size)
    }
    fn sub(&mut self, v: &Varnode, off: u32, size: u32) -> Varnode {
        if off == 0 && v.size == size {
            return v.clone();
        }
        let c = self.c(off as u64, 4);
        self.un(OpCode::Subpiece, size, vec![v.clone(), c])
    }
    fn cat(&mut self, lanes: &[Varnode]) -> Varnode {
        let mut acc = lanes[0].clone();
        for l in &lanes[1..] {
            let sz = acc.size + l.size;
            acc = self.un(OpCode::Piece, sz, vec![l.clone(), acc]);
        }
        acc
    }
    fn lanes(&mut self, v: &Varnode, e: u32) -> Vec<Varnode> {
        (0..v.size / e).map(|i| self.sub(v, i * e, e)).collect()
    }
    fn zero(&self, size: u32) -> Varnode {
        self.c(0, size)
    }

    fn vread(&mut self, n: u8, bytes: u32) -> Varnode {
        let lo = vreg(n, 0);
        if bytes == 16 {
            return lo;
        }
        let mut acc = self.un(OpCode::Piece, 32, vec![vreg(n, 1), lo]);
        if bytes == 64 {
            acc = self.un(OpCode::Piece, 64, vec![vreg(n, 2), acc]);
        }
        acc
    }

    fn vwrite(&mut self, n: u8, val: Varnode) {
        let bytes = val.size;
        let lo = self.sub(&val, 0, 16);
        self.emit(OpCode::Copy, Some(vreg(n, 0)), vec![lo]);
        if bytes >= 32 {
            let mid = self.sub(&val, 16, 16);
            self.emit(OpCode::Copy, Some(vreg(n, 1)), vec![mid]);
        } else if !self.legacy {
            self.emit(OpCode::Copy, Some(vreg(n, 1)), vec![self.c(0, 16)]);
        }
        if bytes == 64 {
            let hi = self.sub(&val, 32, 32);
            self.emit(OpCode::Copy, Some(vreg(n, 2)), vec![hi]);
        } else if !self.legacy {
            self.emit(OpCode::Copy, Some(vreg(n, 2)), vec![self.c(0, 32)]);
        }
    }

    fn load(&mut self, m: &MemOperand, size: u32) -> Varnode {
        let (ops, v) = load_from(self.ctx, m, size, self.addr, self.len);
        let note = self.note.clone();
        self.ops
            .extend(ops.into_iter().map(|o| o.with_note(note.clone())));
        v
    }
    fn store(&mut self, m: &MemOperand, v: Varnode) {
        let ops = store_to(self.ctx, m, v, self.addr, self.len);
        let note = self.note.clone();
        self.ops
            .extend(ops.into_iter().map(|o| o.with_note(note.clone())));
    }

    fn read(&mut self, o: &Opd, bytes: u32) -> Option<Varnode> {
        Some(match o {
            Opd::V { n, .. } => self.vread(*n, bytes),
            Opd::M { m, bc, .. } if *bc > 0 => {
                let e = bytes / *bc;
                let el = self.load(m, e);
                let lanes = vec![el; *bc as usize];
                self.cat(&lanes)
            }
            Opd::M { m, .. } => self.load(m, bytes),
            Opd::G { reg, size } => reg.as_varnode(*size),
            Opd::K(n, _) => kreg(*n),
            Opd::I(_) | Opd::R(_) => return None,
        })
    }

    fn mask_of(o: &Opd) -> (u8, bool) {
        match o {
            Opd::V { k, z, .. } | Opd::M { k, z, .. } => (*k, *z),
            _ => (0, false),
        }
    }

    fn apply_mask(
        &mut self,
        new: Varnode,
        old: Option<Varnode>,
        k: u8,
        zero: bool,
        e: u32,
    ) -> Varnode {
        let nl = self.lanes(&new, e);
        let ol = old.map(|o| self.lanes(&o, e));
        let mut out = Vec::new();
        for (i, nlane) in nl.iter().enumerate() {
            let sh = self.un(OpCode::IntRight, 8, vec![kreg(k), self.c(i as u64, 1)]);
            let bit = self.un(OpCode::IntAnd, 8, vec![sh, self.c(1, 8)]);
            let bz = if e == 8 { bit } else { self.sub(&bit, 0, e) };
            let m = self.un(OpCode::IntMult, e, vec![bz, self.c(ones(e), e)]);
            let a = self.un(OpCode::IntAnd, e, vec![nlane.clone(), m.clone()]);
            let oldl = match (&ol, zero) {
                (Some(ol), false) => ol[i].clone(),
                _ => self.zero(e),
            };
            let nm = self.un(OpCode::IntNot, e, vec![m]);
            let b = self.un(OpCode::IntAnd, e, vec![oldl, nm]);
            out.push(self.un(OpCode::IntOr, e, vec![a, b]));
        }
        self.cat(&out)
    }

    /// Write `val` to destination operand, applying EVEX masking at element size `e`.
    fn put(&mut self, dst: &Opd, mut val: Varnode, e: u32) {
        let (k, z) = Self::mask_of(dst);
        if k != 0 {
            let old = match dst {
                Opd::V { n, .. } => Some(self.vread(*n, val.size)),
                Opd::M { m, .. } => Some(self.load(m, val.size)),
                _ => None,
            };
            val = self.apply_mask(val, old, k, z, e);
        }
        match dst {
            Opd::V { n, .. } => self.vwrite(*n, val),
            Opd::M { m, .. } => self.store(m, val),
            Opd::G { reg, size } => {
                if *size == 4 {
                    self.emit(OpCode::IntZExt, Some(reg.as_varnode(8)), vec![val]);
                } else {
                    self.emit(OpCode::Copy, Some(reg.as_varnode(*size)), vec![val]);
                }
            }
            _ => {}
        }
    }

    fn all_ones_cmp(&mut self, cond: Varnode, e: u32) -> Varnode {
        let z = self.un(OpCode::IntZExt, e, vec![cond]);
        self.un(OpCode::IntNegate, e, vec![z])
    }

    /// Per-lane binary op.
    fn lane2(&mut self, kind: &str, a: &Varnode, b: &Varnode, e: u32) -> Varnode {
        let al = self.lanes(a, e);
        let bl = self.lanes(b, e);
        let mut out = Vec::new();
        for (x, y) in al.into_iter().zip(bl) {
            out.push(self.one(kind, x, y, e));
        }
        self.cat(&out)
    }

    /// Float op; an embedded rounding mode rides along as an extra constant input (0 rn,1 rd,2 ru,3 rz).
    fn fl(&mut self, op: OpCode, e: u32, mut ins: Vec<Varnode>) -> Varnode {
        if let Some(m) = self.rnd {
            ins.push(self.c(m as u64, 1));
        }
        self.un(op, e, ins)
    }

    fn one(&mut self, kind: &str, x: Varnode, y: Varnode, e: u32) -> Varnode {
        match kind {
            "add" => self.un(OpCode::IntAdd, e, vec![x, y]),
            "sub" => self.un(OpCode::IntSub, e, vec![x, y]),
            "mul" => self.un(OpCode::IntMult, e, vec![x, y]),
            "and" => self.un(OpCode::IntAnd, e, vec![x, y]),
            "or" => self.un(OpCode::IntOr, e, vec![x, y]),
            "xor" => self.un(OpCode::IntXor, e, vec![x, y]),
            "andn" => {
                let nx = self.un(OpCode::IntNot, e, vec![x]);
                self.un(OpCode::IntAnd, e, vec![nx, y])
            }
            "eq" => {
                let c = self.un(OpCode::IntEqual, 1, vec![x, y]);
                self.all_ones_cmp(c, e)
            }
            "gt" => {
                let c = self.un(OpCode::IntSLess, 1, vec![y, x]);
                self.all_ones_cmp(c, e)
            }
            "smax" | "smin" | "umax" | "umin" => {
                // pick x where (x > y) for max, (x < y) for min; otherwise y.
                let (op, a, b) = match kind {
                    "smax" => (OpCode::IntSLess, y.clone(), x.clone()),
                    "smin" => (OpCode::IntSLess, x.clone(), y.clone()),
                    "umax" => (OpCode::IntLess, y.clone(), x.clone()),
                    _ => (OpCode::IntLess, x.clone(), y.clone()),
                };
                let c = self.un(op, 1, vec![a, b]);
                let m = self.all_ones_cmp(c, e);
                let nm = self.un(OpCode::IntNot, e, vec![m.clone()]);
                let kx = self.un(OpCode::IntAnd, e, vec![x, m]);
                let ky = self.un(OpCode::IntAnd, e, vec![y, nm]);
                self.un(OpCode::IntOr, e, vec![kx, ky])
            }
            "fadd" => self.fl(OpCode::FloatAdd, e, vec![x, y]),
            "fsub" => self.fl(OpCode::FloatSub, e, vec![x, y]),
            "fmul" => self.fl(OpCode::FloatMult, e, vec![x, y]),
            "fdiv" => self.fl(OpCode::FloatDiv, e, vec![x, y]),
            _ => unreachable!(),
        }
    }

    fn shift_imm(&mut self, kind: &str, a: &Varnode, imm: u64, e: u32) -> Varnode {
        let bits = (e * 8) as u64;
        let lanes = self.lanes(a, e);
        let mut out = Vec::new();
        for x in lanes {
            let r = match kind {
                "sll" | "srl" if imm >= bits => self.zero(e),
                "sll" => self.un(OpCode::IntLeft, e, vec![x, self.c(imm, 1)]),
                "srl" => self.un(OpCode::IntRight, e, vec![x, self.c(imm, 1)]),
                _ => {
                    let s = imm.min(bits - 1);
                    self.un(OpCode::IntSRight, e, vec![x, self.c(s, 1)])
                }
            };
            out.push(r);
        }
        self.cat(&out)
    }

    /// Select byte/element lanes: sel[i] = (source 0|1, lane index) over lane size e.
    fn pick(&mut self, a: &[Varnode], b: &[Varnode], sel: &[(u8, usize)]) -> Varnode {
        let l: Vec<Varnode> = sel
            .iter()
            .map(|&(w, i)| if w == 0 { a[i].clone() } else { b[i].clone() })
            .collect();
        self.cat(&l)
    }
}

pub(crate) fn try_lift(ctx: &mut LiftCtx, insn: &Instruction) -> Option<Vec<PcodeOp>> {
    let m = insn.mnemonic.as_str();
    let legacy = !(m.starts_with('v') || m.starts_with('k'));
    let base = if m.starts_with('v') { &m[1..] } else { m };
    let parts: Vec<&str> = insn
        .operands
        .split(", ")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    let mut o: Vec<Opd> = Vec::new();
    for p in &parts {
        o.push(parse_opd(p)?);
    }
    let mut rnd = None;
    if let Some(Opd::R(m)) = o.last() {
        rnd = *m;
        o.pop();
    }
    let mut b = B {
        ctx,
        ops: Vec::new(),
        addr: insn.address,
        len: insn.length,
        legacy,
        rnd,
        note: format!("{} {}", insn.mnemonic, insn.operands),
    };
    lift_inner(&mut b, base, &mut o)?;
    Some(b.ops)
}

fn vbytes(o: &Opd) -> Option<u32> {
    match o {
        Opd::V { bytes, .. } => Some(*bytes),
        _ => None,
    }
}

fn lift_inner(b: &mut B<'_>, base: &str, o: &mut [Opd]) -> Option<()> {
    // GPR-only BMI first
    if let Some(r) = lift_bmi(b, base, o) {
        return r;
    }
    let imm = match o.last() {
        Some(Opd::I(v)) => Some(*v),
        _ => None,
    };
    let nv = o.len() - imm.is_some() as usize;
    if base == "zeroupper" {
        for n in 0..16u8 {
            b.emit(OpCode::Copy, Some(vreg(n, 1)), vec![b.c(0, 16)]);
            b.emit(OpCode::Copy, Some(vreg(n, 2)), vec![b.c(0, 32)]);
        }
        return Some(());
    }
    if let Some(r) = lift_crypto(b, base, o) {
        return Some(r);
    }
    let dst = o.first()?.clone();
    // moves
    match base {
        "movaps" | "movups" | "movapd" | "movupd" | "movdqa" | "movdqu" | "movdqa32"
        | "movdqa64" | "movdqu8" | "movdqu16" | "movdqu32" | "movdqu64" | "lddqu" | "movntdq"
        | "movntps" | "movntpd" => {
            let e = match base {
                "movdqa32" | "movdqu32" | "movaps" | "movups" | "movntps" => 4,
                "movdqa64" | "movdqu64" | "movapd" | "movupd" | "movntpd" => 8,
                "movdqu8" => 1,
                "movdqu16" => 2,
                _ => 4,
            };
            let bytes = vbytes(&dst).or_else(|| vbytes(&o[1]))?;
            let v = b.read(&o[1], bytes)?;
            b.put(&dst, v, e);
            return Some(());
        }
        _ => {}
    }
    if nv < 2 && imm.is_none() {
        return None;
    }
    let bytes = vbytes(&dst)
        .or_else(|| o.get(1).and_then(vbytes))
        .unwrap_or(16);
    // 3-operand view: legacy 2-op forms use dst as src1
    let (src1, src2) = match nv {
        2 => (dst.clone(), o[1].clone()),
        3 => (o[1].clone(), o[2].clone()),
        _ => (dst.clone(), dst.clone()),
    };
    // EVEX compares into mask register
    if let Opd::K(kd, km) = dst {
        let (kind, e) = match base {
            "pcmpeqb" => ("eq", 1),
            "pcmpeqw" => ("eq", 2),
            "pcmpeqd" => ("eq", 4),
            "pcmpeqq" => ("eq", 8),
            "pcmpgtb" => ("gt", 1),
            "pcmpgtw" => ("gt", 2),
            "pcmpgtd" => ("gt", 4),
            "pcmpgtq" => ("gt", 8),
            _ => return None,
        };
        let vb = vbytes(&o[2]).or_else(|| match &o[2] {
            Opd::M { .. } => vbytes(&o[1]),
            _ => None,
        })?;
        let a = b.read(&o[1], vb)?;
        let c = b.read(&o[2], vb)?;
        let al = b.lanes(&a, e);
        let cl = b.lanes(&c, e);
        let mut acc = b.zero(8);
        for (i, (x, y)) in al.into_iter().zip(cl).enumerate() {
            let cond = if kind == "eq" {
                b.un(OpCode::IntEqual, 1, vec![x, y])
            } else {
                b.un(OpCode::IntSLess, 1, vec![y, x])
            };
            let z = b.un(OpCode::IntZExt, 8, vec![cond]);
            let sh = b.un(OpCode::IntLeft, 8, vec![z, b.c(i as u64, 1)]);
            acc = b.un(OpCode::IntOr, 8, vec![acc, sh]);
        }
        if km != 0 {
            acc = b.un(OpCode::IntAnd, 8, vec![acc, kreg(km)]);
        }
        return {
            b.emit(OpCode::Copy, Some(kreg(kd)), vec![acc]);
            Some(())
        };
    }
    let int_kinds: &[(&str, &str, u32)] = &[
        ("paddb", "add", 1),
        ("paddw", "add", 2),
        ("paddd", "add", 4),
        ("paddq", "add", 8),
        ("psubb", "sub", 1),
        ("psubw", "sub", 2),
        ("psubd", "sub", 4),
        ("psubq", "sub", 8),
        ("pmullw", "mul", 2),
        ("pmulld", "mul", 4),
        ("pmullq", "mul", 8),
        ("pand", "and", 8),
        ("pandd", "and", 4),
        ("pandq", "and", 8),
        ("por", "or", 8),
        ("pord", "or", 4),
        ("porq", "or", 8),
        ("pxor", "xor", 8),
        ("pxord", "xor", 4),
        ("pxorq", "xor", 8),
        ("pandn", "andn", 8),
        ("pandnd", "andn", 4),
        ("pandnq", "andn", 8),
        ("andps", "and", 4),
        ("andpd", "and", 8),
        ("orps", "or", 4),
        ("orpd", "or", 8),
        ("xorps", "xor", 4),
        ("xorpd", "xor", 8),
        ("andnps", "andn", 4),
        ("andnpd", "andn", 8),
        ("pmaxub", "umax", 1),
        ("pmaxuw", "umax", 2),
        ("pmaxud", "umax", 4),
        ("pminub", "umin", 1),
        ("pminuw", "umin", 2),
        ("pminud", "umin", 4),
        ("pmaxsb", "smax", 1),
        ("pmaxsw", "smax", 2),
        ("pmaxsd", "smax", 4),
        ("pminsb", "smin", 1),
        ("pminsw", "smin", 2),
        ("pminsd", "smin", 4),
        ("pcmpeqb", "eq", 1),
        ("pcmpeqw", "eq", 2),
        ("pcmpeqd", "eq", 4),
        ("pcmpeqq", "eq", 8),
        ("pcmpgtb", "gt", 1),
        ("pcmpgtw", "gt", 2),
        ("pcmpgtd", "gt", 4),
        ("pcmpgtq", "gt", 8),
        ("addps", "fadd", 4),
        ("addpd", "fadd", 8),
        ("subps", "fsub", 4),
        ("subpd", "fsub", 8),
        ("mulps", "fmul", 4),
        ("mulpd", "fmul", 8),
        ("divps", "fdiv", 4),
        ("divpd", "fdiv", 8),
    ];
    if let Some(&(_, kind, e)) = int_kinds.iter().find(|x| x.0 == base) {
        if imm.is_some() {
            return None;
        }
        let a = b.read(&src1, bytes)?;
        let c = b.read(&src2, bytes)?;
        let r = if matches!(kind, "and" | "or" | "xor" | "andn")
            && !matches!(dst, Opd::V { k, .. } if k != 0)
        {
            b.one(kind, a, c, bytes)
        } else {
            b.lane2(kind, &a, &c, e)
        };
        b.put(&dst, r, e);
        return Some(());
    }
    // shifts by immediate
    if let Some(i) = imm {
        let (kind, e) = match base {
            "psllw" => ("sll", 2),
            "pslld" => ("sll", 4),
            "psllq" => ("sll", 8),
            "psrlw" => ("srl", 2),
            "psrld" => ("srl", 4),
            "psrlq" => ("srl", 8),
            "psraw" => ("sra", 2),
            "psrad" => ("sra", 4),
            _ => ("", 0),
        };
        if e != 0 {
            let src = if nv == 2 && o.len() == 3 {
                o[1].clone()
            } else {
                dst.clone()
            };
            let a = b.read(&src, bytes)?;
            let r = b.shift_imm(kind, &a, i, e);
            b.put(&dst, r, e);
            return Some(());
        }
        if base == "pslldq" || base == "psrldq" {
            let a = b.read(
                &if nv == 2 && o.len() == 3 {
                    o[1].clone()
                } else {
                    dst.clone()
                },
                bytes,
            )?;
            let n = i.min(16) as usize;
            let mut outl = Vec::new();
            for lane in 0..bytes / 16 {
                let blk = b.sub(&a, lane * 16, 16);
                let bl = b.lanes(&blk, 1);
                let zero = b.zero(1);
                for j in 0..16usize {
                    let v = if base == "pslldq" {
                        if j < n {
                            zero.clone()
                        } else {
                            bl[j - n].clone()
                        }
                    } else if j + n < 16 {
                        bl[j + n].clone()
                    } else {
                        zero.clone()
                    };
                    outl.push(v);
                }
            }
            let r = b.cat(&outl);
            b.put(&dst, r, 1);
            return Some(());
        }
        return lift_shuffle(b, base, &dst, &o[..o.len() - 1], i, bytes)
            .or_else(|| lift_misc(b, base, o, bytes));
    }
    lift_shuffle(b, base, &dst, &o[..nv], 0, bytes).or_else(|| lift_misc(b, base, o, bytes))
}

fn lift_shuffle(
    b: &mut B<'_>,
    base: &str,
    dst: &Opd,
    o: &[Opd],
    imm: u64,
    bytes: u32,
) -> Option<()> {
    let unp = |b: &mut B<'_>, e: u32, high: bool, o: &[Opd]| -> Option<()> {
        let (s1, s2) = if o.len() == 2 {
            (o[0].clone(), o[1].clone())
        } else {
            (o[1].clone(), o[2].clone())
        };
        let a = b.read(&s1, bytes)?;
        let c = b.read(&s2, bytes)?;
        let mut outl = Vec::new();
        for lane in 0..bytes / 16 {
            let ab = b.sub(&a, lane * 16, 16);
            let cb = b.sub(&c, lane * 16, 16);
            let al = b.lanes(&ab, e);
            let cl = b.lanes(&cb, e);
            let n = al.len();
            let off = if high { n / 2 } else { 0 };
            let mut sel = Vec::new();
            for i in 0..n / 2 {
                sel.push((0u8, off + i));
                sel.push((1u8, off + i));
            }
            let part = b.pick(&al, &cl, &sel);
            outl.push(part);
        }
        let r = b.cat(&outl);
        b.put(dst, r, e);
        Some(())
    };
    match base {
        "punpcklbw" => return unp(b, 1, false, o),
        "punpcklwd" => return unp(b, 2, false, o),
        "punpckldq" | "unpcklps" => return unp(b, 4, false, o),
        "punpcklqdq" | "unpcklpd" => return unp(b, 8, false, o),
        "punpckhbw" => return unp(b, 1, true, o),
        "punpckhwd" => return unp(b, 2, true, o),
        "punpckhdq" | "unpckhps" => return unp(b, 4, true, o),
        "punpckhqdq" | "unpckhpd" => return unp(b, 8, true, o),
        _ => {}
    }
    match base {
        "pshufd" => {
            let a = b.read(&o[1], bytes)?;
            let mut outl = Vec::new();
            for lane in 0..bytes / 16 {
                let blk = b.sub(&a, lane * 16, 16);
                let l = b.lanes(&blk, 4);
                let sel: Vec<(u8, usize)> = (0..4)
                    .map(|i| (0u8, ((imm >> (2 * i)) & 3) as usize))
                    .collect();
                outl.push(b.pick(&l, &l, &sel));
            }
            let r = b.cat(&outl);
            b.put(dst, r, 4);
            Some(())
        }
        "shufps" | "shufpd" => {
            let (s1, s2) = if o.len() == 2 {
                (o[0].clone(), o[1].clone())
            } else {
                (o[1].clone(), o[2].clone())
            };
            let a = b.read(&s1, bytes)?;
            let c = b.read(&s2, bytes)?;
            let mut outl = Vec::new();
            for lane in 0..bytes / 16 {
                let ab = b.sub(&a, lane * 16, 16);
                let cb = b.sub(&c, lane * 16, 16);
                let (e, sel): (u32, Vec<(u8, usize)>) = if base == "shufps" {
                    (
                        4,
                        vec![
                            (0, (imm & 3) as usize),
                            (0, ((imm >> 2) & 3) as usize),
                            (1, ((imm >> 4) & 3) as usize),
                            (1, ((imm >> 6) & 3) as usize),
                        ],
                    )
                } else {
                    let sh = 2 * lane;
                    (
                        8,
                        vec![
                            (0, ((imm >> sh) & 1) as usize),
                            (1, ((imm >> (sh + 1)) & 1) as usize),
                        ],
                    )
                };
                let al = b.lanes(&ab, e);
                let cl = b.lanes(&cb, e);
                outl.push(b.pick(&al, &cl, &sel));
            }
            let r = b.cat(&outl);
            b.put(dst, r, if base == "shufps" { 4 } else { 8 });
            Some(())
        }
        "palignr" => {
            let (s1, s2) = if o.len() == 2 {
                (o[0].clone(), o[1].clone())
            } else {
                (o[1].clone(), o[2].clone())
            };
            let a = b.read(&s1, bytes)?;
            let c = b.read(&s2, bytes)?;
            let mut outl = Vec::new();
            for lane in 0..bytes / 16 {
                let ab = b.sub(&a, lane * 16, 16);
                let cb = b.sub(&c, lane * 16, 16);
                let mut tmp = b.lanes(&cb, 1);
                tmp.extend(b.lanes(&ab, 1));
                for j in 0..16usize {
                    let idx = imm as usize + j;
                    outl.push(if idx < 32 {
                        tmp[idx].clone()
                    } else {
                        b.zero(1)
                    });
                }
            }
            let r = b.cat(&outl);
            b.put(dst, r, 1);
            Some(())
        }
        "permq" | "permpd" => {
            let a = b.read(&o[1], bytes)?;
            let mut outl = Vec::new();
            for h in 0..bytes / 32 {
                let blk = b.sub(&a, h * 32, 32);
                let l = b.lanes(&blk, 8);
                let sel: Vec<(u8, usize)> = (0..4)
                    .map(|i| (0u8, ((imm >> (2 * i)) & 3) as usize))
                    .collect();
                outl.push(b.pick(&l, &l, &sel));
            }
            let r = b.cat(&outl);
            b.put(dst, r, 8);
            Some(())
        }
        _ => None,
    }
}

fn lift_misc(b: &mut B<'_>, base: &str, o: &[Opd], bytes: u32) -> Option<()> {
    let dst = o[0].clone();
    if let Some(sfx) = base
        .strip_prefix("pmovzx")
        .map(|x| (x, false))
        .or_else(|| base.strip_prefix("pmovsx").map(|x| (x, true)))
    {
        let (names, signed) = sfx;
        let sz = |c: char| match c {
            'b' => Some(1u32),
            'w' => Some(2),
            'd' => Some(4),
            'q' => Some(8),
            _ => None,
        };
        let mut ch = names.chars();
        let se = sz(ch.next()?)?;
        let de = sz(ch.next()?)?;
        let n = bytes / de;
        let sb = n * se;
        let raw = match o.get(1)? {
            Opd::V { n: r, .. } => {
                let v = b.vread(*r, if sb <= 16 { 16 } else { 32 });
                b.sub(&v, 0, sb)
            }
            Opd::M { m, .. } => b.load(m, sb),
            _ => return None,
        };
        let opc = if signed {
            OpCode::IntSExt
        } else {
            OpCode::IntZExt
        };
        let mut out = Vec::new();
        for l in b.lanes(&raw, se) {
            out.push(if se == de { l } else { b.un(opc, de, vec![l]) });
        }
        let r = b.cat(&out);
        b.put(&dst, r, de);
        return Some(());
    }
    if base == "pternlogd" || base == "pternlogq" {
        let e = if base == "pternlogd" { 4 } else { 8 };
        let imm = match o.last()? {
            Opd::I(v) => *v,
            _ => return None,
        };
        let a = b.read(&dst, bytes)?;
        let x = b.read(o.get(1)?, bytes)?;
        let y = b.read(o.get(2)?, bytes)?;
        let nots: Vec<Varnode> = [&a, &x, &y]
            .iter()
            .map(|v| b.un(OpCode::IntNot, bytes, vec![(*v).clone()]))
            .collect();
        let mut acc = b.zero(bytes);
        for i in 0..8usize {
            if (imm >> i) & 1 == 0 {
                continue;
            }
            let pick = |bit: usize, pos: &Varnode, k: usize| {
                if bit == 1 {
                    pos.clone()
                } else {
                    nots[k].clone()
                }
            };
            let (pa, pb, pc) = (
                pick((i >> 2) & 1, &a, 0),
                pick((i >> 1) & 1, &x, 1),
                pick(i & 1, &y, 2),
            );
            let t = b.un(OpCode::IntAnd, bytes, vec![pa, pb]);
            let t = b.un(OpCode::IntAnd, bytes, vec![t, pc]);
            acc = b.un(OpCode::IntOr, bytes, vec![acc, t]);
        }
        b.put(&dst, acc, e);
        return Some(());
    }
    match base {
        "broadcastss" | "pbroadcastd" | "broadcastsd" | "pbroadcastq" | "pbroadcastb"
        | "pbroadcastw" => {
            let e = match base {
                "broadcastss" | "pbroadcastd" => 4,
                "broadcastsd" | "pbroadcastq" => 8,
                "pbroadcastb" => 1,
                _ => 2,
            };
            let el = match &o[1] {
                Opd::V { n, .. } => {
                    let l = b.vread(*n, 16);
                    b.sub(&l, 0, e)
                }
                Opd::M { m, .. } => b.load(m, e),
                Opd::G { reg, .. } => {
                    let r = reg.as_varnode(8);
                    b.sub(&r, 0, e)
                }
                _ => return None,
            };
            let lanes = vec![el; (bytes / e) as usize];
            let r = b.cat(&lanes);
            b.put(&dst, r, e);
            Some(())
        }
        "movhlps" | "movlhps" if o.len() <= 3 => {
            let (s1, s2) = if o.len() == 2 {
                (o[0].clone(), o[1].clone())
            } else {
                (o[1].clone(), o[2].clone())
            };
            let a = b.read(&s1, 16)?;
            let c = b.read(&s2, 16)?;
            let al = b.lanes(&a, 8);
            let cl = b.lanes(&c, 8);
            let r = if base == "movhlps" {
                b.cat(&[cl[1].clone(), al[1].clone()])
            } else {
                b.cat(&[al[0].clone(), cl[0].clone()])
            };
            b.put(&dst, r, 8);
            Some(())
        }
        "movd" | "movq" => {
            let size = if base == "movd" { 4 } else { 8 };
            match (&o[0], &o[1]) {
                (Opd::V { .. }, src) => {
                    let v = match src {
                        Opd::V { n, .. } => {
                            let l = b.vread(*n, 16);
                            b.sub(&l, 0, size)
                        }
                        Opd::G { reg, .. } => {
                            let r = reg.as_varnode(8);
                            b.sub(&r, 0, size)
                        }
                        Opd::M { m, .. } => b.load(m, size),
                        _ => return None,
                    };
                    let z = b.un(OpCode::IntZExt, 16, vec![v]);
                    b.put(&dst, z, size);
                    Some(())
                }
                (d, Opd::V { n, .. }) => {
                    let l = b.vread(*n, 16);
                    let v = b.sub(&l, 0, size);
                    b.put(d, v, size);
                    Some(())
                }
                _ => None,
            }
        }
        "movmskps" | "movmskpd" | "pmovmskb" => {
            let e = match base {
                "movmskps" => 4,
                "movmskpd" => 8,
                _ => 1,
            };
            let vb = vbytes(&o[1])?;
            let a = b.read(&o[1], vb)?;
            let mut acc = b.zero(8);
            for (i, l) in b.lanes(&a, e).into_iter().enumerate() {
                let neg = b.un(OpCode::IntSLess, 1, vec![l, b.c(0, e)]);
                let z = b.un(OpCode::IntZExt, 8, vec![neg]);
                let sh = b.un(OpCode::IntLeft, 8, vec![z, b.c(i as u64, 1)]);
                acc = b.un(OpCode::IntOr, 8, vec![acc, sh]);
            }
            let lo = b.sub(&acc, 0, 4);
            b.put(&dst, lo, 4);
            Some(())
        }
        "extracti128" | "extractf128" | "inserti128" | "insertf128" => {
            let i = match o.last()? {
                Opd::I(v) => *v & 1,
                _ => return None,
            };
            if base.starts_with("extract") {
                let a = b.read(&o[1], 32)?;
                let h = b.sub(&a, (i * 16) as u32, 16);
                b.put(&dst, h, 16);
            } else {
                let a = b.read(&o[1], 32)?;
                let c = b.read(&o[2], 16)?;
                let lo = b.sub(&a, 0, 16);
                let hi = b.sub(&a, 16, 16);
                let r = if i == 0 {
                    b.cat(&[c, hi])
                } else {
                    b.cat(&[lo, c])
                };
                b.put(&dst, r, 16);
            }
            Some(())
        }
        "addss" | "addsd" | "subss" | "subsd" | "mulss" | "mulsd" | "divss" | "divsd"
        | "sqrtss" | "sqrtsd" => {
            if matches!(&dst, Opd::V { k, .. } if *k != 0) {
                return None;
            }
            let e = if base.ends_with("ss") { 4 } else { 8 };
            let kind = match &base[..base.len() - 2] {
                "add" => "fadd",
                "sub" => "fsub",
                "mul" => "fmul",
                "div" => "fdiv",
                _ => "sqrt",
            };
            let (s1, s2) = if o.len() == 2 {
                (o[0].clone(), o[1].clone())
            } else {
                (o[1].clone(), o[2].clone())
            };
            let a = b.read(&s1, 16)?;
            let a0 = b.sub(&a, 0, e);
            let c0 = match &s2 {
                Opd::V { n, .. } => {
                    let l = b.vread(*n, 16);
                    b.sub(&l, 0, e)
                }
                Opd::M { m, .. } => b.load(m, e),
                _ => return None,
            };
            let r0 = if kind == "sqrt" {
                b.fl(OpCode::FloatSqrt, e, vec![c0])
            } else {
                b.one(kind, a0, c0, e)
            };
            let up = b.sub(&a, e, 16 - e);
            let r = b.cat(&[r0, up]);
            b.put(&dst, r, e);
            Some(())
        }
        "sqrtps" | "sqrtpd" => {
            let e = if base.ends_with("ps") { 4 } else { 8 };
            let a = b.read(&o[1], bytes)?;
            let mut out = Vec::new();
            for l in b.lanes(&a, e) {
                out.push(b.fl(OpCode::FloatSqrt, e, vec![l]));
            }
            let r = b.cat(&out);
            b.put(&dst, r, e);
            Some(())
        }
        _ => None,
    }
}

/// ZF/SF from result, CF as given, OF cleared. `zf_zero` forces ZF=0 (BLSMSK); `no_sf` leaves SF alone.
fn bmi_flags(b: &mut B<'_>, r: &Varnode, cf_v: Varnode, zf_zero: bool, no_sf: bool) {
    let sz = r.size;
    if zf_zero {
        b.emit(OpCode::Copy, Some(super::zf()), vec![b.c(0, 1)]);
    } else {
        let z = b.un(OpCode::IntEqual, 1, vec![r.clone(), b.c(0, sz)]);
        b.emit(OpCode::Copy, Some(super::zf()), vec![z]);
    }
    if !no_sf {
        let n = b.un(OpCode::IntSLess, 1, vec![r.clone(), b.c(0, sz)]);
        b.emit(OpCode::Copy, Some(super::sf()), vec![n]);
    }
    b.emit(OpCode::Copy, Some(super::cf()), vec![cf_v]);
    b.emit(OpCode::Copy, Some(super::of()), vec![b.c(0, 1)]);
}

fn lift_bmi(b: &mut B<'_>, base: &str, o: &[Opd]) -> Option<Option<()>> {
    let sz = match o.first() {
        Some(Opd::G { size, .. }) => *size,
        _ => return None,
    };
    if !matches!(
        base,
        "andn"
            | "blsr"
            | "blsmsk"
            | "blsi"
            | "bzhi"
            | "shlx"
            | "shrx"
            | "sarx"
            | "rorx"
            | "mulx"
            | "pdep"
            | "pext"
            | "bextr"
    ) {
        return None;
    }
    Some((|| {
        let rd = |b: &mut B<'_>, op: &Opd| b.read(op, sz);
        match base {
            "andn" => {
                let s1 = rd(b, &o[1])?;
                let s2 = rd(b, &o[2])?;
                let n = b.un(OpCode::IntNot, sz, vec![s1]);
                let r = b.un(OpCode::IntAnd, sz, vec![n, s2]);
                bmi_flags(b, &r, b.c(0, 1), false, false);
                b.put(&o[0], r, sz);
            }
            "pext" | "pdep" => {
                let src = rd(b, &o[1])?;
                let mask = rd(b, &o[2])?;
                let mut acc = b.zero(sz);
                let mut k = b.zero(1);
                for i in 0..(sz * 8) as u64 {
                    let mb = {
                        let sh = b.un(OpCode::IntRight, sz, vec![mask.clone(), b.c(i, 1)]);
                        b.un(OpCode::IntAnd, sz, vec![sh, b.c(1, sz)])
                    };
                    let (sel, dst_sh) = if base == "pext" {
                        let sh = b.un(OpCode::IntRight, sz, vec![src.clone(), b.c(i, 1)]);
                        (sh, k.clone())
                    } else {
                        let sh = b.un(OpCode::IntRight, sz, vec![src.clone(), k.clone()]);
                        (sh, b.c(i, 1))
                    };
                    let bit = b.un(OpCode::IntAnd, sz, vec![sel, b.c(1, sz)]);
                    let bm = b.un(OpCode::IntAnd, sz, vec![bit, mb.clone()]);
                    let placed = b.un(OpCode::IntLeft, sz, vec![bm, dst_sh]);
                    acc = b.un(OpCode::IntOr, sz, vec![acc, placed]);
                    let m1 = b.sub(&mb, 0, 1);
                    k = b.un(OpCode::IntAdd, 1, vec![k, m1]);
                }
                b.put(&o[0], acc, sz);
            }
            "bextr" => {
                let src = rd(b, &o[1])?;
                let ctl = rd(b, &o[2])?;
                let start = b.sub(&ctl, 0, 1);
                let len = b.sub(&ctl, 1, 1);
                let sh = b.un(OpCode::IntRight, sz, vec![src, start]);
                let one = b.un(OpCode::IntLeft, sz, vec![b.c(1, sz), len]);
                let mask = b.un(OpCode::IntSub, sz, vec![one, b.c(1, sz)]);
                let r = b.un(OpCode::IntAnd, sz, vec![sh, mask]);
                bmi_flags(b, &r, b.c(0, 1), false, true);
                b.put(&o[0], r, sz);
            }
            "blsr" | "blsmsk" | "blsi" => {
                let s = rd(b, &o[1])?;
                let r = match base {
                    "blsr" => {
                        let m1 = b.un(OpCode::IntSub, sz, vec![s.clone(), b.c(1, sz)]);
                        b.un(OpCode::IntAnd, sz, vec![s.clone(), m1])
                    }
                    "blsmsk" => {
                        let m1 = b.un(OpCode::IntSub, sz, vec![s.clone(), b.c(1, sz)]);
                        b.un(OpCode::IntXor, sz, vec![s.clone(), m1])
                    }
                    _ => {
                        let n = b.un(OpCode::IntNegate, sz, vec![s.clone()]);
                        b.un(OpCode::IntAnd, sz, vec![s.clone(), n])
                    }
                };
                let cfv = if base == "blsi" {
                    let z = b.un(OpCode::IntEqual, 1, vec![s.clone(), b.c(0, sz)]);
                    b.un(OpCode::BoolNegate, 1, vec![z])
                } else {
                    b.un(OpCode::IntEqual, 1, vec![s.clone(), b.c(0, sz)])
                };
                bmi_flags(b, &r, cfv, base == "blsmsk", false);
                b.put(&o[0], r, sz);
            }
            "bzhi" => {
                let s = rd(b, &o[1])?;
                let idx = rd(b, &o[2])?;
                let n = b.sub(&idx, 0, 1);
                let nz = b.un(OpCode::IntZExt, sz, vec![n]);
                let one = b.un(OpCode::IntLeft, sz, vec![b.c(1, sz), nz.clone()]);
                let mask = b.un(OpCode::IntSub, sz, vec![one, b.c(1, sz)]);
                let kept = b.un(OpCode::IntAnd, sz, vec![s.clone(), mask]);
                let lt = b.un(OpCode::IntLess, 1, vec![nz, b.c((sz * 8) as u64, sz)]);
                let ltz = b.un(OpCode::IntZExt, sz, vec![lt]);
                let a = b.un(OpCode::IntMult, sz, vec![kept, ltz.clone()]);
                let inv = b.un(OpCode::IntSub, sz, vec![b.c(1, sz), ltz]);
                let c = b.un(OpCode::IntMult, sz, vec![s, inv]);
                let r = b.un(OpCode::IntOr, sz, vec![a, c]);
                let n8 = b.sub(&idx, 0, 1);
                let lt1 = b.un(OpCode::IntLess, 1, vec![n8, b.c(sz as u64 * 8, 1)]);
                let cfv = b.un(OpCode::BoolNegate, 1, vec![lt1]);
                bmi_flags(b, &r, cfv, false, false);
                b.put(&o[0], r, sz);
            }
            "shlx" | "shrx" | "sarx" => {
                let s = rd(b, &o[1])?;
                let cnt = rd(b, &o[2])?;
                let c = b.un(OpCode::IntAnd, sz, vec![cnt, b.c((sz * 8 - 1) as u64, sz)]);
                let opc = match base {
                    "shlx" => OpCode::IntLeft,
                    "shrx" => OpCode::IntRight,
                    _ => OpCode::IntSRight,
                };
                let r = b.un(opc, sz, vec![s, c]);
                b.put(&o[0], r, sz);
            }
            "rorx" => {
                let s = rd(b, &o[1])?;
                let i = match o.get(2)? {
                    Opd::I(v) => *v & (sz as u64 * 8 - 1),
                    _ => return None,
                };
                let r = if i == 0 {
                    s
                } else {
                    let hi = b.un(OpCode::IntRight, sz, vec![s.clone(), b.c(i, 1)]);
                    let lo = b.un(OpCode::IntLeft, sz, vec![s, b.c(sz as u64 * 8 - i, 1)]);
                    b.un(OpCode::IntOr, sz, vec![hi, lo])
                };
                b.put(&o[0], r, sz);
            }
            _ => {
                let s = rd(b, &o[2])?;
                let d = X86Reg::Rdx.as_varnode(sz);
                let ws = sz * 2;
                let a = b.un(OpCode::IntZExt, ws, vec![s]);
                let c = b.un(OpCode::IntZExt, ws, vec![d]);
                let p = b.un(OpCode::IntMult, ws, vec![a, c]);
                let lo = b.sub(&p, 0, sz);
                let hi = b.sub(&p, sz, sz);
                b.put(&o[1], lo, sz);
                b.put(&o[0], hi, sz);
            }
        }
        Some(())
    })())
}

fn lift_crypto(b: &mut B<'_>, base: &str, o: &[Opd]) -> Option<()> {
    let dst = o.first()?.clone();
    let bytes = vbytes(&dst)?;
    let ops3 = |o: &[Opd], n: usize| -> Option<(Opd, Opd)> {
        let a = o.get(..n)?;
        Some(if n == 2 || a.len() == 2 {
            (a[0].clone(), a[1].clone())
        } else {
            (a[1].clone(), a[2].clone())
        })
    };
    let imm_of = |o: &[Opd]| match o.last() {
        Some(Opd::I(v)) => Some(*v),
        _ => None,
    };
    let (opc, nvec, imm): (OpCode, usize, Option<u64>) = match base {
        "aesenc" => (OpCode::AesEnc, 2, None),
        "aesenclast" => (OpCode::AesEncLast, 2, None),
        "aesdec" => (OpCode::AesDec, 2, None),
        "aesdeclast" => (OpCode::AesDecLast, 2, None),
        "aesimc" => (OpCode::AesImc, 1, None),
        "aeskeygenassist" => (OpCode::AesKeygenAssist, 1, Some(imm_of(o)?)),
        "sha1nexte" => (OpCode::Sha1NextE, 2, None),
        "sha1msg1" => (OpCode::Sha1Msg1, 2, None),
        "sha1msg2" => (OpCode::Sha1Msg2, 2, None),
        "sha256msg1" => (OpCode::Sha256Msg1, 2, None),
        "sha256msg2" => (OpCode::Sha256Msg2, 2, None),
        "sha1rnds4" => (OpCode::Sha1Rnds4, 2, Some(imm_of(o)?)),
        "sha256rnds2" => (OpCode::Sha256Rnds2, 3, None),
        "pclmulqdq" => (OpCode::Nop, 2, Some(imm_of(o)?)),
        "pclmullqlqdq" => (OpCode::Nop, 2, Some(0x00)),
        "pclmulhqlqdq" => (OpCode::Nop, 2, Some(0x01)),
        "pclmullqhqdq" => (OpCode::Nop, 2, Some(0x10)),
        "pclmulhqhqdq" => (OpCode::Nop, 2, Some(0x11)),
        _ => return None,
    };
    let regs: Vec<Opd> = o
        .iter()
        .filter(|x| !matches!(x, Opd::I(_)))
        .cloned()
        .collect();
    let sha_like = nvec != 1 && base.starts_with("sha");
    let (s1, s2) = if nvec == 1 {
        (regs.get(1)?.clone(), regs.get(1)?.clone())
    } else if sha_like || regs.len() == 2 {
        ops3(&regs, 2)?
    } else {
        ops3(&regs, 3)?
    };
    let lanes = if base.starts_with("sha") {
        1
    } else {
        bytes / 16
    };
    let a = b.read(&s1, bytes)?;
    let c = b.read(&s2, bytes)?;
    let mut outl = Vec::new();
    for lane in 0..lanes {
        let al = b.sub(&a, lane * 16, 16);
        let cl = b.sub(&c, lane * 16, 16);
        let r = if opc == OpCode::Nop {
            let imm = imm?;
            let qa = b.sub(&al, if imm & 1 != 0 { 8 } else { 0 }, 8);
            let qb = b.sub(&cl, if imm & 0x10 != 0 { 8 } else { 0 }, 8);
            let y = b.un(OpCode::IntZExt, 16, vec![qb]);
            let mut acc = b.zero(16);
            for i in 0..64u64 {
                let sh = b.un(OpCode::IntRight, 8, vec![qa.clone(), b.c(i, 1)]);
                let bit = b.un(OpCode::IntAnd, 8, vec![sh, b.c(1, 8)]);
                let bz = b.un(OpCode::IntZExt, 16, vec![bit]);
                let mk = b.un(OpCode::IntNegate, 16, vec![bz]);
                let ys = b.un(OpCode::IntLeft, 16, vec![y.clone(), b.c(i, 1)]);
                let t = b.un(OpCode::IntAnd, 16, vec![ys, mk]);
                acc = b.un(OpCode::IntXor, 16, vec![acc, t]);
            }
            acc
        } else {
            let mut ins = if nvec == 1 { vec![cl] } else { vec![al, cl] };
            if opc == OpCode::Sha256Rnds2 {
                ins.push(b.vread(0, 16));
            }
            if let Some(i) = imm {
                ins.push(b.c(i & 0xFF, 1));
            }
            b.un(opc, 16, ins)
        };
        outl.push(r);
    }
    let r = b.cat(&outl);
    b.put(&dst, r, 16);
    Some(())
}
