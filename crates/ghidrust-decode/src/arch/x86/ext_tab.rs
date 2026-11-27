//! Opcode rows for the vector / BMI decoder. Rows are matched in insertion order.
//!
//! Operand tokens: first char is the kind, second the size.
//! Kinds: V reg, H vvvv, W rm(reg|mem), U rm(reg), M rm(mem), G gpr(reg), B gpr(vvvv),
//! E gpr|mem(rm), R gpr(rm), P/N/Q mmx, K/J/k mask, I imm8, S is4 reg, Z implicit xmm0.
//! Sizes: l vector length, x xmm, y ymm, z zmm, h half, q quarter, o eighth, s dword,
//! d qword, w word, b byte, u movddup; for gpr r = 32/64 by W.

use std::collections::HashMap;
use std::sync::OnceLock;

pub const LEG: u8 = 1;
pub const VEX: u8 = 2;
pub const EVX: u8 = 4;
const ALL: u8 = 7;
const LV: u8 = 3;
const VE: u8 = 6;

#[derive(Clone)]
pub struct Row {
    pub name: String,
    pub ops: &'static str,
    pub modes: u8,
    pub w: Option<bool>,
    pub evw: Option<bool>,
    pub m3: Option<bool>,
    pub grp: Option<u8>,
    pub l: Option<u8>,
    pub e: u8,
    pub rnd: u8,
    pub cmp: u8,
    pub vsib: Option<u8>,
    pub n1: bool,
}

struct T {
    rows: Vec<((u8, u8, u8), Row)>,
}

impl Row {
    fn w(&mut self, b: bool) -> &mut Self {
        self.w = Some(b);
        self
    }
    fn evw(&mut self, b: bool) -> &mut Self {
        self.evw = Some(b);
        self
    }
    fn m3(&mut self, b: bool) -> &mut Self {
        self.m3 = Some(b);
        self
    }
    fn grp(&mut self, g: u8) -> &mut Self {
        self.grp = Some(g);
        self
    }
    fn l(&mut self, l: u8) -> &mut Self {
        self.l = Some(l);
        self
    }
    fn e(&mut self, e: u8) -> &mut Self {
        self.e = e;
        self
    }
    fn rnd(&mut self, r: u8) -> &mut Self {
        self.rnd = r;
        self
    }
    fn cmp(&mut self, c: u8) -> &mut Self {
        self.cmp = c;
        self
    }
    fn n1(&mut self) -> &mut Self {
        self.n1 = true;
        self
    }
    fn vsib(&mut self, c: u8) -> &mut Self {
        self.vsib = Some(c);
        self
    }
}

impl T {
    fn a(&mut self, map: u8, pp: u8, op: u8, name: &str, ops: &'static str, modes: u8) -> &mut Row {
        self.rows.push((
            (map, pp, op),
            Row {
                name: name.to_string(),
                ops,
                modes,
                w: None,
                evw: None,
                m3: None,
                grp: None,
                l: None,
                e: 0,
                rnd: 0,
                cmp: 0,
                vsib: None,
                n1: false,
            },
        ));
        &mut self.rows.last_mut().unwrap().1
    }

    fn fp4(&mut self, op: u8, base: &str, rnd: u8) {
        let n = |s: &str| format!("{base}{s}");
        self.a(1, 0, op, &n("ps"), "Vl Hl Wl", ALL)
            .evw(false)
            .e(4)
            .rnd(rnd);
        self.a(1, 1, op, &n("pd"), "Vl Hl Wl", ALL)
            .evw(true)
            .e(8)
            .rnd(rnd);
        self.a(1, 2, op, &n("ss"), "Vx Hx Ws", ALL)
            .evw(false)
            .rnd(rnd);
        self.a(1, 3, op, &n("sd"), "Vx Hx Wd", ALL)
            .evw(true)
            .rnd(rnd);
    }

    fn int_ops(&mut self, op: u8, name: &str, e: u8, modes: u8, mmx: bool) {
        let r = self.a(1, 1, op, name, "Vl Hl Wl", modes);
        match e {
            4 => {
                r.evw(false).e(4);
            }
            8 => {
                r.evw(true).e(8);
            }
            _ => {}
        }
        if mmx {
            self.a(1, 0, op, name, "Pq Qq", LEG);
        }
    }
}

fn build() -> HashMap<(u8, u8, u8), Vec<Row>> {
    let mut t = T { rows: Vec::new() };

    // ---- map 0F: moves ----
    t.a(1, 0, 0x10, "movups", "Vl Wl", ALL).evw(false);
    t.a(1, 1, 0x10, "movupd", "Vl Wl", ALL).evw(true);
    t.a(1, 2, 0x10, "movss", "Vx Hx Ux", ALL)
        .m3(true)
        .evw(false);
    t.a(1, 2, 0x10, "movss", "Vx Ws", ALL).m3(false).evw(false);
    t.a(1, 3, 0x10, "movsd", "Vx Hx Ux", ALL).m3(true).evw(true);
    t.a(1, 3, 0x10, "movsd", "Vx Wd", ALL).m3(false).evw(true);
    t.a(1, 0, 0x11, "movups", "Wl Vl", ALL).evw(false);
    t.a(1, 1, 0x11, "movupd", "Wl Vl", ALL).evw(true);
    t.a(1, 2, 0x11, "movss", "Ux Hx Vx", ALL)
        .m3(true)
        .evw(false);
    t.a(1, 2, 0x11, "movss", "Ms Vx", ALL).m3(false).evw(false);
    t.a(1, 3, 0x11, "movsd", "Ux Hx Vx", ALL).m3(true).evw(true);
    t.a(1, 3, 0x11, "movsd", "Md Vx", ALL).m3(false).evw(true);
    t.a(1, 0, 0x12, "movhlps", "Vx Hx Ux", ALL)
        .m3(true)
        .evw(false);
    t.a(1, 0, 0x12, "movlps", "Vx Hx Md", ALL)
        .m3(false)
        .evw(false);
    t.a(1, 1, 0x12, "movlpd", "Vx Hx Md", ALL)
        .m3(false)
        .evw(true);
    t.a(1, 2, 0x12, "movsldup", "Vl Wl", ALL).evw(false);
    t.a(1, 3, 0x12, "movddup", "Vl Wu", ALL).evw(true);
    t.a(1, 0, 0x13, "movlps", "Md Vx", ALL).m3(false).evw(false);
    t.a(1, 1, 0x13, "movlpd", "Md Vx", ALL).m3(false).evw(true);
    t.a(1, 0, 0x14, "unpcklps", "Vl Hl Wl", ALL).evw(false).e(4);
    t.a(1, 1, 0x14, "unpcklpd", "Vl Hl Wl", ALL).evw(true).e(8);
    t.a(1, 0, 0x15, "unpckhps", "Vl Hl Wl", ALL).evw(false).e(4);
    t.a(1, 1, 0x15, "unpckhpd", "Vl Hl Wl", ALL).evw(true).e(8);
    t.a(1, 0, 0x16, "movlhps", "Vx Hx Ux", ALL)
        .m3(true)
        .evw(false);
    t.a(1, 0, 0x16, "movhps", "Vx Hx Md", ALL)
        .m3(false)
        .evw(false);
    t.a(1, 1, 0x16, "movhpd", "Vx Hx Md", ALL)
        .m3(false)
        .evw(true);
    t.a(1, 2, 0x16, "movshdup", "Vl Wl", ALL).evw(false);
    t.a(1, 0, 0x17, "movhps", "Md Vx", ALL).m3(false).evw(false);
    t.a(1, 1, 0x17, "movhpd", "Md Vx", ALL).m3(false).evw(true);
    t.a(1, 0, 0x28, "movaps", "Vl Wl", ALL).evw(false);
    t.a(1, 1, 0x28, "movapd", "Vl Wl", ALL).evw(true);
    t.a(1, 0, 0x29, "movaps", "Wl Vl", ALL).evw(false);
    t.a(1, 1, 0x29, "movapd", "Wl Vl", ALL).evw(true);
    t.a(1, 0, 0x2A, "cvtpi2ps", "Vx Qq", LEG);
    t.a(1, 1, 0x2A, "cvtpi2pd", "Vx Qq", LEG);
    t.a(1, 2, 0x2A, "cvtsi2ss", "Vx Hx Er", ALL).rnd(1);
    t.a(1, 3, 0x2A, "cvtsi2sd", "Vx Hx Er", ALL).rnd(1);
    t.a(1, 0, 0x2B, "movntps", "Ml Vl", ALL).evw(false);
    t.a(1, 1, 0x2B, "movntpd", "Ml Vl", ALL).evw(true);
    t.a(1, 0, 0x2C, "cvttps2pi", "Pq Wd", LEG);
    t.a(1, 1, 0x2C, "cvttpd2pi", "Pq Wx", LEG);
    t.a(1, 2, 0x2C, "cvttss2si", "Gr Ws", ALL).rnd(2);
    t.a(1, 3, 0x2C, "cvttsd2si", "Gr Wd", ALL).rnd(2);
    t.a(1, 0, 0x2D, "cvtps2pi", "Pq Wd", LEG);
    t.a(1, 1, 0x2D, "cvtpd2pi", "Pq Wx", LEG);
    t.a(1, 2, 0x2D, "cvtss2si", "Gr Ws", ALL).rnd(1);
    t.a(1, 3, 0x2D, "cvtsd2si", "Gr Wd", ALL).rnd(1);
    t.a(1, 0, 0x2E, "ucomiss", "Vx Ws", ALL).evw(false).rnd(2);
    t.a(1, 1, 0x2E, "ucomisd", "Vx Wd", ALL).evw(true).rnd(2);
    t.a(1, 0, 0x2F, "comiss", "Vx Ws", ALL).evw(false).rnd(2);
    t.a(1, 1, 0x2F, "comisd", "Vx Wd", ALL).evw(true).rnd(2);
    t.a(1, 0, 0x50, "movmskps", "Gd Ul", LV);
    t.a(1, 1, 0x50, "movmskpd", "Gd Ul", LV);

    // ---- arithmetic ----
    t.a(1, 0, 0x51, "sqrtps", "Vl Wl", ALL)
        .evw(false)
        .e(4)
        .rnd(1);
    t.a(1, 1, 0x51, "sqrtpd", "Vl Wl", ALL)
        .evw(true)
        .e(8)
        .rnd(1);
    t.a(1, 2, 0x51, "sqrtss", "Vx Hx Ws", ALL).evw(false).rnd(1);
    t.a(1, 3, 0x51, "sqrtsd", "Vx Hx Wd", ALL).evw(true).rnd(1);
    t.a(1, 0, 0x52, "rsqrtps", "Vl Wl", LV);
    t.a(1, 2, 0x52, "rsqrtss", "Vx Hx Ws", LV);
    t.a(1, 0, 0x53, "rcpps", "Vl Wl", LV);
    t.a(1, 2, 0x53, "rcpss", "Vx Hx Ws", LV);
    t.a(1, 0, 0x54, "andps", "Vl Hl Wl", ALL).evw(false).e(4);
    t.a(1, 1, 0x54, "andpd", "Vl Hl Wl", ALL).evw(true).e(8);
    t.a(1, 0, 0x55, "andnps", "Vl Hl Wl", ALL).evw(false).e(4);
    t.a(1, 1, 0x55, "andnpd", "Vl Hl Wl", ALL).evw(true).e(8);
    t.a(1, 0, 0x56, "orps", "Vl Hl Wl", ALL).evw(false).e(4);
    t.a(1, 1, 0x56, "orpd", "Vl Hl Wl", ALL).evw(true).e(8);
    t.a(1, 0, 0x57, "xorps", "Vl Hl Wl", ALL).evw(false).e(4);
    t.a(1, 1, 0x57, "xorpd", "Vl Hl Wl", ALL).evw(true).e(8);
    t.fp4(0x58, "add", 1);
    t.fp4(0x59, "mul", 1);
    t.fp4(0x5C, "sub", 1);
    t.fp4(0x5D, "min", 2);
    t.fp4(0x5E, "div", 1);
    t.fp4(0x5F, "max", 2);
    t.a(1, 0, 0x5A, "cvtps2pd", "Vl Wh", ALL)
        .evw(false)
        .e(4)
        .rnd(2);
    t.a(1, 1, 0x5A, "cvtpd2ps", "Vh Wl", ALL)
        .evw(true)
        .e(8)
        .rnd(1);
    t.a(1, 2, 0x5A, "cvtss2sd", "Vx Hx Ws", ALL)
        .evw(false)
        .rnd(2);
    t.a(1, 3, 0x5A, "cvtsd2ss", "Vx Hx Wd", ALL)
        .evw(true)
        .rnd(1);
    t.a(1, 0, 0x5B, "cvtdq2ps", "Vl Wl", ALL)
        .evw(false)
        .e(4)
        .rnd(1);
    t.a(1, 1, 0x5B, "cvtps2dq", "Vl Wl", ALL)
        .evw(false)
        .e(4)
        .rnd(1);
    t.a(1, 2, 0x5B, "cvttps2dq", "Vl Wl", ALL)
        .evw(false)
        .e(4)
        .rnd(2);
    t.a(1, 1, 0xE6, "cvttpd2dq", "Vh Wl", ALL)
        .evw(true)
        .e(8)
        .rnd(2);
    t.a(1, 2, 0xE6, "cvtdq2pd", "Vl Wh", ALL).evw(false).e(4);
    t.a(1, 3, 0xE6, "cvtpd2dq", "Vh Wl", ALL)
        .evw(true)
        .e(8)
        .rnd(1);
    t.a(1, 0, 0xC2, "cmpps", "Vl Hl Wl Ib", ALL)
        .evw(false)
        .e(4)
        .cmp(1);
    t.a(1, 1, 0xC2, "cmppd", "Vl Hl Wl Ib", ALL)
        .evw(true)
        .e(8)
        .cmp(1);
    t.a(1, 2, 0xC2, "cmpss", "Vx Hx Ws Ib", ALL)
        .evw(false)
        .cmp(1);
    t.a(1, 3, 0xC2, "cmpsd", "Vx Hx Wd Ib", ALL)
        .evw(true)
        .cmp(1);
    t.a(1, 0, 0xC6, "shufps", "Vl Hl Wl Ib", ALL)
        .evw(false)
        .e(4);
    t.a(1, 1, 0xC6, "shufpd", "Vl Hl Wl Ib", ALL).evw(true).e(8);
    t.a(1, 1, 0x7C, "haddpd", "Vl Hl Wl", LV);
    t.a(1, 3, 0x7C, "haddps", "Vl Hl Wl", LV);
    t.a(1, 1, 0x7D, "hsubpd", "Vl Hl Wl", LV);
    t.a(1, 3, 0x7D, "hsubps", "Vl Hl Wl", LV);
    t.a(1, 1, 0xD0, "addsubpd", "Vl Hl Wl", LV);
    t.a(1, 3, 0xD0, "addsubps", "Vl Hl Wl", LV);

    // ---- integer (MMX + SSE2 + AVX2 + AVX-512) ----
    t.int_ops(0x60, "punpcklbw", 0, ALL, false);
    t.a(1, 0, 0x60, "punpcklbw", "Pq Qd", LEG);
    t.int_ops(0x61, "punpcklwd", 0, ALL, false);
    t.a(1, 0, 0x61, "punpcklwd", "Pq Qd", LEG);
    t.int_ops(0x62, "punpckldq", 4, ALL, false);
    t.a(1, 0, 0x62, "punpckldq", "Pq Qd", LEG);
    t.int_ops(0x63, "packsswb", 0, ALL, true);
    t.int_ops(0x67, "packuswb", 0, ALL, true);
    t.int_ops(0x68, "punpckhbw", 0, ALL, true);
    t.int_ops(0x69, "punpckhwd", 0, ALL, true);
    t.int_ops(0x6A, "punpckhdq", 4, ALL, true);
    t.int_ops(0x6B, "packssdw", 4, ALL, true);
    t.int_ops(0x6C, "punpcklqdq", 8, ALL, false);
    t.int_ops(0x6D, "punpckhqdq", 8, ALL, false);
    for (op, n) in [(0x64u8, "pcmpgtb"), (0x65, "pcmpgtw"), (0x66, "pcmpgtd")] {
        t.int_ops(op, n, 0, LV, true);
    }
    for (op, n) in [(0x74u8, "pcmpeqb"), (0x75, "pcmpeqw"), (0x76, "pcmpeqd")] {
        t.int_ops(op, n, 0, LV, true);
    }
    t.int_ops(0xD4, "paddq", 8, ALL, true);
    t.int_ops(0xD5, "pmullw", 0, ALL, true);
    t.int_ops(0xD8, "psubusb", 0, ALL, true);
    t.int_ops(0xD9, "psubusw", 0, ALL, true);
    t.int_ops(0xDA, "pminub", 0, ALL, true);
    t.int_ops(0xDB, "pand", 0, LV, true);
    t.int_ops(0xDC, "paddusb", 0, ALL, true);
    t.int_ops(0xDD, "paddusw", 0, ALL, true);
    t.int_ops(0xDE, "pmaxub", 0, ALL, true);
    t.int_ops(0xDF, "pandn", 0, LV, true);
    t.int_ops(0xE0, "pavgb", 0, ALL, true);
    t.int_ops(0xE3, "pavgw", 0, ALL, true);
    t.int_ops(0xE4, "pmulhuw", 0, ALL, true);
    t.int_ops(0xE5, "pmulhw", 0, ALL, true);
    t.int_ops(0xE8, "psubsb", 0, ALL, true);
    t.int_ops(0xE9, "psubsw", 0, ALL, true);
    t.int_ops(0xEA, "pminsw", 0, ALL, true);
    t.int_ops(0xEB, "por", 0, LV, true);
    t.int_ops(0xEC, "paddsb", 0, ALL, true);
    t.int_ops(0xED, "paddsw", 0, ALL, true);
    t.int_ops(0xEE, "pmaxsw", 0, ALL, true);
    t.int_ops(0xEF, "pxor", 0, LV, true);
    t.int_ops(0xF4, "pmuludq", 8, ALL, true);
    t.int_ops(0xF5, "pmaddwd", 0, ALL, true);
    t.int_ops(0xF6, "psadbw", 0, ALL, true);
    t.int_ops(0xF8, "psubb", 0, ALL, true);
    t.int_ops(0xF9, "psubw", 0, ALL, true);
    t.int_ops(0xFA, "psubd", 4, ALL, true);
    t.int_ops(0xFB, "psubq", 8, ALL, true);
    t.int_ops(0xFC, "paddb", 0, ALL, true);
    t.int_ops(0xFD, "paddw", 0, ALL, true);
    t.int_ops(0xFE, "paddd", 4, ALL, true);
    for (op, n) in [
        (0xD1u8, "psrlw"),
        (0xD2, "psrld"),
        (0xD3, "psrlq"),
        (0xE1, "psraw"),
        (0xE2, "psrad"),
        (0xF1, "psllw"),
        (0xF2, "pslld"),
        (0xF3, "psllq"),
    ] {
        t.a(1, 1, op, n, "Vl Hl Wx", ALL)
            .evw(matches!(op, 0xD3 | 0xF3));
        t.a(1, 0, op, n, "Pq Qq", LEG);
    }
    // AVX-512 integer logic / compares / moves
    for (op, n) in [
        (0xDBu8, "pand"),
        (0xDF, "pandn"),
        (0xEB, "por"),
        (0xEF, "pxor"),
    ] {
        t.a(1, 1, op, &format!("{n}d"), "Vl Hl Wl", EVX)
            .w(false)
            .e(4);
        t.a(1, 1, op, &format!("{n}q"), "Vl Hl Wl", EVX)
            .w(true)
            .e(8);
    }
    for (op, n) in [
        (0x74u8, "pcmpeqb"),
        (0x75, "pcmpeqw"),
        (0x64, "pcmpgtb"),
        (0x65, "pcmpgtw"),
    ] {
        t.a(1, 1, op, n, "K Hl Wl", EVX);
    }
    t.a(1, 1, 0x76, "pcmpeqd", "K Hl Wl", EVX).w(false).e(4);
    t.a(1, 1, 0x66, "pcmpgtd", "K Hl Wl", EVX).w(false).e(4);
    t.a(2, 1, 0x29, "pcmpeqq", "K Hl Wl", EVX).w(true).e(8);
    t.a(2, 1, 0x37, "pcmpgtq", "K Hl Wl", EVX).w(true).e(8);
    t.a(1, 1, 0x6F, "movdqa32", "Vl Wl", EVX).w(false);
    t.a(1, 1, 0x6F, "movdqa64", "Vl Wl", EVX).w(true);
    t.a(1, 2, 0x6F, "movdqu32", "Vl Wl", EVX).w(false);
    t.a(1, 2, 0x6F, "movdqu64", "Vl Wl", EVX).w(true);
    t.a(1, 3, 0x6F, "movdqu8", "Vl Wl", EVX).w(false);
    t.a(1, 3, 0x6F, "movdqu16", "Vl Wl", EVX).w(true);
    t.a(1, 1, 0x7F, "movdqa32", "Wl Vl", EVX).w(false);
    t.a(1, 1, 0x7F, "movdqa64", "Wl Vl", EVX).w(true);
    t.a(1, 2, 0x7F, "movdqu32", "Wl Vl", EVX).w(false);
    t.a(1, 2, 0x7F, "movdqu64", "Wl Vl", EVX).w(true);
    t.a(1, 3, 0x7F, "movdqu8", "Wl Vl", EVX).w(false);
    t.a(1, 3, 0x7F, "movdqu16", "Wl Vl", EVX).w(true);
    t.a(1, 1, 0x6F, "movdqa", "Vl Wl", LV);
    t.a(1, 2, 0x6F, "movdqu", "Vl Wl", LV);
    t.a(1, 1, 0x7F, "movdqa", "Wl Vl", LV);
    t.a(1, 2, 0x7F, "movdqu", "Wl Vl", LV);
    t.a(1, 0, 0x6F, "movq", "Pq Qq", LEG);
    t.a(1, 0, 0x7F, "movq", "Qq Pq", LEG);
    t.a(1, 1, 0xE7, "movntdq", "Ml Vl", ALL).evw(false);
    t.a(1, 0, 0xE7, "movntq", "Md Pq", LEG);
    t.a(1, 3, 0xF0, "lddqu", "Vl Ml", LV);
    t.a(1, 1, 0xF7, "maskmovdqu", "Vx Ux", LV);
    t.a(1, 0, 0xF7, "maskmovq", "Pq Nq", LEG);
    t.a(1, 0, 0xD7, "pmovmskb", "Gd Nq", LEG);
    t.a(1, 1, 0xD7, "pmovmskb", "Gd Ul", LV);
    t.a(1, 0, 0x6E, "movd|movq", "Pq Er", LEG);
    t.a(1, 1, 0x6E, "movd|movq", "Vx Er", ALL);
    t.a(1, 0, 0x7E, "movd|movq", "Er Pq", LEG);
    t.a(1, 1, 0x7E, "movd|movq", "Er Vx", ALL);
    t.a(1, 2, 0x7E, "movq", "Vx Wd", ALL).evw(true);
    t.a(1, 1, 0xD6, "movq", "Wd Vx", ALL).evw(true);
    t.a(1, 2, 0xD6, "movq2dq", "Vx Nq", LEG);
    t.a(1, 3, 0xD6, "movdq2q", "Pq Ux", LEG);
    t.a(1, 0, 0x70, "pshufw", "Pq Qq Ib", LEG);
    t.a(1, 1, 0x70, "pshufd", "Vl Wl Ib", ALL).evw(false).e(4);
    t.a(1, 2, 0x70, "pshufhw", "Vl Wl Ib", ALL);
    t.a(1, 3, 0x70, "pshuflw", "Vl Wl Ib", ALL);
    t.a(1, 0, 0xC4, "pinsrw", "Pq Ew Ib", LEG);
    t.a(1, 1, 0xC4, "pinsrw", "Vx Hx Ew Ib", ALL);
    t.a(1, 0, 0xC5, "pextrw", "Gd Nq Ib", LEG);
    t.a(1, 1, 0xC5, "pextrw", "Gd Ux Ib", ALL);
    t.a(1, 0, 0x77, "emms", "", LEG);
    t.a(1, 0, 0x77, "vzeroupper", "", VEX).l(0);
    t.a(1, 0, 0x77, "vzeroall", "", VEX).l(1);
    // shift groups
    for (op, rows) in [
        (
            0x71u8,
            [
                (2u8, "psrlw", false),
                (4, "psraw", false),
                (6, "psllw", false),
            ],
        ),
        (
            0x72,
            [
                (2, "psrld", false),
                (4, "psrad", false),
                (6, "pslld", false),
            ],
        ),
        (
            0x73,
            [(2, "psrlq", true), (6, "psllq", true), (255, "", false)],
        ),
    ] {
        for (g, n, q) in rows {
            if g == 255 {
                continue;
            }
            t.a(1, 0, op, n, "Nq Ib", LEG).grp(g);
            t.a(1, 1, op, n, "Hl Ul Ib", LV).grp(g);
            let r = t.a(1, 1, op, n, "Hl Wl Ib", EVX).grp(g);
            r.evw(q).e(if q {
                8
            } else if op == 0x72 {
                4
            } else {
                0
            });
        }
    }
    t.a(1, 1, 0x73, "psrldq", "Hl Ul Ib", ALL).grp(3);
    t.a(1, 1, 0x73, "pslldq", "Hl Ul Ib", ALL).grp(7);
    t.a(1, 1, 0x72, "pror|prol", "", 0); // placeholder, never matches
    t.a(1, 1, 0x72, "prord", "Hl Wl Ib", EVX)
        .grp(0)
        .w(false)
        .e(4);
    t.a(1, 1, 0x72, "prorq", "Hl Wl Ib", EVX)
        .grp(0)
        .w(true)
        .e(8);
    t.a(1, 1, 0x72, "prold", "Hl Wl Ib", EVX)
        .grp(1)
        .w(false)
        .e(4);
    t.a(1, 1, 0x72, "prolq", "Hl Wl Ib", EVX)
        .grp(1)
        .w(true)
        .e(8);
    t.a(1, 1, 0x72, "psraq", "Hl Wl Ib", EVX)
        .grp(4)
        .w(true)
        .e(8);
    t.a(1, 0, 0xAE, "ldmxcsr", "Ms", LV).grp(2).m3(false);
    t.a(1, 0, 0xAE, "stmxcsr", "Ms", LV).grp(3).m3(false);
    for (g, n) in [
        (0u8, "prefetchnta"),
        (1, "prefetcht0"),
        (2, "prefetcht1"),
        (3, "prefetcht2"),
    ] {
        t.a(1, 0, 0x18, n, "Mb", LEG).grp(g).m3(false);
    }

    // ---- map 0F38 ----
    for (op, n) in [
        (0x00u8, "pshufb"),
        (0x01, "phaddw"),
        (0x02, "phaddd"),
        (0x03, "phaddsw"),
        (0x04, "pmaddubsw"),
        (0x05, "phsubw"),
        (0x06, "phsubd"),
        (0x07, "phsubsw"),
        (0x08, "psignb"),
        (0x09, "psignw"),
        (0x0A, "psignd"),
        (0x0B, "pmulhrsw"),
    ] {
        let evx = matches!(op, 0x00 | 0x04 | 0x0B);
        t.a(2, 1, op, n, "Vl Hl Wl", if evx { ALL } else { LV });
        t.a(2, 0, op, n, "Pq Qq", LEG);
    }
    for (op, n) in [(0x1Cu8, "pabsb"), (0x1D, "pabsw"), (0x1E, "pabsd")] {
        t.a(2, 1, op, n, "Vl Wl", ALL)
            .e(if op == 0x1E { 4 } else { 0 })
            .evw(false);
        t.a(2, 0, op, n, "Pq Qq", LEG);
    }
    t.a(2, 1, 0x10, "pblendvb", "Vx Wx Z", LEG);
    t.a(2, 1, 0x14, "blendvps", "Vx Wx Z", LEG);
    t.a(2, 1, 0x15, "blendvpd", "Vx Wx Z", LEG);
    t.a(2, 1, 0x17, "ptest", "Vl Wl", LV);
    t.a(2, 1, 0x0C, "vpermilps", "Vl Hl Wl", VE).w(false).e(4);
    t.a(2, 1, 0x0D, "vpermilpd", "Vl Hl Wl", VE).evw(true).e(8);
    t.a(2, 1, 0x0E, "vtestps", "Vl Wl", VEX).w(false);
    t.a(2, 1, 0x0F, "vtestpd", "Vl Wl", VEX).w(false);
    t.a(2, 1, 0x13, "vcvtph2ps", "Vl Wh", VE).w(false);
    t.a(2, 1, 0x16, "vpermps", "Vl Hl Wl", VE).w(false).e(4);
    t.a(2, 1, 0x16, "vpermpd", "Vl Hl Wl", EVX).w(true).e(8);
    t.a(2, 1, 0x18, "vbroadcastss", "Vl Ws", VE).w(false);
    t.a(2, 1, 0x19, "vbroadcastsd", "Vl Wd", VE).evw(true);
    t.a(2, 1, 0x1A, "vbroadcastf128", "Vy Mx", VEX).w(false);
    t.a(2, 1, 0x1A, "vbroadcastf32x4", "Vl Mx", EVX).w(false);
    t.a(2, 1, 0x1A, "vbroadcastf64x2", "Vl Mx", EVX).w(true);
    t.a(2, 1, 0x1B, "vbroadcastf32x8", "Vl My", EVX).w(false);
    t.a(2, 1, 0x1B, "vbroadcastf64x4", "Vl My", EVX).w(true);
    t.a(2, 1, 0x5A, "vbroadcasti128", "Vy Mx", VEX).w(false);
    t.a(2, 1, 0x5A, "vbroadcasti32x4", "Vl Mx", EVX).w(false);
    t.a(2, 1, 0x5A, "vbroadcasti64x2", "Vl Mx", EVX).w(true);
    t.a(2, 1, 0x5B, "vbroadcasti32x8", "Vl My", EVX).w(false);
    t.a(2, 1, 0x5B, "vbroadcasti64x4", "Vl My", EVX).w(true);
    t.a(2, 1, 0x58, "vpbroadcastd", "Vl Ws", VE).w(false);
    t.a(2, 1, 0x59, "vpbroadcastq", "Vl Wd", VE).evw(true);
    t.a(2, 1, 0x78, "vpbroadcastb", "Vl Wb", VE);
    t.a(2, 1, 0x79, "vpbroadcastw", "Vl Ww", VE);
    t.a(2, 1, 0x7A, "vpbroadcastb", "Vl Rd", EVX).w(false);
    t.a(2, 1, 0x7B, "vpbroadcastw", "Vl Rd", EVX).w(false);
    t.a(2, 1, 0x7C, "vpbroadcastd|vpbroadcastq", "Vl Rr", EVX);
    for (i, n) in ["bw", "bd", "bq", "wd", "wq", "dq"].iter().enumerate() {
        let sz = match *n {
            "bw" | "wd" | "dq" => "Vl Wh",
            "bd" | "wq" => "Vl Wq",
            _ => "Vl Wo",
        };
        t.a(2, 1, 0x20 + i as u8, &format!("pmovsx{n}"), sz, ALL);
        t.a(2, 1, 0x30 + i as u8, &format!("pmovzx{n}"), sz, ALL);
    }
    for (i, n) in ["wb", "db", "qb", "dw", "qw", "qd"].iter().enumerate() {
        let sz = match *n {
            "wb" | "dw" | "qd" => "Wh Vl",
            "db" | "qw" => "Wq Vl",
            _ => "Wo Vl",
        };
        t.a(2, 2, 0x30 + i as u8, &format!("pmov{n}"), sz, EVX);
        t.a(2, 2, 0x20 + i as u8, &format!("pmovs{n}"), sz, EVX);
        t.a(2, 2, 0x10 + i as u8, &format!("pmovus{n}"), sz, EVX);
    }
    t.a(2, 1, 0x28, "pmuldq", "Vl Hl Wl", ALL).evw(true).e(8);
    t.a(2, 1, 0x2A, "movntdqa", "Vl Ml", ALL);
    t.a(2, 1, 0x2B, "packusdw", "Vl Hl Wl", ALL).evw(false).e(4);
    t.a(2, 1, 0x2C, "vmaskmovps", "Vl Hl Ml", VEX).w(false);
    t.a(2, 1, 0x2D, "vmaskmovpd", "Vl Hl Ml", VEX).w(false);
    t.a(2, 1, 0x2E, "vmaskmovps", "Ml Hl Vl", VEX).w(false);
    t.a(2, 1, 0x2F, "vmaskmovpd", "Ml Hl Vl", VEX).w(false);
    t.a(2, 1, 0x29, "pcmpeqq", "Vl Hl Wl", LV);
    t.a(2, 1, 0x37, "pcmpgtq", "Vl Hl Wl", LV);
    t.a(2, 1, 0x36, "vpermd", "Vl Hl Wl", VE).w(false).e(4);
    t.a(2, 1, 0x36, "vpermq", "Vl Hl Wl", EVX).w(true).e(8);
    for (op, n) in [
        (0x38u8, "pminsb"),
        (0x39, "pminsd"),
        (0x3A, "pminuw"),
        (0x3B, "pminud"),
        (0x3C, "pmaxsb"),
        (0x3D, "pmaxsd"),
        (0x3E, "pmaxuw"),
        (0x3F, "pmaxud"),
    ] {
        let d = matches!(op, 0x39 | 0x3B | 0x3D | 0x3F);
        let r = t.a(2, 1, op, n, "Vl Hl Wl", ALL);
        if d {
            r.evw(false).e(4);
        }
    }
    t.a(2, 1, 0x39, "pminsq", "Vl Hl Wl", EVX).w(true).e(8);
    t.a(2, 1, 0x3B, "pminuq", "Vl Hl Wl", EVX).w(true).e(8);
    t.a(2, 1, 0x3D, "pmaxsq", "Vl Hl Wl", EVX).w(true).e(8);
    t.a(2, 1, 0x3F, "pmaxuq", "Vl Hl Wl", EVX).w(true).e(8);
    t.a(2, 1, 0x40, "pmulld", "Vl Hl Wl", ALL).w(false).e(4);
    t.a(2, 1, 0x40, "pmullq", "Vl Hl Wl", EVX).w(true).e(8);
    t.a(2, 1, 0x41, "phminposuw", "Vx Wx", LV);
    t.a(2, 1, 0x45, "vpsrlvd|vpsrlvq", "Vl Hl Wl", VE).e(4);
    t.a(2, 1, 0x46, "vpsravd", "Vl Hl Wl", VE).w(false);
    t.a(2, 1, 0x47, "vpsllvd|vpsllvq", "Vl Hl Wl", VE).e(4);
    t.a(2, 1, 0x8C, "vpmaskmovd|vpmaskmovq", "Vl Hl Ml", VEX);
    t.a(2, 1, 0x8E, "vpmaskmovd|vpmaskmovq", "Ml Hl Vl", VEX);
    // gathers (VEX)
    for (op, wn, n, v, dest) in [
        (0x90u8, false, "vpgatherdd", b'l', b'l'),
        (0x90, true, "vpgatherdq", b'x', b'l'),
        (0x91, false, "vpgatherqd", b'l', b'x'),
        (0x91, true, "vpgatherqq", b'l', b'l'),
        (0x92, false, "vgatherdps", b'l', b'l'),
        (0x92, true, "vgatherdpd", b'x', b'l'),
        (0x93, false, "vgatherqps", b'l', b'x'),
        (0x93, true, "vgatherqpd", b'l', b'l'),
    ] {
        let ops: &'static str = match (dest, wn) {
            (b'l', false) => "Vl Ws Hl",
            (b'l', true) => "Vl Wd Hl",
            (_, false) => "Vx Ws Hx",
            _ => "Vx Wd Hx",
        };
        t.a(2, 1, op, n, ops, VEX).w(wn).vsib(v);
    }
    // FMA
    for (base, ord_op) in [(0x96u8, "132"), (0xA6, "213"), (0xB6, "231")] {
        let ps = |b: u8, n: &str, t: &mut T| {
            t.a(
                2,
                1,
                b,
                &format!("vf{n}{ord_op}ps|vf{n}{ord_op}pd"),
                "Vl Hl Wl",
                VE,
            )
            .rnd(1);
        };
        ps(base, "maddsub", &mut t);
        ps(base + 1, "msubadd", &mut t);
        ps(base + 2, "madd", &mut t);
        ps(base + 4, "msub", &mut t);
        ps(base + 6, "nmadd", &mut t);
        ps(base + 8, "nmsub", &mut t);
        let ss = |b: u8, n: &str, t: &mut T| {
            t.a(2, 1, b, &format!("vf{n}{ord_op}ss"), "Vx Hx Ws", VE)
                .w(false)
                .rnd(1);
            t.a(2, 1, b, &format!("vf{n}{ord_op}sd"), "Vx Hx Wd", VE)
                .w(true)
                .rnd(1);
        };
        ss(base + 3, "madd", &mut t);
        ss(base + 5, "msub", &mut t);
        ss(base + 7, "nmadd", &mut t);
        ss(base + 9, "nmsub", &mut t);
    }
    for r in t.rows.iter_mut() {
        if r.0 .0 == 2 && r.1.name.starts_with("vf") && r.1.name.contains('|') {
            r.1.e = 4;
        }
    }
    // AES / SHA / misc
    t.a(2, 1, 0xDB, "aesimc", "Vx Wx", LV);
    for (op, n) in [
        (0xDCu8, "aesenc"),
        (0xDD, "aesenclast"),
        (0xDE, "aesdec"),
        (0xDF, "aesdeclast"),
    ] {
        t.a(2, 1, op, n, "Vl Hl Wl", ALL);
    }
    for (op, n) in [
        (0xC8u8, "sha1nexte"),
        (0xC9, "sha1msg1"),
        (0xCA, "sha1msg2"),
        (0xCC, "sha256msg1"),
        (0xCD, "sha256msg2"),
    ] {
        t.a(2, 0, op, n, "Vx Wx", LEG);
    }
    t.a(2, 0, 0xCB, "sha256rnds2", "Vx Wx Z", LEG);
    t.a(2, 0, 0xF0, "movbe", "Gr Er", LEG).m3(false);
    t.a(2, 0, 0xF1, "movbe", "Er Gr", LEG).m3(false);
    t.a(2, 3, 0xF0, "crc32", "Gr Eb", LEG);
    t.a(2, 3, 0xF1, "crc32", "Gr Er", LEG);
    t.a(2, 1, 0xF6, "adcx", "Gr Er", LEG);
    t.a(2, 2, 0xF6, "adox", "Gr Er", LEG);
    t.a(1, 2, 0xB8, "popcnt", "Gr Er", LEG);
    t.a(1, 2, 0xBC, "tzcnt", "Gr Er", LEG);
    t.a(1, 2, 0xBD, "lzcnt", "Gr Er", LEG);
    // BMI1 / BMI2
    t.a(2, 0, 0xF2, "andn", "Gr Br Er", VEX);
    t.a(2, 0, 0xF3, "blsr", "Br Er", VEX).grp(1);
    t.a(2, 0, 0xF3, "blsmsk", "Br Er", VEX).grp(2);
    t.a(2, 0, 0xF3, "blsi", "Br Er", VEX).grp(3);
    t.a(2, 0, 0xF5, "bzhi", "Gr Er Br", VEX);
    t.a(2, 2, 0xF5, "pext", "Gr Br Er", VEX);
    t.a(2, 3, 0xF5, "pdep", "Gr Br Er", VEX);
    t.a(2, 3, 0xF6, "mulx", "Gr Br Er", VEX);
    t.a(2, 0, 0xF7, "bextr", "Gr Er Br", VEX);
    t.a(2, 1, 0xF7, "shlx", "Gr Er Br", VEX);
    t.a(2, 2, 0xF7, "sarx", "Gr Er Br", VEX);
    t.a(2, 3, 0xF7, "shrx", "Gr Er Br", VEX);
    t.a(3, 3, 0xF0, "rorx", "Gr Er Ib", VEX);

    // ---- AVX-512 map 0F38 extras ----
    t.a(2, 1, 0x4C, "vrcp14ps|vrcp14pd", "Vl Wl", EVX).e(4);
    t.a(2, 1, 0x4E, "vrsqrt14ps|vrsqrt14pd", "Vl Wl", EVX).e(4);
    t.a(2, 1, 0x42, "vgetexpps|vgetexppd", "Vl Wl", EVX)
        .e(4)
        .rnd(2);
    t.a(2, 1, 0x2C, "vscalefps|vscalefpd", "Vl Hl Wl", EVX)
        .e(4)
        .rnd(1);
    t.a(2, 1, 0x88, "vexpandps|vexpandpd", "Vl Wl", EVX)
        .e(4)
        .n1();
    t.a(2, 1, 0x89, "vpexpandd|vpexpandq", "Vl Wl", EVX)
        .e(4)
        .n1();
    t.a(2, 1, 0x8A, "vcompressps|vcompresspd", "Wl Vl", EVX)
        .e(4)
        .n1();
    t.a(2, 1, 0x8B, "vpcompressd|vpcompressq", "Wl Vl", EVX)
        .e(4)
        .n1();
    t.a(2, 1, 0x75, "vpermi2b|vpermi2w", "Vl Hl Wl", EVX);
    t.a(2, 1, 0x76, "vpermi2d|vpermi2q", "Vl Hl Wl", EVX).e(4);
    t.a(2, 1, 0x77, "vpermi2ps|vpermi2pd", "Vl Hl Wl", EVX).e(4);
    t.a(2, 1, 0x7D, "vpermt2b|vpermt2w", "Vl Hl Wl", EVX);
    t.a(2, 1, 0x7E, "vpermt2d|vpermt2q", "Vl Hl Wl", EVX).e(4);
    t.a(2, 1, 0x7F, "vpermt2ps|vpermt2pd", "Vl Hl Wl", EVX).e(4);
    t.a(2, 1, 0x8D, "vpermb|vpermw", "Vl Hl Wl", EVX);
    t.a(2, 1, 0x64, "vpblendmd|vpblendmq", "Vl Hl Wl", EVX).e(4);
    t.a(2, 1, 0x65, "vblendmps|vblendmpd", "Vl Hl Wl", EVX).e(4);
    t.a(2, 1, 0x66, "vpblendmb|vpblendmw", "Vl Hl Wl", EVX);
    t.a(2, 1, 0x1F, "pabsq", "Vl Wl", EVX).w(true).e(8);
    t.a(2, 1, 0x44, "vplzcntd|vplzcntq", "Vl Wl", EVX).e(4);
    t.a(2, 1, 0x27, "vptestmd|vptestmq", "K Hl Wl", EVX).e(4);
    t.a(2, 1, 0x26, "vptestmb|vptestmw", "K Hl Wl", EVX);
    t.a(2, 2, 0x27, "vptestnmd|vptestnmq", "K Hl Wl", EVX).e(4);
    t.a(2, 2, 0x26, "vptestnmb|vptestnmw", "K Hl Wl", EVX);
    t.a(2, 2, 0x28, "vpmovm2b|vpmovm2w", "Vl Uk", EVX);
    t.a(2, 2, 0x38, "vpmovm2d|vpmovm2q", "Vl Uk", EVX);
    t.a(2, 2, 0x29, "vpmovb2m|vpmovw2m", "K Ul", EVX);
    t.a(2, 2, 0x39, "vpmovd2m|vpmovq2m", "K Ul", EVX);
    t.a(2, 1, 0x12, "psllvw", "Vl Hl Wl", EVX).w(true);
    t.a(2, 1, 0x11, "psravw", "Vl Hl Wl", EVX).w(true);
    t.a(2, 1, 0x10, "psrlvw", "Vl Hl Wl", EVX).w(true);
    t.a(2, 1, 0x46, "vpsravq", "Vl Hl Wl", EVX).w(true).e(8);
    t.a(2, 1, 0x45, "vpsrlvd|vpsrlvq", "Vl Hl Wl", EVX).e(4);
    t.a(2, 1, 0x47, "vpsllvd|vpsllvq", "Vl Hl Wl", EVX).e(4);
    t.a(2, 1, 0x14, "vprorvd|vprorvq", "Vl Hl Wl", EVX).e(4);
    t.a(2, 1, 0x15, "vprolvd|vprolvq", "Vl Hl Wl", EVX).e(4);
    t.a(2, 1, 0x58, "vpbroadcastd", "Vl Ws", EVX).w(false);

    // ---- map 0F3A ----
    t.a(3, 0, 0x0F, "palignr", "Pq Qq Ib", LEG);
    t.a(3, 1, 0x0F, "palignr", "Vl Hl Wl Ib", ALL);
    t.a(3, 1, 0x08, "roundps", "Vl Wl Ib", LV);
    t.a(3, 1, 0x09, "roundpd", "Vl Wl Ib", LV);
    t.a(3, 1, 0x0A, "roundss", "Vx Hx Ws Ib", LV);
    t.a(3, 1, 0x0B, "roundsd", "Vx Hx Wd Ib", LV);
    t.a(3, 1, 0x08, "vrndscaleps", "Vl Wl Ib", EVX)
        .w(false)
        .e(4)
        .rnd(2);
    t.a(3, 1, 0x09, "vrndscalepd", "Vl Wl Ib", EVX)
        .w(true)
        .e(8)
        .rnd(2);
    t.a(3, 1, 0x0A, "vrndscaless", "Vx Hx Ws Ib", EVX)
        .w(false)
        .rnd(2);
    t.a(3, 1, 0x0B, "vrndscalesd", "Vx Hx Wd Ib", EVX)
        .w(true)
        .rnd(2);
    t.a(3, 1, 0x0C, "blendps", "Vl Hl Wl Ib", LV);
    t.a(3, 1, 0x0D, "blendpd", "Vl Hl Wl Ib", LV);
    t.a(3, 1, 0x0E, "pblendw", "Vl Hl Wl Ib", LV);
    t.a(3, 1, 0x02, "vpblendd", "Vl Hl Wl Ib", VEX).w(false);
    t.a(3, 1, 0x00, "vpermq", "Vl Wl Ib", VEX).w(true).l(1);
    t.a(3, 1, 0x01, "vpermpd", "Vl Wl Ib", VEX).w(true).l(1);
    t.a(3, 1, 0x00, "vpermq", "Vl Wl Ib", EVX).w(true).e(8);
    t.a(3, 1, 0x01, "vpermpd", "Vl Wl Ib", EVX).w(true).e(8);
    t.a(3, 1, 0x04, "vpermilps", "Vl Wl Ib", VE).w(false).e(4);
    t.a(3, 1, 0x05, "vpermilpd", "Vl Wl Ib", VE).evw(true).e(8);
    t.a(3, 1, 0x06, "vperm2f128", "Vy Hy Wy Ib", VEX)
        .w(false)
        .l(1);
    t.a(3, 1, 0x46, "vperm2i128", "Vy Hy Wy Ib", VEX)
        .w(false)
        .l(1);
    t.a(3, 1, 0x14, "pextrb", "Eb Vx Ib", ALL);
    t.a(3, 1, 0x15, "pextrw", "Ew Vx Ib", ALL);
    t.a(3, 1, 0x16, "pextrd|pextrq", "Er Vx Ib", ALL);
    t.a(3, 1, 0x17, "extractps", "Ed Vx Ib", ALL);
    t.a(3, 1, 0x18, "vinsertf128", "Vy Hy Wx Ib", VEX)
        .w(false)
        .l(1);
    t.a(3, 1, 0x19, "vextractf128", "Wx Vy Ib", VEX)
        .w(false)
        .l(1);
    t.a(3, 1, 0x38, "vinserti128", "Vy Hy Wx Ib", VEX)
        .w(false)
        .l(1);
    t.a(3, 1, 0x39, "vextracti128", "Wx Vy Ib", VEX)
        .w(false)
        .l(1);
    t.a(3, 1, 0x18, "vinsertf32x4", "Vl Hl Wx Ib", EVX).w(false);
    t.a(3, 1, 0x18, "vinsertf64x2", "Vl Hl Wx Ib", EVX).w(true);
    t.a(3, 1, 0x19, "vextractf32x4", "Wx Vl Ib", EVX).w(false);
    t.a(3, 1, 0x19, "vextractf64x2", "Wx Vl Ib", EVX).w(true);
    t.a(3, 1, 0x1A, "vinsertf32x8", "Vl Hl Wy Ib", EVX).w(false);
    t.a(3, 1, 0x1A, "vinsertf64x4", "Vl Hl Wy Ib", EVX).w(true);
    t.a(3, 1, 0x1B, "vextractf32x8", "Wy Vl Ib", EVX).w(false);
    t.a(3, 1, 0x1B, "vextractf64x4", "Wy Vl Ib", EVX).w(true);
    t.a(3, 1, 0x38, "vinserti32x4", "Vl Hl Wx Ib", EVX).w(false);
    t.a(3, 1, 0x38, "vinserti64x2", "Vl Hl Wx Ib", EVX).w(true);
    t.a(3, 1, 0x39, "vextracti32x4", "Wx Vl Ib", EVX).w(false);
    t.a(3, 1, 0x39, "vextracti64x2", "Wx Vl Ib", EVX).w(true);
    t.a(3, 1, 0x3A, "vinserti32x8", "Vl Hl Wy Ib", EVX).w(false);
    t.a(3, 1, 0x3A, "vinserti64x4", "Vl Hl Wy Ib", EVX).w(true);
    t.a(3, 1, 0x3B, "vextracti32x8", "Wy Vl Ib", EVX).w(false);
    t.a(3, 1, 0x3B, "vextracti64x4", "Wy Vl Ib", EVX).w(true);
    t.a(3, 1, 0x1D, "vcvtps2ph", "Wh Vl Ib", VE).w(false);
    t.a(3, 1, 0x20, "pinsrb", "Vx Hx Eb Ib", ALL);
    t.a(3, 1, 0x21, "insertps", "Vx Hx Ws Ib", ALL);
    t.a(3, 1, 0x22, "pinsrd|pinsrq", "Vx Hx Er Ib", ALL);
    t.a(3, 1, 0x40, "dpps", "Vl Hl Wl Ib", LV);
    t.a(3, 1, 0x41, "dppd", "Vl Hl Wl Ib", LV);
    t.a(3, 1, 0x42, "mpsadbw", "Vl Hl Wl Ib", LV);
    t.a(3, 1, 0x44, "pclmulqdq", "Vl Hl Wl Ib", ALL).cmp(3);
    t.a(3, 1, 0x4A, "vblendvps", "Vl Hl Wl S", VEX).w(false);
    t.a(3, 1, 0x4B, "vblendvpd", "Vl Hl Wl S", VEX).w(false);
    t.a(3, 1, 0x4C, "vpblendvb", "Vl Hl Wl S", VEX).w(false);
    t.a(3, 1, 0x60, "pcmpestrm", "Vx Wx Ib", LV);
    t.a(3, 1, 0x61, "pcmpestri", "Vx Wx Ib", LV);
    t.a(3, 1, 0x62, "pcmpistrm", "Vx Wx Ib", LV);
    t.a(3, 1, 0x63, "pcmpistri", "Vx Wx Ib", LV);
    t.a(3, 1, 0xDF, "aeskeygenassist", "Vx Wx Ib", LV);
    t.a(3, 0, 0xCC, "sha1rnds4", "Vx Wx Ib", LEG);
    t.a(3, 1, 0x25, "vpternlogd", "Vl Hl Wl Ib", EVX)
        .w(false)
        .e(4);
    t.a(3, 1, 0x25, "vpternlogq", "Vl Hl Wl Ib", EVX)
        .w(true)
        .e(8);
    t.a(3, 1, 0x03, "valignd", "Vl Hl Wl Ib", EVX).w(false).e(4);
    t.a(3, 1, 0x03, "valignq", "Vl Hl Wl Ib", EVX).w(true).e(8);
    t.a(3, 1, 0x23, "vshuff32x4", "Vl Hl Wl Ib", EVX)
        .w(false)
        .e(4);
    t.a(3, 1, 0x23, "vshuff64x2", "Vl Hl Wl Ib", EVX)
        .w(true)
        .e(8);
    t.a(3, 1, 0x43, "vshufi32x4", "Vl Hl Wl Ib", EVX)
        .w(false)
        .e(4);
    t.a(3, 1, 0x43, "vshufi64x2", "Vl Hl Wl Ib", EVX)
        .w(true)
        .e(8);
    for (op, w, n) in [
        (0x1Fu8, false, "vpcmpd"),
        (0x1F, true, "vpcmpq"),
        (0x1E, false, "vpcmpud"),
        (0x1E, true, "vpcmpuq"),
    ] {
        t.a(3, 1, op, n, "K Hl Wl Ib", EVX)
            .w(w)
            .e(if w { 8 } else { 4 })
            .cmp(2);
    }
    for (op, w, n) in [
        (0x3Fu8, false, "vpcmpb"),
        (0x3F, true, "vpcmpw"),
        (0x3E, false, "vpcmpub"),
        (0x3E, true, "vpcmpuw"),
    ] {
        t.a(3, 1, op, n, "K Hl Wl Ib", EVX).w(w).cmp(2);
    }

    // ---- mask registers (VEX encoded, AVX-512) ----
    for (pp, w, sfx) in [
        (0u8, false, "w"),
        (0, true, "q"),
        (1, false, "b"),
        (1, true, "d"),
    ] {
        let nm = |b: &str| format!("{b}{sfx}");
        let (ld, st): (&'static str, &'static str) = match sfx {
            "w" => ("K kw", "kw K"),
            "q" => ("K kq", "kq K"),
            "b" => ("K kb", "kb K"),
            _ => ("K kd", "kd K"),
        };
        t.a(1, pp, 0x90, &nm("kmov"), ld, VEX).w(w).l(0);
        t.a(1, pp, 0x91, &nm("kmov"), st, VEX).w(w).l(0).m3(false);
        for (op, b) in [
            (0x41u8, "kand"),
            (0x42, "kandn"),
            (0x45, "kor"),
            (0x46, "kxnor"),
            (0x47, "kxor"),
            (0x4A, "kadd"),
        ] {
            t.a(1, pp, op, &nm(b), "K Jk Uk", VEX).w(w).l(1).m3(true);
        }
        t.a(1, pp, 0x44, &nm("knot"), "K Uk", VEX)
            .w(w)
            .l(0)
            .m3(true);
        t.a(1, pp, 0x98, &nm("kortest"), "K Uk", VEX)
            .w(w)
            .l(0)
            .m3(true);
        t.a(1, pp, 0x99, &nm("ktest"), "K Uk", VEX)
            .w(w)
            .l(0)
            .m3(true);
    }
    t.a(1, 0, 0x4B, "kunpckwd", "K Jk Uk", VEX).w(false).l(1);
    t.a(1, 0, 0x4B, "kunpckdq", "K Jk Uk", VEX).w(true).l(1);
    t.a(1, 1, 0x4B, "kunpckbw", "K Jk Uk", VEX).w(false).l(1);
    t.a(1, 0, 0x92, "kmovw", "K Rd", VEX).w(false).l(0).m3(true);
    t.a(1, 1, 0x92, "kmovb", "K Rd", VEX).w(false).l(0).m3(true);
    t.a(1, 3, 0x92, "kmovd", "K Rd", VEX).w(false).l(0).m3(true);
    t.a(1, 3, 0x92, "kmovq", "K Rq", VEX).w(true).l(0).m3(true);
    t.a(1, 0, 0x93, "kmovw", "Gd Uk", VEX)
        .w(false)
        .l(0)
        .m3(true);
    t.a(1, 1, 0x93, "kmovb", "Gd Uk", VEX)
        .w(false)
        .l(0)
        .m3(true);
    t.a(1, 3, 0x93, "kmovd", "Gd Uk", VEX)
        .w(false)
        .l(0)
        .m3(true);
    t.a(1, 3, 0x93, "kmovq", "Gq Uk", VEX).w(true).l(0).m3(true);
    t.a(3, 1, 0x30, "kshiftrb|kshiftrw", "K Uk Ib", VEX)
        .l(0)
        .m3(true);
    t.a(3, 1, 0x31, "kshiftrd|kshiftrq", "K Uk Ib", VEX)
        .l(0)
        .m3(true);
    t.a(3, 1, 0x32, "kshiftlb|kshiftlw", "K Uk Ib", VEX)
        .l(0)
        .m3(true);
    t.a(3, 1, 0x33, "kshiftld|kshiftlq", "K Uk Ib", VEX)
        .l(0)
        .m3(true);

    let mut m: HashMap<(u8, u8, u8), Vec<Row>> = HashMap::new();
    for (k, r) in t.rows {
        if r.modes != 0 {
            m.entry(k).or_default().push(r);
        }
    }
    m
}

static TABLE: OnceLock<HashMap<(u8, u8, u8), Vec<Row>>> = OnceLock::new();

pub fn rows_for(map: u8, pp: u8, op: u8) -> &'static [Row] {
    TABLE
        .get_or_init(build)
        .get(&(map, pp, op))
        .map(|v| v.as_slice())
        .unwrap_or(&[])
}

#[cfg(test)]
pub fn dump() -> String {
    let mut keys: Vec<_> = TABLE.get_or_init(build).iter().collect();
    keys.sort_by_key(|(k, _)| **k);
    let mut s = String::new();
    for ((map, pp, op), rows) in keys {
        for r in rows {
            let f = |o: Option<bool>| o.map_or("-".to_string(), |b| (b as u8).to_string());
            let g = |o: Option<u8>| o.map_or("-".to_string(), |b| b.to_string());
            s.push_str(&format!(
                "{map}	{pp}	{op:02x}	{}	{}	{}	{}	{}	{}	{}	{}	{}	{}	{}
",
                r.name,
                r.ops,
                r.modes,
                f(r.w),
                f(r.evw),
                f(r.m3),
                g(r.grp),
                g(r.l),
                r.e,
                r.rnd,
                r.cmp
            ));
        }
    }
    s
}
