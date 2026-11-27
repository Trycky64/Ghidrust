//! Vector / x87 / BMI decoder (SSE..SSE4.2, MMX, AVX, AVX2, EVEX/AVX-512, x87, BMI1/2).
//! Table driven; see `ext_tab.rs` for rows. Output follows Intel syntax.

use super::ext_tab::{rows_for, Row, EVX, LEG, VEX};
use super::x87;
use crate::insn::Instruction;
use crate::{Error, Result};

const R64: [&str; 16] = [
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13",
    "r14", "r15",
];
const R32: [&str; 16] = [
    "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi", "r8d", "r9d", "r10d", "r11d", "r12d",
    "r13d", "r14d", "r15d",
];

pub(super) struct Cur<'a> {
    pub d: &'a [u8],
    pub pos: usize,
}

impl Pfx {
    pub(super) fn seg(&self) -> Option<&'static str> {
        self.seg
    }
}

impl Cur<'_> {
    pub fn get(&mut self) -> Result<u8> {
        let b = *self
            .d
            .get(self.pos)
            .ok_or_else(|| Error::Decode("truncated instruction stream".into()))?;
        self.pos += 1;
        Ok(b)
    }
    pub fn peek(&self) -> Result<u8> {
        self.d
            .get(self.pos)
            .copied()
            .ok_or_else(|| Error::Decode("truncated instruction stream".into()))
    }
    fn imm(&mut self, n: usize) -> Result<u64> {
        let mut v = 0u64;
        for i in 0..n {
            v |= (self.get()? as u64) << (8 * i);
        }
        Ok(v)
    }
}

#[derive(Default, Clone, Copy)]
pub(super) struct Pfx {
    p66: bool,
    pf2: bool,
    pf3: bool,
    a32: bool,
    seg: Option<&'static str>,
    rex: bool,
    w: bool,
    r: bool,
    x: bool,
    b: bool,
    mode: u8,
    map: u8,
    pp: u8,
    vvvv: u8,
    vp: bool,
    rp: bool,
    l: u8,
    aaa: u8,
    z: bool,
    bc: bool,
}

pub fn decode_primary(bytes: &[u8], address: u64) -> Option<Result<Instruction>> {
    dispatch(bytes, address, true)
}

pub fn decode_secondary(bytes: &[u8], address: u64) -> Option<Result<Instruction>> {
    dispatch(bytes, address, false)
}

fn dispatch(bytes: &[u8], address: u64, primary: bool) -> Option<Result<Instruction>> {
    let mut p = Pfx::default();
    let mut i = 0usize;
    let mut last_rep = 0u8;
    let mut npfx = 0;
    loop {
        let b = *bytes.get(i)?;
        match b {
            0x66 => p.p66 = true,
            0x67 => p.a32 = true,
            0xF2 => {
                p.pf2 = true;
                last_rep = 3;
            }
            0xF3 => {
                p.pf3 = true;
                last_rep = 2;
            }
            0xF0 => {}
            0x2E => p.seg = Some("cs"),
            0x36 => p.seg = Some("ss"),
            0x3E => p.seg = Some("ds"),
            0x26 => p.seg = Some("es"),
            0x64 => p.seg = Some("fs"),
            0x65 => p.seg = Some("gs"),
            x if x & 0xf0 == 0x40 => {
                p.rex = true;
                p.w = x & 8 != 0;
                p.r = x & 4 != 0;
                p.x = x & 2 != 0;
                p.b = x & 1 != 0;
                i += 1;
                break;
            }
            _ => break,
        }
        i += 1;
        npfx += 1;
        if npfx > 14 {
            return None;
        }
    }
    let first = *bytes.get(i)?;
    let mut cur = Cur { d: bytes, pos: i };
    let res: Result<Option<(String, String)>> = match first {
        0xC4 | 0xC5 | 0x62 if primary => {
            if p.rex || p.p66 || p.pf2 || p.pf3 {
                Err(Error::Decode("legacy prefix before VEX/EVEX".into()))
            } else {
                cur.pos += 1;
                vex_evex(&mut cur, p, first).and_then(|o| match o {
                    Some(v) => Ok(Some(v)),
                    None => Err(Error::Decode("unrecognised VEX/EVEX opcode".into())),
                })
            }
        }
        0xD8..=0xDF if primary => {
            cur.pos += 1;
            x87::decode(&mut cur, &p, first).and_then(|o| match o {
                Some(v) => Ok(Some(v)),
                None => Err(Error::Decode("invalid x87 encoding".into())),
            })
        }
        0x0F if !primary => {
            cur.pos += 1;
            p.mode = LEG;
            p.pp = if p.pf3 || p.pf2 {
                last_rep
            } else if p.p66 {
                1
            } else {
                0
            };
            legacy_0f(&mut cur, p)
        }
        _ => return None,
    };
    match res {
        Ok(Some((m, o))) => {
            let len = cur.pos;
            Some(Ok(Instruction::with_text(
                address,
                bytes[..len].to_vec(),
                m,
                o,
                len as u8,
            )))
        }
        Ok(None) => None,
        Err(e) => {
            if primary {
                Some(Err(e))
            } else {
                None
            }
        }
    }
}

fn legacy_0f(cur: &mut Cur<'_>, mut p: Pfx) -> Result<Option<(String, String)>> {
    let b = cur.get()?;
    let (map, op) = match b {
        0x38 => (2, cur.get()?),
        0x3A => (3, cur.get()?),
        _ => (1, b),
    };
    p.map = map;
    exec_table(cur, p, op)
}

fn vex_evex(cur: &mut Cur<'_>, mut p: Pfx, first: u8) -> Result<Option<(String, String)>> {
    match first {
        0xC5 => {
            let b1 = cur.get()?;
            p.mode = VEX;
            p.r = b1 & 0x80 == 0;
            p.vvvv = (!b1 >> 3) & 0xf;
            p.l = (b1 >> 2) & 1;
            p.pp = b1 & 3;
            p.map = 1;
        }
        0xC4 => {
            let b1 = cur.get()?;
            let b2 = cur.get()?;
            p.mode = VEX;
            p.r = b1 & 0x80 == 0;
            p.x = b1 & 0x40 == 0;
            p.b = b1 & 0x20 == 0;
            p.map = b1 & 0x1f;
            p.w = b2 & 0x80 != 0;
            p.vvvv = (!b2 >> 3) & 0xf;
            p.l = (b2 >> 2) & 1;
            p.pp = b2 & 3;
            if !(1..=3).contains(&p.map) {
                return Ok(None);
            }
        }
        _ => {
            let b1 = cur.get()?;
            let b2 = cur.get()?;
            let b3 = cur.get()?;
            if b1 & 0x08 != 0 || b2 & 0x04 == 0 {
                return Ok(None);
            }
            p.mode = EVX;
            p.r = b1 & 0x80 == 0;
            p.x = b1 & 0x40 == 0;
            p.b = b1 & 0x20 == 0;
            p.rp = b1 & 0x10 == 0;
            p.map = b1 & 7;
            p.w = b2 & 0x80 != 0;
            p.vvvv = (!b2 >> 3) & 0xf;
            p.pp = b2 & 3;
            p.z = b3 & 0x80 != 0;
            p.l = (b3 >> 5) & 3;
            p.bc = b3 & 0x10 != 0;
            p.vp = b3 & 0x08 == 0;
            p.aaa = b3 & 7;
            if !(1..=3).contains(&p.map) {
                return Ok(None);
            }
        }
    }
    let op = cur.get()?;
    exec_table(cur, p, op)
}

fn vname(prefix: &str, idx: u8) -> String {
    format!("{prefix}{idx}")
}

fn reg_by_bytes(bytes: u32, idx: u8) -> String {
    match bytes {
        64 => vname("zmm", idx),
        32 => vname("ymm", idx),
        _ => vname("xmm", idx),
    }
}

fn size_kw(n: u32) -> &'static str {
    match n {
        1 => "byte ptr ",
        2 => "word ptr ",
        4 => "dword ptr ",
        8 => "qword ptr ",
        10 => "tbyte ptr ",
        16 => "xmmword ptr ",
        32 => "ymmword ptr ",
        64 => "zmmword ptr ",
        _ => "",
    }
}

fn hexs(v: i64) -> String {
    if v < 0 {
        format!("-{:#x}", -v)
    } else {
        format!("{v:#x}")
    }
}

pub(super) fn mem_operand(
    cur: &mut Cur<'_>,
    p: &Pfx,
    modrm: u8,
    n: i64,
    vsib: Option<(u32, bool)>,
    seg: Option<&'static str>,
) -> Result<String> {
    let md = modrm >> 6;
    let rm = modrm & 7;
    let names: &[&str; 16] = if p.a32 { &R32 } else { &R64 };
    let mut terms: Vec<String> = Vec::new();
    let mut disp: Option<i64> = None;
    let mut rip = false;
    if rm == 4 {
        let sib = cur.get()?;
        let scale = 1u32 << (sib >> 6);
        let idx = ((sib >> 3) & 7) | if p.x { 8 } else { 0 };
        let base = (sib & 7) | if p.b { 8 } else { 0 };
        if !(md == 0 && sib & 7 == 5) {
            terms.push(names[base as usize].to_string());
        }
        if let Some((vw, x4)) = vsib {
            let i = idx | if x4 { 16 } else { 0 };
            let r = reg_by_bytes(vw, i);
            terms.push(if scale == 1 {
                r
            } else {
                format!("{r}*{scale}")
            });
        } else if idx != 4 {
            let r = names[idx as usize];
            terms.push(if scale == 1 {
                r.to_string()
            } else {
                format!("{r}*{scale}")
            });
        }
        if md == 0 && sib & 7 == 5 {
            disp = Some(cur.imm(4)? as i32 as i64);
        }
    } else if md == 0 && rm == 5 {
        rip = true;
        disp = Some(cur.imm(4)? as i32 as i64);
    } else {
        terms.push(names[(rm | if p.b { 8 } else { 0 }) as usize].to_string());
    }
    match md {
        1 => disp = Some(cur.imm(1)? as i8 as i64 * n),
        2 => disp = Some(cur.imm(4)? as i32 as i64),
        _ => {}
    }
    let body = if rip {
        let d = disp.unwrap_or(0);
        if d < 0 {
            format!("[rip{}]", hexs(d))
        } else {
            format!("[rip+{}]", hexs(d))
        }
    } else {
        match disp {
            Some(d) if terms.is_empty() => format!("[{}]", hexs(d)),
            Some(d) if d != 0 || md == 1 => {
                format!(
                    "[{}{}{}]",
                    terms.join("+"),
                    if d < 0 { "" } else { "+" },
                    hexs(d)
                )
            }
            _ => format!("[{}]", terms.join("+")),
        }
    };
    Ok(match seg {
        Some(s) => format!("{s}:{body}"),
        None => body,
    })
}

struct Sz {
    reg: u32,
    mem: u32,
}

fn sz_of(c: u8, l: u32) -> Sz {
    match c {
        b'l' => Sz { reg: l, mem: l },
        b'x' | b'm' => Sz { reg: 16, mem: 16 },
        b'y' => Sz { reg: 32, mem: 32 },
        b'z' => Sz { reg: 64, mem: 64 },
        b'h' => Sz {
            reg: if l > 32 { 32 } else { 16 },
            mem: l / 2,
        },
        b'q' => Sz {
            reg: 16,
            mem: l / 4,
        },
        b'o' => Sz {
            reg: 16,
            mem: l / 8,
        },
        b's' => Sz { reg: 16, mem: 4 },
        b'd' => Sz { reg: 16, mem: 8 },
        b'w' => Sz { reg: 16, mem: 2 },
        b'b' => Sz { reg: 16, mem: 1 },
        b'u' => Sz {
            reg: l,
            mem: if l == 16 { 8 } else { l },
        },
        _ => Sz { reg: 16, mem: 16 },
    }
}

fn gpr(idx: u8, bytes: u32) -> String {
    if bytes == 8 {
        R64[idx as usize].to_string()
    } else {
        R32[idx as usize].to_string()
    }
}

fn cmp_pred(i: u8) -> &'static str {
    const N: [&str; 32] = [
        "eq", "lt", "le", "unord", "neq", "nlt", "nle", "ord", "eq_uq", "nge", "ngt", "false",
        "neq_oq", "ge", "gt", "true", "eq_os", "lt_oq", "le_oq", "unord_s", "neq_us", "nlt_uq",
        "nle_uq", "ord_s", "eq_us", "nge_uq", "ngt_uq", "false_os", "neq_os", "ge_oq", "gt_oq",
        "true_us",
    ];
    N[(i & 31) as usize]
}

fn exec_table(cur: &mut Cur<'_>, p: Pfx, op: u8) -> Result<Option<(String, String)>> {
    let cands = rows_for(p.map, p.pp, op);
    if cands.is_empty() {
        return Ok(None);
    }
    let modrm_pos = cur.pos;
    let modrm = cur.peek().unwrap_or(0);
    let m3 = modrm >> 6 == 3;
    let row = cands.iter().find(|r| {
        r.modes & p.mode != 0
            && r.w.map_or(true, |w| w == p.w)
            && (p.mode != EVX || r.evw.map_or(true, |w| w == p.w))
            && r.m3.map_or(true, |m| m == m3)
            && (r.ops.is_empty() || r.grp.map_or(true, |g| g == (modrm >> 3) & 7))
            && r.l.map_or(true, |l| l == p.l)
    });
    let Some(row) = row else {
        return Ok(None);
    };
    let _ = modrm_pos;
    build(cur, p, row, m3)
}

fn build(cur: &mut Cur<'_>, p: Pfx, row: &Row, m3: bool) -> Result<Option<(String, String)>> {
    let bad = |s: &str| Err(Error::Decode(s.to_string()));
    let mut toks: Vec<&str> = row.ops.split_whitespace().collect();
    let has_h = toks
        .iter()
        .any(|t| t.starts_with('H') || t.starts_with('J'));
    if p.mode == LEG {
        toks.retain(|t| !t.starts_with('H') && !t.starts_with('J'));
    }
    let evex = p.mode == EVX;
    let rr = evex && m3 && p.bc;
    let l_bytes: u32 = if p.mode == LEG {
        16
    } else if evex {
        if rr && row.rnd != 0 && !toks.iter().any(|t| t.ends_with('x') && t.starts_with('V')) {
            64
        } else {
            match p.l {
                0 => 16,
                1 => 32,
                2 => 64,
                _ => return bad("evex L'L=3"),
            }
        }
    } else if p.l == 1 {
        32
    } else {
        16
    };
    if p.mode != LEG && !has_h && (p.vvvv != 0 || p.vp) {
        return bad("vvvv must be 1111");
    }
    if row.ops.is_empty() {
        let name = final_name(row, &p);
        return Ok(Some((name, String::new())));
    }
    let modrm = cur.get()?;
    let reg_idx = ((modrm >> 3) & 7) | if p.r { 8 } else { 0 } | if p.rp { 16 } else { 0 };
    let rm_idx = (modrm & 7) | if p.b { 8 } else { 0 } | if evex && p.x { 16 } else { 0 };
    let vv_idx = p.vvvv | if p.vp { 16 } else { 0 };
    let e_eff: u8 = if row.e == 4 && row.name.contains('|') && p.w {
        8
    } else {
        row.e
    };
    let mut mem_n: i64 = 1;
    let mut w_tok_mem: u32 = 0;
    let mut bcst_cnt = 0u32;
    let mut mem_str = String::new();
    let mut mem_done = false;
    let mut imm_pending: Vec<u8> = Vec::new();
    // pre-pass to determine memory size / disp8 scale before reading displacement
    for t in &toks {
        let b = t.as_bytes();
        if matches!(b[0], b'W' | b'M' | b'Q' | b'E' | b'k') && !m3 {
            let mut s = sz_of(b[1], l_bytes).mem;
            if b[0] == b'E' {
                s = match b[1] {
                    b'r' => {
                        if p.w {
                            8
                        } else {
                            4
                        }
                    }
                    b'q' => 8,
                    b'b' => 1,
                    b'w' => 2,
                    _ => 4,
                };
            }
            if b[0] == b'Q' {
                s = if b[1] == b'd' { 4 } else { 8 };
            }
            if b[0] == b'k' {
                s = match b[1] {
                    b'b' => 1,
                    b'w' => 2,
                    b'd' => 4,
                    _ => 8,
                };
            }
            w_tok_mem = s;
            if evex && p.bc {
                if e_eff == 0 {
                    return bad("broadcast not allowed");
                }
                let full = s;
                bcst_cnt = full / e_eff as u32;
                mem_n = e_eff as i64;
            } else {
                mem_n = s as i64;
            }
        }
    }
    if !evex {
        mem_n = 1;
    } else if row.n1 {
        mem_n = e_eff as i64;
    }
    let mut out: Vec<String> = Vec::new();
    let vsib = row.vsib;
    let mut pending_mem = !m3
        && toks
            .iter()
            .any(|t| matches!(t.as_bytes()[0], b'W' | b'M' | b'Q' | b'E' | b'k'));
    if m3 && row.vsib.is_some() {
        return bad("vsib needs memory");
    }
    if !m3
        && !pending_mem
        && toks
            .iter()
            .any(|t| t.starts_with('U') || t.starts_with('R') || t.starts_with('N'))
    {
        return bad("register-only operand with memory modrm");
    }
    if pending_mem {
        let vs = vsib.map(|w| {
            let bytes = match w {
                b'x' => 16,
                b'y' => 32,
                _ => l_bytes,
            };
            (bytes, evex && p.vp)
        });
        mem_str = mem_operand(cur, &p, modrm, mem_n, vs, p.seg)?;
        mem_done = true;
        pending_mem = false;
    }
    let _ = pending_mem;
    let _ = mem_done;
    for t in &toks {
        let b = t.as_bytes();
        let kind = b[0];
        let sc = *b.get(1).unwrap_or(&b'l');
        match kind {
            b'V' => {
                let s = sz_of(sc, l_bytes);
                let mut o = reg_by_bytes(s.reg, reg_idx);
                if evex && p.aaa != 0 && out.is_empty() {
                    o.push_str(&format!("{{k{}}}", p.aaa));
                    if p.z {
                        o.push_str("{z}");
                    }
                }
                out.push(o);
            }
            b'H' => {
                let s = sz_of(sc, l_bytes);
                let mut o = reg_by_bytes(s.reg, vv_idx);
                if evex && p.aaa != 0 && out.is_empty() {
                    o.push_str(&format!("{{k{}}}", p.aaa));
                    if p.z {
                        o.push_str("{z}");
                    }
                }
                out.push(o);
            }
            b'U' if sc == b'k' => {
                if !m3 {
                    return bad("register-only operand");
                }
                out.push(format!("k{}", modrm & 7));
            }
            b'Z' => out.push("xmm0".to_string()),
            b'W' | b'U' | b'M' | b'L' => {
                let s = sz_of(sc, l_bytes);
                if m3 {
                    if kind == b'M' {
                        return bad("memory-only operand with register modrm");
                    }
                    let mut o = reg_by_bytes(s.reg, rm_idx);
                    if evex && p.aaa != 0 && out.is_empty() {
                        o.push_str(&format!("{{k{}}}", p.aaa));
                        if p.z {
                            o.push_str("{z}");
                        }
                    }
                    out.push(o);
                } else {
                    if kind == b'U' {
                        return bad("register-only operand");
                    }
                    let msz = if evex && p.bc { e_eff as u32 } else { s.mem };
                    let mut o = format!("{}{}", size_kw(msz), mem_str);
                    if evex && p.bc {
                        o.push_str(&format!("{{1to{bcst_cnt}}}"));
                    }
                    if evex && p.aaa != 0 && out.is_empty() {
                        o.push_str(&format!("{{k{}}}", p.aaa));
                        if p.z {
                            o.push_str("{z}");
                        }
                    }
                    out.push(o);
                }
            }
            b'G' => {
                let by = match sc {
                    b'r' => {
                        if p.w {
                            8
                        } else {
                            4
                        }
                    }
                    b'q' => 8,
                    _ => 4,
                };
                out.push(gpr(reg_idx & 15, by));
            }
            b'B' => {
                let by = match sc {
                    b'r' => {
                        if p.w {
                            8
                        } else {
                            4
                        }
                    }
                    _ => 4,
                };
                out.push(gpr(p.vvvv, by));
            }
            b'E' | b'R' => {
                let by = match sc {
                    b'r' => {
                        if p.w {
                            8
                        } else {
                            4
                        }
                    }
                    b'q' => 8,
                    _ => 4,
                };
                if m3 {
                    out.push(gpr(rm_idx & 15, by));
                } else {
                    if kind == b'R' {
                        return bad("register-only operand");
                    }
                    out.push(format!("{}{}", size_kw(w_tok_mem), mem_str));
                }
            }
            b'P' => out.push(format!("mm{}", (modrm >> 3) & 7)),
            b'N' => {
                if !m3 {
                    return bad("register-only operand");
                }
                out.push(format!("mm{}", modrm & 7));
            }
            b'Q' => {
                if m3 {
                    out.push(format!("mm{}", modrm & 7));
                } else {
                    out.push(format!("{}{}", size_kw(w_tok_mem), mem_str));
                }
            }
            b'K' => {
                let mut o = format!("k{}", (modrm >> 3) & 7);
                if evex && p.aaa != 0 && out.is_empty() {
                    o.push_str(&format!("{{k{}}}", p.aaa));
                }
                out.push(o);
            }
            b'J' => out.push(format!("k{}", p.vvvv & 7)),
            b'k' => {
                if m3 {
                    out.push(format!("k{}", modrm & 7));
                } else {
                    out.push(format!("{}{}", size_kw(w_tok_mem), mem_str));
                }
            }
            b'I' => imm_pending.push(sc),
            b'S' => {
                // is4 register in imm8[7:4]
                imm_pending.push(b'S');
                out.push(String::new());
            }
            _ => return bad("bad row"),
        }
    }
    if evex && m3 && p.bc {
        if row.rnd == 1 {
            out.push(["{rn-sae}", "{rd-sae}", "{ru-sae}", "{rz-sae}"][p.l as usize & 3].into());
        } else if row.rnd == 2 {
            out.push("{sae}".into());
        } else {
            return bad("embedded rounding not allowed");
        }
    }
    let mut cmp_imm: Option<u8> = None;
    for k in imm_pending {
        let v = cur.get()?;
        if row.cmp == 3 {
            let nm = match v {
                0x00 => "pclmullqlqdq",
                0x01 => "pclmulhqlqdq",
                0x10 => "pclmullqhqdq",
                0x11 => "pclmulhqhqdq",
                _ => "",
            };
            if nm.is_empty() {
                out.push(format!("{v:#x}"));
            } else {
                let mut n = nm.to_string();
                if p.mode != LEG {
                    n.insert(0, 'v');
                }
                return Ok(Some((n, out.join(", "))));
            }
        } else if k == b'S' {
            let slot = out.iter().position(|s| s.is_empty()).unwrap_or(0);
            out[slot] = reg_by_bytes(l_bytes, v >> 4);
        } else if row.cmp != 0 {
            cmp_imm = Some(v);
        } else {
            out.push(format!("{v:#x}"));
        }
    }
    let mut name = final_name(row, &p);
    if let (Some(v), 2) = (cmp_imm, row.cmp) {
        let pred = match v {
            0 => "eq",
            1 => "lt",
            2 => "le",
            4 => "neq",
            5 => "nlt",
            6 => "nle",
            _ => "",
        };
        if pred.is_empty() {
            out.push(format!("{v:#x}"));
        } else {
            name = format!("vpcmp{pred}{}", &name[5..]);
        }
    } else if let Some(v) = cmp_imm {
        let lim = if p.mode == LEG { 8 } else { 32 };
        if v < lim {
            let (pre, suf) = name.split_at(name.len() - 2);
            let base = pre.trim_end_matches("cmp");
            name = format!("{base}cmp{}{suf}", cmp_pred(v));
        } else {
            out.push(format!("{v:#x}"));
        }
    }
    Ok(Some((name, out.join(", "))))
}

fn final_name(row: &Row, p: &Pfx) -> String {
    let base: &str = match row.name.split_once('|') {
        Some((a, b)) => {
            if p.w {
                b
            } else {
                a
            }
        }
        None => &row.name,
    };
    if p.mode != LEG && !base.starts_with('v') && !base.starts_with('k') {
        format!("v{base}")
    } else {
        base.to_string()
    }
}

#[cfg(test)]
mod tests {
    use crate::arch::x86::X86Decoder;
    use crate::arch::ArchDecode;
    use crate::option::EngineOptions;
    use crate::support::Mode;

    fn norm(s: &str) -> String {
        let s = s
            .to_lowercase()
            .replace("xmmword", "oword")
            .replace(' ', "");
        let mut s = s.replace(",{", "{").replace("bcst", "");
        while let Some(a) = s.find("{1to") {
            let b = s[a..].find('}').unwrap() + a;
            s.replace_range(a..=b, "");
        }
        s.replace("ptr", "")
            .replace("+0x0]", "]")
            .replace("tbyte", "tword")
            .replace("xmmword", "oword")
    }

    /// Compare against nasm-encoded / objdump-decoded fixture rows.
    #[test]
    fn corpus_matches_objdump() {
        let dec = X86Decoder::open(Mode::MODE_64).unwrap();
        let opts = EngineOptions::default();
        let (mut ok, mut bad_len, mut bad_txt, mut err) = (0u32, 0u32, 0u32, 0u32);
        let mut shown = 0;
        let mut report = String::new();
        for line in include_str!("../../../tests/fixtures/x86_ext_corpus.tsv").lines() {
            let f: Vec<&str> = line.split('\t').collect();
            let bytes: Vec<u8> = (0..f[0].len() / 2)
                .map(|i| u8::from_str_radix(&f[0][2 * i..2 * i + 2], 16).unwrap())
                .collect();
            match dec.decode_one(&bytes, 0x1000, &opts) {
                Err(e) => {
                    err += 1;
                    if true {
                        shown += 1;
                        report.push_str(&format!(
                            "ERR	{}	{}	{e}
",
                            f[0], f[3]
                        ));
                    }
                }
                Ok(i) => {
                    if i.length as usize != bytes.len() {
                        bad_len += 1;
                        if true {
                            shown += 1;
                            report.push_str(&format!(
                                "LEN	{}	{}	{} {} len {}
",
                                f[0], f[3], i.mnemonic, i.operands, i.length
                            ));
                        }
                    } else if i.mnemonic != f[1] || norm(&i.operands) != norm(&f[2]) {
                        bad_txt += 1;
                        if true {
                            shown += 1;
                            report.push_str(&format!(
                                "TXT	{}	{}	{} {}	{} {}
",
                                f[0], f[3], i.mnemonic, i.operands, f[1], f[2]
                            ));
                        }
                    } else {
                        ok += 1;
                    }
                }
            }
        }
        if let Ok(p) = std::env::var("GHIDRUST_CORPUS_REPORT") {
            std::fs::write(p, report).unwrap();
        }
        eprintln!("corpus: ok={ok} err={err} len={bad_len} txt={bad_txt}");
        assert_eq!(err + bad_len + bad_txt, 0);
    }

    #[test]
    #[ignore]
    fn dump_table() {
        if let Ok(p) = std::env::var("GHIDRUST_DUMP_EXT_TAB") {
            std::fs::write(p, super::super::ext_tab::dump()).unwrap();
        }
    }
}
