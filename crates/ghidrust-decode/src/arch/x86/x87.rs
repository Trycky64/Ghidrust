//! x87 FPU decode (D8..DF).

use super::ext::{mem_operand, Cur, Pfx};
use crate::Result;

type Out = Result<Option<(String, String)>>;

const ARITH: [&str; 8] = [
    "fadd", "fmul", "fcom", "fcomp", "fsub", "fsubr", "fdiv", "fdivr",
];
const IARITH: [&str; 8] = [
    "fiadd", "fimul", "ficom", "ficomp", "fisub", "fisubr", "fidiv", "fidivr",
];

fn mem(cur: &mut Cur<'_>, p: &Pfx, modrm: u8, size: &str) -> Result<String> {
    let m = mem_operand(cur, p, modrm, 1, None, p.seg())?;
    Ok(format!("{size} ptr {m}"))
}

pub(super) fn decode(cur: &mut Cur<'_>, p: &Pfx, op: u8) -> Out {
    let modrm = cur.get()?;
    let reg = ((modrm >> 3) & 7) as usize;
    let i = modrm & 7;
    let st = format!("st({i})");
    let one = |n: &str, o: String| Ok(Some((n.to_string(), o)));
    let none = |n: &str| Ok(Some((n.to_string(), String::new())));
    if modrm >> 6 != 3 {
        let (name, size): (&str, &str) = match (op, reg) {
            (0xD8, r) => (ARITH[r], "dword"),
            (0xDC, r) => (ARITH[r], "qword"),
            (0xDA, r) => (IARITH[r], "dword"),
            (0xDE, r) => (IARITH[r], "word"),
            (0xD9, 0) => ("fld", "dword"),
            (0xD9, 2) => ("fst", "dword"),
            (0xD9, 3) => ("fstp", "dword"),
            (0xD9, 4) => ("fldenv", ""),
            (0xD9, 5) => ("fldcw", "word"),
            (0xD9, 6) => ("fnstenv", ""),
            (0xD9, 7) => ("fnstcw", "word"),
            (0xDB, 0) => ("fild", "dword"),
            (0xDB, 1) => ("fisttp", "dword"),
            (0xDB, 2) => ("fist", "dword"),
            (0xDB, 3) => ("fistp", "dword"),
            (0xDB, 5) => ("fld", "tbyte"),
            (0xDB, 7) => ("fstp", "tbyte"),
            (0xDD, 0) => ("fld", "qword"),
            (0xDD, 1) => ("fisttp", "qword"),
            (0xDD, 2) => ("fst", "qword"),
            (0xDD, 3) => ("fstp", "qword"),
            (0xDD, 4) => ("frstor", ""),
            (0xDD, 6) => ("fnsave", ""),
            (0xDD, 7) => ("fnstsw", "word"),
            (0xDF, 0) => ("fild", "word"),
            (0xDF, 1) => ("fisttp", "word"),
            (0xDF, 2) => ("fist", "word"),
            (0xDF, 3) => ("fistp", "word"),
            (0xDF, 4) => ("fbld", "tbyte"),
            (0xDF, 5) => ("fild", "qword"),
            (0xDF, 6) => ("fbstp", "tbyte"),
            (0xDF, 7) => ("fistp", "qword"),
            _ => return Ok(None),
        };
        let m = if size.is_empty() {
            mem_operand(cur, p, modrm, 1, None, p.seg())?
        } else {
            mem(cur, p, modrm, size)?
        };
        return one(name, m);
    }
    match op {
        0xD8 => {
            if reg == 2 || reg == 3 {
                one(ARITH[reg], st)
            } else {
                one(ARITH[reg], format!("st, {st}"))
            }
        }
        0xD9 => match reg {
            0 => one("fld", st),
            1 => one("fxch", st),
            2 if i == 0 => none("fnop"),
            4..=7 => {
                const T: [[&str; 8]; 4] = [
                    ["fchs", "fabs", "", "", "ftst", "fxam", "", ""],
                    [
                        "fld1", "fldl2t", "fldl2e", "fldpi", "fldlg2", "fldln2", "fldz", "",
                    ],
                    [
                        "f2xm1", "fyl2x", "fptan", "fpatan", "fxtract", "fprem1", "fdecstp",
                        "fincstp",
                    ],
                    [
                        "fprem", "fyl2xp1", "fsqrt", "fsincos", "frndint", "fscale", "fsin", "fcos",
                    ],
                ];
                let n = T[reg - 4][i as usize];
                if n.is_empty() {
                    Ok(None)
                } else {
                    none(n)
                }
            }
            _ => Ok(None),
        },
        0xDA => match reg {
            0 => one("fcmovb", format!("st, {st}")),
            1 => one("fcmove", format!("st, {st}")),
            2 => one("fcmovbe", format!("st, {st}")),
            3 => one("fcmovu", format!("st, {st}")),
            5 if i == 1 => none("fucompp"),
            _ => Ok(None),
        },
        0xDB => match reg {
            0 => one("fcmovnb", format!("st, {st}")),
            1 => one("fcmovne", format!("st, {st}")),
            2 => one("fcmovnbe", format!("st, {st}")),
            3 => one("fcmovnu", format!("st, {st}")),
            4 if i == 2 => none("fnclex"),
            4 if i == 3 => none("fninit"),
            5 => one("fucomi", format!("st, {st}")),
            6 => one("fcomi", format!("st, {st}")),
            _ => Ok(None),
        },
        0xDC => match reg {
            0 => one("fadd", format!("{st}, st")),
            1 => one("fmul", format!("{st}, st")),
            4 => one("fsubr", format!("{st}, st")),
            5 => one("fsub", format!("{st}, st")),
            6 => one("fdivr", format!("{st}, st")),
            7 => one("fdiv", format!("{st}, st")),
            _ => Ok(None),
        },
        0xDD => match reg {
            0 => one("ffree", st),
            2 => one("fst", st),
            3 => one("fstp", st),
            4 => one("fucom", st),
            5 => one("fucomp", st),
            _ => Ok(None),
        },
        0xDE => match reg {
            0 => one("faddp", format!("{st}, st")),
            1 => one("fmulp", format!("{st}, st")),
            3 if i == 1 => none("fcompp"),
            4 => one("fsubrp", format!("{st}, st")),
            5 => one("fsubp", format!("{st}, st")),
            6 => one("fdivrp", format!("{st}, st")),
            7 => one("fdivp", format!("{st}, st")),
            _ => Ok(None),
        },
        _ => match reg {
            4 if i == 0 => one("fnstsw", "ax".into()),
            5 => one("fucomip", format!("st, {st}")),
            6 => one("fcomip", format!("st, {st}")),
            _ => Ok(None),
        },
    }
}
