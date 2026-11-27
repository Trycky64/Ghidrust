//! Differential tests: the exact instruction bytes are decoded, lifted to IR,
//! interpreted, and compared with the same bytes executed natively through
//! `asm!`. Only baseline x86-64 instructions are executed, and instructions
//! that would raise #DE are never executed natively.
#![cfg(all(target_arch = "x86_64", windows))]

use ghidrust_decode::decode_one;
use ghidrust_ir::{AddrSpace, OpCode, PcodeOp, Varnode};
use ghidrust_lift::{flag_off, lift_instruction};
use std::collections::HashMap;

const CF: u64 = 0x1;
const PF: u64 = 0x4;
const AF: u64 = 0x10;
const ZF: u64 = 0x40;
const SF: u64 = 0x80;
const OF: u64 = 0x800;
const ALL: u64 = CF | PF | AF | ZF | SF | OF;

type Native = unsafe fn(u64, u64, u64, u64, *mut u64) -> (u64, u64, u64, u64);

macro_rules! sh_one {
    ([$($b:literal),+], $cnt:literal) => {
        native!($($b,)+ $cnt)
    };
}

macro_rules! native {
    ($($b:literal),+) => {{
        unsafe fn f(a: u64, c: u64, d: u64, fl: u64, m: *mut u64) -> (u64, u64, u64, u64) {
            let ra: u64;
            let rc: u64;
            let rd: u64;
            let fo: u64;
            unsafe {
                core::arch::asm!(
                    "push {f}",
                    "popfq",
                    $(concat!(".byte ", stringify!($b)),)+
                    "pushfq",
                    "pop {f}",
                    f = inout(reg) fl => fo,
                    inout("rax") a => ra,
                    inout("rcx") c => rc,
                    inout("rdx") d => rd,
                    in("rsi") m,
                );
            }
            (ra, rc, rd, fo)
        }
        (vec![$($b as u8),+], f as Native)
    }};
}

#[derive(Clone, Copy)]
enum Fault {
    None,
    Div { width: u32, signed: bool },
}

struct Case {
    bytes: Vec<u8>,
    native: Native,
    mask: u64,
    mask_n: u64,
    fault: Fault,
    uses_mem: bool,
}

fn faults(f: Fault, a: u64, c: u64, d: u64) -> bool {
    let Fault::Div { width, signed } = f else {
        return false;
    };
    let bits = width * 8;
    let m = |v: u64| {
        if bits == 64 {
            v
        } else {
            v & ((1u64 << bits) - 1)
        }
    };
    let divisor = m(c);
    if divisor == 0 {
        return true;
    }
    if signed {
        let sx = |v: u64| -> i128 { ((v as i128) << (128 - bits)) >> (128 - bits) };
        let dividend: i128 = if width == 1 {
            (((a & 0xffff) as i128) << 112) >> 112
        } else {
            (sx(m(d)) << bits) | (m(a) as i128)
        };
        let Some(q) = dividend.checked_div(sx(divisor)) else {
            return true;
        };
        q != sx((q as u64)
            & if bits == 64 {
                u64::MAX
            } else {
                (1u64 << bits) - 1
            })
    } else {
        let dividend: u128 = if width == 1 {
            (a & 0xffff) as u128
        } else {
            ((m(d) as u128) << bits) | m(a) as u128
        };
        dividend / divisor as u128
            > if bits == 64 {
                u64::MAX as u128
            } else {
                (1u128 << bits) - 1
            }
    }
}

#[derive(Default)]
struct Machine {
    gpr: [u64; 16],
    flags: HashMap<u64, u8>,
    uniq: HashMap<Varnode, u128>,
    mem: HashMap<u64, u8>,
    trapped: bool,
}

fn mask(size: u32) -> u128 {
    if size >= 16 {
        u128::MAX
    } else {
        (1u128 << (size * 8)) - 1
    }
}

fn signed(v: u128, size: u32) -> i128 {
    let bits = size * 8;
    if bits >= 128 {
        v as i128
    } else {
        ((v << (128 - bits)) as i128) >> (128 - bits)
    }
}

impl Machine {
    fn read(&self, v: &Varnode) -> u128 {
        match v.space {
            AddrSpace::Constant => v.offset as u128 & mask(v.size),
            AddrSpace::Register if v.offset >= 0x100 => {
                *self.flags.get(&v.offset).unwrap_or(&0) as u128
            }
            AddrSpace::Register => self.gpr[v.offset as usize] as u128 & mask(v.size),
            _ => *self
                .uniq
                .get(v)
                .unwrap_or_else(|| panic!("read of undefined temp {v:?}")),
        }
    }

    fn write(&mut self, v: &Varnode, val: u128) {
        let val = val & mask(v.size);
        match v.space {
            AddrSpace::Register if v.offset >= 0x100 => {
                self.flags.insert(v.offset, (val & 1) as u8);
            }
            AddrSpace::Register => {
                let r = &mut self.gpr[v.offset as usize];
                *r = match v.size {
                    8 => val as u64,
                    4 => val as u64,
                    2 => (*r & !0xffff) | val as u64,
                    1 => (*r & !0xff) | val as u64,
                    s => panic!("register write of size {s}"),
                };
            }
            _ => {
                self.uniq.insert(v.clone(), val);
            }
        }
    }

    fn run(&mut self, ops: &[PcodeOp]) -> Result<(), String> {
        for op in ops {
            let a = op.inputs.first().map(|v| self.read(v)).unwrap_or(0);
            let b = op.inputs.get(1).map(|v| self.read(v)).unwrap_or(0);
            let asz = op.inputs.first().map(|v| v.size).unwrap_or(0);
            let bsz = op.inputs.get(1).map(|v| v.size).unwrap_or(0);
            let val = match op.opcode {
                OpCode::Nop => continue,
                OpCode::Trap => {
                    if a != 0 {
                        self.trapped = true;
                        return Ok(());
                    }
                    continue;
                }
                OpCode::Store => {
                    let addr = a as u64;
                    let v = self.read(&op.inputs[1]);
                    for i in 0..bsz {
                        self.mem.insert(addr + i as u64, (v >> (8 * i)) as u8);
                    }
                    continue;
                }
                OpCode::Load => {
                    let out = op.output.as_ref().unwrap();
                    let mut v = 0u128;
                    for i in 0..out.size {
                        let byte = self
                            .mem
                            .get(&(a as u64 + i as u64))
                            .ok_or("load from unmapped test memory")?;
                        v |= (*byte as u128) << (8 * i);
                    }
                    v
                }
                OpCode::Copy | OpCode::IntZExt | OpCode::Cast => a,
                OpCode::IntSExt => signed(a, asz) as u128,
                OpCode::IntAdd | OpCode::Ptradd => a.wrapping_add(b),
                OpCode::IntSub => a.wrapping_sub(b),
                OpCode::IntXor => a ^ b,
                OpCode::IntAnd => a & b,
                OpCode::IntOr => a | b,
                OpCode::IntMult => a.wrapping_mul(b),
                OpCode::IntDiv => a.checked_div(b).unwrap_or(0),
                OpCode::IntRem => a.checked_rem(b).unwrap_or(0),
                OpCode::IntSDiv => signed(a, asz).checked_div(signed(b, bsz)).unwrap_or(0) as u128,
                OpCode::IntSRem => signed(a, asz).checked_rem(signed(b, bsz)).unwrap_or(0) as u128,
                OpCode::IntLeft => a.checked_shl(b as u32).unwrap_or(0),
                OpCode::IntRight => a.checked_shr(b as u32).unwrap_or(0),
                OpCode::IntSRight => (signed(a, asz) >> (b.min(127) as u32)) as u128,
                OpCode::IntNegate => 0u128.wrapping_sub(a),
                OpCode::IntNot => !a,
                OpCode::IntEqual => (a == b) as u128,
                OpCode::IntNotEqual => (a != b) as u128,
                OpCode::IntLess => (a < b) as u128,
                OpCode::IntLessEqual => (a <= b) as u128,
                OpCode::IntSLess => (signed(a, asz) < signed(b, bsz)) as u128,
                OpCode::IntSLessEqual => (signed(a, asz) <= signed(b, bsz)) as u128,
                OpCode::BoolAnd => (a != 0 && b != 0) as u128,
                OpCode::BoolOr => (a != 0 || b != 0) as u128,
                OpCode::BoolNegate => (a == 0) as u128,
                OpCode::Piece => (a << (bsz * 8)) | b,
                OpCode::Subpiece => a >> (b * 8),
                other => return Err(format!("opcode {other:?} unsupported by test machine")),
            };
            let out = op.output.as_ref().ok_or("op without output")?;
            self.write(out, val);
        }
        Ok(())
    }

    fn flag_bits(&self) -> u64 {
        let f = |off: u64, bit: u64| {
            if *self.flags.get(&off).unwrap_or(&0) != 0 {
                bit
            } else {
                0
            }
        };
        f(flag_off::CF, CF)
            | f(flag_off::PF, PF)
            | f(flag_off::AF, AF)
            | f(flag_off::ZF, ZF)
            | f(flag_off::SF, SF)
            | f(flag_off::OF, OF)
    }
}

const EDGES: [u64; 16] = [
    0,
    1,
    2,
    0x7f,
    0x80,
    0xff,
    0x7fff,
    0x8000,
    0xffff,
    0x7fff_ffff,
    0x8000_0000,
    0xffff_ffff,
    0x7fff_ffff_ffff_ffff,
    0x8000_0000_0000_0000,
    u64::MAX,
    0x1234_5678_9abc_def0,
];
const DX: [u64; 5] = [0, 1, u64::MAX, 0x8000_0000_0000_0000, 0x0fed_cba9_8765_4321];
const FLAGS_IN: [u64; 4] = [
    0x202,
    0x202 | ALL,
    0x202 | CF | ZF,
    0x202 | OF | SF | PF | AF,
];

fn check(case: &Case) {
    let insn = decode_one(&case.bytes, 0x1000)
        .unwrap_or_else(|e| panic!("decode {:02x?}: {e:?}", case.bytes));
    assert_eq!(
        insn.length as usize,
        case.bytes.len(),
        "decoded length {:02x?} {insn:?}",
        case.bytes
    );
    let ops = lift_instruction(&insn);
    assert!(
        ops.iter().all(|o| o.opcode != OpCode::Unimplemented),
        "{} {} lifted with Unimplemented: {ops:?}",
        insn.mnemonic,
        insn.operands
    );
    let mut runs = 0u64;
    for &a in &EDGES {
        for &c in &EDGES {
            for &d in &DX {
                for &fl in &FLAGS_IN {
                    let expect_fault = faults(case.fault, a, c, d);
                    let mut m = Machine::default();
                    m.gpr[0] = a;
                    m.gpr[1] = c;
                    m.gpr[2] = d;
                    let mut cell: u64 = c;
                    let ptr = &mut cell as *mut u64;
                    m.gpr[6] = ptr as u64;
                    if case.uses_mem {
                        for i in 0..8 {
                            m.mem.insert(ptr as u64 + i, (c >> (8 * i)) as u8);
                        }
                    }
                    for (off, bit) in [
                        (flag_off::CF, CF),
                        (flag_off::PF, PF),
                        (flag_off::AF, AF),
                        (flag_off::ZF, ZF),
                        (flag_off::SF, SF),
                        (flag_off::OF, OF),
                    ] {
                        m.flags.insert(off, u8::from(fl & bit != 0));
                    }
                    m.run(&ops)
                        .unwrap_or_else(|e| panic!("{} {}: {e}", insn.mnemonic, insn.operands));
                    assert_eq!(
                        m.trapped, expect_fault,
                        "{} {} trap mismatch a={a:#x} c={c:#x} d={d:#x}",
                        insn.mnemonic, insn.operands
                    );
                    if expect_fault {
                        continue;
                    }
                    let (ra, rc, rd, fo) = unsafe { (case.native)(a, c, d, fl, ptr) };
                    let ctx = format!(
                        "{} {} a={a:#x} c={c:#x} d={d:#x} fl={fl:#x}",
                        insn.mnemonic, insn.operands
                    );
                    assert_eq!(m.gpr[0], ra, "rax {ctx}");
                    assert_eq!(m.gpr[1], rc, "rcx {ctx}");
                    assert_eq!(m.gpr[2], rd, "rdx {ctx}");
                    assert_eq!(cell, c, "native memory side effect {ctx}");
                    let mk = if shift_count(&insn.operands) == Some(1) {
                        case.mask
                    } else {
                        case.mask_n
                    };
                    assert_eq!(m.flag_bits() & mk, fo & mk, "flags {ctx} (mask {mk:#x})");
                    runs += 1;
                }
            }
        }
    }
    assert!(runs > 0);
}

fn shift_count(operands: &str) -> Option<u64> {
    let last = operands.rsplit(',').next()?.trim();
    let imm = last
        .strip_prefix("0x")
        .map(|h| u64::from_str_radix(h, 16).ok())
        .unwrap_or_else(|| last.parse().ok())?;
    if operands.contains(',') {
        Some(imm)
    } else {
        None
    }
}

fn case(
    (bytes, native): (Vec<u8>, Native),
    mask: u64,
    mask_n: u64,
    fault: Fault,
    uses_mem: bool,
) -> Case {
    Case {
        bytes,
        native,
        mask,
        mask_n,
        fault,
        uses_mem,
    }
}

#[test]
fn guard_baseline_cpu() {
    assert!(is_x86_feature_detected!("sse2"));
}

#[test]
fn cmovcc_and_setcc_match_native() {
    macro_rules! cc {
        ($($cc:literal),+) => {{
            let mut v = Vec::new();
            $(
                for (n, mem) in [
                    (native!(0x48, 0x0f, $cc, 0xc1), false),
                    (native!(0x0f, $cc, 0xc1), false),
                    (native!(0x66, 0x0f, $cc, 0xc1), false),
                    (native!(0x48, 0x0f, $cc, 0x06), true),
                    (native!(0x0f, $cc, 0x06), true),
                    (native!(0x66, 0x0f, $cc, 0x06), true),
                ] {
                    v.push(case(n, ALL, ALL, Fault::None, mem));
                }
            )+
            v
        }};
    }
    macro_rules! setcc {
        ($($cc:literal),+) => {{
            let mut v = Vec::new();
            $( v.push(case(native!(0x0f, $cc, 0xc0), ALL, ALL, Fault::None, false)); )+
            v
        }};
    }
    for c in cc!(
        0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e,
        0x4f
    ) {
        check(&c);
    }
    for c in setcc!(
        0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e,
        0x9f
    ) {
        check(&c);
    }
}

#[test]
fn mul_imul_div_idiv_match_native() {
    let mi = CF | OF;
    let mut v = Vec::new();
    // widths: byte, word, dword, qword; register form (rcx family) then [rsi]
    for (n, f, m, mem) in [
        (native!(0xf6, 0xe1), Fault::None, mi, false),
        (native!(0x66, 0xf7, 0xe1), Fault::None, mi, false),
        (native!(0xf7, 0xe1), Fault::None, mi, false),
        (native!(0x48, 0xf7, 0xe1), Fault::None, mi, false),
        (native!(0xf6, 0xe9), Fault::None, mi, false),
        (native!(0x66, 0xf7, 0xe9), Fault::None, mi, false),
        (native!(0xf7, 0xe9), Fault::None, mi, false),
        (native!(0x48, 0xf7, 0xe9), Fault::None, mi, false),
        (
            native!(0xf6, 0xf1),
            Fault::Div {
                width: 1,
                signed: false,
            },
            0,
            false,
        ),
        (
            native!(0x66, 0xf7, 0xf1),
            Fault::Div {
                width: 2,
                signed: false,
            },
            0,
            false,
        ),
        (
            native!(0xf7, 0xf1),
            Fault::Div {
                width: 4,
                signed: false,
            },
            0,
            false,
        ),
        (
            native!(0x48, 0xf7, 0xf1),
            Fault::Div {
                width: 8,
                signed: false,
            },
            0,
            false,
        ),
        (
            native!(0xf6, 0xf9),
            Fault::Div {
                width: 1,
                signed: true,
            },
            0,
            false,
        ),
        (
            native!(0x66, 0xf7, 0xf9),
            Fault::Div {
                width: 2,
                signed: true,
            },
            0,
            false,
        ),
        (
            native!(0xf7, 0xf9),
            Fault::Div {
                width: 4,
                signed: true,
            },
            0,
            false,
        ),
        (
            native!(0x48, 0xf7, 0xf9),
            Fault::Div {
                width: 8,
                signed: true,
            },
            0,
            false,
        ),
        (native!(0x48, 0xf7, 0x26), Fault::None, mi, true),
        (native!(0xf7, 0x2e), Fault::None, mi, true),
        (
            native!(0x48, 0xf7, 0x36),
            Fault::Div {
                width: 8,
                signed: false,
            },
            0,
            true,
        ),
        (
            native!(0xf7, 0x3e),
            Fault::Div {
                width: 4,
                signed: true,
            },
            0,
            true,
        ),
    ] {
        v.push(case(n, m, m, f, mem));
    }
    for (n, mem) in [
        (native!(0x48, 0x0f, 0xaf, 0xc1), false),
        (native!(0x0f, 0xaf, 0xc1), false),
        (native!(0x66, 0x0f, 0xaf, 0xc1), false),
        (native!(0x48, 0x0f, 0xaf, 0x06), true),
        (native!(0x48, 0x6b, 0xc1, 0xf0), false),
        (native!(0x6b, 0xc1, 0x7f), false),
        (native!(0x66, 0x6b, 0xc1, 0x05), false),
        (native!(0x69, 0xc1, 0x78, 0x56, 0x34, 0x12), false),
        (native!(0x48, 0x69, 0xc1, 0x00, 0x00, 0x00, 0x80), false),
    ] {
        v.push(case(n, mi, mi, Fault::None, mem));
    }
    for c in &v {
        check(c);
    }
}

#[test]
fn shifts_and_rotates_match_native() {
    let sh1 = CF | PF | ZF | SF | OF;
    let shn = CF | PF | ZF | SF;
    let ro1 = CF | OF | PF | ZF | SF | AF;
    let ron = CF | PF | ZF | SF | AF;
    let mut v = Vec::new();
    macro_rules! sh {
        ($m1:expr, $mn:expr; $bytes:tt; $($cnt:literal),+) => {
            $( v.push(case(sh_one!($bytes, $cnt), $m1, $mn, Fault::None, false)); )+
        };
    }
    // rax-family destination: byte C0, word 66 C1, dword C1, qword 48 C1.
    sh!(sh1, shn; [0xc0, 0xe0]; 1, 3, 7);
    sh!(sh1, shn; [0x66, 0xc1, 0xe0]; 1, 5, 15);
    sh!(sh1, shn; [0xc1, 0xe0]; 1, 5, 31);
    sh!(sh1, shn; [0x48, 0xc1, 0xe0]; 1, 5, 63);
    sh!(sh1, shn; [0xc0, 0xe8]; 1, 3, 7);
    sh!(sh1, shn; [0x66, 0xc1, 0xe8]; 1, 5, 15);
    sh!(sh1, shn; [0xc1, 0xe8]; 1, 5, 31);
    sh!(sh1, shn; [0x48, 0xc1, 0xe8]; 1, 5, 63);
    sh!(sh1, shn; [0xc0, 0xf8]; 1, 3, 7);
    sh!(sh1, shn; [0x66, 0xc1, 0xf8]; 1, 5, 15);
    sh!(sh1, shn; [0xc1, 0xf8]; 1, 5, 31);
    sh!(sh1, shn; [0x48, 0xc1, 0xf8]; 1, 5, 63);
    sh!(ro1, ron; [0xc0, 0xc0]; 1, 3, 8);
    sh!(ro1, ron; [0x66, 0xc1, 0xc0]; 1, 5, 16);
    sh!(ro1, ron; [0xc1, 0xc0]; 1, 5, 32);
    sh!(ro1, ron; [0x48, 0xc1, 0xc0]; 1, 5, 64);
    sh!(ro1, ron; [0xc0, 0xc8]; 1, 3, 8);
    sh!(ro1, ron; [0x66, 0xc1, 0xc8]; 1, 5, 16);
    sh!(ro1, ron; [0xc1, 0xc8]; 1, 5, 32);
    sh!(ro1, ron; [0x48, 0xc1, 0xc8]; 1, 5, 64);
    sh!(CF | OF, CF; [0xc0, 0xd0]; 1, 3, 9);
    sh!(CF | OF, CF; [0x66, 0xc1, 0xd0]; 1, 5, 17);
    sh!(CF | OF, CF; [0xc1, 0xd0]; 1, 5, 31);
    sh!(CF | OF, CF; [0x48, 0xc1, 0xd0]; 1, 5, 63);
    sh!(CF | OF, CF; [0xc0, 0xd8]; 1, 3, 9);
    sh!(CF | OF, CF; [0x66, 0xc1, 0xd8]; 1, 5, 17);
    sh!(CF | OF, CF; [0xc1, 0xd8]; 1, 5, 31);
    sh!(CF | OF, CF; [0x48, 0xc1, 0xd8]; 1, 5, 63);
    for c in &v {
        check(c);
    }
}

#[test]
fn cdq_cqo_match_native() {
    for n in [native!(0x99), native!(0x48, 0x99)] {
        check(&case(n, ALL, ALL, Fault::None, false));
    }
}
