//! Differential tests: the exact instruction bytes are decoded, lifted to IR,
//! interpreted, and compared with the same bytes executed natively through
//! `asm!`. Only baseline x86-64 instructions are executed, and instructions
//! that would raise #DE are never executed natively.
#![cfg(all(target_arch = "x86_64", windows))]

use ghidrust_decode::decode_one;
use ghidrust_ir::{AddrSpace, OpCode, PcodeOp, Varnode};
use ghidrust_lift::{flag_off, lift_instruction, seg_off};
use std::collections::HashMap;

const CF: u64 = 0x1;
const PF: u64 = 0x4;
const AF: u64 = 0x10;
const ZF: u64 = 0x40;
const SF: u64 = 0x80;
const OF: u64 = 0x800;
const DF: u64 = 0x400;
const ALL: u64 = CF | PF | AF | ZF | SF | OF;

type Native = unsafe fn(u64, u64, u64, u64, *mut u64) -> (u64, u64, u64, u64);

macro_rules! sh_one {
    ([$($b:literal),+], $cnt:literal) => {
        native!($($b,)+ $cnt)
    };
}

macro_rules! native_x {
    ([$($pre:literal),*]; [$($post:literal),*]; $($b:literal),+) => {{
        unsafe fn f(a: u64, c: u64, d: u64, fl: u64, m: *mut u64) -> (u64, u64, u64, u64) {
            let ra: u64;
            let rc: u64;
            let rd: u64;
            let fo: u64;
            unsafe {
                core::arch::asm!(
                    "push {f}",
                    "popfq",
                    $($pre,)*
                    $(concat!(".byte ", stringify!($b)),)+
                    $($post,)*
                    "pushfq",
                    "pop {f}",
                    "cld",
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

macro_rules! native {
    ($($b:literal),+) => {
        native_x!([]; []; $($b),+)
    };
}

type StrNative = unsafe fn(u64, u64, u64, u64, u64) -> (u64, u64, u64, u64, u64);

macro_rules! native_str {
    ($($b:literal),+) => {{
        unsafe fn f(a: u64, c: u64, s: u64, d: u64, fl: u64) -> (u64, u64, u64, u64, u64) {
            let ra: u64;
            let rc: u64;
            let rs: u64;
            let rd: u64;
            let fo: u64;
            unsafe {
                core::arch::asm!(
                    "push {f}",
                    "popfq",
                    $(concat!(".byte ", stringify!($b)),)+
                    "pushfq",
                    "pop {f}",
                    "cld",
                    f = inout(reg) fl => fo,
                    inout("rax") a => ra,
                    inout("rcx") c => rc,
                    inout("rsi") s => rs,
                    inout("rdi") d => rd,
                );
            }
            (ra, rc, rs, rd, fo)
        }
        (vec![$($b as u8),+], f as StrNative)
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
    cl: bool,
    pop_rax: bool,
    stack_in: bool,
    rsi: Option<u64>,
    gs: bool,
    low: bool,
}

impl Case {
    fn cl(mut self) -> Self {
        self.cl = true;
        self
    }
    fn pop_rax(mut self) -> Self {
        self.pop_rax = true;
        self
    }
    fn stack_in(mut self) -> Self {
        self.stack_in = true;
        self
    }
    fn gs(mut self, rsi: Option<u64>) -> Self {
        self.gs = true;
        self.rsi = rsi;
        self
    }
    fn low(mut self) -> Self {
        self.low = true;
        self
    }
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

struct Machine {
    gpr: Vec<u64>,
    flags: HashMap<u64, u8>,
    uniq: HashMap<Varnode, u128>,
    mem: HashMap<u64, u8>,
    trapped: bool,
}

impl Default for Machine {
    fn default() -> Self {
        Machine {
            gpr: vec![0; 0x30],
            flags: HashMap::new(),
            uniq: HashMap::new(),
            mem: HashMap::new(),
            trapped: false,
        }
    }
}

const ENTRY: u64 = 0x1000;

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
        let mut i = 0usize;
        let mut steps = 0u32;
        while i < ops.len() {
            let op = &ops[i];
            i += 1;
            steps += 1;
            if steps > 200_000 {
                return Err("step limit".into());
            }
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
                OpCode::Branch | OpCode::CBranch => {
                    let (taken, target) = if op.opcode == OpCode::Branch {
                        (true, a)
                    } else {
                        (a != 0, b)
                    };
                    if taken {
                        if target as u64 == ENTRY {
                            i = 0;
                            continue;
                        }
                        return Ok(());
                    }
                    continue;
                }
                OpCode::Push => {
                    let sp = self.gpr[4].wrapping_sub(asz as u64);
                    self.gpr[4] = sp;
                    for k in 0..asz {
                        self.mem.insert(sp + k as u64, (a >> (8 * k)) as u8);
                    }
                    continue;
                }
                OpCode::Pop => {
                    let out = op.output.as_ref().unwrap();
                    let sp = self.gpr[4];
                    let mut v = 0u128;
                    for k in 0..out.size {
                        let byte = self.mem.get(&(sp + k as u64)).ok_or("pop from unmapped")?;
                        v |= (*byte as u128) << (8 * k);
                    }
                    self.gpr[4] = sp.wrapping_add(out.size as u64);
                    v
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
        f(flag_off::DF, DF)
            | f(flag_off::CF, CF)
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
const FLAGS_IN: [u64; 6] = [
    0x202,
    0x202 | ALL,
    0x202 | CF | ZF,
    0x202 | OF | SF | PF | AF,
    0x202 | DF | CF | PF,
    0x202 | DF | ALL,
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
                    m.gpr[4] = 0x7000_0100;
                    let mut cell: u64 = c;
                    let ptr = if case.low {
                        low_region() as *mut u64
                    } else {
                        &mut cell as *mut u64
                    };
                    unsafe { ptr.write(c) };
                    m.gpr[6] = case.rsi.unwrap_or(if case.low {
                        ptr as u64 | 0x1234_0000_0000
                    } else {
                        ptr as u64
                    });
                    let rsi_in = m.gpr[6];
                    if case.uses_mem {
                        for i in 0..8 {
                            m.mem.insert(ptr as u64 + i, (c >> (8 * i)) as u8);
                        }
                    }
                    if case.gs {
                        let teb = teb_base();
                        m.gpr[seg_off::GS as usize] = teb;
                        for i in 0..0x100u64 {
                            m.mem
                                .insert(teb + i, unsafe { ((teb + i) as *const u8).read() });
                        }
                    }
                    if case.stack_in {
                        let v = (d & (ALL | DF)) | 0x202;
                        for i in 0..8 {
                            m.mem.insert(m.gpr[4] + i, (v >> (8 * i)) as u8);
                        }
                    }
                    for (off, bit) in [
                        (flag_off::CF, CF),
                        (flag_off::PF, PF),
                        (flag_off::AF, AF),
                        (flag_off::ZF, ZF),
                        (flag_off::SF, SF),
                        (flag_off::OF, OF),
                        (flag_off::DF, DF),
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
                    if case.pop_rax {
                        let mut v = 0u64;
                        for i in 0..8 {
                            v |= (m.mem[&(m.gpr[4] + i)] as u64) << (8 * i);
                        }
                        m.gpr[0] = v;
                        m.gpr[4] += 8;
                        assert_eq!(m.gpr[4], 0x7000_0100, "unbalanced stack");
                    }
                    let (ra, rc, rd, fo) =
                        unsafe { (case.native)(a, c, d, fl, rsi_in as *mut u64) };
                    let cell = unsafe { ptr.read() };
                    let ctx = format!(
                        "{} {} a={a:#x} c={c:#x} d={d:#x} fl={fl:#x}",
                        insn.mnemonic, insn.operands
                    );
                    assert_eq!(m.gpr[0], ra, "rax {ctx}");
                    assert_eq!(m.gpr[1], rc, "rcx {ctx}");
                    assert_eq!(m.gpr[2], rd, "rdx {ctx}");
                    let model_cell = (0..8).fold(0u64, |acc, i| {
                        let byte = m.mem.get(&(ptr as u64 + i)).copied().unwrap_or(0);
                        acc | (byte as u64) << (8 * i)
                    });
                    if case.uses_mem {
                        assert_eq!(model_cell, cell, "memory {ctx}");
                    } else {
                        assert_eq!(cell, c, "native memory side effect {ctx}");
                    }
                    let mk = if case.cl {
                        let width = case_width(&insn.operands, &insn.mnemonic);
                        let cnt = (c & 0xff) & if width == 8 { 63 } else { 31 };
                        match cnt {
                            0 => ALL,
                            1 => case.mask,
                            _ => case.mask_n,
                        }
                    } else if shift_count(&insn.operands) == Some(1) {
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

fn case_width(operands: &str, _mnemonic: &str) -> u32 {
    let dst = operands.split(',').next().unwrap_or("").trim();
    if dst.starts_with("qword") || dst.starts_with('r') {
        8
    } else {
        4
    }
}

fn teb_base() -> u64 {
    let t: u64;
    unsafe { core::arch::asm!("mov {}, gs:[0x30]", out(reg) t) };
    t
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn VirtualAlloc(addr: *mut u8, size: usize, kind: u32, protect: u32) -> *mut u8;
}

fn low_region() -> *mut u8 {
    use std::sync::OnceLock;
    static BASE: OnceLock<usize> = OnceLock::new();
    *BASE.get_or_init(|| {
        for i in 1..64usize {
            let want = 0x1000_0000 + i * 0x10_0000;
            let got = unsafe { VirtualAlloc(want as *mut u8, 0x4000, 0x3000, 0x04) };
            if got as usize == want {
                return want;
            }
        }
        panic!("could not reserve test memory below 4 GiB");
    }) as *mut u8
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
        cl: false,
        pop_rax: false,
        stack_in: false,
        rsi: None,
        gs: false,
        low: false,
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
fn rotates_by_cl_and_memory_match_native() {
    let ro1 = CF | OF | PF | ZF | SF | AF;
    let ron = CF | PF | ZF | SF | AF;
    let rc1 = CF | OF;
    let rcn = CF;
    let mut v = Vec::new();
    // m = register modrm, mm = [rsi] modrm for rol/ror/rcl/rcr.
    macro_rules! rot {
        ($m:literal, $mm:literal, $a:expr, $b:expr) => {
            for n in [
                native!(0xd2, $m),
                native!(0x66, 0xd3, $m),
                native!(0xd3, $m),
                native!(0x48, 0xd3, $m),
            ] {
                v.push(case(n, $a, $b, Fault::None, false).cl());
            }
            for n in [
                native!(0xd2, $mm),
                native!(0x66, 0xd3, $mm),
                native!(0xd3, $mm),
                native!(0x48, 0xd3, $mm),
            ] {
                v.push(case(n, $a, $b, Fault::None, true).cl());
            }
            for n in [
                native!(0xd0, $mm),
                native!(0xd1, $mm),
                native!(0x66, 0xd1, $mm),
                native!(0x48, 0xd1, $mm),
            ] {
                v.push(case(n, $a, $a, Fault::None, true));
            }
            for n in [
                native!(0xc0, $mm, 0x03),
                native!(0xc1, $mm, 0x05),
                native!(0x66, 0xc1, $mm, 0x11),
                native!(0x48, 0xc1, $mm, 0x3f),
                native!(0xc0, $mm, 0x09),
                native!(0x48, 0xc1, $mm, 0x41),
            ] {
                v.push(case(n, $a, $b, Fault::None, true));
            }
        };
    }
    rot!(0xc0, 0x06, ro1, ron);
    rot!(0xc8, 0x0e, ro1, ron);
    rot!(0xd0, 0x16, rc1, rcn);
    rot!(0xd8, 0x1e, rc1, rcn);
    for c in &v {
        check(c);
    }
}

fn for_mem(v: &mut Vec<Case>, n: (Vec<u8>, Native), m1: u64, m2: u64) {
    let mem = n.0.last() == Some(&0x06);
    v.push(case(n, m1, m2, Fault::None, mem));
}

#[test]
fn popcnt_lzcnt_tzcnt_bsf_bsr_match_native() {
    let has_lzcnt = {
        let r = core::arch::x86_64::__cpuid(0x8000_0001);
        r.ecx & (1 << 5) != 0
    };
    assert!(has_lzcnt, "host lacks LZCNT");
    assert!(is_x86_feature_detected!("popcnt"));
    assert!(is_x86_feature_detected!("bmi1"));
    let mut v = Vec::new();
    // popcnt: ZF only (CF OF SF AF PF cleared)
    for n in [
        native!(0xf3, 0x48, 0x0f, 0xb8, 0xc1),
        native!(0xf3, 0x0f, 0xb8, 0xc1),
        native!(0xf3, 0x66, 0x0f, 0xb8, 0xc1),
        native!(0xf3, 0x48, 0x0f, 0xb8, 0x06),
        native!(0xf3, 0x0f, 0xb8, 0x06),
    ] {
        for_mem(&mut v, n, ALL, ALL);
    }
    // lzcnt / tzcnt: CF and ZF defined; OF SF PF AF undefined
    for n in [
        native!(0xf3, 0x48, 0x0f, 0xbd, 0xc1),
        native!(0xf3, 0x0f, 0xbd, 0xc1),
        native!(0xf3, 0x66, 0x0f, 0xbd, 0xc1),
        native!(0xf3, 0x48, 0x0f, 0xbc, 0xc1),
        native!(0xf3, 0x0f, 0xbc, 0xc1),
        native!(0xf3, 0x66, 0x0f, 0xbc, 0xc1),
        native!(0xf3, 0x48, 0x0f, 0xbd, 0x06),
        native!(0xf3, 0x48, 0x0f, 0xbc, 0x06),
    ] {
        for_mem(&mut v, n, CF | ZF, CF | ZF);
    }
    for c in &v {
        check(c);
    }
}

#[test]
fn bsf_bsr_match_native() {
    // ZF defined; destination unchanged when the source is zero (observed on hardware).
    let mut v = Vec::new();
    for n in [
        native!(0x48, 0x0f, 0xbc, 0xc1),
        native!(0x0f, 0xbc, 0xc1),
        native!(0x66, 0x0f, 0xbc, 0xc1),
        native!(0x48, 0x0f, 0xbd, 0xc1),
        native!(0x0f, 0xbd, 0xc1),
        native!(0x66, 0x0f, 0xbd, 0xc1),
        native!(0x48, 0x0f, 0xbc, 0x06),
        native!(0x48, 0x0f, 0xbd, 0x06),
    ] {
        for_mem(&mut v, n, ZF, ZF);
    }
    for c in &v {
        check(c);
    }
}

#[test]
fn cdq_cqo_match_native() {
    for n in [
        native!(0x99),
        native!(0x48, 0x99),
        native!(0x98),
        native!(0x66, 0x98),
        native!(0x48, 0x98),
    ] {
        check(&case(n, ALL, ALL, Fault::None, false));
    }
}

#[test]
fn test_accumulator_immediate_matches_native() {
    let m = CF | PF | ZF | SF | OF;
    for n in [
        native!(0xa8, 0x80),
        native!(0xa8, 0x01),
        native!(0x66, 0xa9, 0x00, 0x80),
        native!(0xa9, 0x00, 0x00, 0x00, 0x80),
        native!(0xa9, 0xff, 0xff, 0xff, 0x7f),
        native!(0x48, 0xa9, 0x00, 0x00, 0x00, 0x80),
        native!(0x48, 0xa9, 0xf0, 0xff, 0xff, 0x7f),
    ] {
        check(&case(n, m, m, Fault::None, false));
    }
}

#[test]
fn rex_w_jmp_rip_relative_decodes_and_lifts() {
    let insn = decode_one(&[0x48, 0xff, 0x25, 0x10, 0x00, 0x00, 0x00], 0x1000).unwrap();
    assert_eq!(insn.mnemonic, "jmp");
    assert_eq!(insn.length, 7);
    assert_eq!(insn.operands, "[rip+0x10]");
    let ops = lift_instruction(&insn);
    let load = ops.iter().find(|o| o.opcode == OpCode::Load).unwrap();
    assert_eq!(load.output.as_ref().unwrap().size, 8);
    let pre: Vec<PcodeOp> = ops
        .iter()
        .take_while(|o| o.opcode != OpCode::BranchInd)
        .cloned()
        .collect();
    let mut m = Machine::default();
    for i in 0..8u64 {
        m.mem.insert(0x1017 + i, 0x11 * (i as u8 + 1));
    }
    m.run(&pre).unwrap();
    let br = ops.iter().find(|o| o.opcode == OpCode::BranchInd).unwrap();
    assert_eq!(m.read(&br.inputs[0]), 0x8877_6655_4433_2211);
    let insn = decode_one(&[0xff, 0x25, 0x10, 0x00, 0x00, 0x00], 0x1000).unwrap();
    assert_eq!(insn.length, 6);
}

fn has_lahf_sahf() -> bool {
    let r = core::arch::x86_64::__cpuid(0x8000_0001);
    r.ecx & 1 != 0
}

#[test]
fn lahf_sahf_match_native() {
    assert!(has_lahf_sahf(), "CPUID.80000001H:ECX.LAHF-SAHF is required");
    let sahf_flags = CF | PF | AF | ZF | SF;
    check(&case(native!(0x9f), ALL, ALL, Fault::None, false));
    check(&case(
        native!(0x9e),
        sahf_flags,
        sahf_flags,
        Fault::None,
        false,
    ));
    // OF is not written by SAHF, so it must keep its input value.
    check(&case(native!(0x9e), ALL, ALL, Fault::None, false));
}

#[test]
fn pushf_popf_match_native() {
    // Compared bits: CF PF AF ZF SF DF OF plus the always-set bit 1 and IF.
    // IF is a constant 1 in the model (user mode). TF, AC, NT, RF, IOPL, ID,
    // VM are not modeled: POPF is fed only sanitized values so the native run
    // never sets TF (single-step) or AC.
    check(
        &case(
            native_x!([]; ["pop rax"]; 0x9c),
            ALL,
            ALL,
            Fault::None,
            false,
        )
        .pop_rax(),
    );
    let popf = native_x!(
        ["push rdx", "and rdx, 0xcd5", "or rdx, 0x202", "xchg rdx, [rsp]"];
        [];
        0x9d
    );
    check(&case(popf, ALL | DF, ALL | DF, Fault::None, false).stack_in());
}

#[test]
fn shifts_by_one_cl_and_memory_match_native() {
    let sh1 = CF | PF | ZF | SF | OF;
    let shn = CF | PF | ZF | SF;
    let mut v = Vec::new();
    // By 1 (D0/D1): OF is defined.
    for n in [
        native!(0xd0, 0xe0),
        native!(0xd1, 0xe0),
        native!(0x66, 0xd1, 0xe0),
        native!(0x48, 0xd1, 0xe0),
        native!(0xd0, 0xe8),
        native!(0xd1, 0xe8),
        native!(0x48, 0xd1, 0xe8),
        native!(0xd0, 0xf8),
        native!(0x66, 0xd1, 0xf8),
        native!(0x48, 0xd1, 0xf8),
    ] {
        v.push(case(n, sh1, sh1, Fault::None, false));
    }
    // By CL (D2/D3), counts come from rcx edge values and are masked by the CPU.
    for n in [
        native!(0xd2, 0xe0),
        native!(0x66, 0xd3, 0xe0),
        native!(0xd3, 0xe0),
        native!(0x48, 0xd3, 0xe0),
        native!(0xd2, 0xe8),
        native!(0x66, 0xd3, 0xe8),
        native!(0xd3, 0xe8),
        native!(0x48, 0xd3, 0xe8),
        native!(0xd2, 0xf8),
        native!(0x66, 0xd3, 0xf8),
        native!(0xd3, 0xf8),
        native!(0x48, 0xd3, 0xf8),
    ] {
        v.push(case(n, sh1, shn, Fault::None, false).cl());
    }
    // Memory destinations, by 1, immediate and CL.
    for (n, cl) in [
        (native!(0xd0, 0x26), false),
        (native!(0xd1, 0x26), false),
        (native!(0x66, 0xd1, 0x2e), false),
        (native!(0x48, 0xd1, 0x3e), false),
        (native!(0xc0, 0x26, 0x03), false),
        (native!(0xc1, 0x2e, 0x05), false),
        (native!(0x48, 0xc1, 0x26, 0x3f), false),
        (native!(0x66, 0xc1, 0x3e, 0x11), false),
        (native!(0xd2, 0x26), true),
        (native!(0xd3, 0x2e), true),
        (native!(0x48, 0xd3, 0x26), true),
        (native!(0x66, 0xd3, 0x3e), true),
        (native!(0xd3, 0x3e), true),
    ] {
        let k = case(n, sh1, shn, Fault::None, true);
        v.push(if cl { k.cl() } else { k });
    }
    // Immediate counts at or above the operand width (masked to 5 bits).
    for n in [
        sh_one!([0xc0, 0xe0], 9),
        sh_one!([0xc0, 0xe8], 31),
        sh_one!([0xc0, 0xf8], 12),
        sh_one!([0x66, 0xc1, 0xe0], 17),
        sh_one!([0x66, 0xc1, 0xf8], 31),
        sh_one!([0xc1, 0xe0], 33),
        sh_one!([0x48, 0xc1, 0xe8], 65),
    ] {
        v.push(case(n, sh1, shn, Fault::None, false));
    }
    for c in &v {
        check(c);
    }
}

#[test]
fn high_byte_registers_match_native() {
    let sf = CF | PF | AF | ZF | SF | OF;
    let mut v = Vec::new();
    for n in [
        native!(0x88, 0xcc),
        native!(0x88, 0xe1),
        native!(0x88, 0xf2),
        native!(0x88, 0xc6),
        native!(0x88, 0xd5),
        native!(0xb4, 0x80),
        native!(0xb5, 0x7f),
        native!(0x8a, 0xe1),
        native!(0x0f, 0xb6, 0xc4),
        native!(0x0f, 0xbe, 0xc4),
        native!(0x0f, 0xb6, 0xd6),
    ] {
        v.push(case(n, sf, sf, Fault::None, false));
    }
    for n in [
        native!(0x00, 0xcc),
        native!(0x00, 0xe1),
        native!(0x28, 0xd4),
        native!(0x38, 0xcc),
        native!(0x80, 0xc4, 0x90),
        native!(0x80, 0xec, 0x01),
        native!(0x80, 0xfc, 0x7f),
    ] {
        v.push(case(n, sf, sf, Fault::None, false));
    }
    let logical = CF | PF | ZF | SF | OF;
    for n in [
        native!(0x30, 0xe4),
        native!(0x84, 0xcc),
        native!(0x20, 0xf2),
        native!(0x08, 0xe9),
    ] {
        v.push(case(n, logical, logical, Fault::None, false));
    }
    for c in &v {
        check(c);
    }
}

#[test]
fn gs_segment_base_matches_native() {
    // On Windows x64 GS addresses the TEB: gs:[0x30] is NT_TIB.Self and gs:[0x60] the PEB.
    let c = |n: (Vec<u8>, Native), rsi: Option<u64>| {
        check(&case(n, ALL, ALL, Fault::None, false).gs(rsi))
    };
    c(
        native!(0x65, 0x48, 0x8b, 0x04, 0x25, 0x30, 0x00, 0x00, 0x00),
        None,
    );
    c(
        native!(0x65, 0x48, 0x8b, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00),
        None,
    );
    c(
        native!(0x65, 0x8b, 0x04, 0x25, 0x40, 0x00, 0x00, 0x00),
        None,
    );
    c(native!(0x65, 0x48, 0x8b, 0x06), Some(0x30));
    c(native!(0x65, 0x48, 0x8b, 0x46, 0x30), Some(0x0));
    c(native!(0x65, 0x8b, 0x46, 0x08), Some(0x38));
    c(native!(0x65, 0x48, 0x8d, 0x06), Some(0x30));
}

#[test]
fn fs_segment_base_lifts_with_model_base() {
    let insn = decode_one(&[0x64, 0x48, 0x8b, 0x06], 0x1000).unwrap();
    assert_eq!(insn.operands, "rax, fs:[rsi]");
    let ops = lift_instruction(&insn);
    assert!(ops.iter().all(|o| o.opcode != OpCode::Unimplemented));
    let mut m = Machine::default();
    m.gpr[seg_off::FS as usize] = 0x5000;
    m.gpr[6] = 0x10;
    for i in 0..8u64 {
        m.mem.insert(0x5010 + i, 0xa0 + i as u8);
    }
    m.run(&ops).unwrap();
    assert_eq!(m.gpr[0], 0xa7a6_a5a4_a3a2_a1a0);
    let gs = decode_one(&[0x65, 0x48, 0x8b, 0x06], 0x1000).unwrap();
    assert_eq!(gs.operands, "rax, gs:[rsi]");
    assert_ne!(
        lift_instruction(&insn)
            .iter()
            .filter(|o| o.opcode == OpCode::IntAdd)
            .count(),
        0
    );
}

#[test]
fn addr32_memory_operands_match_native() {
    let low = || -> Vec<Case> {
        [
            (native!(0x67, 0x8b, 0x06), true),
            (native!(0x67, 0x48, 0x8b, 0x06), true),
            (native!(0x67, 0x89, 0x06), true),
            (native!(0x67, 0x48, 0x89, 0x06), true),
            (native!(0x67, 0x01, 0x06), true),
            (native!(0x67, 0x8b, 0x46, 0x04), true),
            (native!(0x67, 0x66, 0x8b, 0x06), true),
            (native!(0x67, 0x8a, 0x06), true),
            (native!(0x67, 0x8d, 0x44, 0x8e, 0x10), false),
            (native!(0x67, 0x48, 0x8d, 0x44, 0x8e, 0x10), false),
            (native!(0x67, 0x8d, 0x04, 0x8e), false),
        ]
        .into_iter()
        .map(|(n, mem)| case(n, ALL, ALL, Fault::None, mem).low())
        .collect()
    };
    for c in low() {
        check(&c);
    }
}

fn string_case(
    name: &str,
    (bytes, native): (Vec<u8>, StrNative),
    width: usize,
    base: (*mut u8, *mut u8),
    addr32: bool,
) {
    let insn = decode_one(&bytes, ENTRY).unwrap_or_else(|e| panic!("decode {name}: {e:?}"));
    assert_eq!(insn.length as usize, bytes.len(), "{name} length");
    let ops = lift_instruction(&insn);
    assert!(
        ops.iter().all(|o| o.opcode != OpCode::Unimplemented),
        "{name}: {} {} lifted with Unimplemented",
        insn.mnemonic,
        insn.operands
    );
    let (sb, db) = base;
    let rep = matches!(bytes[0], 0xf2 | 0xf3);
    let upper = if !(addr32 && rep) {
        (false, false, false)
    } else {
        let (rsi_p, rdi_p, rcx_p) = (
            (sb as u64) | 0x5555_0000_0000,
            (db as u64) | 0x6666_0000_0000,
            0x7777_0000_0000u64,
        );
        let (_, rc, rs, rd, _) = unsafe { native(0, rcx_p, rsi_p, rdi_p, 0x202) };
        (
            rc == rcx_p & 0xffff_ffff,
            rs == rsi_p & 0xffff_ffff,
            rd == rdi_p & 0xffff_ffff,
        )
    };
    let mut runs = 0;
    for backward in [false, true] {
        for count in [0u64, 1, 3, 5] {
            for variant in 0..3 {
                for fl_in in [0x202u64, 0x202 | ALL, 0x202 | CF | ZF] {
                    unsafe {
                        for i in 0..192usize {
                            sb.add(i).write((i as u8).wrapping_mul(7).wrapping_add(3));
                            let same = (i as u8).wrapping_mul(7).wrapping_add(3);
                            let v = match variant {
                                0 => same,
                                1 if i == 64 + 2 * width || i + 2 * width == 64 => same ^ 0x40,
                                1 => same,
                                _ => same.wrapping_add(1),
                            };
                            db.add(i).write(v);
                        }
                    }
                    let start = 64usize;
                    let dir = if backward { -1i64 } else { 1 };
                    let rsi = (sb as u64).wrapping_add(start as u64);
                    let rdi = (db as u64).wrapping_add(start as u64);
                    let acc_at = |idx: i64| -> u64 {
                        let p = (db as u64 + start as u64)
                            .wrapping_add((dir * idx * width as i64) as u64);
                        let mut v = 0u64;
                        for k in 0..width {
                            v |=
                                (unsafe { ((p + k as u64) as *const u8).read() } as u64) << (8 * k);
                        }
                        v
                    };
                    for rax in [0x1122_3344_5566_7788u64, acc_at(2), acc_at(0)] {
                        let (rsi_in, rdi_in, rcx_in) = if addr32 {
                            (
                                rsi | 0x5555_0000_0000,
                                rdi | 0x6666_0000_0000,
                                count | 0x7777_0000_0000,
                            )
                        } else {
                            (rsi, rdi, count)
                        };
                        let fl = fl_in | if backward { DF } else { 0 };
                        let mut m = Machine::default();
                        m.gpr[0] = rax;
                        m.gpr[1] = rcx_in;
                        m.gpr[6] = rsi_in;
                        m.gpr[7] = rdi_in;
                        for i in 0..192u64 {
                            m.mem
                                .insert(sb as u64 + i, unsafe { sb.add(i as usize).read() });
                            m.mem
                                .insert(db as u64 + i, unsafe { db.add(i as usize).read() });
                        }
                        m.flags.insert(flag_off::DF, backward as u8);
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
                        m.run(&ops).unwrap_or_else(|e| panic!("{name}: {e}"));
                        let (ra, rc, rs, rd, fo) =
                            unsafe { native(rax, rcx_in, rsi_in, rdi_in, fl) };
                        let ctx = format!(
                            "{name} back={backward} cnt={count} var={variant} rax={rax:#x} fl={fl:#x}"
                        );
                        assert_eq!(m.gpr[0], ra, "rax {ctx}");
                        // A repeated string op with a 32-bit address size and a zero count runs no
                        // iteration. The manuals do not say whether the CPU still zero-extends
                        // ECX/ESI/EDI into the 64-bit registers there, and hosts differ, so the
                        // expectation comes from running the same instruction once on this host.
                        let (e_rcx, e_rsi, e_rdi) = if addr32 && rep && count == 0 {
                            (
                                if upper.0 {
                                    rcx_in & 0xffff_ffff
                                } else {
                                    rcx_in
                                },
                                if upper.1 {
                                    rsi_in & 0xffff_ffff
                                } else {
                                    rsi_in
                                },
                                if upper.2 {
                                    rdi_in & 0xffff_ffff
                                } else {
                                    rdi_in
                                },
                            )
                        } else {
                            (rc, rs, rd)
                        };
                        // The model keeps the registers unchanged when no iteration runs. On a host
                        // whose probe shows zero-extension, only the low halves are comparable with
                        // the model; the native run is still compared exactly below.
                        let zero_count_rep = addr32 && rep && count == 0;
                        for (what, model, exp, cleared) in [
                            ("rcx", m.gpr[1], e_rcx, upper.0),
                            ("rsi", m.gpr[6], e_rsi, upper.1),
                            ("rdi", m.gpr[7], e_rdi, upper.2),
                        ] {
                            if zero_count_rep && cleared {
                                assert_eq!(model & 0xffff_ffff, exp, "{what} low half {ctx}");
                            } else {
                                assert_eq!(model, exp, "{what} {ctx}");
                            }
                        }
                        assert_eq!((rc, rs, rd), (e_rcx, e_rsi, e_rdi), "native {ctx}");
                        assert_eq!(m.flag_bits() & ALL, fo & ALL, "flags {ctx}");
                        for i in 0..192u64 {
                            assert_eq!(
                                m.mem[&(sb as u64 + i)],
                                unsafe { sb.add(i as usize).read() },
                                "src byte {i} {ctx}"
                            );
                            assert_eq!(
                                m.mem[&(db as u64 + i)],
                                unsafe { db.add(i as usize).read() },
                                "dst byte {i} {ctx}"
                            );
                        }
                        runs += 1;
                    }
                }
            }
        }
    }
    assert!(runs > 0);
}

#[allow(clippy::type_complexity)]
fn string_forms() -> Vec<(&'static str, (Vec<u8>, StrNative), usize)> {
    vec![
        ("movsb", native_str!(0xa4), 1),
        ("movsw", native_str!(0x66, 0xa5), 2),
        ("movsd", native_str!(0xa5), 4),
        ("movsq", native_str!(0x48, 0xa5), 8),
        ("rep movsb", native_str!(0xf3, 0xa4), 1),
        ("rep movsw", native_str!(0xf3, 0x66, 0xa5), 2),
        ("rep movsd", native_str!(0xf3, 0xa5), 4),
        ("rep movsq", native_str!(0xf3, 0x48, 0xa5), 8),
        ("stosb", native_str!(0xaa), 1),
        ("stosd", native_str!(0xab), 4),
        ("rep stosb", native_str!(0xf3, 0xaa), 1),
        ("rep stosw", native_str!(0xf3, 0x66, 0xab), 2),
        ("rep stosd", native_str!(0xf3, 0xab), 4),
        ("rep stosq", native_str!(0xf3, 0x48, 0xab), 8),
        ("lodsb", native_str!(0xac), 1),
        ("lodsw", native_str!(0x66, 0xad), 2),
        ("lodsd", native_str!(0xad), 4),
        ("lodsq", native_str!(0x48, 0xad), 8),
        ("rep lodsd", native_str!(0xf3, 0xad), 4),
        ("cmpsb", native_str!(0xa6), 1),
        ("cmpsd", native_str!(0xa7), 4),
        ("cmpsq", native_str!(0x48, 0xa7), 8),
        ("repe cmpsb", native_str!(0xf3, 0xa6), 1),
        ("repe cmpsw", native_str!(0xf3, 0x66, 0xa7), 2),
        ("repe cmpsd", native_str!(0xf3, 0xa7), 4),
        ("repe cmpsq", native_str!(0xf3, 0x48, 0xa7), 8),
        ("repne cmpsb", native_str!(0xf2, 0xa6), 1),
        ("repne cmpsq", native_str!(0xf2, 0x48, 0xa7), 8),
        ("scasb", native_str!(0xae), 1),
        ("scasd", native_str!(0xaf), 4),
        ("scasq", native_str!(0x48, 0xaf), 8),
        ("repe scasb", native_str!(0xf3, 0xae), 1),
        ("repe scasw", native_str!(0xf3, 0x66, 0xaf), 2),
        ("repe scasd", native_str!(0xf3, 0xaf), 4),
        ("repne scasb", native_str!(0xf2, 0xae), 1),
        ("repne scasd", native_str!(0xf2, 0xaf), 4),
        ("repne scasq", native_str!(0xf2, 0x48, 0xaf), 8),
    ]
}

#[test]
fn string_instructions_match_native_with_direction_flag() {
    let mut a = vec![0u8; 192];
    let mut b = vec![0u8; 192];
    for (name, f, w) in string_forms() {
        string_case(name, f, w, (a.as_mut_ptr(), b.as_mut_ptr()), false);
    }
}

#[test]
fn string_instructions_with_addr32_match_native() {
    let base = low_region();
    let (sb, db) = unsafe { (base.add(0x1000), base.add(0x2000)) };
    for (name, f, w) in [
        ("addr32 rep movsd", native_str!(0xf3, 0x67, 0xa5), 4),
        ("addr32 rep movsb", native_str!(0x67, 0xf3, 0xa4), 1),
        ("addr32 rep stosq", native_str!(0xf3, 0x67, 0x48, 0xab), 8),
        ("addr32 lodsw", native_str!(0x67, 0x66, 0xad), 2),
        ("addr32 repe cmpsb", native_str!(0xf3, 0x67, 0xa6), 1),
        ("addr32 repne scasd", native_str!(0xf2, 0x67, 0xaf), 4),
    ] {
        string_case(name, f, w, (sb, db), true);
    }
}
