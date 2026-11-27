//! Lift decoded machine instructions into [`ghidrust_ir`] (x86-64 first).
//!
//! Coverage grows opcode-by-opcode. Unhandled forms fall through to
//! [`ghidrust_ir::OpCode::Unimplemented`] so Stage-0 can still print the
//! original mnemonic. 's `x86-64.sla` semantics tables are the reference
//! (read-only) but this crate is written in-tree per the dependency policy.
//!
//! # Design
//!
//! * Registers are mapped to a stable numeric id in [`AddrSpace::Register`] via
//!   [`X86Reg`]. Sub-register writes are only partially modeled; in particular,
//!   full zero-extension/merge behavior is not yet complete.
//! * Flags (`CF`/`PF`/`AF`/`ZF`/`SF`/`OF`/`DF`) live at reserved offsets in
//!   [`AddrSpace::Register`] with size 1 so they participate in later
//!   dataflow just like any other varnode.
//! * Memory operands (`[base]`, `[base+disp]`, `[rip+disp]`) parse to
//!   `IntAdd` prologue ops producing a unique-space address that feeds a
//!   [`OpCode::Load`] / [`OpCode::Store`].
//! * Constants use [`AddrSpace::Constant`] with the operand-appropriate size.

mod vector;
mod x87;

use ghidrust_decode::Instruction;
use ghidrust_ir::{AddrSpace, IrSequence, OpCode, PcodeOp, Varnode};

/// x86-64 GP register encoding (REX-aware index 0..15), matching Intel SDM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum X86Reg {
    Rax = 0,
    Rcx = 1,
    Rdx = 2,
    Rbx = 3,
    Rsp = 4,
    Rbp = 5,
    Rsi = 6,
    Rdi = 7,
    R8 = 8,
    R9 = 9,
    R10 = 10,
    R11 = 11,
    R12 = 12,
    R13 = 13,
    R14 = 14,
    R15 = 15,
    /// Pseudo registers standing for AH/CH/DH/BH. `lift_instruction` expands them
    /// into reads and read-modify-writes of the parent 64-bit register.
    Ah = 16,
    Ch = 17,
    Dh = 18,
    Bh = 19,
}

impl X86Reg {
    pub fn as_varnode(self, size: u32) -> Varnode {
        Varnode::register(self as u64, size)
    }
}

/// Reserved register-space offsets for architectural flags. Values are chosen
/// well above the 0..15 GP register ids so the two ranges never collide.
pub mod flag_off {
    pub const CF: u64 = 0x100;
    pub const PF: u64 = 0x101;
    pub const AF: u64 = 0x102;
    pub const ZF: u64 = 0x103;
    pub const SF: u64 = 0x104;
    pub const OF: u64 = 0x105;
    pub const DF: u64 = 0x106;
}

/// Register-space offsets of the FS and GS segment bases.
pub mod seg_off {
    pub const FS: u64 = 0x20;
    pub const GS: u64 = 0x21;
}

fn vn_flag(offset: u64) -> Varnode {
    Varnode {
        space: AddrSpace::Register,
        offset,
        size: 1,
    }
}

pub fn zf() -> Varnode {
    vn_flag(flag_off::ZF)
}
pub fn cf() -> Varnode {
    vn_flag(flag_off::CF)
}
pub fn sf() -> Varnode {
    vn_flag(flag_off::SF)
}
pub fn of() -> Varnode {
    vn_flag(flag_off::OF)
}
pub fn pf() -> Varnode {
    vn_flag(flag_off::PF)
}
pub fn af() -> Varnode {
    vn_flag(flag_off::AF)
}
pub fn df() -> Varnode {
    vn_flag(flag_off::DF)
}

fn parse_reg(name: &str) -> Option<(X86Reg, u32)> {
    let n = name.trim().to_ascii_lowercase();
    let (reg, size) = match n.as_str() {
        "rax" => (X86Reg::Rax, 8),
        "eax" => (X86Reg::Rax, 4),
        "ax" => (X86Reg::Rax, 2),
        "al" => (X86Reg::Rax, 1),
        "rcx" => (X86Reg::Rcx, 8),
        "ecx" => (X86Reg::Rcx, 4),
        "cx" => (X86Reg::Rcx, 2),
        "cl" => (X86Reg::Rcx, 1),
        "rdx" => (X86Reg::Rdx, 8),
        "edx" => (X86Reg::Rdx, 4),
        "dx" => (X86Reg::Rdx, 2),
        "dl" => (X86Reg::Rdx, 1),
        "rbx" => (X86Reg::Rbx, 8),
        "ebx" => (X86Reg::Rbx, 4),
        "bx" => (X86Reg::Rbx, 2),
        "bl" => (X86Reg::Rbx, 1),
        "rsp" => (X86Reg::Rsp, 8),
        "esp" => (X86Reg::Rsp, 4),
        "sp" => (X86Reg::Rsp, 2),
        "spl" => (X86Reg::Rsp, 1),
        "rbp" => (X86Reg::Rbp, 8),
        "ebp" => (X86Reg::Rbp, 4),
        "bp" => (X86Reg::Rbp, 2),
        "bpl" => (X86Reg::Rbp, 1),
        "rsi" => (X86Reg::Rsi, 8),
        "esi" => (X86Reg::Rsi, 4),
        "si" => (X86Reg::Rsi, 2),
        "sil" => (X86Reg::Rsi, 1),
        "rdi" => (X86Reg::Rdi, 8),
        "edi" => (X86Reg::Rdi, 4),
        "di" => (X86Reg::Rdi, 2),
        "dil" => (X86Reg::Rdi, 1),
        "r8" => (X86Reg::R8, 8),
        "r8d" => (X86Reg::R8, 4),
        "r8w" => (X86Reg::R8, 2),
        "r8b" => (X86Reg::R8, 1),
        "r9" => (X86Reg::R9, 8),
        "r9d" => (X86Reg::R9, 4),
        "r9w" => (X86Reg::R9, 2),
        "r9b" => (X86Reg::R9, 1),
        "r10" => (X86Reg::R10, 8),
        "r10d" => (X86Reg::R10, 4),
        "r10w" => (X86Reg::R10, 2),
        "r10b" => (X86Reg::R10, 1),
        "r11" => (X86Reg::R11, 8),
        "r11d" => (X86Reg::R11, 4),
        "r11w" => (X86Reg::R11, 2),
        "r11b" => (X86Reg::R11, 1),
        "r12" => (X86Reg::R12, 8),
        "r12d" => (X86Reg::R12, 4),
        "r12w" => (X86Reg::R12, 2),
        "r12b" => (X86Reg::R12, 1),
        "r13" => (X86Reg::R13, 8),
        "r13d" => (X86Reg::R13, 4),
        "r13w" => (X86Reg::R13, 2),
        "r13b" => (X86Reg::R13, 1),
        "r14" => (X86Reg::R14, 8),
        "r14d" => (X86Reg::R14, 4),
        "r14w" => (X86Reg::R14, 2),
        "r14b" => (X86Reg::R14, 1),
        "r15" => (X86Reg::R15, 8),
        "r15d" => (X86Reg::R15, 4),
        "r15w" => (X86Reg::R15, 2),
        "r15b" => (X86Reg::R15, 1),
        "ah" => (X86Reg::Ah, 1),
        "ch" => (X86Reg::Ch, 1),
        "dh" => (X86Reg::Dh, 1),
        "bh" => (X86Reg::Bh, 1),
        _ => return None,
    };
    Some((reg, size))
}

fn parse_imm(s: &str) -> Option<u64> {
    let s = s.trim();
    let (sign, body) = if let Some(rest) = s.strip_prefix('-') {
        (-1i64, rest)
    } else if let Some(rest) = s.strip_prefix('+') {
        (1i64, rest)
    } else {
        (1i64, s)
    };
    let raw = if let Some(hex) = body.strip_prefix("0x").or_else(|| body.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()?
    } else {
        body.parse().ok()?
    };
    if sign < 0 {
        Some((-(raw as i64)) as u64)
    } else {
        Some(raw)
    }
}

fn split_operands(ops: &str) -> Vec<&str> {
    ops.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect()
}

/// Parsed memory operand. `[seg:]base+index*scale±disp` — supports SIB.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemOperand {
    pub segment: Option<String>,
    pub base: Option<X86Reg>,
    /// Optional index register (SIB).
    pub index: Option<X86Reg>,
    /// SIB scale factor (1/2/4/8). Ignored when `index` is `None`.
    pub scale: u32,
    pub rip_relative: bool,
    pub displacement: i64,
    /// Effective-address width (4 for long-mode 67h, otherwise 8).
    pub address_size: u32,
    /// Access width in bytes (defaults 8 when the mnemonic is 64-bit; caller may override).
    pub size: u32,
}

/// Parse an operand string like `[rbp-0x8]` / `[rip+0x2000]` / `qword ptr [rax]`.
/// Returns `None` when the operand isn't a memory reference or uses a form we
/// haven't lifted yet (SIB with index, segment overrides beyond fs/gs, …).
pub fn parse_mem(op: &str) -> Option<MemOperand> {
    let s = op.trim().to_ascii_lowercase();
    // Optional size hint from the decoder.
    let (size_hint, rest) = if let Some(rest) = s.strip_prefix("qword ptr ") {
        (Some(8u32), rest)
    } else if let Some(rest) = s.strip_prefix("dword ptr ") {
        (Some(4u32), rest)
    } else if let Some(rest) = s.strip_prefix("word ptr ") {
        (Some(2u32), rest)
    } else if let Some(rest) = s.strip_prefix("byte ptr ") {
        (Some(1u32), rest)
    } else {
        (None, s.as_str())
    };

    let (has_addr32, rest) = if let Some(rest) = rest.strip_prefix("addr32:") {
        (true, rest)
    } else {
        (false, rest)
    };
    let (segment, rest) = if let Some(rest) = rest.strip_prefix("fs:") {
        (Some("fs".to_string()), rest)
    } else if let Some(rest) = rest.strip_prefix("gs:") {
        (Some("gs".to_string()), rest)
    } else {
        (None, rest)
    };

    let rest = rest.trim();
    let inner = rest.strip_prefix('[')?.strip_suffix(']')?.trim();
    if inner.is_empty() {
        return None;
    }

    // Split into `+` / `-` tokens preserving signs (base+index*scale+disp).
    let mut tokens: Vec<(i64, String)> = Vec::new();
    let mut cur = String::new();
    let mut sign: i64 = 1;
    for ch in inner.chars() {
        match ch {
            '+' => {
                if !cur.trim().is_empty() {
                    tokens.push((sign, cur.trim().to_string()));
                }
                cur.clear();
                sign = 1;
            }
            '-' => {
                if !cur.trim().is_empty() {
                    tokens.push((sign, cur.trim().to_string()));
                }
                cur.clear();
                sign = -1;
            }
            other => cur.push(other),
        }
    }
    if !cur.trim().is_empty() {
        tokens.push((sign, cur.trim().to_string()));
    }
    if tokens.is_empty() {
        return None;
    }

    let mut base: Option<X86Reg> = None;
    let mut index: Option<X86Reg> = None;
    let mut scale: u32 = 1;
    let mut address_size = if has_addr32 { 4 } else { 8 };
    let mut rip_relative = false;
    let mut displacement: i64 = 0;
    for (sign, tok) in tokens {
        // index*scale form
        if let Some((r_tok, scale_tok)) = tok.split_once('*') {
            let r_tok = r_tok.trim();
            let scale_tok = scale_tok.trim();
            let (r, width) = parse_reg(r_tok)?;
            address_size = width;
            let s: u32 = scale_tok.parse().ok()?;
            if index.is_some() {
                return None;
            }
            index = Some(r);
            scale = s;
            continue;
        }
        if tok == "rip" {
            rip_relative = true;
            continue;
        }
        if let Some((r, width)) = parse_reg(&tok) {
            address_size = width;
            if base.is_none() {
                base = Some(r);
            } else if index.is_none() {
                index = Some(r);
                scale = 1;
            } else {
                return None;
            }
            continue;
        }
        // treat as a displacement literal
        if let Some(v) = parse_imm(&tok) {
            displacement = displacement.wrapping_add(sign.wrapping_mul(v as i64));
            continue;
        }
        return None;
    }

    Some(MemOperand {
        segment,
        base,
        index,
        scale,
        rip_relative,
        displacement,
        address_size,
        size: size_hint.unwrap_or(8),
    })
}

fn is_jcc(mnem: &str) -> bool {
    matches!(
        mnem,
        "jo" | "jno"
            | "jb"
            | "jae"
            | "je"
            | "jne"
            | "jbe"
            | "ja"
            | "js"
            | "jns"
            | "jp"
            | "jnp"
            | "jl"
            | "jge"
            | "jle"
            | "jg"
            | "jz"
            | "jnz"
    )
}

/// True for `cmovcc` mnemonics — `cmove`, `cmovne`, `cmovl`, …
fn is_cmov(mnem: &str) -> bool {
    if let Some(rest) = mnem.strip_prefix("cmov") {
        matches!(
            rest,
            "o" | "no"
                | "b"
                | "ae"
                | "e"
                | "ne"
                | "be"
                | "a"
                | "s"
                | "ns"
                | "p"
                | "np"
                | "l"
                | "ge"
                | "le"
                | "g"
                | "z"
                | "nz"
        )
    } else {
        false
    }
}

/// True for `setcc` byte-destination flag captures.
fn is_setcc(mnem: &str) -> bool {
    if let Some(rest) = mnem.strip_prefix("set") {
        matches!(
            rest,
            "o" | "no"
                | "b"
                | "ae"
                | "e"
                | "ne"
                | "be"
                | "a"
                | "s"
                | "ns"
                | "p"
                | "np"
                | "l"
                | "ge"
                | "le"
                | "g"
                | "z"
                | "nz"
        )
    } else {
        false
    }
}

/// Convert a `jcc` mnemonic into the flag combination that drives it. Returns
/// a sequence of ops producing a 1-byte bool in a fresh unique varnode, plus
/// the varnode itself. The predicate is tested over all combinations of the
/// five status flags it consumes; correctness still depends on producer flags.
fn jcc_condition(mnem: &str, unique_id: &mut u64) -> (Vec<PcodeOp>, Varnode) {
    let mut ops = Vec::new();
    let out = Varnode::unique(*unique_id, 1);
    *unique_id += 1;
    // Prime each condition with the semantically relevant flag(s). Where a
    // condition needs a compound test (e.g. `jbe` = CF|ZF), emit a BoolOr.
    match mnem {
        "je" | "jz" => {
            ops.push(PcodeOp::new(OpCode::Copy, Some(out.clone()), vec![zf()]).with_note(mnem));
        }
        "jne" | "jnz" => {
            ops.push(
                PcodeOp::new(OpCode::BoolNegate, Some(out.clone()), vec![zf()]).with_note(mnem),
            );
        }
        "jb" => {
            ops.push(PcodeOp::new(OpCode::Copy, Some(out.clone()), vec![cf()]).with_note(mnem));
        }
        "jae" => {
            ops.push(
                PcodeOp::new(OpCode::BoolNegate, Some(out.clone()), vec![cf()]).with_note(mnem),
            );
        }
        "jbe" => {
            ops.push(
                PcodeOp::new(OpCode::BoolOr, Some(out.clone()), vec![cf(), zf()]).with_note(mnem),
            );
        }
        "ja" => {
            let mid = Varnode::unique(*unique_id, 1);
            *unique_id += 1;
            ops.push(PcodeOp::new(
                OpCode::BoolOr,
                Some(mid.clone()),
                vec![cf(), zf()],
            ));
            ops.push(
                PcodeOp::new(OpCode::BoolNegate, Some(out.clone()), vec![mid]).with_note(mnem),
            );
        }
        "js" => {
            ops.push(PcodeOp::new(OpCode::Copy, Some(out.clone()), vec![sf()]).with_note(mnem));
        }
        "jns" => {
            ops.push(
                PcodeOp::new(OpCode::BoolNegate, Some(out.clone()), vec![sf()]).with_note(mnem),
            );
        }
        "jo" => {
            ops.push(PcodeOp::new(OpCode::Copy, Some(out.clone()), vec![of()]).with_note(mnem));
        }
        "jno" => {
            ops.push(
                PcodeOp::new(OpCode::BoolNegate, Some(out.clone()), vec![of()]).with_note(mnem),
            );
        }
        "jp" => {
            ops.push(PcodeOp::new(OpCode::Copy, Some(out.clone()), vec![pf()]).with_note(mnem));
        }
        "jnp" => {
            ops.push(
                PcodeOp::new(OpCode::BoolNegate, Some(out.clone()), vec![pf()]).with_note(mnem),
            );
        }
        "jl" | "jge" | "jle" | "jg" => {
            // Signed conditions all reduce to SF ⊕ OF (± ZF). Model with a
            // fresh IntNotEqual on sf/of; refine later with actual XOR when
            // we introduce more flag algebra.
            let sfof = Varnode::unique(*unique_id, 1);
            *unique_id += 1;
            ops.push(PcodeOp::new(
                OpCode::IntNotEqual,
                Some(sfof.clone()),
                vec![sf(), of()],
            ));
            match mnem {
                "jl" => {
                    ops.push(
                        PcodeOp::new(OpCode::Copy, Some(out.clone()), vec![sfof]).with_note(mnem),
                    );
                }
                "jge" => {
                    ops.push(
                        PcodeOp::new(OpCode::BoolNegate, Some(out.clone()), vec![sfof])
                            .with_note(mnem),
                    );
                }
                "jle" => {
                    ops.push(
                        PcodeOp::new(OpCode::BoolOr, Some(out.clone()), vec![sfof, zf()])
                            .with_note(mnem),
                    );
                }
                "jg" => {
                    let m = Varnode::unique(*unique_id, 1);
                    *unique_id += 1;
                    ops.push(PcodeOp::new(
                        OpCode::BoolOr,
                        Some(m.clone()),
                        vec![sfof, zf()],
                    ));
                    ops.push(
                        PcodeOp::new(OpCode::BoolNegate, Some(out.clone()), vec![m])
                            .with_note(mnem),
                    );
                }
                _ => unreachable!(),
            }
        }
        _ => {
            // Fallback: treat as opaque bool.
            ops.push(PcodeOp::unimplemented(format!("condition:{mnem}")));
        }
    }
    (ops, out)
}

/// Lift builder that tracks the unique-varnode counter across ops in one
/// instruction so successive memory operands / compound conditions get fresh
/// ids without recycling.
#[derive(Default)]
struct LiftCtx {
    unique_id: u64,
}

impl LiftCtx {
    fn take_unique(&mut self, size: u32) -> Varnode {
        let v = Varnode::unique(self.unique_id, size);
        self.unique_id += 1;
        v
    }
}

fn mem_address_ops(
    ctx: &mut LiftCtx,
    mem: &MemOperand,
    insn_addr: u64,
    insn_len: u8,
) -> (Vec<PcodeOp>, Varnode) {
    let (mut ops, ea) = linear_address_ops(ctx, mem, insn_addr, insn_len);
    let base = match mem.segment.as_deref() {
        Some("fs") => seg_off::FS,
        Some("gs") => seg_off::GS,
        _ => return (ops, ea),
    };
    let out = ctx.take_unique(8);
    ops.push(PcodeOp::new(
        OpCode::IntAdd,
        Some(out.clone()),
        vec![Varnode::register(base, 8), ea],
    ));
    (ops, out)
}

fn linear_address_ops(
    ctx: &mut LiftCtx,
    mem: &MemOperand,
    insn_addr: u64,
    insn_len: u8,
) -> (Vec<PcodeOp>, Varnode) {
    let mut ops = Vec::new();
    let addr_size = mem.address_size;
    if mem.rip_relative {
        let effective = insn_addr
            .wrapping_add(insn_len as u64)
            .wrapping_add(mem.displacement as u64);
        let out = ctx.take_unique(addr_size);
        ops.push(PcodeOp::new(
            OpCode::Copy,
            Some(out.clone()),
            vec![Varnode::constant(effective, addr_size)],
        ));
        return (ops, out);
    }

    // Start from `base` (or 0 if absent).
    let mut running = mem
        .base
        .map(|r| r.as_varnode(addr_size))
        .unwrap_or_else(|| Varnode::constant(0, addr_size));

    // Fold in `index * scale` when present. Use PTRADD so type recovery can
    // tell an "array index" from a plain byte offset.
    if let Some(index_reg) = mem.index {
        let idx = index_reg.as_varnode(addr_size);
        let idx_term = if mem.scale == 1 {
            idx
        } else {
            let scaled = ctx.take_unique(addr_size);
            ops.push(PcodeOp::new(
                OpCode::IntMult,
                Some(scaled.clone()),
                vec![idx, Varnode::constant(mem.scale as u64, addr_size)],
            ));
            scaled
        };
        let combined = ctx.take_unique(addr_size);
        ops.push(PcodeOp::new(
            OpCode::Ptradd,
            Some(combined.clone()),
            vec![running, idx_term],
        ));
        running = combined;
    }

    let effective = if mem.displacement == 0 {
        running
    } else {
        let out = ctx.take_unique(addr_size);
        ops.push(PcodeOp::new(
            OpCode::IntAdd,
            Some(out.clone()),
            vec![
                running,
                Varnode::constant(mem.displacement as u64, addr_size),
            ],
        ));
        out
    };
    if addr_size == 4 {
        let out = ctx.take_unique(8);
        ops.push(PcodeOp::new(
            OpCode::IntZExt,
            Some(out.clone()),
            vec![effective],
        ));
        (ops, out)
    } else {
        (ops, effective)
    }
}

fn load_from(
    ctx: &mut LiftCtx,
    mem: &MemOperand,
    size: u32,
    insn_addr: u64,
    insn_len: u8,
) -> (Vec<PcodeOp>, Varnode) {
    let (mut ops, addr) = mem_address_ops(ctx, mem, insn_addr, insn_len);
    let out = ctx.take_unique(size);
    ops.push(PcodeOp::new(OpCode::Load, Some(out.clone()), vec![addr]));
    (ops, out)
}

fn store_to(
    ctx: &mut LiftCtx,
    mem: &MemOperand,
    value: Varnode,
    insn_addr: u64,
    insn_len: u8,
) -> Vec<PcodeOp> {
    let (mut ops, addr) = mem_address_ops(ctx, mem, insn_addr, insn_len);
    ops.push(PcodeOp::new(OpCode::Store, None, vec![addr, value]));
    ops
}

fn zsp_ops(ctx: &mut LiftCtx, result: &Varnode) -> Vec<PcodeOp> {
    let result = result.clone();
    let zero = Varnode::constant(0, result.size);
    let mut ops = vec![
        PcodeOp::new(
            OpCode::IntEqual,
            Some(zf()),
            vec![result.clone(), zero.clone()],
        ),
        PcodeOp::new(
            OpCode::IntSLess,
            Some(sf()),
            vec![result.clone(), zero.clone()],
        ),
    ];

    // PF is even parity of the low result byte. Fold the byte to one bit.
    let parity = ctx.take_unique(1);
    ops.push(PcodeOp::new(
        OpCode::Subpiece,
        Some(parity.clone()),
        vec![result.clone(), Varnode::constant(0, 1)],
    ));
    for shift in [4u64, 2, 1] {
        let folded = ctx.take_unique(1);
        let shifted = ctx.take_unique(1);
        ops.push(PcodeOp::new(
            OpCode::IntRight,
            Some(shifted.clone()),
            vec![parity.clone(), Varnode::constant(shift, 1)],
        ));
        ops.push(PcodeOp::new(
            OpCode::IntXor,
            Some(folded.clone()),
            vec![parity.clone(), shifted],
        ));
        ops.push(PcodeOp::new(
            OpCode::Copy,
            Some(parity.clone()),
            vec![folded],
        ));
    }
    let low_bit = ctx.take_unique(1);
    ops.push(PcodeOp::new(
        OpCode::IntAnd,
        Some(low_bit.clone()),
        vec![parity, Varnode::constant(1, 1)],
    ));
    ops.push(PcodeOp::new(
        OpCode::IntEqual,
        Some(pf()),
        vec![low_bit, Varnode::constant(0, 1)],
    ));
    ops
}

/// Emit the six arithmetic status flags for the scalar ADD/SUB/logical
/// operations. `lhs` and `rhs` must be snapshots taken before `result` is
/// written (register operands otherwise alias the destination in SSA).
fn lift_scalar_status_flags(
    ctx: &mut LiftCtx,
    lhs: Varnode,
    rhs: Varnode,
    result: Varnode,
    opcode: OpCode,
) -> Vec<PcodeOp> {
    lift_scalar_status_flags_with_carry(ctx, lhs, rhs, result, opcode, None)
}

fn lift_scalar_status_flags_with_carry(
    ctx: &mut LiftCtx,
    lhs: Varnode,
    rhs: Varnode,
    result: Varnode,
    opcode: OpCode,
    carry_in: Option<Varnode>,
) -> Vec<PcodeOp> {
    let width = result.size;
    let zero = Varnode::constant(0, width);
    let mut ops = zsp_ops(ctx, &result);

    let logical = matches!(opcode, OpCode::IntAnd | OpCode::IntOr | OpCode::IntXor);
    if logical {
        ops.push(PcodeOp::new(
            OpCode::Copy,
            Some(cf()),
            vec![Varnode::constant(0, 1)],
        ));
        ops.push(PcodeOp::new(
            OpCode::Copy,
            Some(of()),
            vec![Varnode::constant(0, 1)],
        ));
        // AF is architecturally undefined for logical instructions; leave it
        // untouched so consumers do not mistake an invented value for truth.
        return ops;
    }

    let subtract = opcode == OpCode::IntSub;
    let carry = if let Some(cin) = carry_in {
        let partial = ctx.take_unique(width);
        ops.push(PcodeOp::new(
            opcode,
            Some(partial.clone()),
            vec![lhs.clone(), rhs.clone()],
        ));
        let carry_wide = ctx.take_unique(width);
        ops.push(PcodeOp::new(
            OpCode::IntZExt,
            Some(carry_wide.clone()),
            vec![cin],
        ));
        let first = ctx.take_unique(1);
        let second = ctx.take_unique(1);
        if subtract {
            ops.push(PcodeOp::new(
                OpCode::IntLess,
                Some(first.clone()),
                vec![lhs.clone(), rhs.clone()],
            ));
            ops.push(PcodeOp::new(
                OpCode::IntLess,
                Some(second.clone()),
                vec![partial, carry_wide],
            ));
        } else {
            ops.push(PcodeOp::new(
                OpCode::IntLess,
                Some(first.clone()),
                vec![partial.clone(), lhs.clone()],
            ));
            ops.push(PcodeOp::new(
                OpCode::IntLess,
                Some(second.clone()),
                vec![result.clone(), partial],
            ));
        }
        let combined = ctx.take_unique(1);
        ops.push(PcodeOp::new(
            OpCode::BoolOr,
            Some(combined.clone()),
            vec![first, second],
        ));
        combined
    } else {
        let carry = ctx.take_unique(1);
        ops.push(PcodeOp::new(
            OpCode::IntLess,
            Some(carry.clone()),
            if subtract {
                vec![lhs.clone(), rhs.clone()]
            } else {
                vec![result.clone(), lhs.clone()]
            },
        ));
        carry
    };
    ops.push(PcodeOp::new(OpCode::Copy, Some(cf()), vec![carry]));

    // AF = bit 4 of lhs ^ rhs ^ result. For ADD/SUB this is the nibble carry.
    let xor_lr = ctx.take_unique(width);
    ops.push(PcodeOp::new(
        OpCode::IntXor,
        Some(xor_lr.clone()),
        vec![lhs.clone(), rhs.clone()],
    ));
    let xor_all = ctx.take_unique(width);
    ops.push(PcodeOp::new(
        OpCode::IntXor,
        Some(xor_all.clone()),
        vec![xor_lr, result.clone()],
    ));
    let af_bit = ctx.take_unique(width);
    ops.push(PcodeOp::new(
        OpCode::IntAnd,
        Some(af_bit.clone()),
        vec![xor_all, Varnode::constant(0x10, width)],
    ));
    ops.push(PcodeOp::new(
        OpCode::IntNotEqual,
        Some(af()),
        vec![af_bit, zero],
    ));

    // OF uses sign(lhs), sign(rhs), and sign(result); all booleans are 0/1.
    let sign_l = ctx.take_unique(1);
    let sign_r = ctx.take_unique(1);
    let sign_out = ctx.take_unique(1);
    for (out, value) in [(&sign_l, &lhs), (&sign_r, &rhs), (&sign_out, &result)] {
        ops.push(PcodeOp::new(
            OpCode::IntSLess,
            Some(out.clone()),
            vec![value.clone(), Varnode::constant(0, width)],
        ));
    }
    let signs_differ = ctx.take_unique(1);
    let result_differs = ctx.take_unique(1);
    ops.push(PcodeOp::new(
        OpCode::IntNotEqual,
        Some(signs_differ.clone()),
        vec![sign_l.clone(), sign_r],
    ));
    ops.push(PcodeOp::new(
        OpCode::IntNotEqual,
        Some(result_differs.clone()),
        vec![sign_l, sign_out],
    ));
    let overflow_first = if subtract {
        signs_differ
    } else {
        let same_sign = ctx.take_unique(1);
        ops.push(PcodeOp::new(
            OpCode::BoolNegate,
            Some(same_sign.clone()),
            vec![signs_differ],
        ));
        same_sign
    };
    let overflow = ctx.take_unique(1);
    ops.push(PcodeOp::new(
        OpCode::BoolAnd,
        Some(overflow.clone()),
        vec![overflow_first, result_differs],
    ));
    ops.push(PcodeOp::new(OpCode::Copy, Some(of()), vec![overflow]));
    ops
}

const RFLAGS_BITS: [(u64, u64); 7] = [
    (flag_off::CF, 0),
    (flag_off::PF, 2),
    (flag_off::AF, 4),
    (flag_off::ZF, 6),
    (flag_off::SF, 7),
    (flag_off::DF, 10),
    (flag_off::OF, 11),
];

/// PUSHF pushes the modeled status/direction flags. Bit 1 (always set) and IF
/// (assumed set, as in user mode) are constants; TF/AC/NT/IOPL/ID are not modeled.
fn lift_pushf(ctx: &mut LiftCtx) -> Vec<PcodeOp> {
    let mut ops = Vec::new();
    let mut acc = Varnode::constant(0x202, 8);
    for (flag, bit) in RFLAGS_BITS {
        let wide = ctx.take_unique(8);
        let shifted = ctx.take_unique(8);
        let next = ctx.take_unique(8);
        ops.push(PcodeOp::new(
            OpCode::IntZExt,
            Some(wide.clone()),
            vec![vn_flag(flag)],
        ));
        ops.push(PcodeOp::new(
            OpCode::IntLeft,
            Some(shifted.clone()),
            vec![wide, Varnode::constant(bit, 1)],
        ));
        ops.push(PcodeOp::new(
            OpCode::IntOr,
            Some(next.clone()),
            vec![acc, shifted],
        ));
        acc = next;
    }
    ops.push(PcodeOp::new(OpCode::Push, None, vec![acc]).with_note("pushfq"));
    ops
}

fn lift_popf(ctx: &mut LiftCtx) -> Vec<PcodeOp> {
    let value = ctx.take_unique(8);
    let mut ops = vec![PcodeOp::new(OpCode::Pop, Some(value.clone()), vec![]).with_note("popfq")];
    for (flag, bit) in RFLAGS_BITS {
        let shifted = ctx.take_unique(8);
        let masked = ctx.take_unique(8);
        ops.push(PcodeOp::new(
            OpCode::IntRight,
            Some(shifted.clone()),
            vec![value.clone(), Varnode::constant(bit, 1)],
        ));
        ops.push(PcodeOp::new(
            OpCode::IntAnd,
            Some(masked.clone()),
            vec![shifted, Varnode::constant(1, 8)],
        ));
        ops.push(PcodeOp::new(
            OpCode::Subpiece,
            Some(vn_flag(flag)),
            vec![masked, Varnode::constant(0, 1)],
        ));
    }
    ops
}

const AH_FLAG_BITS: [(u64, u64); 5] = [
    (flag_off::CF, 0),
    (flag_off::PF, 2),
    (flag_off::AF, 4),
    (flag_off::ZF, 6),
    (flag_off::SF, 7),
];

fn lift_lahf(ctx: &mut LiftCtx) -> Vec<PcodeOp> {
    let mut ops = Vec::new();
    let mut acc = Varnode::constant(2, 1);
    for (flag, bit) in AH_FLAG_BITS {
        let shifted = ctx.take_unique(1);
        let next = ctx.take_unique(1);
        ops.push(PcodeOp::new(
            OpCode::IntLeft,
            Some(shifted.clone()),
            vec![vn_flag(flag), Varnode::constant(bit, 1)],
        ));
        ops.push(PcodeOp::new(
            OpCode::IntOr,
            Some(next.clone()),
            vec![acc, shifted],
        ));
        acc = next;
    }
    ops.extend(write_high_byte(ctx, X86Reg::Ah, acc));
    ops
}

fn lift_sahf(ctx: &mut LiftCtx) -> Vec<PcodeOp> {
    let ah = X86Reg::Ah.as_varnode(1);
    let mut ops = vec![read_high_byte(X86Reg::Ah)];
    for (flag, bit) in AH_FLAG_BITS {
        let shifted = ctx.take_unique(1);
        ops.push(PcodeOp::new(
            OpCode::IntRight,
            Some(shifted.clone()),
            vec![ah.clone(), Varnode::constant(bit, 1)],
        ));
        ops.push(PcodeOp::new(
            OpCode::IntAnd,
            Some(vn_flag(flag)),
            vec![shifted, Varnode::constant(1, 1)],
        ));
    }
    ops
}

/// MOVS/CMPS/STOS/LODS/SCAS with optional REP/REPE/REPNE. A repeated string
/// instruction is modeled as the architectural loop: test the count, run one
/// element, decrement the count, test ZF for CMPS/SCAS, and branch back to the
/// instruction itself.
fn lift_string(ctx: &mut LiftCtx, insn: &Instruction) -> Option<Vec<PcodeOp>> {
    if !(insn.operands.is_empty() || insn.operands == "addr32") {
        return None;
    }
    let mnem = insn.mnemonic.as_str();
    let (rep, name) = if let Some(r) = mnem.strip_prefix("repne ") {
        (Some(false), r)
    } else if let Some(r) = mnem
        .strip_prefix("repe ")
        .or_else(|| mnem.strip_prefix("rep "))
    {
        (Some(true), r)
    } else {
        (None, mnem)
    };
    if name.len() < 5 || !name.is_char_boundary(name.len() - 1) {
        return None;
    }
    let (base, sfx) = name.split_at(name.len() - 1);
    let width: u32 = match sfx {
        "b" => 1,
        "w" => 2,
        "d" => 4,
        "q" => 8,
        _ => return None,
    };
    if !matches!(base, "movs" | "cmps" | "stos" | "lods" | "scas") {
        return None;
    }
    let compares = matches!(base, "cmps" | "scas");
    let asz = if insn.operands == "addr32" { 4 } else { 8 };
    let rsi = X86Reg::Rsi.as_varnode(asz);
    let rdi = X86Reg::Rdi.as_varnode(asz);
    let rcx = X86Reg::Rcx.as_varnode(asz);
    let next = insn.address.wrapping_add(u64::from(insn.length));
    let mut ops = Vec::new();

    if rep.is_some() {
        let done = ctx.take_unique(1);
        ops.push(PcodeOp::new(
            OpCode::IntEqual,
            Some(done.clone()),
            vec![rcx.clone(), Varnode::constant(0, asz)],
        ));
        ops.push(PcodeOp::new(
            OpCode::CBranch,
            None,
            vec![done, Varnode::constant(next, 8)],
        ));
    }

    let direction = ctx.take_unique(8);
    let scaled = ctx.take_unique(8);
    let step8 = ctx.take_unique(8);
    ops.push(PcodeOp::new(
        OpCode::IntZExt,
        Some(direction.clone()),
        vec![df()],
    ));
    ops.push(PcodeOp::new(
        OpCode::IntMult,
        Some(scaled.clone()),
        vec![
            direction,
            Varnode::constant((2 * u64::from(width)).wrapping_neg(), 8),
        ],
    ));
    ops.push(PcodeOp::new(
        OpCode::IntAdd,
        Some(step8.clone()),
        vec![scaled, Varnode::constant(u64::from(width), 8)],
    ));
    let step = if asz == 8 {
        step8
    } else {
        let narrow = ctx.take_unique(asz);
        ops.push(PcodeOp::new(
            OpCode::Subpiece,
            Some(narrow.clone()),
            vec![step8, Varnode::constant(0, 1)],
        ));
        narrow
    };
    let linear = |ctx: &mut LiftCtx, ops: &mut Vec<PcodeOp>, reg: &Varnode| -> Varnode {
        if asz == 8 {
            return reg.clone();
        }
        let wide = ctx.take_unique(8);
        ops.push(PcodeOp::new(
            OpCode::IntZExt,
            Some(wide.clone()),
            vec![reg.clone()],
        ));
        wide
    };
    let acc = X86Reg::Rax.as_varnode(width);

    let mut touched_si = false;
    let mut touched_di = false;
    match base {
        "movs" | "cmps" => {
            let sa = linear(ctx, &mut ops, &rsi);
            let da = linear(ctx, &mut ops, &rdi);
            let a = ctx.take_unique(width);
            ops.push(PcodeOp::new(OpCode::Load, Some(a.clone()), vec![sa]));
            if base == "movs" {
                ops.push(PcodeOp::new(OpCode::Store, None, vec![da, a]).with_note(mnem));
            } else {
                let b = ctx.take_unique(width);
                let diff = ctx.take_unique(width);
                ops.push(PcodeOp::new(OpCode::Load, Some(b.clone()), vec![da]));
                ops.push(PcodeOp::new(
                    OpCode::IntSub,
                    Some(diff.clone()),
                    vec![a.clone(), b.clone()],
                ));
                ops.extend(lift_scalar_status_flags(ctx, a, b, diff, OpCode::IntSub));
            }
            touched_si = true;
            touched_di = true;
        }
        "stos" => {
            let da = linear(ctx, &mut ops, &rdi);
            ops.push(PcodeOp::new(OpCode::Store, None, vec![da, acc]).with_note(mnem));
            touched_di = true;
        }
        "lods" => {
            let sa = linear(ctx, &mut ops, &rsi);
            ops.push(PcodeOp::new(OpCode::Load, Some(acc), vec![sa]).with_note(mnem));
            touched_si = true;
        }
        _ => {
            let da = linear(ctx, &mut ops, &rdi);
            let a = ctx.take_unique(width);
            let b = ctx.take_unique(width);
            let diff = ctx.take_unique(width);
            ops.push(PcodeOp::new(OpCode::Copy, Some(a.clone()), vec![acc]));
            ops.push(PcodeOp::new(OpCode::Load, Some(b.clone()), vec![da]));
            ops.push(PcodeOp::new(
                OpCode::IntSub,
                Some(diff.clone()),
                vec![a.clone(), b.clone()],
            ));
            ops.extend(lift_scalar_status_flags(ctx, a, b, diff, OpCode::IntSub));
            touched_di = true;
        }
    }
    for (touched, reg) in [(touched_si, &rsi), (touched_di, &rdi)] {
        if touched {
            ops.push(PcodeOp::new(
                OpCode::IntAdd,
                Some(reg.clone()),
                vec![reg.clone(), step.clone()],
            ));
        }
    }

    if let Some(equal) = rep {
        ops.push(PcodeOp::new(
            OpCode::IntSub,
            Some(rcx.clone()),
            vec![rcx, Varnode::constant(1, asz)],
        ));
        if compares {
            let stop = ctx.take_unique(1);
            ops.push(PcodeOp::new(
                if equal {
                    OpCode::BoolNegate
                } else {
                    OpCode::Copy
                },
                Some(stop.clone()),
                vec![zf()],
            ));
            ops.push(PcodeOp::new(
                OpCode::CBranch,
                None,
                vec![stop, Varnode::constant(next, 8)],
            ));
        }
        ops.push(PcodeOp::new(
            OpCode::Branch,
            None,
            vec![Varnode::constant(insn.address, 8)],
        ));
    }
    Some(ops)
}

/// Lift a single decoded instruction to zero or more pcode-like ops.
///
/// Anything unhandled returns `[OpCode::Unimplemented]` with the original
/// mnemonic in the note so Stage-0 keeps its scaffolding while lift coverage
/// catches up.
pub fn lift_instruction(insn: &Instruction) -> Vec<PcodeOp> {
    let mut ctx = LiftCtx::default();
    lift_with_ctx(&mut ctx, insn)
}

fn high_byte_slot(name: &str) -> Option<X86Reg> {
    match name.trim() {
        "ah" => Some(X86Reg::Ah),
        "ch" => Some(X86Reg::Ch),
        "dh" => Some(X86Reg::Dh),
        "bh" => Some(X86Reg::Bh),
        _ => None,
    }
}

fn parent_of(slot: X86Reg) -> X86Reg {
    match slot {
        X86Reg::Ah => X86Reg::Rax,
        X86Reg::Ch => X86Reg::Rcx,
        X86Reg::Dh => X86Reg::Rdx,
        _ => X86Reg::Rbx,
    }
}

fn read_high_byte(slot: X86Reg) -> PcodeOp {
    PcodeOp::new(
        OpCode::Subpiece,
        Some(slot.as_varnode(1)),
        vec![parent_of(slot).as_varnode(8), Varnode::constant(1, 1)],
    )
}

fn write_high_byte(ctx: &mut LiftCtx, slot: X86Reg, value: Varnode) -> Vec<PcodeOp> {
    let parent = parent_of(slot).as_varnode(8);
    let wide = ctx.take_unique(8);
    let shifted = ctx.take_unique(8);
    let kept = ctx.take_unique(8);
    vec![
        PcodeOp::new(OpCode::IntZExt, Some(wide.clone()), vec![value]),
        PcodeOp::new(
            OpCode::IntLeft,
            Some(shifted.clone()),
            vec![wide, Varnode::constant(8, 1)],
        ),
        PcodeOp::new(
            OpCode::IntAnd,
            Some(kept.clone()),
            vec![parent.clone(), Varnode::constant(0xffff_ffff_ffff_00ff, 8)],
        ),
        PcodeOp::new(OpCode::IntOr, Some(parent), vec![kept, shifted]),
    ]
}

fn lift_with_ctx(ctx: &mut LiftCtx, insn: &Instruction) -> Vec<PcodeOp> {
    let parts = split_operands(&insn.operands);
    let slots: Vec<Option<X86Reg>> = parts.iter().map(|p| high_byte_slot(p)).collect();
    if slots.iter().all(Option::is_none) {
        return lift_body(ctx, insn);
    }
    let mut ops = Vec::new();
    for slot in slots.iter().flatten() {
        ops.push(read_high_byte(*slot));
    }
    ops.extend(lift_body(ctx, insn));
    let writes_first = !matches!(insn.mnemonic.as_str(), "cmp" | "test" | "push");
    for (i, slot) in slots.iter().enumerate() {
        let Some(slot) = slot else { continue };
        if (i == 0 && writes_first) || (i == 1 && insn.mnemonic == "xchg") {
            ops.extend(write_high_byte(ctx, *slot, slot.as_varnode(1)));
        }
    }
    ops
}

fn lift_body(ctx: &mut LiftCtx, insn: &Instruction) -> Vec<PcodeOp> {
    let mnem = insn.mnemonic.as_str();
    let parts = split_operands(&insn.operands);
    let addr = insn.address;
    let len = insn.length;

    if let Some(ops) = lift_string(ctx, insn) {
        return ops;
    }

    if mnem == "imul" && parts.len() >= 2 {
        if let Some(ops) = lift_imul_multi(ctx, &parts, addr, len) {
            return ops;
        }
    }

    if let Some(ops) = x87::try_lift(ctx, insn) {
        return ops;
    }
    if let Some(ops) = vector::try_lift(ctx, insn) {
        return ops;
    }

    match mnem {
        "nop" | "endbr64" | "endbr32" => {
            return vec![PcodeOp::new(OpCode::Nop, None, vec![]).with_note(mnem)];
        }
        // Architectural traps: model as a Trap opcode so SSA/structure knows
        // the block has a side effect but never treats the value as
        // "unimplemented / fabricated".
        "int3" | "hlt" | "ud2" => {
            return vec![PcodeOp::new(OpCode::Trap, None, vec![]).with_note(mnem)];
        }
        // CDQ/CQO/CBW/CWDE/CDQE — treat as a controlled sign-extension of the
        // accumulator into rdx:rax (CDQ/CQO) or eax (CBW/CWDE/CDQE). Model
        // as an explicit sign-extend copy; SSA/DCE will drop when unused.
        "cdq" | "cqo" => {
            let width = if mnem == "cqo" { 8 } else { 4 };
            let rax = X86Reg::Rax.as_varnode(width);
            let rdx = X86Reg::Rdx.as_varnode(width);
            return vec![PcodeOp::new(
                OpCode::IntSRight,
                Some(rdx),
                vec![rax, Varnode::constant(u64::from(width) * 8 - 1, 1)],
            )
            .with_note(mnem)];
        }
        "cwde" | "cdqe" | "cbw" => {
            let (src_w, dst_w) = match mnem {
                "cbw" => (1u32, 2u32),
                "cwde" => (2u32, 4u32),
                "cdqe" => (4u32, 8u32),
                _ => unreachable!(),
            };
            let src = X86Reg::Rax.as_varnode(src_w);
            let dst = X86Reg::Rax.as_varnode(dst_w);
            return vec![PcodeOp::new(OpCode::IntSExt, Some(dst), vec![src]).with_note(mnem)];
        }
        "bswap" => {
            if let Some(first) = parts.first() {
                if let Some((reg, size)) = parse_reg(first) {
                    let vn = reg.as_varnode(size);
                    // Model as opaque "byte-swap"; kept as an IntXor-with-self
                    // marker so we don't fabricate arithmetic. Downstream
                    // Stage-1 emit will print a `bswap(x)` builtin call.
                    return vec![PcodeOp::new(OpCode::Cast, Some(vn.clone()), vec![vn])
                        .with_note(format!("bswap {first}"))];
                }
            }
        }
        "pushfq" => return lift_pushf(ctx),
        "popfq" => return lift_popf(ctx),
        "syscall" => {
            // Modeled as an indirect call for now (result in rax after).
            return vec![PcodeOp::new(OpCode::CallInd, None, vec![]).with_note("syscall")];
        }
        "cpuid" => {
            // Reads eax/ecx, writes eax/ebx/ecx/edx. Represent as a Trap-
            // like opaque so we don't invent a value.
            return vec![PcodeOp::new(OpCode::Trap, None, vec![]).with_note("cpuid")];
        }
        "leave" => {
            // rsp = rbp; rbp = pop
            let rsp = X86Reg::Rsp.as_varnode(8);
            let rbp = X86Reg::Rbp.as_varnode(8);
            return vec![
                PcodeOp::new(OpCode::Copy, Some(rsp.clone()), vec![rbp.clone()]).with_note("leave"),
                PcodeOp::new(OpCode::Pop, Some(rbp), vec![]).with_note("leave"),
            ];
        }
        "pause" => {
            return vec![PcodeOp::new(OpCode::Nop, None, vec![]).with_note("pause")];
        }
        "clc" => {
            return vec![PcodeOp::new(
                OpCode::Copy,
                Some(cf()),
                vec![Varnode::constant(0, 1)],
            )]
        }
        "stc" => {
            return vec![PcodeOp::new(
                OpCode::Copy,
                Some(cf()),
                vec![Varnode::constant(1, 1)],
            )]
        }
        "cmc" => return vec![PcodeOp::new(OpCode::BoolNegate, Some(cf()), vec![cf()])],
        "cld" => {
            return vec![PcodeOp::new(
                OpCode::Copy,
                Some(df()),
                vec![Varnode::constant(0, 1)],
            )]
        }
        "std" => {
            return vec![PcodeOp::new(
                OpCode::Copy,
                Some(df()),
                vec![Varnode::constant(1, 1)],
            )]
        }
        "lahf" => return lift_lahf(ctx),
        "sahf" => return lift_sahf(ctx),
        "xchg" => {
            if parts.len() >= 2 {
                if let (Some((a, asz)), Some((b, bsz))) =
                    (parse_reg(parts[0]), parse_reg(parts[1]))
                {
                    let sz = asz.min(bsz);
                    let va = a.as_varnode(sz);
                    let vb = b.as_varnode(sz);
                    let tmp = ctx.take_unique(sz);
                    return vec![
                        PcodeOp::new(OpCode::Copy, Some(tmp.clone()), vec![va.clone()]),
                        PcodeOp::new(OpCode::Copy, Some(va), vec![vb.clone()]),
                        PcodeOp::new(OpCode::Copy, Some(vb), vec![tmp])
                            .with_note(format!("xchg {}", insn.operands)),
                    ];
                }
            }
        }
        "push" => {
            if let Some(first) = parts.first() {
                if let Some((reg, size)) = parse_reg(first) {
                    return vec![PcodeOp::new(OpCode::Push, None, vec![reg.as_varnode(size)])
                        .with_note(format!("push {}", insn.operands))];
                }
                if let Some(imm) = parse_imm(first) {
                    return vec![
                        PcodeOp::new(OpCode::Push, None, vec![Varnode::constant(imm, 8)])
                            .with_note(format!("push {}", insn.operands)),
                    ];
                }
                if let Some(mem) = parse_mem(first) {
                    let (mut ops, val) = load_from(ctx, &mem, mem.size, addr, len);
                    ops.push(
                        PcodeOp::new(OpCode::Push, None, vec![val])
                            .with_note(format!("push {}", insn.operands)),
                    );
                    return ops;
                }
            }
        }
        "pop" => {
            if let Some(first) = parts.first() {
                if let Some((reg, size)) = parse_reg(first) {
                    return vec![
                        PcodeOp::new(OpCode::Pop, Some(reg.as_varnode(size)), vec![])
                            .with_note(format!("pop {}", insn.operands)),
                    ];
                }
                if let Some(mem) = parse_mem(first) {
                    let tmp = ctx.take_unique(mem.size);
                    let mut ops = vec![PcodeOp::new(OpCode::Pop, Some(tmp.clone()), vec![])
                        .with_note(format!("pop {}", insn.operands))];
                    ops.extend(store_to(ctx, &mem, tmp, addr, len));
                    return ops;
                }
            }
        }
        "ret" | "retn" | "retf" => {
            let mut inputs = Vec::new();
            if let Some(imm) = parts.first().and_then(|p| parse_imm(p)) {
                inputs.push(Varnode::constant(imm, 2));
            }
            return vec![PcodeOp::new(OpCode::Return, None, inputs).with_note(mnem)];
        }
        "mov" if parts.len() == 2 => {
            if let Some(ops) = lift_mov(ctx, parts[0], parts[1], addr, len, &insn.operands) {
                return ops;
            }
        }
        // SSE moves / zeroing — continuity for XMM paths (16-byte unique slots).
        "movups" | "movaps" | "movdqa" if parts.len() == 2 => {
            return lift_xmm_move(ctx, parts[0], parts[1], addr, len, mnem, &insn.operands);
        }
        "xorps" | "pxor" if parts.len() == 2 => {
            return lift_xmm_xor(ctx, parts[0], parts[1], mnem, &insn.operands);
        }
        "lea" if parts.len() == 2 => {
            if let Some((dst, dsz)) = parse_reg(parts[0]) {
                if let Some(mem) = parse_mem(parts[1]) {
                    let (mut ops, ea) = linear_address_ops(ctx, &mem, addr, len);
                    ops.push(
                        PcodeOp::new(OpCode::Copy, Some(dst.as_varnode(dsz)), vec![ea])
                            .with_note(format!("lea {}", insn.operands)),
                    );
                    return ops;
                }
            }
        }
        "adc" | "sbb" if parts.len() == 2 => {
            if let Some(ops) = lift_adc_sbb(
                ctx,
                mnem == "sbb",
                parts[0],
                parts[1],
                addr,
                len,
                &insn.operands,
            ) {
                return ops;
            }
        }
        "add" | "sub" | "and" | "or" | "xor" if parts.len() == 2 => {
            if mnem == "xor" && parts[0].eq_ignore_ascii_case(parts[1]) {
                if let Some((reg, size)) = parse_reg(parts[0]) {
                    let dst = reg.as_varnode(size);
                    let zero = Varnode::constant(0, size);
                    let mut ops = vec![PcodeOp::new(
                        OpCode::IntXor,
                        Some(dst.clone()),
                        vec![dst.clone(), dst],
                    )];
                    ops.extend(lift_scalar_status_flags(
                        ctx,
                        zero.clone(),
                        zero.clone(),
                        zero,
                        OpCode::IntXor,
                    ));
                    return ops;
                }
            }
            let opcode = match mnem {
                "add" => OpCode::IntAdd,
                "sub" => OpCode::IntSub,
                "and" => OpCode::IntAnd,
                "or" => OpCode::IntOr,
                "xor" => OpCode::IntXor,
                _ => unreachable!(),
            };
            if let Some(ops) =
                lift_binop(ctx, opcode, parts[0], parts[1], addr, len, &insn.operands)
            {
                return ops;
            }
        }
        "cmp" | "test" if parts.len() == 2 => {
            let opcode = if mnem == "cmp" {
                OpCode::IntSub
            } else {
                OpCode::IntAnd
            };
            if let Some(ops) = lift_cmp_like(
                ctx,
                opcode,
                parts[0],
                parts[1],
                addr,
                len,
                mnem,
                &insn.operands,
            ) {
                return ops;
            }
        }
        "inc" | "dec" if parts.len() == 1 => {
            if let Some((reg, size)) = parse_reg(parts[0]) {
                let dst = reg.as_varnode(size);
                let lhs = ctx.take_unique(size);
                let one = Varnode::constant(1, size);
                let opcode = if mnem == "inc" {
                    OpCode::IntAdd
                } else {
                    OpCode::IntSub
                };
                let mut ops = vec![
                    PcodeOp::new(OpCode::Copy, Some(lhs.clone()), vec![dst.clone()]),
                    PcodeOp::new(opcode, Some(dst.clone()), vec![lhs.clone(), one.clone()])
                        .with_note(format!("{} {}", mnem, insn.operands)),
                ];
                let mut flags = lift_scalar_status_flags(ctx, lhs, one, dst, opcode);
                flags.retain(|op| op.output.as_ref().map(|v| v.offset) != Some(flag_off::CF));
                ops.extend(flags);
                return ops;
            }
        }
        "neg" if parts.len() == 1 => {
            if let Some((reg, size)) = parse_reg(parts[0]) {
                let dst = reg.as_varnode(size);
                let rhs = ctx.take_unique(size);
                let zero = Varnode::constant(0, size);
                let mut ops = vec![
                    PcodeOp::new(OpCode::Copy, Some(rhs.clone()), vec![dst.clone()]),
                    PcodeOp::new(OpCode::IntNegate, Some(dst.clone()), vec![rhs.clone()])
                        .with_note(format!("neg {}", insn.operands)),
                ];
                ops.extend(lift_scalar_status_flags(
                    ctx,
                    zero,
                    rhs,
                    dst,
                    OpCode::IntSub,
                ));
                return ops;
            }
        }
        "not" if parts.len() == 1 => {
            if let Some((reg, size)) = parse_reg(parts[0]) {
                let dst = reg.as_varnode(size);
                return vec![PcodeOp::new(OpCode::IntNot, Some(dst.clone()), vec![dst])
                    .with_note(format!("not {}", insn.operands))];
            }
        }
        "shl" | "shr" | "sar" if parts.len() == 2 => {
            if let Some(ops) = lift_shift(ctx, mnem, parts[0], parts[1], addr, len) {
                return ops;
            }
        }
        "imul" | "mul" if parts.len() == 2 => {
            if let (Some((dst, dsz)), Some((src, ssz))) = (parse_reg(parts[0]), parse_reg(parts[1]))
            {
                let sz = dsz.min(ssz);
                let dst_vn = dst.as_varnode(sz);
                let src_vn = src.as_varnode(sz);
                let mut ops = vec![PcodeOp::new(
                    OpCode::IntMult,
                    Some(dst_vn.clone()),
                    vec![dst_vn.clone(), src_vn],
                )
                .with_note(format!("{} {}", mnem, insn.operands))];
                ops.push(PcodeOp::unimplemented(
                    "imul: overflow flags are not modeled",
                ));
                return ops;
            }
            if let (Some((dst, dsz)), Some(mem)) = (parse_reg(parts[0]), parse_mem(parts[1])) {
                let (mut ops, val) = load_from(ctx, &mem, dsz, addr, len);
                let dst_vn = dst.as_varnode(dsz);
                ops.push(
                    PcodeOp::new(
                        OpCode::IntMult,
                        Some(dst_vn.clone()),
                        vec![dst_vn.clone(), val],
                    )
                    .with_note(format!("{} {}", mnem, insn.operands)),
                );
                ops.push(PcodeOp::unimplemented(
                    "imul: overflow flags are not modeled",
                ));
                return ops;
            }
        }
        // imul r, r/m, imm  (three-operand form emitted by 0x6B / 0x69)
        "imul" if parts.len() == 3 => {
            if let (Some((dst, dsz)), Some(imm)) = (parse_reg(parts[0]), parse_imm(parts[2])) {
                let src_vn = if let Some((sr, ssz)) = parse_reg(parts[1]) {
                    sr.as_varnode(ssz.min(dsz))
                } else if let Some(mem) = parse_mem(parts[1]) {
                    let (load_ops, v) = load_from(ctx, &mem, dsz, addr, len);
                    let dst_vn = dst.as_varnode(dsz);
                    let mut ops = load_ops;
                    ops.push(
                        PcodeOp::new(
                            OpCode::IntMult,
                            Some(dst_vn.clone()),
                            vec![v, Varnode::constant(imm, dsz)],
                        )
                        .with_note(format!("imul {}", insn.operands)),
                    );
                    ops.push(PcodeOp::unimplemented(
                        "imul: overflow flags are not modeled",
                    ));
                    return ops;
                } else {
                    return vec![PcodeOp::unimplemented(format!("imul {}", insn.operands))];
                };
                let dst_vn = dst.as_varnode(dsz);
                let mut ops = vec![PcodeOp::new(
                    OpCode::IntMult,
                    Some(dst_vn.clone()),
                    vec![src_vn, Varnode::constant(imm, dsz)],
                )
                .with_note(format!("imul {}", insn.operands))];
                ops.push(PcodeOp::unimplemented(
                    "imul: overflow flags are not modeled",
                ));
                return ops;
            }
        }
        // 1-operand imul / mul / div / idiv (F6/F7 group).
        // models these as writing to rax:rdx (rdx:rax) — we
        // conservatively update rax with the low half and drop rdx so
        // Stage-1 doesn't fabricate a phantom def.
        "imul" | "mul" | "idiv" | "div" if parts.len() == 1 => {
            if let Some(ops) = lift_muldiv(ctx, mnem, parts[0], addr, len) {
                return ops;
            }
            return vec![PcodeOp::unimplemented(format!(
                "{mnem} {}: unsupported operand form",
                insn.operands
            ))];
        }
        // CMOVcc r, r/m — modeled as a conditional Copy from source to dst,
        // guarded by the same flag lattice the jcc form uses. We emit the
        // condition once, then a `CBranch`-like predicated Copy using a
        // pair of Copy ops so SSA sees a clear def either way. Since we
        // don't (yet) have `INDIRECT`, materialize as `dst = cond ? src : dst`
        // via `BoolNegate` + two IntAnd-style guards is overkill: keep it
        // simple with a Copy + Unimplemented "predicated" note so DCE can
        // still walk it. 's real MULTIEQUAL is a follow-up.
        m if is_cmov(m) => {
            if let Some(ops) = lift_cmov(ctx, m, &parts, addr, len) {
                return ops;
            }
            return vec![PcodeOp::unimplemented(format!(
                "{m} {}: unsupported operand form",
                insn.operands
            ))];
        }
        // SETcc r/m8 — condition + Copy to a byte destination.
        m if is_setcc(m) => {
            let jcc_form = format!("j{}", &m[3..]);
            let (mut cond_ops, cond_vn) = jcc_condition(&jcc_form, &mut ctx.unique_id);
            if let Some(first) = parts.first() {
                if let Some((reg, _)) = parse_reg(first) {
                    let dst = reg.as_varnode(1);
                    cond_ops.push(
                        PcodeOp::new(OpCode::Copy, Some(dst), vec![cond_vn])
                            .with_note(format!("{} {}", m, insn.operands)),
                    );
                    return cond_ops;
                }
                if let Some(mem) = parse_mem(first) {
                    cond_ops.extend(store_to(ctx, &mem, cond_vn, addr, len));
                    return cond_ops;
                }
            }
        }
        // MOVZX / MOVSX / MOVSXD — sized copy through IntZExt / IntSExt.
        "popcnt" | "lzcnt" | "tzcnt" | "bsf" | "bsr" if parts.len() == 2 => {
            if let Some(ops) = lift_bitcount(ctx, mnem, parts[0], parts[1], addr, len) {
                return ops;
            }
        }
        "movzx" | "movsx" | "movsxd" if parts.len() == 2 => {
            let opcode = if mnem == "movzx" {
                OpCode::IntZExt
            } else {
                OpCode::IntSExt
            };
            if let Some((d, dsz)) = parse_reg(parts[0]) {
                let dst = d.as_varnode(dsz);
                if let Some((s, ssz)) = parse_reg(parts[1]) {
                    return vec![PcodeOp::new(opcode, Some(dst), vec![s.as_varnode(ssz)])
                        .with_note(format!("{} {}", mnem, insn.operands))];
                }
                if let Some(mem) = parse_mem(parts[1]) {
                    let (mut ops, val) = load_from(ctx, &mem, mem.size, addr, len);
                    ops.push(
                        PcodeOp::new(opcode, Some(dst), vec![val])
                            .with_note(format!("{} {}", mnem, insn.operands)),
                    );
                    return ops;
                }
            }
        }
        // ROL / ROR — no direct IR opcode yet; model via IntLeft / IntRight
        // preserving the operand shape so Stage-1 emits a shift and note
        // preserves the original rotate mnemonic.
        "rol" | "ror" | "rcl" | "rcr" if parts.len() == 2 => {
            if let Some(ops) = lift_shift(ctx, mnem, parts[0], parts[1], addr, len) {
                return ops;
            }
        }
        "call" => {
            if let Some(first) = parts.first() {
                if let Some(target) = parse_imm(first) {
                    return vec![PcodeOp::new(
                        OpCode::Call,
                        None,
                        vec![Varnode::constant(target, 8)],
                    )
                    .with_note(format!("call {target:#x}"))];
                }
                if let Some((reg, size)) = parse_reg(first) {
                    return vec![
                        PcodeOp::new(OpCode::CallInd, None, vec![reg.as_varnode(size)])
                            .with_note(format!("call {}", insn.operands)),
                    ];
                }
                if let Some(mem) = parse_mem(first) {
                    let (mut ops, tgt) = load_from(ctx, &mem, mem.size, addr, len);
                    ops.push(
                        PcodeOp::new(OpCode::CallInd, None, vec![tgt])
                            .with_note(format!("call {}", insn.operands)),
                    );
                    return ops;
                }
            }
        }
        "jmp" => {
            if let Some(first) = parts.first() {
                if let Some(target) = parse_imm(first) {
                    return vec![PcodeOp::new(
                        OpCode::Branch,
                        None,
                        vec![Varnode::constant(target, 8)],
                    )
                    .with_note(format!("jmp {target:#x}"))];
                }
                if let Some((reg, size)) = parse_reg(first) {
                    return vec![
                        PcodeOp::new(OpCode::BranchInd, None, vec![reg.as_varnode(size)])
                            .with_note(format!("jmp {}", insn.operands)),
                    ];
                }
                if let Some(mem) = parse_mem(first) {
                    let (mut ops, tgt) = load_from(ctx, &mem, mem.size, addr, len);
                    ops.push(
                        PcodeOp::new(OpCode::BranchInd, None, vec![tgt])
                            .with_note(format!("jmp {}", insn.operands)),
                    );
                    return ops;
                }
            }
        }
        m if is_jcc(m) => {
            if let Some(target) = parts.first().and_then(|p| parse_imm(p)) {
                let (mut cond_ops, cond) = jcc_condition(m, &mut ctx.unique_id);
                cond_ops.push(
                    PcodeOp::new(
                        OpCode::CBranch,
                        None,
                        vec![cond, Varnode::constant(target, 8)],
                    )
                    .with_note(m.to_string()),
                );
                return cond_ops;
            }
        }
        _ => {}
    }

    vec![PcodeOp::unimplemented(format!(
        "{} {}",
        insn.mnemonic, insn.operands
    ))]
}

fn xmm_slot(ctx: &mut LiftCtx, name: &str) -> Varnode {
    // Stable-ish unique per xmm name within a lift session.
    let id = match name.trim() {
        "xmm0" => 0x100,
        "xmm1" => 0x101,
        "xmm2" => 0x102,
        "xmm3" => 0x103,
        "xmm4" => 0x104,
        "xmm5" => 0x105,
        "xmm6" => 0x106,
        "xmm7" => 0x107,
        "xmm8" => 0x108,
        "xmm9" => 0x109,
        "xmm10" => 0x10a,
        "xmm11" => 0x10b,
        "xmm12" => 0x10c,
        "xmm13" => 0x10d,
        "xmm14" => 0x10e,
        "xmm15" => 0x10f,
        _ => {
            let u = ctx.take_unique(16);
            return u;
        }
    };
    Varnode {
        space: AddrSpace::Unique,
        offset: id,
        size: 16,
    }
}

fn is_xmm_name(s: &str) -> bool {
    let t = s.trim();
    t.starts_with("xmm") && t.len() <= 5
}

fn lift_xmm_move(
    ctx: &mut LiftCtx,
    dst: &str,
    src: &str,
    addr: u64,
    len: u8,
    mnem: &str,
    raw: &str,
) -> Vec<PcodeOp> {
    if is_xmm_name(dst) && is_xmm_name(src) {
        let d = xmm_slot(ctx, dst);
        let s = xmm_slot(ctx, src);
        return vec![
            PcodeOp::new(OpCode::Copy, Some(d), vec![s]).with_note(format!("{mnem} {raw}"))
        ];
    }
    if is_xmm_name(dst) {
        if let Some(mem) = parse_mem(src) {
            let (mut ops, val) = load_from(ctx, &mem, 16, addr, len);
            let d = xmm_slot(ctx, dst);
            ops.push(
                PcodeOp::new(OpCode::Copy, Some(d), vec![val]).with_note(format!("{mnem} {raw}")),
            );
            return ops;
        }
    }
    if is_xmm_name(src) {
        if let Some(mem) = parse_mem(dst) {
            let s = xmm_slot(ctx, src);
            return store_to(ctx, &mem, s, addr, len)
                .into_iter()
                .map(|op| op.with_note(format!("{mnem} {raw}")))
                .collect();
        }
    }
    vec![PcodeOp::unimplemented(format!("{mnem} {raw}"))]
}

fn lift_xmm_xor(ctx: &mut LiftCtx, dst: &str, src: &str, mnem: &str, raw: &str) -> Vec<PcodeOp> {
    if is_xmm_name(dst) && dst.trim() == src.trim() {
        // xorps/pxor same reg → zero
        let d = xmm_slot(ctx, dst);
        return vec![
            PcodeOp::new(OpCode::Copy, Some(d), vec![Varnode::constant(0, 16)])
                .with_note(format!("{mnem} {raw} ; zero")),
        ];
    }
    if is_xmm_name(dst) && is_xmm_name(src) {
        let d = xmm_slot(ctx, dst);
        let s = xmm_slot(ctx, src);
        return vec![PcodeOp::new(OpCode::IntXor, Some(d.clone()), vec![d, s])
            .with_note(format!("{mnem} {raw}"))];
    }
    vec![PcodeOp::unimplemented(format!("{mnem} {raw}"))]
}

fn lift_mov(
    ctx: &mut LiftCtx,
    dst: &str,
    src: &str,
    addr: u64,
    len: u8,
    raw: &str,
) -> Option<Vec<PcodeOp>> {
    // reg = reg
    if let (Some((d, dsz)), Some((s, ssz))) = (parse_reg(dst), parse_reg(src)) {
        let sz = dsz.min(ssz);
        return Some(vec![PcodeOp::new(
            OpCode::Copy,
            Some(d.as_varnode(sz)),
            vec![s.as_varnode(sz)],
        )
        .with_note(format!("mov {raw}"))]);
    }
    // reg = imm
    if let (Some((d, dsz)), Some(imm)) = (parse_reg(dst), parse_imm(src)) {
        return Some(vec![PcodeOp::new(
            OpCode::Copy,
            Some(d.as_varnode(dsz)),
            vec![Varnode::constant(imm, dsz)],
        )
        .with_note(format!("mov {raw}"))]);
    }
    // reg = [mem]
    if let (Some((d, dsz)), Some(mem)) = (parse_reg(dst), parse_mem(src)) {
        let (mut ops, val) = load_from(ctx, &mem, dsz, addr, len);
        ops.push(
            PcodeOp::new(OpCode::Copy, Some(d.as_varnode(dsz)), vec![val])
                .with_note(format!("mov {raw}")),
        );
        return Some(ops);
    }
    // [mem] = reg
    if let (Some(mem), Some((s, ssz))) = (parse_mem(dst), parse_reg(src)) {
        return Some(store_to(ctx, &mem, s.as_varnode(ssz), addr, len));
    }
    // [mem] = imm
    if let (Some(mem), Some(imm)) = (parse_mem(dst), parse_imm(src)) {
        let val = Varnode::constant(imm, mem.size);
        return Some(store_to(ctx, &mem, val, addr, len));
    }
    None
}

#[allow(clippy::question_mark)]
fn lift_adc_sbb(
    ctx: &mut LiftCtx,
    subtract: bool,
    dst: &str,
    src: &str,
    addr: u64,
    len: u8,
    raw: &str,
) -> Option<Vec<PcodeOp>> {
    let (reg, width) = parse_reg(dst)?;
    let destination = reg.as_varnode(width);
    let lhs = ctx.take_unique(width);
    let mut ops = vec![PcodeOp::new(
        OpCode::Copy,
        Some(lhs.clone()),
        vec![destination.clone()],
    )];
    let rhs_value = if let Some((src_reg, src_width)) = parse_reg(src) {
        let snapshot = ctx.take_unique(width);
        ops.push(PcodeOp::new(
            OpCode::Copy,
            Some(snapshot.clone()),
            vec![src_reg.as_varnode(src_width.min(width))],
        ));
        snapshot
    } else if let Some(immediate) = parse_imm(src) {
        Varnode::constant(immediate, width)
    } else if let Some(mem) = parse_mem(src) {
        let (load_ops, value) = load_from(ctx, &mem, width, addr, len);
        ops.extend(load_ops);
        value
    } else {
        return None;
    };

    // Snapshot CF before defining it with the arithmetic result's flags.
    let carry_in = ctx.take_unique(1);
    ops.push(PcodeOp::new(
        OpCode::Copy,
        Some(carry_in.clone()),
        vec![cf()],
    ));
    let carry_wide = ctx.take_unique(width);
    ops.push(PcodeOp::new(
        OpCode::IntZExt,
        Some(carry_wide.clone()),
        vec![carry_in.clone()],
    ));
    let opcode = if subtract {
        OpCode::IntSub
    } else {
        OpCode::IntAdd
    };
    let partial = ctx.take_unique(width);
    ops.push(PcodeOp::new(
        opcode,
        Some(partial.clone()),
        vec![lhs.clone(), rhs_value.clone()],
    ));
    ops.push(
        PcodeOp::new(opcode, Some(destination.clone()), vec![partial, carry_wide])
            .with_note(raw.to_string()),
    );
    ops.extend(lift_scalar_status_flags_with_carry(
        ctx,
        lhs,
        rhs_value,
        destination,
        opcode,
        Some(carry_in),
    ));
    Some(ops)
}

fn lift_binop(
    ctx: &mut LiftCtx,
    opcode: OpCode,
    dst: &str,
    src: &str,
    addr: u64,
    len: u8,
    raw: &str,
) -> Option<Vec<PcodeOp>> {
    if let (Some((d, dsz)), Some((s, ssz))) = (parse_reg(dst), parse_reg(src)) {
        let sz = dsz.min(ssz);
        let dvn = d.as_varnode(sz);
        let lhs = ctx.take_unique(sz);
        let rhs = ctx.take_unique(sz);
        let mut ops = vec![
            PcodeOp::new(OpCode::Copy, Some(lhs.clone()), vec![dvn.clone()]),
            PcodeOp::new(OpCode::Copy, Some(rhs.clone()), vec![s.as_varnode(sz)]),
        ];
        ops.push(
            PcodeOp::new(opcode, Some(dvn.clone()), vec![lhs.clone(), rhs.clone()])
                .with_note(format!("{raw}")),
        );
        ops.extend(lift_scalar_status_flags(ctx, lhs, rhs, dvn, opcode));
        return Some(ops);
    }
    if let (Some((d, dsz)), Some(imm)) = (parse_reg(dst), parse_imm(src)) {
        let dvn = d.as_varnode(dsz);
        let lhs = ctx.take_unique(dsz);
        let rhs = Varnode::constant(imm, dsz);
        let mut ops = vec![PcodeOp::new(
            OpCode::Copy,
            Some(lhs.clone()),
            vec![dvn.clone()],
        )];
        ops.push(
            PcodeOp::new(opcode, Some(dvn.clone()), vec![lhs.clone(), rhs.clone()])
                .with_note(format!("{raw}")),
        );
        ops.extend(lift_scalar_status_flags(ctx, lhs, rhs, dvn, opcode));
        return Some(ops);
    }
    if let (Some((d, dsz)), Some(mem)) = (parse_reg(dst), parse_mem(src)) {
        let (mut ops, val) = load_from(ctx, &mem, dsz, addr, len);
        let dvn = d.as_varnode(dsz);
        let lhs = ctx.take_unique(dsz);
        ops.push(PcodeOp::new(
            OpCode::Copy,
            Some(lhs.clone()),
            vec![dvn.clone()],
        ));
        ops.push(
            PcodeOp::new(opcode, Some(dvn.clone()), vec![lhs.clone(), val.clone()])
                .with_note(format!("{raw}")),
        );
        ops.extend(lift_scalar_status_flags(ctx, lhs, val, dvn, opcode));
        return Some(ops);
    }
    if let (Some(mem), Some((s, ssz))) = (parse_mem(dst), parse_reg(src)) {
        let (mut ops, cur) = load_from(ctx, &mem, ssz, addr, len);
        let tmp = ctx.take_unique(ssz);
        let rhs = s.as_varnode(ssz);
        ops.push(PcodeOp::new(
            opcode,
            Some(tmp.clone()),
            vec![cur.clone(), rhs.clone()],
        ));
        ops.extend(store_to(ctx, &mem, tmp.clone(), addr, len));
        ops.extend(lift_scalar_status_flags(ctx, cur, rhs, tmp, opcode));
        return Some(ops);
    }
    None
}

fn lift_cmp_like(
    ctx: &mut LiftCtx,
    opcode: OpCode,
    dst: &str,
    src: &str,
    addr: u64,
    len: u8,
    mnem: &str,
    raw: &str,
) -> Option<Vec<PcodeOp>> {
    // cmp/test just set flags — result varnode is a unique temp.
    let (lhs_vn, lhs_size, mut ops) = fetch_operand(ctx, dst, addr, len)?;
    let (rhs_vn, _rhs_size, rhs_ops) = fetch_operand(ctx, src, addr, len)?;
    ops.extend(rhs_ops);
    let lhs = ctx.take_unique(lhs_size);
    let rhs = ctx.take_unique(lhs_size);
    ops.push(PcodeOp::new(OpCode::Copy, Some(lhs.clone()), vec![lhs_vn]));
    ops.push(PcodeOp::new(OpCode::Copy, Some(rhs.clone()), vec![rhs_vn]));
    let tmp = ctx.take_unique(lhs_size);
    ops.push(
        PcodeOp::new(opcode, Some(tmp.clone()), vec![lhs.clone(), rhs.clone()])
            .with_note(format!("{mnem} {raw}")),
    );
    ops.extend(lift_scalar_status_flags(ctx, lhs, rhs, tmp, opcode));
    Some(ops)
}

fn fetch_operand(
    ctx: &mut LiftCtx,
    tok: &str,
    addr: u64,
    len: u8,
) -> Option<(Varnode, u32, Vec<PcodeOp>)> {
    if let Some((r, sz)) = parse_reg(tok) {
        return Some((r.as_varnode(sz), sz, Vec::new()));
    }
    if let Some(imm) = parse_imm(tok) {
        return Some((Varnode::constant(imm, 8), 8, Vec::new()));
    }
    if let Some(mem) = parse_mem(tok) {
        let (ops, v) = load_from(ctx, &mem, mem.size, addr, len);
        let sz = mem.size;
        return Some((v, sz, ops));
    }
    None
}

fn lift_cmov(
    ctx: &mut LiftCtx,
    mnem: &str,
    parts: &[&str],
    addr: u64,
    len: u8,
) -> Option<Vec<PcodeOp>> {
    if parts.len() != 2 || parse_imm(parts[1]).is_some() {
        return None;
    }
    let (d, dsz) = parse_reg(parts[0])?;
    if dsz == 1 {
        return None;
    }
    let (src, ssz, mut ops) = fetch_operand(ctx, parts[1], addr, len)?;
    if ssz != dsz {
        return None;
    }
    let (cond_ops, cond) = jcc_condition(&format!("j{}", &mnem[4..]), &mut ctx.unique_id);
    ops.extend(cond_ops);
    let dst = d.as_varnode(dsz);
    let wide = ctx.take_unique(dsz);
    let mask = ctx.take_unique(dsz);
    let inv = ctx.take_unique(dsz);
    let keep_src = ctx.take_unique(dsz);
    let keep_dst = ctx.take_unique(dsz);
    ops.push(PcodeOp::new(
        OpCode::IntZExt,
        Some(wide.clone()),
        vec![cond],
    ));
    ops.push(PcodeOp::new(
        OpCode::IntNegate,
        Some(mask.clone()),
        vec![wide],
    ));
    ops.push(PcodeOp::new(
        OpCode::IntNot,
        Some(inv.clone()),
        vec![mask.clone()],
    ));
    ops.push(PcodeOp::new(
        OpCode::IntAnd,
        Some(keep_src.clone()),
        vec![src, mask],
    ));
    ops.push(PcodeOp::new(
        OpCode::IntAnd,
        Some(keep_dst.clone()),
        vec![dst.clone(), inv],
    ));
    ops.push(
        PcodeOp::new(OpCode::IntOr, Some(dst), vec![keep_src, keep_dst])
            .with_note(format!("{mnem} {}", parts.join(", "))),
    );
    Some(ops)
}

fn lift_imul_multi(ctx: &mut LiftCtx, parts: &[&str], addr: u64, len: u8) -> Option<Vec<PcodeOp>> {
    let (d, dsz) = parse_reg(parts.first()?)?;
    if !matches!(dsz, 2 | 4 | 8) {
        return None;
    }
    let (a, b, mut ops) = match parts.len() {
        2 => {
            if let Some(imm) = parse_imm(parts[1]) {
                (d.as_varnode(dsz), Varnode::constant(imm, dsz), Vec::new())
            } else {
                let (v, sz, o) = fetch_operand(ctx, parts[1], addr, len)?;
                if sz != dsz {
                    return None;
                }
                (d.as_varnode(dsz), v, o)
            }
        }
        3 => {
            let imm = parse_imm(parts[2])?;
            if parse_imm(parts[1]).is_some() {
                return None;
            }
            let (v, sz, o) = fetch_operand(ctx, parts[1], addr, len)?;
            if sz != dsz {
                return None;
            }
            (v, Varnode::constant(imm, dsz), o)
        }
        _ => return None,
    };
    let wide = dsz * 2;
    let aw = ctx.take_unique(wide);
    let bw = ctx.take_unique(wide);
    let prod = ctx.take_unique(wide);
    let lo = ctx.take_unique(dsz);
    let lo_ext = ctx.take_unique(wide);
    let lost = ctx.take_unique(1);
    ops.push(PcodeOp::new(OpCode::IntSExt, Some(aw.clone()), vec![a]));
    ops.push(PcodeOp::new(OpCode::IntSExt, Some(bw.clone()), vec![b]));
    ops.push(PcodeOp::new(
        OpCode::IntMult,
        Some(prod.clone()),
        vec![aw, bw],
    ));
    ops.push(PcodeOp::new(
        OpCode::Subpiece,
        Some(lo.clone()),
        vec![prod.clone(), Varnode::constant(0, 1)],
    ));
    ops.push(PcodeOp::new(
        OpCode::IntSExt,
        Some(lo_ext.clone()),
        vec![lo.clone()],
    ));
    ops.push(PcodeOp::new(
        OpCode::IntNotEqual,
        Some(lost.clone()),
        vec![prod, lo_ext],
    ));
    ops.push(PcodeOp::new(OpCode::Copy, Some(cf()), vec![lost.clone()]));
    ops.push(PcodeOp::new(OpCode::Copy, Some(of()), vec![lost]));
    ops.push(PcodeOp::new(OpCode::Copy, Some(d.as_varnode(dsz)), vec![lo]).with_note("imul"));
    Some(ops)
}

fn lift_muldiv(
    ctx: &mut LiftCtx,
    mnem: &str,
    operand: &str,
    addr: u64,
    len: u8,
) -> Option<Vec<PcodeOp>> {
    if parse_imm(operand).is_some() {
        return None;
    }
    let (src, sz, mut ops) = fetch_operand(ctx, operand, addr, len)?;
    if !matches!(sz, 1 | 2 | 4 | 8) {
        return None;
    }
    let wide = sz * 2;
    let signed = mnem == "imul" || mnem == "idiv";
    let ext = if signed {
        OpCode::IntSExt
    } else {
        OpCode::IntZExt
    };
    let rax = X86Reg::Rax.as_varnode(sz);
    let rdx = X86Reg::Rdx.as_varnode(sz);
    let ax = Varnode::register(X86Reg::Rax as u64, 2);
    let note = format!("{mnem} {operand}");
    if mnem == "mul" || mnem == "imul" {
        let a = ctx.take_unique(wide);
        let b = ctx.take_unique(wide);
        let prod = ctx.take_unique(wide);
        let lo = ctx.take_unique(sz);
        let hi = ctx.take_unique(sz);
        let lost = ctx.take_unique(1);
        ops.push(PcodeOp::new(ext, Some(a.clone()), vec![rax.clone()]));
        ops.push(PcodeOp::new(ext, Some(b.clone()), vec![src]));
        ops.push(PcodeOp::new(
            OpCode::IntMult,
            Some(prod.clone()),
            vec![a, b],
        ));
        ops.push(PcodeOp::new(
            OpCode::Subpiece,
            Some(lo.clone()),
            vec![prod.clone(), Varnode::constant(0, 1)],
        ));
        ops.push(PcodeOp::new(
            OpCode::Subpiece,
            Some(hi.clone()),
            vec![prod.clone(), Varnode::constant(sz as u64, 1)],
        ));
        if signed {
            let lo_ext = ctx.take_unique(wide);
            ops.push(PcodeOp::new(
                OpCode::IntSExt,
                Some(lo_ext.clone()),
                vec![lo.clone()],
            ));
            ops.push(PcodeOp::new(
                OpCode::IntNotEqual,
                Some(lost.clone()),
                vec![prod.clone(), lo_ext],
            ));
        } else {
            ops.push(PcodeOp::new(
                OpCode::IntNotEqual,
                Some(lost.clone()),
                vec![hi.clone(), Varnode::constant(0, sz)],
            ));
        }
        ops.push(PcodeOp::new(OpCode::Copy, Some(cf()), vec![lost.clone()]));
        ops.push(PcodeOp::new(OpCode::Copy, Some(of()), vec![lost]));
        if sz == 1 {
            ops.push(PcodeOp::new(OpCode::Copy, Some(ax), vec![prod]).with_note(note));
        } else {
            ops.push(PcodeOp::new(OpCode::Copy, Some(rdx), vec![hi]));
            ops.push(PcodeOp::new(OpCode::Copy, Some(rax), vec![lo]).with_note(note));
        }
        return Some(ops);
    }
    let src_copy = src.clone();
    let mut fault_min = Varnode::constant(0, 1);
    let dividend = if sz == 1 {
        ax.clone()
    } else {
        let p = ctx.take_unique(wide);
        ops.push(PcodeOp::new(
            OpCode::Piece,
            Some(p.clone()),
            vec![rdx.clone(), rax.clone()],
        ));
        p
    };
    let divisor = ctx.take_unique(wide);
    let quot = ctx.take_unique(wide);
    let rem = ctx.take_unique(wide);
    let by_zero = ctx.take_unique(1);
    let overflow = ctx.take_unique(1);
    let fault = ctx.take_unique(1);
    let (qop, rop) = if signed {
        (OpCode::IntSDiv, OpCode::IntSRem)
    } else {
        (OpCode::IntDiv, OpCode::IntRem)
    };
    ops.push(PcodeOp::new(ext, Some(divisor.clone()), vec![src.clone()]));
    ops.push(PcodeOp::new(
        OpCode::IntEqual,
        Some(by_zero.clone()),
        vec![src, Varnode::constant(0, sz)],
    ));
    ops.push(PcodeOp::new(
        qop,
        Some(quot.clone()),
        vec![dividend.clone(), divisor.clone()],
    ));
    ops.push(PcodeOp::new(
        rop,
        Some(rem.clone()),
        vec![dividend, divisor],
    ));
    let qlo = ctx.take_unique(sz);
    let rlo = ctx.take_unique(sz);
    for (out, from) in [(&qlo, &quot), (&rlo, &rem)] {
        ops.push(PcodeOp::new(
            OpCode::Subpiece,
            Some(out.clone()),
            vec![from.clone(), Varnode::constant(0, 1)],
        ));
    }
    let qback = ctx.take_unique(wide);
    ops.push(PcodeOp::new(ext, Some(qback.clone()), vec![qlo.clone()]));
    ops.push(PcodeOp::new(
        OpCode::IntNotEqual,
        Some(overflow.clone()),
        vec![quot, qback],
    ));
    let mut fault_in = overflow;
    if signed && sz == 8 {
        // MIN / -1 needs a 129-bit quotient, which the 128-bit wide temp cannot hold.
        let checks = [
            (rdx.clone(), 1u64 << 63),
            (rax.clone(), 0),
            (src_copy.clone(), u64::MAX),
        ];
        for (vn, k) in checks {
            let t = ctx.take_unique(1);
            ops.push(PcodeOp::new(
                OpCode::IntEqual,
                Some(t.clone()),
                vec![vn, Varnode::constant(k, 8)],
            ));
            let combined = ctx.take_unique(1);
            let prev = if k == 1u64 << 63 {
                t.clone()
            } else {
                fault_min.clone()
            };
            if k == 1u64 << 63 {
                fault_min = t;
            } else {
                ops.push(PcodeOp::new(
                    OpCode::BoolAnd,
                    Some(combined.clone()),
                    vec![prev, t],
                ));
                fault_min = combined;
            }
        }
        let widened = ctx.take_unique(1);
        ops.push(PcodeOp::new(
            OpCode::BoolOr,
            Some(widened.clone()),
            vec![fault_in, fault_min.clone()],
        ));
        fault_in = widened;
    }
    ops.push(PcodeOp::new(
        OpCode::BoolOr,
        Some(fault.clone()),
        vec![by_zero, fault_in],
    ));
    ops.push(
        PcodeOp::new(OpCode::Trap, None, vec![fault])
            .with_note("#DE if divisor is zero or quotient overflows"),
    );
    if sz == 1 {
        ops.push(PcodeOp::new(OpCode::Piece, Some(ax), vec![rlo, qlo]).with_note(note));
    } else {
        ops.push(PcodeOp::new(OpCode::Copy, Some(rdx), vec![rlo]));
        ops.push(PcodeOp::new(OpCode::Copy, Some(rax), vec![qlo]).with_note(note));
    }
    Some(ops)
}

fn lift_shift_imm(
    ctx: &mut LiftCtx,
    mnem: &str,
    d: X86Reg,
    dsz: u32,
    count: u64,
) -> Option<Vec<PcodeOp>> {
    let bits = dsz * 8;
    let masked = count & if dsz == 8 { 63 } else { 31 };
    let dst = d.as_varnode(dsz);
    if masked == 0 {
        // A 32-bit write-back still zero-extends even when the count is zero.
        return Some(vec![if dsz == 4 {
            PcodeOp::new(OpCode::Copy, Some(dst.clone()), vec![dst]).with_note(mnem.to_string())
        } else {
            PcodeOp::new(OpCode::Nop, None, vec![]).with_note(mnem.to_string())
        }]);
    }
    let orig = ctx.take_unique(dsz);
    let c1 = |v: u32| Varnode::constant(v as u64, 1);
    let mut ops = vec![PcodeOp::new(
        OpCode::Copy,
        Some(orig.clone()),
        vec![dst.clone()],
    )];
    let lsb = |ctx: &mut LiftCtx, ops: &mut Vec<PcodeOp>, v: Varnode| -> Varnode {
        let m = ctx.take_unique(dsz);
        let out = ctx.take_unique(1);
        ops.push(PcodeOp::new(
            OpCode::IntAnd,
            Some(m.clone()),
            vec![v, Varnode::constant(1, dsz)],
        ));
        ops.push(PcodeOp::new(
            OpCode::IntNotEqual,
            Some(out.clone()),
            vec![m, Varnode::constant(0, dsz)],
        ));
        out
    };
    let msb = |ctx: &mut LiftCtx, ops: &mut Vec<PcodeOp>, v: Varnode| -> Varnode {
        let out = ctx.take_unique(1);
        ops.push(PcodeOp::new(
            OpCode::IntSLess,
            Some(out.clone()),
            vec![v, Varnode::constant(0, dsz)],
        ));
        out
    };
    let shifted =
        |ctx: &mut LiftCtx, ops: &mut Vec<PcodeOp>, op: OpCode, v: Varnode, n: u32| -> Varnode {
            let out = ctx.take_unique(dsz);
            ops.push(PcodeOp::new(op, Some(out.clone()), vec![v, c1(n)]));
            out
        };
    let xor_bool = |ctx: &mut LiftCtx, ops: &mut Vec<PcodeOp>, a: Varnode, b: Varnode| -> Varnode {
        let x = ctx.take_unique(1);
        ops.push(PcodeOp::new(
            OpCode::IntNotEqual,
            Some(x.clone()),
            vec![a, b],
        ));
        x
    };
    match mnem {
        "shl" | "shr" | "sar" => {
            if masked >= bits as u64 {
                return None;
            }
            let c = masked as u32;
            let (op, cf_op, cf_shift) = match mnem {
                "shl" => (OpCode::IntLeft, OpCode::IntRight, bits - c),
                "shr" => (OpCode::IntRight, OpCode::IntRight, c - 1),
                _ => (OpCode::IntSRight, OpCode::IntSRight, c - 1),
            };
            let t = shifted(ctx, &mut ops, cf_op, orig.clone(), cf_shift);
            let carry = lsb(ctx, &mut ops, t);
            ops.push(
                PcodeOp::new(op, Some(dst.clone()), vec![orig.clone(), c1(c)])
                    .with_note(mnem.to_string()),
            );
            ops.extend(zsp_ops(ctx, &dst));
            if c == 1 {
                let o = match mnem {
                    "shl" => {
                        let m = msb(ctx, &mut ops, dst.clone());
                        xor_bool(ctx, &mut ops, m, carry.clone())
                    }
                    "shr" => msb(ctx, &mut ops, orig.clone()),
                    _ => Varnode::constant(0, 1),
                };
                ops.push(PcodeOp::new(OpCode::Copy, Some(of()), vec![o]));
            }
            ops.push(PcodeOp::new(OpCode::Copy, Some(cf()), vec![carry]));
        }
        "rol" | "ror" => {
            let c = (masked as u32) % bits;
            let rol = mnem == "rol";
            if c == 0 {
                ops.push(PcodeOp::new(
                    OpCode::Copy,
                    Some(dst.clone()),
                    vec![orig.clone()],
                ));
            } else {
                let (first, second) = if rol {
                    (OpCode::IntLeft, OpCode::IntRight)
                } else {
                    (OpCode::IntRight, OpCode::IntLeft)
                };
                let a = shifted(ctx, &mut ops, first, orig.clone(), c);
                let b = shifted(ctx, &mut ops, second, orig.clone(), bits - c);
                ops.push(
                    PcodeOp::new(OpCode::IntOr, Some(dst.clone()), vec![a, b])
                        .with_note(mnem.to_string()),
                );
            }
            let carry = if rol {
                lsb(ctx, &mut ops, dst.clone())
            } else {
                msb(ctx, &mut ops, dst.clone())
            };
            if masked == 1 {
                let top = msb(ctx, &mut ops, dst.clone());
                let other = if rol {
                    carry.clone()
                } else {
                    let t = shifted(ctx, &mut ops, OpCode::IntRight, dst.clone(), bits - 2);
                    lsb(ctx, &mut ops, t)
                };
                let x = xor_bool(ctx, &mut ops, top, other);
                ops.push(PcodeOp::new(OpCode::Copy, Some(of()), vec![x]));
            }
            ops.push(PcodeOp::new(OpCode::Copy, Some(cf()), vec![carry]));
        }
        "rcl" | "rcr" => {
            let c = (masked as u32) % (bits + 1);
            if c == 0 {
                return Some(vec![
                    PcodeOp::new(OpCode::Nop, None, vec![]).with_note(mnem.to_string())
                ]);
            }
            let rcl = mnem == "rcl";
            let full = ctx.take_unique(16);
            let cfw = ctx.take_unique(16);
            let cfs = ctx.take_unique(16);
            let ow = ctx.take_unique(16);
            ops.push(PcodeOp::new(
                OpCode::IntZExt,
                Some(ow.clone()),
                vec![orig.clone()],
            ));
            ops.push(PcodeOp::new(OpCode::IntZExt, Some(cfw.clone()), vec![cf()]));
            ops.push(PcodeOp::new(
                OpCode::IntLeft,
                Some(cfs.clone()),
                vec![cfw, Varnode::constant(bits as u64, 1)],
            ));
            ops.push(PcodeOp::new(
                OpCode::IntOr,
                Some(full.clone()),
                vec![ow, cfs],
            ));
            let (first, second) = if rcl {
                (OpCode::IntLeft, OpCode::IntRight)
            } else {
                (OpCode::IntRight, OpCode::IntLeft)
            };
            let a = ctx.take_unique(16);
            let b = ctx.take_unique(16);
            let rot = ctx.take_unique(16);
            ops.push(PcodeOp::new(
                first,
                Some(a.clone()),
                vec![full.clone(), Varnode::constant(c as u64, 1)],
            ));
            ops.push(PcodeOp::new(
                second,
                Some(b.clone()),
                vec![full, Varnode::constant((bits + 1 - c) as u64, 1)],
            ));
            ops.push(PcodeOp::new(OpCode::IntOr, Some(rot.clone()), vec![a, b]));
            let cb = ctx.take_unique(16);
            let cbm = ctx.take_unique(16);
            let new_cf = ctx.take_unique(1);
            ops.push(PcodeOp::new(
                OpCode::IntRight,
                Some(cb.clone()),
                vec![rot.clone(), Varnode::constant(bits as u64, 1)],
            ));
            ops.push(PcodeOp::new(
                OpCode::IntAnd,
                Some(cbm.clone()),
                vec![cb, Varnode::constant(1, 16)],
            ));
            ops.push(PcodeOp::new(
                OpCode::IntNotEqual,
                Some(new_cf.clone()),
                vec![cbm, Varnode::constant(0, 16)],
            ));
            ops.push(
                PcodeOp::new(
                    OpCode::Subpiece,
                    Some(dst.clone()),
                    vec![rot, Varnode::constant(0, 1)],
                )
                .with_note(mnem.to_string()),
            );
            if masked == 1 {
                let top = if rcl {
                    msb(ctx, &mut ops, dst.clone())
                } else {
                    msb(ctx, &mut ops, orig.clone())
                };
                let other = if rcl { new_cf.clone() } else { cf() };
                let x = xor_bool(ctx, &mut ops, top, other);
                ops.push(PcodeOp::new(OpCode::Copy, Some(of()), vec![x]));
            }
            ops.push(PcodeOp::new(OpCode::Copy, Some(cf()), vec![new_cf]));
        }
        _ => return None,
    }
    Some(ops)
}

enum ShiftTarget {
    Reg(Varnode),
    Mem(MemOperand),
}

fn merge_flag(
    ctx: &mut LiftCtx,
    ops: &mut Vec<PcodeOp>,
    flag: Varnode,
    new: Varnode,
    old: Varnode,
    gate: &Varnode,
) {
    let not_gate = ctx.take_unique(1);
    let taken = ctx.take_unique(1);
    let kept = ctx.take_unique(1);
    ops.push(PcodeOp::new(
        OpCode::BoolNegate,
        Some(not_gate.clone()),
        vec![gate.clone()],
    ));
    ops.push(PcodeOp::new(
        OpCode::BoolAnd,
        Some(taken.clone()),
        vec![gate.clone(), new],
    ));
    ops.push(PcodeOp::new(
        OpCode::BoolAnd,
        Some(kept.clone()),
        vec![not_gate, old],
    ));
    ops.push(PcodeOp::new(OpCode::BoolOr, Some(flag), vec![taken, kept]));
}

/// SHL/SHR/SAR with a run-time count (CL, immediate or memory destination).
/// The count is masked to 5 bits (6 for 64-bit operands); a masked count of
/// zero leaves every flag untouched. OF is only defined for a masked count of
/// one and AF is undefined, so both keep their old value otherwise.
fn lift_shift_dyn(
    ctx: &mut LiftCtx,
    mnem: &str,
    target: ShiftTarget,
    dsz: u32,
    count: Varnode,
    addr: u64,
    len: u8,
) -> Vec<PcodeOp> {
    let bits = dsz * 8;
    let mut ops = Vec::new();
    let orig = ctx.take_unique(dsz);
    let mem_addr = match &target {
        ShiftTarget::Reg(dst) => {
            ops.push(PcodeOp::new(
                OpCode::Copy,
                Some(orig.clone()),
                vec![dst.clone()],
            ));
            None
        }
        ShiftTarget::Mem(mem) => {
            let (addr_ops, a) = mem_address_ops(ctx, mem, addr, len);
            ops.extend(addr_ops);
            ops.push(PcodeOp::new(
                OpCode::Load,
                Some(orig.clone()),
                vec![a.clone()],
            ));
            Some(a)
        }
    };
    let cnt = ctx.take_unique(1);
    ops.push(PcodeOp::new(
        OpCode::IntAnd,
        Some(cnt.clone()),
        vec![count, Varnode::constant(if dsz == 8 { 63 } else { 31 }, 1)],
    ));
    let (op, signed_in) = match mnem {
        "shl" => (OpCode::IntLeft, false),
        "shr" => (OpCode::IntRight, false),
        _ => (OpCode::IntSRight, true),
    };
    let result = ctx.take_unique(dsz);
    ops.push(
        PcodeOp::new(op, Some(result.clone()), vec![orig.clone(), cnt.clone()])
            .with_note(mnem.to_string()),
    );
    match (&target, mem_addr) {
        (ShiftTarget::Reg(dst), _) => {
            ops.push(PcodeOp::new(
                OpCode::Copy,
                Some(dst.clone()),
                vec![result.clone()],
            ));
        }
        (ShiftTarget::Mem(_), Some(a)) => {
            ops.push(PcodeOp::new(OpCode::Store, None, vec![a, result.clone()]));
        }
        _ => unreachable!(),
    }

    let nonzero = ctx.take_unique(1);
    ops.push(PcodeOp::new(
        OpCode::IntNotEqual,
        Some(nonzero.clone()),
        vec![cnt.clone(), Varnode::constant(0, 1)],
    ));
    let is_one = ctx.take_unique(1);
    ops.push(PcodeOp::new(
        OpCode::IntEqual,
        Some(is_one.clone()),
        vec![cnt.clone(), Varnode::constant(1, 1)],
    ));

    let wide = ctx.take_unique(16);
    ops.push(PcodeOp::new(
        if signed_in {
            OpCode::IntSExt
        } else {
            OpCode::IntZExt
        },
        Some(wide.clone()),
        vec![orig.clone()],
    ));
    let carry_src = ctx.take_unique(16);
    let carry_bit = ctx.take_unique(16);
    match mnem {
        "shl" => {
            let shifted = ctx.take_unique(16);
            ops.push(PcodeOp::new(
                OpCode::IntLeft,
                Some(shifted.clone()),
                vec![wide, cnt.clone()],
            ));
            ops.push(PcodeOp::new(
                OpCode::IntRight,
                Some(carry_src.clone()),
                vec![shifted, Varnode::constant(bits as u64, 1)],
            ));
        }
        _ => {
            let doubled = ctx.take_unique(16);
            ops.push(PcodeOp::new(
                OpCode::IntLeft,
                Some(doubled.clone()),
                vec![wide, Varnode::constant(1, 1)],
            ));
            ops.push(PcodeOp::new(
                if signed_in {
                    OpCode::IntSRight
                } else {
                    OpCode::IntRight
                },
                Some(carry_src.clone()),
                vec![doubled, cnt.clone()],
            ));
        }
    }
    ops.push(PcodeOp::new(
        OpCode::IntAnd,
        Some(carry_bit.clone()),
        vec![carry_src, Varnode::constant(1, 16)],
    ));
    let carry = ctx.take_unique(1);
    ops.push(PcodeOp::new(
        OpCode::IntNotEqual,
        Some(carry.clone()),
        vec![carry_bit, Varnode::constant(0, 16)],
    ));

    let result_msb = ctx.take_unique(1);
    ops.push(PcodeOp::new(
        OpCode::IntSLess,
        Some(result_msb.clone()),
        vec![result.clone(), Varnode::constant(0, dsz)],
    ));
    let overflow = match mnem {
        "shl" => {
            let x = ctx.take_unique(1);
            ops.push(PcodeOp::new(
                OpCode::IntNotEqual,
                Some(x.clone()),
                vec![result_msb, carry.clone()],
            ));
            x
        }
        "shr" => {
            let m = ctx.take_unique(1);
            ops.push(PcodeOp::new(
                OpCode::IntSLess,
                Some(m.clone()),
                vec![orig.clone(), Varnode::constant(0, dsz)],
            ));
            m
        }
        _ => Varnode::constant(0, 1),
    };

    let mut olds = Vec::new();
    for flag in [zf(), sf(), pf(), cf(), of()] {
        let old = ctx.take_unique(1);
        ops.push(PcodeOp::new(OpCode::Copy, Some(old.clone()), vec![flag]));
        olds.push(old);
    }
    ops.extend(zsp_ops(ctx, &result));
    for (flag, old) in [zf(), sf(), pf()].into_iter().zip(olds.iter().cloned()) {
        merge_flag(ctx, &mut ops, flag.clone(), flag, old, &nonzero);
    }
    merge_flag(ctx, &mut ops, cf(), carry, olds[3].clone(), &nonzero);
    merge_flag(ctx, &mut ops, of(), overflow, olds[4].clone(), &is_one);
    ops
}

fn rot_bin(
    ctx: &mut LiftCtx,
    ops: &mut Vec<PcodeOp>,
    op: OpCode,
    size: u32,
    a: Varnode,
    b: Varnode,
) -> Varnode {
    let out = ctx.take_unique(size);
    ops.push(PcodeOp::new(op, Some(out.clone()), vec![a, b]));
    out
}

/// ROL/ROR/RCL/RCR with a run-time count (CL, or an immediate on a memory
/// destination). The count is masked to 5 bits (6 for 64-bit operands). CF is
/// updated whenever the masked count is non-zero; OF only for a masked count of
/// one (undefined otherwise, so left unchanged); SF/ZF/PF/AF are never touched.
fn lift_rotate_dyn(
    ctx: &mut LiftCtx,
    mnem: &str,
    target: ShiftTarget,
    dsz: u32,
    count: Varnode,
    addr: u64,
    len: u8,
) -> Vec<PcodeOp> {
    let bits = dsz * 8;
    let c1 = |v: u32| Varnode::constant(v as u64, 1);
    let mut ops = Vec::new();
    let orig = ctx.take_unique(dsz);
    let mem_addr = match &target {
        ShiftTarget::Reg(dst) => {
            ops.push(PcodeOp::new(OpCode::Copy, Some(orig.clone()), vec![dst.clone()]));
            None
        }
        ShiftTarget::Mem(mem) => {
            let (addr_ops, a) = mem_address_ops(ctx, mem, addr, len);
            ops.extend(addr_ops);
            ops.push(PcodeOp::new(OpCode::Load, Some(orig.clone()), vec![a.clone()]));
            Some(a)
        }
    };
    let cnt = rot_bin(
        ctx,
        &mut ops,
        OpCode::IntAnd,
        1,
        count,
        c1(if dsz == 8 { 63 } else { 31 }),
    );
    let old_cf = ctx.take_unique(1);
    let old_of = ctx.take_unique(1);
    ops.push(PcodeOp::new(OpCode::Copy, Some(old_cf.clone()), vec![cf()]));
    ops.push(PcodeOp::new(OpCode::Copy, Some(old_of.clone()), vec![of()]));
    let is_one = rot_bin(ctx, &mut ops, OpCode::IntEqual, 1, cnt.clone(), c1(1));
    let result = ctx.take_unique(dsz);
    let msb_of = |ctx: &mut LiftCtx, ops: &mut Vec<PcodeOp>, v: Varnode| -> Varnode {
        rot_bin(ctx, ops, OpCode::IntSLess, 1, v, Varnode::constant(0, dsz))
    };
    let bit_of = |ctx: &mut LiftCtx, ops: &mut Vec<PcodeOp>, v: Varnode, pos: u32| -> Varnode {
        let sh = rot_bin(ctx, ops, OpCode::IntRight, dsz, v, c1(pos));
        let m = rot_bin(ctx, ops, OpCode::IntAnd, dsz, sh, Varnode::constant(1, dsz));
        rot_bin(ctx, ops, OpCode::IntNotEqual, 1, m, Varnode::constant(0, dsz))
    };
    let (new_cf, new_of, gate_cf);
    if mnem == "rol" || mnem == "ror" {
        let rol = mnem == "rol";
        let n = rot_bin(ctx, &mut ops, OpCode::IntAnd, 1, cnt.clone(), c1(bits - 1));
        let diff = rot_bin(ctx, &mut ops, OpCode::IntSub, 1, c1(bits), n.clone());
        let inv = rot_bin(ctx, &mut ops, OpCode::IntAnd, 1, diff, c1(bits - 1));
        let (first, second) = if rol {
            (OpCode::IntLeft, OpCode::IntRight)
        } else {
            (OpCode::IntRight, OpCode::IntLeft)
        };
        let a = rot_bin(ctx, &mut ops, first, dsz, orig.clone(), n);
        let b = rot_bin(ctx, &mut ops, second, dsz, orig.clone(), inv);
        ops.push(
            PcodeOp::new(OpCode::IntOr, Some(result.clone()), vec![a, b])
                .with_note(mnem.to_string()),
        );
        let top = msb_of(ctx, &mut ops, result.clone());
        if rol {
            let low = bit_of(ctx, &mut ops, result.clone(), 0);
            new_of = rot_bin(ctx, &mut ops, OpCode::IntNotEqual, 1, top, low.clone());
            new_cf = low;
        } else {
            let next = bit_of(ctx, &mut ops, result.clone(), bits - 2);
            new_of = rot_bin(ctx, &mut ops, OpCode::IntNotEqual, 1, top.clone(), next);
            new_cf = top;
        }
        gate_cf = rot_bin(ctx, &mut ops, OpCode::IntNotEqual, 1, cnt.clone(), c1(0));
    } else {
        let rcl = mnem == "rcl";
        let c = if dsz <= 2 {
            rot_bin(ctx, &mut ops, OpCode::IntRem, 1, cnt.clone(), c1(bits + 1))
        } else {
            cnt.clone()
        };
        let ow = ctx.take_unique(16);
        let cfw = ctx.take_unique(16);
        ops.push(PcodeOp::new(OpCode::IntZExt, Some(ow.clone()), vec![orig.clone()]));
        ops.push(PcodeOp::new(OpCode::IntZExt, Some(cfw.clone()), vec![old_cf.clone()]));
        let cfs = rot_bin(ctx, &mut ops, OpCode::IntLeft, 16, cfw, c1(bits));
        let full = rot_bin(ctx, &mut ops, OpCode::IntOr, 16, ow, cfs);
        let comp = rot_bin(ctx, &mut ops, OpCode::IntSub, 1, c1(bits + 1), c.clone());
        let (first, second) = if rcl {
            (OpCode::IntLeft, OpCode::IntRight)
        } else {
            (OpCode::IntRight, OpCode::IntLeft)
        };
        let a = rot_bin(ctx, &mut ops, first, 16, full.clone(), c);
        let b = rot_bin(ctx, &mut ops, second, 16, full, comp);
        let rot = rot_bin(ctx, &mut ops, OpCode::IntOr, 16, a, b);
        let cb = rot_bin(ctx, &mut ops, OpCode::IntRight, 16, rot.clone(), c1(bits));
        let cbm = rot_bin(ctx, &mut ops, OpCode::IntAnd, 16, cb, Varnode::constant(1, 16));
        new_cf = rot_bin(ctx, &mut ops, OpCode::IntNotEqual, 1, cbm, Varnode::constant(0, 16));
        ops.push(
            PcodeOp::new(OpCode::Subpiece, Some(result.clone()), vec![rot, c1(0)])
                .with_note(mnem.to_string()),
        );
        let top = if rcl {
            msb_of(ctx, &mut ops, result.clone())
        } else {
            msb_of(ctx, &mut ops, orig.clone())
        };
        let other = if rcl { new_cf.clone() } else { old_cf.clone() };
        new_of = rot_bin(ctx, &mut ops, OpCode::IntNotEqual, 1, top, other);
        // CF is already the old value when the reduced count is zero.
        gate_cf = Varnode::constant(1, 1);
    }
    match (&target, mem_addr) {
        (ShiftTarget::Reg(dst), _) => {
            ops.push(PcodeOp::new(OpCode::Copy, Some(dst.clone()), vec![result]));
        }
        (ShiftTarget::Mem(_), Some(a)) => {
            ops.push(PcodeOp::new(OpCode::Store, None, vec![a, result]));
        }
        _ => unreachable!(),
    }
    merge_flag(ctx, &mut ops, cf(), new_cf, old_cf, &gate_cf);
    merge_flag(ctx, &mut ops, of(), new_of, old_of, &is_one);
    ops
}

fn rot_bin_zext(ctx: &mut LiftCtx, ops: &mut Vec<PcodeOp>, v: Varnode, size: u32) -> Varnode {
    let out = ctx.take_unique(size);
    ops.push(PcodeOp::new(OpCode::IntZExt, Some(out.clone()), vec![v]));
    out
}

/// Population count of `v` (size `sz` bytes) with the SWAR sequence.
fn popcount_ops(ctx: &mut LiftCtx, ops: &mut Vec<PcodeOp>, v: Varnode, sz: u32) -> Varnode {
    let m = |pat: u64| Varnode::constant(pat & (u64::MAX >> (64 - sz * 8)), sz);
    let c1 = |n: u64| Varnode::constant(n, 1);
    let h = rot_bin(ctx, ops, OpCode::IntRight, sz, v.clone(), c1(1));
    let h = rot_bin(ctx, ops, OpCode::IntAnd, sz, h, m(0x5555_5555_5555_5555));
    let x = rot_bin(ctx, ops, OpCode::IntSub, sz, v, h);
    let lo = rot_bin(ctx, ops, OpCode::IntAnd, sz, x.clone(), m(0x3333_3333_3333_3333));
    let hi = rot_bin(ctx, ops, OpCode::IntRight, sz, x, c1(2));
    let hi = rot_bin(ctx, ops, OpCode::IntAnd, sz, hi, m(0x3333_3333_3333_3333));
    let x = rot_bin(ctx, ops, OpCode::IntAdd, sz, lo, hi);
    let sh = rot_bin(ctx, ops, OpCode::IntRight, sz, x.clone(), c1(4));
    let x = rot_bin(ctx, ops, OpCode::IntAdd, sz, x, sh);
    let x = rot_bin(ctx, ops, OpCode::IntAnd, sz, x, m(0x0f0f_0f0f_0f0f_0f0f));
    let x = rot_bin(ctx, ops, OpCode::IntMult, sz, x, m(0x0101_0101_0101_0101));
    rot_bin(ctx, ops, OpCode::IntRight, sz, x, c1((sz * 8 - 8) as u64))
}

/// Count of leading zero bits of `v` (size `sz`); `bits` for zero input.
fn lzcount_ops(ctx: &mut LiftCtx, ops: &mut Vec<PcodeOp>, v: Varnode, sz: u32) -> Varnode {
    let mut x = v;
    let mut sh = 1u64;
    while sh < (sz * 8) as u64 {
        let t = rot_bin(ctx, ops, OpCode::IntRight, sz, x.clone(), Varnode::constant(sh, 1));
        x = rot_bin(ctx, ops, OpCode::IntOr, sz, x, t);
        sh *= 2;
    }
    let pc = popcount_ops(ctx, ops, x, sz);
    rot_bin(ctx, ops, OpCode::IntSub, sz, Varnode::constant((sz * 8) as u64, sz), pc)
}

/// Count of trailing zero bits of `v`; `bits` for zero input.
fn tzcount_ops(ctx: &mut LiftCtx, ops: &mut Vec<PcodeOp>, v: Varnode, sz: u32) -> Varnode {
    let n = ctx.take_unique(sz);
    ops.push(PcodeOp::new(OpCode::IntNot, Some(n.clone()), vec![v.clone()]));
    let m1 = rot_bin(ctx, ops, OpCode::IntSub, sz, v, Varnode::constant(1, sz));
    let t = rot_bin(ctx, ops, OpCode::IntAnd, sz, n, m1);
    popcount_ops(ctx, ops, t, sz)
}

/// POPCNT, LZCNT, TZCNT, BSF, BSR (r16/32/64, register or memory source).
fn lift_bitcount(
    ctx: &mut LiftCtx,
    mnem: &str,
    dst: &str,
    src: &str,
    addr: u64,
    len: u8,
) -> Option<Vec<PcodeOp>> {
    let (d, sz) = parse_reg(dst)?;
    if sz < 2 {
        return None;
    }
    let dstv = d.as_varnode(sz);
    let mut ops = Vec::new();
    let srcv = if let Some((s, ssz)) = parse_reg(src) {
        if ssz != sz {
            return None;
        }
        let u = ctx.take_unique(sz);
        ops.push(PcodeOp::new(OpCode::Copy, Some(u.clone()), vec![s.as_varnode(sz)]));
        u
    } else {
        let mem = parse_mem(src)?;
        let (o, v) = load_from(ctx, &mem, sz, addr, len);
        ops.extend(o);
        v
    };
    let bits = (sz * 8) as u64;
    let zero1 = Varnode::constant(0, 1);
    let src_zero = rot_bin(ctx, &mut ops, OpCode::IntEqual, 1, srcv.clone(), Varnode::constant(0, sz));
    match mnem {
        "popcnt" => {
            let r = popcount_ops(ctx, &mut ops, srcv, sz);
            ops.push(PcodeOp::new(OpCode::Copy, Some(dstv), vec![r]).with_note("popcnt"));
            ops.push(PcodeOp::new(OpCode::Copy, Some(zf()), vec![src_zero]));
            for f in [cf(), of(), sf(), af(), pf()] {
                ops.push(PcodeOp::new(OpCode::Copy, Some(f), vec![zero1.clone()]));
            }
        }
        "tzcnt" | "lzcnt" => {
            let r = if mnem == "tzcnt" {
                tzcount_ops(ctx, &mut ops, srcv, sz)
            } else {
                lzcount_ops(ctx, &mut ops, srcv, sz)
            };
            let rz = rot_bin(ctx, &mut ops, OpCode::IntEqual, 1, r.clone(), Varnode::constant(0, sz));
            ops.push(PcodeOp::new(OpCode::Copy, Some(dstv), vec![r]).with_note(mnem.to_string()));
            ops.push(PcodeOp::new(OpCode::Copy, Some(cf()), vec![src_zero]));
            ops.push(PcodeOp::new(OpCode::Copy, Some(zf()), vec![rz]));
        }
        _ => {
            // BSF / BSR: destination unchanged when the source is zero.
            let r = if mnem == "bsf" {
                tzcount_ops(ctx, &mut ops, srcv, sz)
            } else {
                let lz = lzcount_ops(ctx, &mut ops, srcv, sz);
                rot_bin(ctx, &mut ops, OpCode::IntSub, sz, Varnode::constant(bits - 1, sz), lz)
            };
            // With a zero source the destination is architecturally undefined; real
            // CPUs (AMD Zen 3 measured) leave the whole 64-bit register unchanged,
            // so a 32-bit form is modeled at 64-bit width.
            let (wsz, dstv) = if sz == 4 { (8, d.as_varnode(8)) } else { (sz, dstv) };
            let r = if wsz != sz {
                rot_bin_zext(ctx, &mut ops, r, wsz)
            } else {
                r
            };
            let old = ctx.take_unique(wsz);
            ops.push(PcodeOp::new(OpCode::Copy, Some(old.clone()), vec![dstv.clone()]));
            let nzb = ctx.take_unique(1);
            ops.push(PcodeOp::new(OpCode::BoolNegate, Some(nzb.clone()), vec![src_zero.clone()]));
            let nzw = ctx.take_unique(wsz);
            ops.push(PcodeOp::new(OpCode::IntZExt, Some(nzw.clone()), vec![nzb]));
            let diff = rot_bin(ctx, &mut ops, OpCode::IntSub, wsz, r, old.clone());
            let scaled = rot_bin(ctx, &mut ops, OpCode::IntMult, wsz, diff, nzw);
            let fin = rot_bin(ctx, &mut ops, OpCode::IntAdd, wsz, old, scaled);
            ops.push(PcodeOp::new(OpCode::Copy, Some(dstv), vec![fin]).with_note(mnem.to_string()));
            ops.push(PcodeOp::new(OpCode::Copy, Some(zf()), vec![src_zero]));
        }
    }
    Some(ops)
}

fn lift_shift(
    ctx: &mut LiftCtx,
    mnem: &str,
    dst: &str,
    src: &str,
    addr: u64,
    len: u8,
) -> Option<Vec<PcodeOp>> {
    let reg = parse_reg(dst);
    let count = if let Some(imm) = parse_imm(src) {
        if let Some((d, dsz)) = reg {
            if let Some(ops) = lift_shift_imm(ctx, mnem, d, dsz, imm) {
                return Some(ops);
            }
        }
        Varnode::constant(imm & 0xff, 1)
    } else if src.trim() == "cl" {
        X86Reg::Rcx.as_varnode(1)
    } else {
        return None;
    };
    let (target, dsz) = if let Some((d, dsz)) = reg {
        (ShiftTarget::Reg(d.as_varnode(dsz)), dsz)
    } else {
        let mem = parse_mem(dst)?;
        let size = mem.size;
        (ShiftTarget::Mem(mem), size)
    };
    if matches!(mnem, "rol" | "ror" | "rcl" | "rcr") {
        return Some(lift_rotate_dyn(ctx, mnem, target, dsz, count, addr, len));
    }
    Some(lift_shift_dyn(ctx, mnem, target, dsz, count, addr, len))
}

/// Lift a slice of decoded instructions into a flat IR sequence with each op
/// tagged by source address in [`IrSequence::addressed`].
pub fn lift_instructions(insns: &[Instruction]) -> IrSequence {
    let mut seq = IrSequence::new();
    for insn in insns {
        let mut ctx = LiftCtx::default();
        for op in lift_with_ctx(&mut ctx, insn) {
            seq.push_addressed(insn.address, insn.length, op);
        }
    }
    seq
}

/// Coverage snapshot: how many ops were successfully lifted vs. left as
/// [`OpCode::Unimplemented`]. Cheap to compute so CLI/bench code can print
/// per-function lift ratios without a second pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LiftCoverage {
    pub total_ops: usize,
    pub unimplemented_ops: usize,
    pub source_instructions: usize,
}

impl LiftCoverage {
    pub fn ratio(&self) -> f32 {
        if self.total_ops == 0 {
            return 0.0;
        }
        1.0 - (self.unimplemented_ops as f32 / self.total_ops as f32)
    }
}

/// Compute [`LiftCoverage`] for a sequence produced by [`lift_instructions`].
pub fn coverage(seq: &IrSequence, source_insns: usize) -> LiftCoverage {
    let mut cov = LiftCoverage {
        total_ops: seq.ops.len(),
        unimplemented_ops: 0,
        source_instructions: source_insns,
    };
    for op in &seq.ops {
        if op.opcode == OpCode::Unimplemented {
            cov.unimplemented_ops += 1;
        }
    }
    cov
}

#[cfg(test)]
mod tests {
    use super::*;
    use ghidrust_decode::{decode_bytes, decode_one};
    use std::collections::HashMap;

    fn decode_scalar_binary(operation: &str, width: u32) -> Instruction {
        let opcode = match (operation, width == 1) {
            ("add", true) => 0x00,
            ("add", false) => 0x01,
            ("adc", true) => 0x10,
            ("adc", false) => 0x11,
            ("or", true) => 0x08,
            ("or", false) => 0x09,
            ("and", true) => 0x20,
            ("and", false) => 0x21,
            ("sub", true) => 0x28,
            ("sub", false) => 0x29,
            ("sbb", true) => 0x18,
            ("sbb", false) => 0x19,
            ("xor", true) => 0x30,
            ("xor", false) => 0x31,
            ("test", true) => 0x84,
            ("test", false) => 0x85,
            _ => panic!("unsupported test instruction {operation}/{width}"),
        };
        let mut bytes = match width {
            1 | 4 => vec![],
            2 => vec![0x66],
            8 => vec![0x48],
            _ => panic!("invalid scalar width {width}"),
        };
        bytes.extend_from_slice(&[opcode, 0xc8]); // dst al/ax/eax/rax, src cl/cx/ecx/rcx
        decode_one(&bytes, 0x1000).expect("synthetic scalar instruction must decode")
    }

    fn decode_scalar_unary(operation: &str, width: u32) -> Instruction {
        let mut bytes = match width {
            1 | 4 => vec![],
            2 => vec![0x66],
            8 => vec![0x48],
            _ => panic!("invalid scalar width {width}"),
        };
        match (operation, width == 1) {
            ("inc", true) => bytes.extend_from_slice(&[0xfe, 0xc0]),
            ("dec", true) => bytes.extend_from_slice(&[0xfe, 0xc8]),
            ("neg", true) => bytes.extend_from_slice(&[0xf6, 0xd8]),
            ("inc", false) => bytes.extend_from_slice(&[0xff, 0xc0]),
            ("dec", false) => bytes.extend_from_slice(&[0xff, 0xc8]),
            ("neg", false) => bytes.extend_from_slice(&[0xf7, 0xd8]),
            _ => panic!("unsupported test instruction {operation}/{width}"),
        }
        decode_one(&bytes, 0x1000).expect("synthetic unary instruction must decode")
    }

    fn eval_flag_ir(ops: &[PcodeOp], mut values: HashMap<Varnode, u64>) -> HashMap<Varnode, u64> {
        fn mask(size: u32) -> u64 {
            if size >= 8 {
                u64::MAX
            } else {
                (1u64 << (size * 8)) - 1
            }
        }
        fn read(v: &Varnode, values: &HashMap<Varnode, u64>) -> u64 {
            if v.space == AddrSpace::Constant {
                v.offset & mask(v.size)
            } else {
                *values.get(v).unwrap_or(&0) & mask(v.size)
            }
        }
        for op in ops {
            let Some(out) = op.output.as_ref() else {
                continue;
            };
            let a = op.inputs.first().map(|v| read(v, &values)).unwrap_or(0);
            let b = op.inputs.get(1).map(|v| read(v, &values)).unwrap_or(0);
            let width = op.inputs.first().map(|v| v.size).unwrap_or(out.size);
            let signed = |value: u64| -> i128 {
                let bits = width * 8;
                let value = value & mask(width);
                if bits == 64 && value >> 63 != 0 {
                    (value as i64) as i128
                } else if value & (1u64 << (bits - 1)) != 0 {
                    (value as i128) - (1i128 << bits)
                } else {
                    value as i128
                }
            };
            let value = match op.opcode {
                OpCode::Copy => a,
                OpCode::IntAdd => a.wrapping_add(b),
                OpCode::IntSub => a.wrapping_sub(b),
                OpCode::IntNegate => 0u64.wrapping_sub(a),
                OpCode::IntZExt => a,
                OpCode::IntXor => a ^ b,
                OpCode::IntAnd => a & b,
                OpCode::IntOr => a | b,
                OpCode::IntRight => a >> (b as u32).min(63),
                OpCode::Subpiece => a >> ((b as u32).saturating_mul(8).min(63)),
                OpCode::IntEqual => u64::from(a == b),
                OpCode::IntNotEqual => u64::from(a != b),
                OpCode::IntLess => u64::from(a < b),
                OpCode::IntSLess => u64::from(signed(a) < signed(b)),
                OpCode::BoolAnd => u64::from(a != 0 && b != 0),
                OpCode::BoolOr => u64::from(a != 0 || b != 0),
                OpCode::BoolNegate => u64::from(a == 0),
                other => panic!("unexpected opcode in scalar flag test: {other:?}"),
            } & mask(out.size);
            values.insert(out.clone(), value);
        }
        values
    }

    #[cfg(target_arch = "x86_64")]
    fn native_scalar_flags(lhs: u64, rhs: u64, width: u32, operation: &str, carry: u64) -> u64 {
        macro_rules! run {
            ($mnemonic:literal, $lhs:expr, $rhs:expr) => {{
                let a = $lhs;
                let b = $rhs;
                let flags: u64;
                unsafe {
                    std::arch::asm!(
                        "bt {carry}, 0",
                        concat!($mnemonic, " {a}, {b}"),
                        "pushfq",
                        "pop {flags}",
                        a = inout(reg) a => _,
                        b = in(reg) b,
                        carry = in(reg) carry,
                        flags = lateout(reg) flags,
                    );
                }
                flags
            }};
        }
        macro_rules! run_byte {
            ($mnemonic:literal) => {{
                let a = lhs as u8;
                let b = rhs as u8;
                let flags: u64;
                unsafe {
                    std::arch::asm!(
                        "bt {carry}, 0",
                        concat!($mnemonic, " {a}, {b}"),
                        "pushfq",
                        "pop {flags}",
                        a = inout(reg_byte) a => _,
                        b = in(reg_byte) b,
                        carry = in(reg) carry,
                        flags = lateout(reg) flags,
                    );
                }
                flags
            }};
        }
        macro_rules! run_word {
            ($mnemonic:literal) => {{
                let a = lhs as u16;
                let b = rhs as u16;
                let flags: u64;
                unsafe {
                    std::arch::asm!(
                        "bt {carry}, 0",
                        concat!($mnemonic, " {a:x}, {b:x}"),
                        "pushfq",
                        "pop {flags}",
                        a = inout(reg) a => _,
                        b = in(reg) b,
                        carry = in(reg) carry,
                        flags = lateout(reg) flags,
                    );
                }
                flags
            }};
        }
        macro_rules! run_dword {
            ($mnemonic:literal) => {{
                let a = lhs as u32;
                let b = rhs as u32;
                let flags: u64;
                unsafe {
                    std::arch::asm!(
                        "bt {carry}, 0",
                        concat!($mnemonic, " {a:e}, {b:e}"),
                        "pushfq",
                        "pop {flags}",
                        a = inout(reg) a => _,
                        b = in(reg) b,
                        carry = in(reg) carry,
                        flags = lateout(reg) flags,
                    );
                }
                flags
            }};
        }
        macro_rules! run_width {
            ($mnemonic:literal) => {
                match width {
                    1 => run_byte!($mnemonic),
                    2 => run_word!($mnemonic),
                    4 => run_dword!($mnemonic),
                    8 => run!($mnemonic, lhs, rhs),
                    _ => unreachable!(),
                }
            };
        }
        match operation {
            "add" => run_width!("add"),
            "adc" => run_width!("adc"),
            "sub" => run_width!("sub"),
            "sbb" => run_width!("sbb"),
            "and" => run_width!("and"),
            "or" => run_width!("or"),
            "xor" => run_width!("xor"),
            "test" => run_width!("test"),
            _ => unreachable!(),
        }
    }

    #[cfg(target_arch = "x86_64")]
    fn native_unary_flags(value: u64, width: u32, operation: &str, carry: u64) -> u64 {
        macro_rules! run_byte {
            ($mnemonic:literal) => {{
                let a = value as u8;
                let flags: u64;
                unsafe {
                    std::arch::asm!(
                        "bt {carry}, 0",
                        concat!($mnemonic, " {a}"),
                        "pushfq",
                        "pop {flags}",
                        a = inout(reg_byte) a => _,
                        carry = in(reg) carry,
                        flags = lateout(reg) flags,
                    );
                }
                flags
            }};
        }
        macro_rules! run_word {
            ($mnemonic:literal) => {{
                let a = value as u16;
                let flags: u64;
                unsafe {
                    std::arch::asm!(
                        "bt {carry}, 0",
                        concat!($mnemonic, " {a:x}"),
                        "pushfq",
                        "pop {flags}",
                        a = inout(reg) a => _,
                        carry = in(reg) carry,
                        flags = lateout(reg) flags,
                    );
                }
                flags
            }};
        }
        macro_rules! run_dword {
            ($mnemonic:literal) => {{
                let a = value as u32;
                let flags: u64;
                unsafe {
                    std::arch::asm!(
                        "bt {carry}, 0",
                        concat!($mnemonic, " {a:e}"),
                        "pushfq",
                        "pop {flags}",
                        a = inout(reg) a => _,
                        carry = in(reg) carry,
                        flags = lateout(reg) flags,
                    );
                }
                flags
            }};
        }
        macro_rules! run_qword {
            ($mnemonic:literal) => {{
                let a = value;
                let flags: u64;
                unsafe {
                    std::arch::asm!(
                        "bt {carry}, 0",
                        concat!($mnemonic, " {a}"),
                        "pushfq",
                        "pop {flags}",
                        a = inout(reg) a => _,
                        carry = in(reg) carry,
                        flags = lateout(reg) flags,
                    );
                }
                flags
            }};
        }
        macro_rules! run_width {
            ($mnemonic:literal) => {
                match width {
                    1 => run_byte!($mnemonic),
                    2 => run_word!($mnemonic),
                    4 => run_dword!($mnemonic),
                    8 => run_qword!($mnemonic),
                    _ => unreachable!(),
                }
            };
        }
        match operation {
            "inc" => run_width!("inc"),
            "dec" => run_width!("dec"),
            "neg" => run_width!("neg"),
            _ => unreachable!(),
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn add_sub_status_flags_match_native_x86_64_at_all_scalar_widths() {
        let cases = [
            (0, 0),
            (1, 1),
            (0x7f, 1),
            (0x80, 0xff),
            (0xff, 1),
            (0, 1),
            (u64::MAX, 1),
            (0x7fff_ffff_ffff_ffff, 1),
            (0x8000_0000_0000_0000, u64::MAX),
        ];
        for width in [1u32, 2, 4, 8] {
            for subtract in [false, true] {
                let mnemonic = if subtract { "sub" } else { "add" };
                let insn = decode_scalar_binary(mnemonic, width);
                let lifted = lift_instruction(&insn);
                for &(left, right) in &cases {
                    let inputs = HashMap::from([
                        (X86Reg::Rax.as_varnode(width), left),
                        (X86Reg::Rcx.as_varnode(width), right),
                    ]);
                    let ir = eval_flag_ir(&lifted, inputs);
                    let native = native_scalar_flags(left, right, width, mnemonic, 0);
                    for (flag, bit) in [
                        (flag_off::CF, 0),
                        (flag_off::PF, 2),
                        (flag_off::AF, 4),
                        (flag_off::ZF, 6),
                        (flag_off::SF, 7),
                        (flag_off::OF, 11),
                    ] {
                        let actual = *ir.get(&vn_flag(flag)).unwrap_or(&0);
                        let expected = (native >> bit) & 1;
                        assert_eq!(
                            actual, expected,
                            "{mnemonic} width={width} {left:#x}, {right:#x}, flag={flag:#x}"
                        );
                    }
                }
            }
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn adc_sbb_status_flags_match_native_with_both_carry_inputs() {
        let cases = [
            (0, 0),
            (0xff, 0),
            (0xff, 1),
            (0, 0xff),
            (0x7f, 0),
            (0x80, 0xff),
            (u64::MAX, 0),
            (0x7fff_ffff_ffff_ffff, 0),
            (0x8000_0000_0000_0000, u64::MAX),
        ];
        for width in [1u32, 2, 4, 8] {
            for operation in ["adc", "sbb"] {
                let insn = decode_scalar_binary(operation, width);
                let lifted = lift_instruction(&insn);
                for &(left, right) in &cases {
                    for carry_in in [0u64, 1] {
                        let inputs = HashMap::from([
                            (X86Reg::Rax.as_varnode(width), left),
                            (X86Reg::Rcx.as_varnode(width), right),
                            (cf(), carry_in),
                        ]);
                        let ir = eval_flag_ir(&lifted, inputs);
                        let native = native_scalar_flags(left, right, width, operation, carry_in);
                        for (flag, bit) in [
                            (flag_off::CF, 0),
                            (flag_off::PF, 2),
                            (flag_off::AF, 4),
                            (flag_off::ZF, 6),
                            (flag_off::SF, 7),
                            (flag_off::OF, 11),
                        ] {
                            let actual = *ir.get(&vn_flag(flag)).unwrap_or(&0);
                            let expected = (native >> bit) & 1;
                            assert_eq!(actual, expected, "{operation} width={width} {left:#x}, {right:#x}, CF={carry_in}, flag={flag:#x}");
                        }
                    }
                }
            }
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn logical_status_flags_match_native_x86_64_where_defined() {
        let cases = [
            (0, 0),
            (0xff, 0x0f),
            (0x80, 1),
            (0x7f, 0xff),
            (u64::MAX, 0),
            (0x8000_0000_0000_0000, u64::MAX),
        ];
        for width in [1u32, 2, 4, 8] {
            for operation in ["and", "or", "xor", "test"] {
                let insn = decode_scalar_binary(operation, width);
                let lifted = lift_instruction(&insn);
                for &(left, right) in &cases {
                    let inputs = HashMap::from([
                        (X86Reg::Rax.as_varnode(width), left),
                        (X86Reg::Rcx.as_varnode(width), right),
                    ]);
                    let ir = eval_flag_ir(&lifted, inputs);
                    let native = native_scalar_flags(left, right, width, operation, 0);
                    for (flag, bit) in [
                        (flag_off::CF, 0),
                        (flag_off::PF, 2),
                        (flag_off::ZF, 6),
                        (flag_off::SF, 7),
                        (flag_off::OF, 11),
                    ] {
                        let actual = *ir.get(&vn_flag(flag)).unwrap_or(&0);
                        let expected = (native >> bit) & 1;
                        assert_eq!(
                            actual, expected,
                            "{operation} width={width} {left:#x}, {right:#x}, flag={flag:#x}"
                        );
                    }
                    assert!(
                        !lifted
                            .iter()
                            .any(|op| op.output.as_ref().map(|v| v.offset) == Some(flag_off::AF)),
                        "AF is undefined after {operation} and must not be fabricated"
                    );
                }
            }
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn inc_dec_neg_flags_match_native_and_inc_dec_preserve_cf() {
        let values = [
            0,
            1,
            0x7f,
            0x80,
            0xff,
            0x7fff_ffff,
            0x8000_0000,
            0x7fff_ffff_ffff_ffff,
            0x8000_0000_0000_0000,
            u64::MAX,
        ];
        for width in [1u32, 2, 4, 8] {
            for operation in ["inc", "dec", "neg"] {
                let insn = decode_scalar_unary(operation, width);
                let lifted = lift_instruction(&insn);
                for &value in &values {
                    for initial_cf in [0u64, 1] {
                        let inputs = HashMap::from([
                            (X86Reg::Rax.as_varnode(width), value),
                            (cf(), initial_cf),
                        ]);
                        let ir = eval_flag_ir(&lifted, inputs);
                        let native = native_unary_flags(value, width, operation, initial_cf);
                        for (flag, bit) in [
                            (flag_off::CF, 0),
                            (flag_off::PF, 2),
                            (flag_off::AF, 4),
                            (flag_off::ZF, 6),
                            (flag_off::SF, 7),
                            (flag_off::OF, 11),
                        ] {
                            let actual = *ir.get(&vn_flag(flag)).unwrap_or(&0);
                            let expected = (native >> bit) & 1;
                            assert_eq!(actual, expected, "{operation} width={width} value={value:#x}, CF={initial_cf}, flag={flag:#x}");
                        }
                    }
                }
            }
        }
    }

    #[test]
    #[allow(clippy::type_complexity)]
    fn every_jcc_condition_matches_all_status_flag_combinations() {
        let cases: [(&str, fn(bool, bool, bool, bool, bool) -> bool); 16] = [
            ("je", |_, _, zf, _, _| zf),
            ("jne", |_, _, zf, _, _| !zf),
            ("jb", |cf, _, _, _, _| cf),
            ("jae", |cf, _, _, _, _| !cf),
            ("jbe", |cf, _, zf, _, _| cf || zf),
            ("ja", |cf, _, zf, _, _| !cf && !zf),
            ("js", |_, _, _, sf, _| sf),
            ("jns", |_, _, _, sf, _| !sf),
            ("jo", |_, _, _, _, of| of),
            ("jno", |_, _, _, _, of| !of),
            ("jp", |_, pf, _, _, _| pf),
            ("jnp", |_, pf, _, _, _| !pf),
            ("jl", |_, _, _, sf, of| sf != of),
            ("jge", |_, _, _, sf, of| sf == of),
            ("jle", |_, _, zf, sf, of| zf || sf != of),
            ("jg", |_, _, zf, sf, of| !zf && sf == of),
        ];
        for (mnemonic, expected) in cases {
            for bits in 0..32 {
                let cf_value = bits & 1 != 0;
                let pf_value = bits & 2 != 0;
                let zf_value = bits & 4 != 0;
                let sf_value = bits & 8 != 0;
                let of_value = bits & 16 != 0;
                let mut unique = 0;
                let (ops, condition) = jcc_condition(mnemonic, &mut unique);
                let values = HashMap::from([
                    (cf(), u64::from(cf_value)),
                    (pf(), u64::from(pf_value)),
                    (zf(), u64::from(zf_value)),
                    (sf(), u64::from(sf_value)),
                    (of(), u64::from(of_value)),
                ]);
                let evaluated = eval_flag_ir(&ops, values);
                let actual = evaluated[&condition] != 0;
                assert_eq!(
                    actual,
                    expected(cf_value, pf_value, zf_value, sf_value, of_value),
                    "{mnemonic} for flags {bits:05b}"
                );
            }
        }
    }

    #[test]
    fn flag_manipulation_instructions_update_only_their_architectural_flag() {
        for (mnemonic, bytes, input_cf, input_df, expected_cf, expected_df) in [
            ("clc", &[0xf8][..], 1, 1, 0, 1),
            ("stc", &[0xf9][..], 0, 1, 1, 1),
            ("cmc", &[0xf5][..], 0, 1, 1, 1),
            ("cmc", &[0xf5][..], 1, 0, 0, 0),
            ("cld", &[0xfc][..], 1, 1, 1, 0),
            ("std", &[0xfd][..], 0, 0, 0, 1),
        ] {
            let insn = decode_one(bytes, 0x1000).unwrap();
            assert_eq!(insn.mnemonic, mnemonic);
            let ops = lift_instruction(&insn);
            let evaluated = eval_flag_ir(&ops, HashMap::from([(cf(), input_cf), (df(), input_df)]));
            assert_eq!(evaluated[&cf()], expected_cf, "{mnemonic} CF");
            assert_eq!(evaluated[&df()], expected_df, "{mnemonic} DF");
        }
    }

    #[test]
    fn lift_push_mov_ret_fixture() {
        let bytes = [0x55, 0x48, 0x89, 0xe5, 0xc3];
        let insns = decode_bytes(&bytes, 0x1000, 8).unwrap();
        let seq = lift_instructions(&insns);
        assert_eq!(seq.ops.len(), 3);
        assert_eq!(seq.ops[0].opcode, OpCode::Push);
        assert_eq!(seq.ops[0].inputs[0].offset, X86Reg::Rbp as u64);
        assert_eq!(seq.ops[1].opcode, OpCode::Copy);
        assert_eq!(
            seq.ops[1].output.as_ref().unwrap().offset,
            X86Reg::Rbp as u64
        );
        assert_eq!(seq.ops[1].inputs[0].offset, X86Reg::Rsp as u64);
        assert_eq!(seq.ops[2].opcode, OpCode::Return);
        assert_eq!(seq.addressed[0].address, 0x1000);
    }

    #[test]
    fn lift_xor_eax_eax_produces_int_xor_and_flags() {
        let bytes = [0x31, 0xc0];
        let insns = decode_bytes(&bytes, 0x2000, 4).unwrap();
        let seq = lift_instructions(&insns);
        assert!(seq.ops.iter().any(|o| o.opcode == OpCode::IntXor));
        assert!(seq.ops.iter().any(|o| {
            o.opcode == OpCode::IntEqual
                && o.output.as_ref().map(|v| v.offset) == Some(flag_off::ZF)
        }));
        assert!(seq.ops.iter().any(|o| {
            o.opcode == OpCode::IntSLess
                && o.output.as_ref().map(|v| v.offset) == Some(flag_off::SF)
        }));
    }

    #[test]
    fn lift_add_immediate_sets_dst_and_flags() {
        // 83 c4 08  add esp, 0x8   (32-bit form)
        let insns = decode_bytes(&[0x83, 0xc4, 0x08], 0x3000, 2).unwrap();
        let seq = lift_instructions(&insns);
        let arith = seq
            .ops
            .iter()
            .find(|o| o.opcode == OpCode::IntAdd)
            .expect("add op");
        assert_eq!(arith.output.as_ref().unwrap().offset, X86Reg::Rsp as u64);
        assert_eq!(arith.inputs[1].space, AddrSpace::Constant);
        assert_eq!(arith.inputs[1].offset, 0x8);
        assert!(seq.ops.iter().any(|o| {
            o.opcode == OpCode::IntEqual
                && o.output.as_ref().map(|v| v.offset) == Some(flag_off::ZF)
        }));
    }

    #[test]
    fn lift_cmp_and_jcc_join_via_flags() {
        // 39 c1  cmp ecx, eax  → sets zf/sf on temp
        // 74 04  je +4
        let insns = decode_bytes(&[0x39, 0xc1, 0x74, 0x04], 0x4000, 8).unwrap();
        let seq = lift_instructions(&insns);
        let has_sub = seq.ops.iter().any(|o| o.opcode == OpCode::IntSub);
        let cbranch = seq
            .ops
            .iter()
            .find(|o| o.opcode == OpCode::CBranch)
            .expect("cbranch");
        assert!(has_sub, "cmp should produce IntSub");
        assert_eq!(cbranch.inputs[1].space, AddrSpace::Constant);
        // je at 0x4002 with rel8 +4 → next=0x4004, target 0x4008.
        assert_eq!(cbranch.inputs[1].offset, 0x4008);
    }

    #[test]
    fn lift_call_direct_encodes_target_constant() {
        // e8 05 00 00 00 → call +5 from address 0x1000 (call at 0, next=5, +5 → 0xA)
        let insns = decode_bytes(&[0xe8, 0x05, 0x00, 0x00, 0x00], 0x5000, 4).unwrap();
        let seq = lift_instructions(&insns);
        let call = seq
            .ops
            .iter()
            .find(|o| o.opcode == OpCode::Call)
            .expect("call op");
        assert_eq!(call.inputs[0].space, AddrSpace::Constant);
        assert_eq!(call.inputs[0].offset, 0x500a);
    }

    #[test]
    fn parse_mem_forms() {
        assert_eq!(
            parse_mem("[rbp-0x8]").unwrap(),
            MemOperand {
                segment: None,
                base: Some(X86Reg::Rbp),
                index: None,
                scale: 1,
                rip_relative: false,
                displacement: -0x8,
                address_size: 8,
                size: 8,
            }
        );
        assert_eq!(
            parse_mem("[rip+0x2000]").unwrap(),
            MemOperand {
                segment: None,
                base: None,
                index: None,
                scale: 1,
                rip_relative: true,
                displacement: 0x2000,
                address_size: 8,
                size: 8,
            }
        );
        assert_eq!(
            parse_mem("qword ptr [rax]").unwrap(),
            MemOperand {
                segment: None,
                base: Some(X86Reg::Rax),
                index: None,
                scale: 1,
                rip_relative: false,
                displacement: 0,
                address_size: 8,
                size: 8,
            }
        );
    }

    #[test]
    fn parse_mem_supports_sib_scale() {
        let m = parse_mem("[rax+rcx*4]").unwrap();
        assert_eq!(m.base, Some(X86Reg::Rax));
        assert_eq!(m.index, Some(X86Reg::Rcx));
        assert_eq!(m.scale, 4);
        assert_eq!(m.displacement, 0);
        let m2 = parse_mem("qword ptr [rbp+rdx*8-0x10]").unwrap();
        assert_eq!(m2.base, Some(X86Reg::Rbp));
        assert_eq!(m2.index, Some(X86Reg::Rdx));
        assert_eq!(m2.scale, 8);
        assert_eq!(m2.displacement, -0x10);
    }

    #[test]
    fn address_size_override_wraps_in_32_bits_then_zero_extends() {
        let mem = parse_mem("qword ptr addr32:[eax+ecx*4+0xfffffff0]").unwrap();
        assert_eq!(mem.address_size, 4);
        let insns = decode_bytes(&[0x67, 0x48, 0x8b, 0x04, 0x88], 0x1000, 1).unwrap();
        let seq = lift_instructions(&insns);
        let extension = seq
            .ops
            .iter()
            .find(|op| op.opcode == OpCode::IntZExt)
            .expect("32-bit effective address must be zero-extended");
        assert_eq!(extension.inputs[0].size, 4);
        assert_eq!(extension.output.as_ref().unwrap().size, 8);
        assert!(seq.ops.iter().any(
            |op| op.opcode == OpCode::Ptradd && op.output.as_ref().is_some_and(|v| v.size == 4)
        ));
    }

    #[test]
    fn lift_movzx_produces_zext() {
        // 0f b6 c1  movzx eax, cl
        let insns = decode_bytes(&[0x0f, 0xb6, 0xc1], 0x8000, 4).unwrap();
        let seq = lift_instructions(&insns);
        assert!(
            seq.ops.iter().any(|o| o.opcode == OpCode::IntZExt),
            "movzx should lift to IntZExt: {:?}",
            seq.ops
        );
    }

    #[test]
    fn lift_movsxd_produces_sext() {
        // 48 63 c1  movsxd rax, ecx
        let insns = decode_bytes(&[0x48, 0x63, 0xc1], 0x9000, 4).unwrap();
        let seq = lift_instructions(&insns);
        assert!(
            seq.ops.iter().any(|o| o.opcode == OpCode::IntSExt),
            "movsxd should lift to IntSExt: {:?}",
            seq.ops
        );
    }

    #[test]
    fn lift_int3_becomes_trap_not_unimplemented() {
        // Baseline was `int3` → OpCode::Unimplemented; lift models it
        // as a proper Trap op so lift coverage counts it.
        let insns = decode_bytes(&[0xcc], 0xa000, 4).unwrap();
        let seq = lift_instructions(&insns);
        assert_eq!(seq.ops[0].opcode, OpCode::Trap);
        let cov = coverage(&seq, insns.len());
        assert!(
            (cov.ratio() - 1.0).abs() < 1e-6,
            "int3 should now be a lifted Trap, got ratio={}",
            cov.ratio()
        );
    }

    #[test]
    fn cmov_lifts_to_masked_select() {
        // 48 0f 45 c8  cmovne rcx, rax
        let insns = decode_bytes(&[0x48, 0x0f, 0x45, 0xc8], 0xb000, 4).unwrap();
        let seq = lift_instructions(&insns);
        assert!(seq.ops.iter().all(|o| o.opcode != OpCode::Unimplemented));
        assert!(seq.ops.iter().any(|o| o.opcode == OpCode::IntOr));
    }

    #[test]
    fn lift_setcc_emits_condition_and_byte_dst() {
        // 0f 94 c0  sete al
        let insns = decode_bytes(&[0x0f, 0x94, 0xc0], 0xc000, 4).unwrap();
        let seq = lift_instructions(&insns);
        let copy = seq
            .ops
            .iter()
            .find(|o| o.opcode == OpCode::Copy)
            .expect("setcc should end in Copy");
        assert_eq!(copy.output.as_ref().map(|v| v.size), Some(1));
    }

    #[test]
    fn lift_shl_imm_produces_intleft_via_c1_encoding() {
        // c1 e0 03  shl eax, 3   (real decoder path, not synthetic).
        let insns = decode_bytes(&[0xc1, 0xe0, 0x03], 0xd000, 4).unwrap();
        let seq = lift_instructions(&insns);
        assert!(seq.ops.iter().any(|o| o.opcode == OpCode::IntLeft));
    }

    #[test]
    fn lift_shl_by_cl_via_d3_encoding() {
        // d3 e0  shl eax, cl
        let insns = decode_bytes(&[0xd3, 0xe0], 0xe000, 4).unwrap();
        let seq = lift_instructions(&insns);
        assert!(seq.ops.iter().any(|o| o.opcode == OpCode::IntLeft));
    }

    #[test]
    fn lift_neg_eax_via_f7_group() {
        // f7 d8  neg eax
        let insns = decode_bytes(&[0xf7, 0xd8], 0xf000, 4).unwrap();
        let seq = lift_instructions(&insns);
        assert!(seq.ops.iter().any(|o| o.opcode == OpCode::IntNegate));
    }

    #[test]
    fn idiv_lifts_with_divide_error_trap() {
        // f7 f9  idiv ecx  (single-operand form; writes rax=quot rdx=rem)
        let insns = decode_bytes(&[0xf7, 0xf9], 0x10000, 4).unwrap();
        let seq = lift_instructions(&insns);
        assert!(seq.ops.iter().all(|o| o.opcode != OpCode::Unimplemented));
        assert!(seq.ops.iter().any(|o| o.opcode == OpCode::Trap));
    }

    #[test]
    fn lift_lea_encodes_effective_address() {
        // 48 8d 45 08  lea rax, [rbp+8]
        let insns = decode_bytes(&[0x48, 0x8d, 0x45, 0x08], 0x6000, 4).unwrap();
        let seq = lift_instructions(&insns);
        let copy = seq
            .ops
            .iter()
            .find(|o| {
                o.opcode == OpCode::Copy
                    && o.output.as_ref().map(|v| v.offset) == Some(X86Reg::Rax as u64)
            })
            .expect("lea dst copy");
        assert!(matches!(
            copy.inputs[0].space,
            AddrSpace::Unique | AddrSpace::Register
        ));
        let add = seq
            .ops
            .iter()
            .find(|o| o.opcode == OpCode::IntAdd)
            .expect("lea builds add");
        assert_eq!(add.inputs[0].offset, X86Reg::Rbp as u64);
    }

    #[test]
    fn lift_shift_immediate() {
        // c1 e0 03  shl eax, 3
        let insns = decode_bytes(&[0xc1, 0xe0, 0x03], 0x7000, 2).unwrap_or_default();
        // decode may not support c1 in current tables — if empty, skip: the test then
        // verifies lift_shift directly via a synthetic instruction.
        let insn = if insns.is_empty() {
            Instruction::with_text(0x7000, vec![0xc1, 0xe0, 0x03], "shl", "eax, 0x3", 3)
        } else {
            insns[0].clone()
        };
        let ops = lift_instruction(&insn);
        assert!(ops.iter().any(|o| o.opcode == OpCode::IntLeft));
    }

    #[test]
    fn lift_jcc_and_pop() {
        let je = Instruction::with_text(0x2000, vec![0x74, 0x00], "je", "0x2010", 2);
        let pop = decode_one(&[0x58], 0x2002).unwrap();
        let mut seq = IrSequence::new();
        let mut ctx = LiftCtx::default();
        for op in lift_with_ctx(&mut ctx, &je) {
            seq.push_addressed(je.address, je.length, op);
        }
        for op in lift_with_ctx(&mut ctx, &pop) {
            seq.push_addressed(pop.address, pop.length, op);
        }
        // Condition emit + CBranch, then Pop.
        assert!(seq.ops.iter().any(|o| o.opcode == OpCode::CBranch));
        assert_eq!(seq.ops.last().unwrap().opcode, OpCode::Pop);
    }

    #[test]
    fn common_x86_mnemonics_lift_or_are_explicitly_remaining() {
        use ghidrust_decode::Instruction;
        let cases: &[(&str, &str)] = &[
            ("nop", ""),
            ("pause", ""),
            ("push", "rax"),
            ("pop", "rax"),
            ("ret", ""),
            ("leave", ""),
            ("mov", "rax, rbx"),
            ("lea", "rax, [rbx]"),
            ("add", "rax, rbx"),
            ("sub", "rax, rbx"),
            ("xor", "rax, rax"),
            ("and", "rax, rbx"),
            ("or", "rax, rbx"),
            ("cmp", "rax, rbx"),
            ("test", "rax, rax"),
            ("xchg", "rax, rbx"),
            ("bswap", "eax"),
            ("int3", ""),
            ("hlt", ""),
            ("syscall", ""),
            ("cpuid", ""),
            ("clc", ""),
            ("call", "rax"),
            ("jmp", "rax"),
        ];
        let mut remaining = Vec::new();
        for (m, opsnd) in cases {
            let insn = Instruction::with_text(0x1000, vec![0x90], *m, *opsnd, 1);
            let ops = lift_instruction(&insn);
            if ops.iter().all(|o| o.opcode == OpCode::Unimplemented) {
                remaining.push(*m);
            }
        }
        const STILL_UNIMPLEMENTED: &[&str] = &[];
        assert_eq!(
            remaining, STILL_UNIMPLEMENTED,
            "common mnemonic still Unimplemented: {remaining:?}"
        );
    }

    #[test]
    fn unhandled_becomes_unimplemented_and_coverage_reflects() {
        let insn = Instruction::with_text(0, vec![0xff], "wibble", "", 1);
        let ops = lift_instruction(&insn);
        assert_eq!(ops.len(), 1);
        assert_eq!(ops[0].opcode, OpCode::Unimplemented);
        let mut seq = IrSequence::new();
        for op in ops {
            seq.push_addressed(0, 1, op);
        }
        let cov = coverage(&seq, 1);
        assert_eq!(cov.total_ops, 1);
        assert_eq!(cov.unimplemented_ops, 1);
        assert!((cov.ratio() - 0.0).abs() < 1e-6);
    }

    #[test]
    fn coverage_ratio_all_lifted() {
        let insns = decode_bytes(&[0x55, 0x48, 0x89, 0xe5, 0xc3], 0x1000, 8).unwrap();
        let src_len = insns.len();
        let seq = lift_instructions(&insns);
        let cov = coverage(&seq, src_len);
        assert!(
            cov.ratio() > 0.99,
            "expected full lift, got {}",
            cov.ratio()
        );
    }
}
