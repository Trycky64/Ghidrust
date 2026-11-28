//! Bounded control-flow trace of one function: direct calls, tail jumps and
//! resolved switch tables. Used to find function entries that .pdata does not
//! describe (leaf functions) and to extend non-.pdata function ends past the
//! first `ret`.

use crate::disasm::decode_one;
use crate::program::Program;
use ghidrust_decode::Instruction;
use std::collections::{BTreeSet, HashSet};

const MAX_INSNS: usize = 200_000;
const HISTORY: usize = 16;
const MAX_TABLE_ENTRIES: u64 = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TableVerdict {
    /// Every target decodes inside this function.
    Resolved,
    /// A target lands outside the function or in non-executable memory.
    OutsideFunction,
}

#[derive(Debug, Clone)]
pub struct JumpTable {
    pub jump_va: u64,
    pub table_va: u64,
    pub targets: Vec<u64>,
    pub verdict: TableVerdict,
}

#[derive(Debug, Clone, Default)]
pub struct FlowTrace {
    pub end: u64,
    pub calls: Vec<u64>,
    pub tail_jumps: Vec<u64>,
    /// Conditional jumps leaving the function (cold fragments or conditional tail calls).
    pub cond_exits: Vec<u64>,
    pub tables: Vec<JumpTable>,
    pub unresolved_indirect_jumps: Vec<u64>,
    pub decode_failure: Option<u64>,
    pub truncated: bool,
}

fn direct_target(insn: &Instruction) -> Option<u64> {
    u64::from_str_radix(insn.operands.trim().strip_prefix("0x")?, 16).ok()
}

fn is_cond_jump(m: &str) -> bool {
    (m.starts_with('j') && m != "jmp") || m == "loop" || m == "loope" || m == "loopne"
}

fn parse_hex(s: &str) -> Option<u64> {
    u64::from_str_radix(s.trim().strip_prefix("0x")?, 16).ok()
}

fn rip_lea_target(insn: &Instruction) -> Option<(String, u64)> {
    if insn.mnemonic != "lea" {
        return None;
    }
    let (dst, mem) = insn.operands.split_once(", ")?;
    let inner = mem
        .split('[')
        .nth(1)?
        .strip_suffix(']')?
        .strip_prefix("rip")?;
    let (neg, hex) = match inner.as_bytes().first()? {
        b'+' => (false, &inner[1..]),
        b'-' => (true, &inner[1..]),
        _ => return None,
    };
    let d = parse_hex(hex)? as i64;
    let next = insn.address.checked_add(insn.length as u64)? as i64;
    let t = if neg { next - d } else { next + d };
    Some((dst.to_string(), u64::try_from(t).ok()?))
}

fn reg64_of(r: &str) -> String {
    match r {
        "eax" => "rax",
        "ecx" => "rcx",
        "edx" => "rdx",
        "ebx" => "rbx",
        "esi" => "rsi",
        "edi" => "rdi",
        "ebp" => "rbp",
        "esp" => "rsp",
        o if o.starts_with('r') && o.ends_with('d') => &o[..o.len() - 1],
        o => o,
    }
    .to_string()
}

/// Recognise bounded `cmp idx, N; ja default; ...; load [base+idx*4(+disp)]; add; jmp reg`
/// switch dispatch (MSVC RVA tables and GCC relative tables).
fn resolve_table(
    prog: &Program,
    history: &[Instruction],
    jump: &Instruction,
) -> Option<(u64, Vec<u64>)> {
    let target_reg = reg64_of(jump.operands.trim());
    let mut entries = None;
    for (i, ins) in history.iter().enumerate().rev() {
        if ins.mnemonic == "cmp" {
            let (_, imm) = ins.operands.split_once(", ")?;
            let n = parse_hex(imm)?;
            if history[i + 1..]
                .iter()
                .any(|j| j.mnemonic == "ja" || j.mnemonic == "jae")
                && n < MAX_TABLE_ENTRIES
            {
                entries = Some(n + 1);
            }
            break;
        }
    }
    let entries = entries? as usize;
    let load = history.iter().rev().find(|i| {
        (i.mnemonic == "movsxd" || i.mnemonic == "mov")
            && i.operands.contains("*4")
            && i.operands
                .split_once(", ")
                .map(|(d, _)| reg64_of(d) == target_reg)
                .unwrap_or(false)
    })?;
    let (_, mem) = load.operands.split_once(", ")?;
    let mem = mem.split('[').nth(1)?.strip_suffix(']')?;
    let parts: Vec<&str> = mem.split('+').collect();
    let base = parts.first()?.to_string();
    let disp = parts.iter().skip(1).find_map(|p| parse_hex(p));
    let lea = history.iter().rev().find_map(|i| {
        let (d, t) = rip_lea_target(i)?;
        (d == base).then_some(t)
    })?;
    let (table_va, rva_table) = match disp {
        Some(d) if lea == prog.image_base => (prog.image_base.checked_add(d)?, true),
        None => (lea, false),
        _ => return None,
    };
    let bytes = prog.read_va(table_va, entries * 4)?;
    if bytes.len() != entries * 4 {
        return None;
    }
    let targets = bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| {
            let v = u32::from_le_bytes(*c);
            if rva_table {
                prog.image_base.checked_add(v as u64)
            } else {
                table_va.checked_add_signed(v as i32 as i64)
            }
        })
        .collect::<Option<Vec<_>>>()?;
    Some((table_va, targets))
}

fn is_exec(prog: &Program, va: u64) -> bool {
    prog.blocks
        .iter()
        .any(|b| b.executable && va >= b.va && va < b.va.saturating_add(b.size))
}

/// Trace `entry`. `known` holds other verified function entries; reaching one
/// ends the path as a tail jump. `hard_end` bounds the function when .pdata
/// supplied an authoritative end.
pub fn trace_function(
    prog: &Program,
    entry: u64,
    known: &BTreeSet<u64>,
    hard_end: Option<u64>,
) -> FlowTrace {
    let mut out = FlowTrace {
        end: entry,
        ..Default::default()
    };
    let mut visited: HashSet<u64> = HashSet::new();
    let mut work = vec![entry];
    let next_known = |a: u64| known.range(a + 1..).next().copied();
    let in_function = |t: u64| {
        t >= entry && hard_end.is_none_or(|e| t < e) && next_known(entry).is_none_or(|k| t < k)
    };
    while let Some(start) = work.pop() {
        let mut va = start;
        let mut history: Vec<Instruction> = Vec::new();
        loop {
            if visited.len() >= MAX_INSNS {
                out.truncated = true;
                return out;
            }
            if !visited.insert(va) {
                break;
            }
            let Some(bytes) = prog.read_va(va, 15) else {
                break;
            };
            let Ok(insn) = decode_one(&bytes, va) else {
                out.decode_failure.get_or_insert(va);
                break;
            };
            let next = va + insn.length as u64;
            out.end = out.end.max(next);
            let m = insn.mnemonic.as_str();
            if history.len() == HISTORY {
                history.remove(0);
            }
            history.push(insn.clone());
            match m {
                "ret" | "retn" | "retq" | "ud2" | "hlt" | "int3" | "iretq" => break,
                "call" => {
                    if let Some(t) = direct_target(&insn) {
                        out.calls.push(t);
                    }
                }
                "jmp" => {
                    if let Some(t) = direct_target(&insn) {
                        if in_function(t) {
                            work.push(t);
                        } else {
                            out.tail_jumps.push(t);
                        }
                    } else if !insn.operands.contains('[') {
                        match resolve_table(prog, &history[..history.len() - 1], &insn) {
                            Some((table_va, targets)) => {
                                let inside =
                                    targets.iter().all(|t| in_function(*t) && is_exec(prog, *t));
                                if inside {
                                    work.extend(targets.iter().copied());
                                }
                                out.tables.push(JumpTable {
                                    jump_va: va,
                                    table_va,
                                    targets,
                                    verdict: if inside {
                                        TableVerdict::Resolved
                                    } else {
                                        TableVerdict::OutsideFunction
                                    },
                                });
                            }
                            None => out.unresolved_indirect_jumps.push(va),
                        }
                    } else {
                        out.unresolved_indirect_jumps.push(va);
                    }
                    break;
                }
                _ if is_cond_jump(m) => {
                    if let Some(t) = direct_target(&insn) {
                        if in_function(t) {
                            work.push(t);
                        } else {
                            out.cond_exits.push(t);
                        }
                    }
                }
                _ => {}
            }
            va = next;
            if hard_end.is_some_and(|e| va >= e) || known.contains(&va) {
                break;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::program::MemoryBlock;

    fn prog(code: Vec<u8>) -> Program {
        let mut p = Program::new("flow".into(), "PE32+");
        p.image_base = 0x1000;
        p.blocks.push(MemoryBlock {
            name: ".text".into(),
            va: 0x1000,
            size: code.len() as u64,
            bytes: code,
            readable: true,
            writable: false,
            executable: true,
        });
        p
    }

    #[test]
    fn follows_branch_past_first_ret_and_records_call_and_tail_jump() {
        // 1000: test eax,eax ; jz 1009 ; call 1020 ; ret ; 1009: jmp 1030
        let mut code = vec![0x85, 0xC0, 0x74, 0x06, 0xE8, 0x17, 0x00, 0x00, 0x00, 0xC3];
        code.truncate(10);
        code.extend([0xE9, 0x21, 0x00, 0x00, 0x00]);
        code.resize(0x40, 0xCC);
        let p = prog(code);
        let t = trace_function(&p, 0x1000, &BTreeSet::from([0x1030]), None);
        assert_eq!(t.calls, vec![0x1020]);
        assert_eq!(t.end, 0x100F);
        assert_eq!(t.tail_jumps, vec![0x1030]);
    }
}
