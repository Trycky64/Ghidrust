# x86-64 decoder and lifting coverage

> **Superseded numbers.** The batch results in this document were measured before the semantic structuring audit (which found wrong control flow on 95 of 190 audited functions and now falls back more often) and are kept only as history. Current counts are in the CHANGELOG.

This matrix describes evidence in the hand-written x86-64 decoder and the current IR lifter. The five evidence columns are intentionally separate: a mnemonic table entry does not mean that bytes decode correctly, lifting is meaningful, semantics are validated, or the final decompiler output is correct.

- **Recognized**: an opcode/form branch exists in the decoder.
- **Decoded correctly**: representative byte-level tests verify opcode, operands, and length.
- **Lifted**: the instruction's modeled effects are expressed as IR; `Unimplemented` means unsupported.
- **Semantically validated**: an IR evaluator is compared with native x86-64 execution for the listed inputs and forms.
- **End-to-end validated**: machine bytes pass through CFG/SSA/structuring and final pseudocode is checked for semantics.

| Family / forms | Recognized | Decode tests | Lifted | Semantically validated | End-to-end validated / limitations |
|---|---|---|---|---|---|
| Selected integer moves, LEA, MOVZX/MOVSX/MOVSXD | Yes, selected | Yes, selected widths and address forms | Partial | No general differential suite | No; subregister merge/zero-extension semantics are not yet modeled comprehensively. |
| ADD/ADC/SUB/SBB/CMP/TEST and AND/OR/XOR | Yes, selected scalar forms | Yes, selected forms | Yes, selected register/register, register/immediate and register/memory forms | Partial: native differential checks validate CF/OF/PF/ZF/SF/AF for 8/16/32/64-bit register forms of ADD/ADC/SUB/SBB and defined logical flags, but do not compare destination values or parent-register effects; ADC/SBB cover both incoming CF values; AF is deliberately left untouched for logical ops | No complete CFG-to-pseudocode differential validation. |
| INC/DEC/NEG | Yes, selected forms | Yes | Yes for selected register forms | Partial: native differential checks all six status flags and CF preservation on 8/16/32/64-bit register forms, but do not compare destination values or parent-register effects | No full decompiler output validation. Memory forms and exhaustive encodings are not covered. |
| Jcc / SETcc | Yes, selected condition codes | Yes, selected | Yes; all 16 common Jcc predicates use the relevant flag formulas; SETcc writes a byte | Predicate truth tables validated for all 32 CF/PF/ZF/SF/OF combinations | A synthetic CMP/JL byte sequence was traced through Stage-1 to structured pseudocode with both return paths preserved. This is not exhaustive pseudocode differential validation. CMOVcc is explicitly unimplemented because conditional destination semantics were previously dropped. |
| SHL/SHR/SAR | Yes, D0-D3 and C0/C1, register and memory | Yes | Yes: immediate/1/CL counts, register and memory destinations, count masked to 5 (6 for 64-bit) bits | Yes, native compared (see P1 table) | OF is only defined for masked count 1 and AF is undefined; the IR leaves them unchanged otherwise. Not end-to-end validated. |
| ROL/ROR/RCL/RCR | Yes, selected decode branches | Yes | Yes: immediate/1/CL counts, register and memory destinations (count masked to 5/6 bits, RCL/RCR reduced modulo width+1) | Yes, native compared (see P1 table) | CF at non-zero masked count, OF only at masked count 1 (left unchanged otherwise); SF/ZF/PF/AF never modified. |
| MUL/IMUL/DIV/IDIV | Yes, selected | Yes, selected | Partial for two/three-operand IMUL result; implicit double-width forms are explicitly unsupported | No | No; overflow flags and implicit high/quotient/remainder effects remain incomplete. |
| Flag manipulation: CLC/STC/CMC/CLD/STD | Yes | Selected | Yes, direct flag definitions | IR behavior unit-tested | No full pseudocode check. |
| LAHF/SAHF, PUSHF/POPF (64-bit) | Yes (66h forms decode as pushfw/popfw, not lifted) | Yes | Yes | Native compared | IF is modeled as constant 1 on PUSHF and ignored on POPF; TF/AC/NT/RF/IOPL/ID/VM are not modeled. |
| Address-size override 67h in long mode | Yes | Yes, memory operands and string instructions | Yes: 32-bit wrap then zero-extension | Native compared for [esi], [esi+disp], LEA with wrap, and string instructions using ESI/EDI/ECX | Upper register halves are ignored as architecturally required. |
| REX, legacy prefixes, 15-byte limit | Yes | Tests cover REX invalidation, group-1 ordering and length bound | Selected effects only | No exhaustive prefix validity proof | No. Duplicate and invalid prefix combinations still need a systematic audit. |
| Legacy SSE/SSE2 | Partial | Selected forms | No general vector IR semantics | No | No. A decoded SIMD mnemonic is not treated as supported unless lifted. |
| SSE3/SSSE3/SSE4.x, VEX/AVX/AVX2, EVEX/AVX-512, x87/MMX, broad BMI | No verified complete coverage | No complete matrix | No | No | No. These families remain outside the validated subset. |

## Current validation evidence

All executable validation used the Windows Job Object watchdog from the preserved stable install, with a 4 GiB hard job cap. The integrated CPU-only run passed 112 decode tests, 29 lift tests, 14 SSA tests, and 50 decomp tests, plus 1 decomp doctest. Peak job committed memory was 967,364,608 bytes (about 923 MiB); system commit peaked at 44,074,065,920 bytes during that run. `ghidrust-decomp` GPU dependencies remain optional and its module/exports are now correctly gated behind the `gpu` feature so `--no-default-features` tests the CPU pipeline.

Native differential tests in the lift crate currently exercise synthetic scalar instructions, not third-party binaries: ADD/SUB use 9 operand pairs at each of four widths; ADC/SBB use the same pairs at each width and both incoming CF values; AND/OR/XOR/TEST use 6 pairs at each width; INC/DEC/NEG use 10 values at each width and both initial CF states. This is 552 native instruction executions, compared against the lifted IR evaluator. The Jcc table test covers 16 conditions for all 32 combinations of CF/PF/ZF/SF/OF. These are semantic tests for these modeled operations only, not an ISA coverage percentage.

The initial default-feature decomp build attempted the optional WGPU dependency and failed under the cap before tests; the CPU-only rerun avoided that dependency and passed. The CPU Stage-1 path now has one byte-to-pseudocode CMP/JL regression test. Broad end-to-end semantic equivalence and destination-value differential checks remain unverified. The targeted Clippy command did not finish because linting the workspace decoder dependency surfaced eight pre-existing hard errors in unrelated files (allocator raw-pointer API and AArch64 range checks, among others); workspace-wide Clippy therefore remains blocked.

## Architectural references

- [Intel 64 and IA-32 Architectures Software Developer's Manuals](https://www.intel.com/content/www/us/en/developer/articles/technical/intel-sdm.html), particularly Volume 1 flag definitions and Volume 2 instruction entries.
- [AMD64 Architecture Programmer's Manual](https://docs.amd.com/api/khub/documents/68GKiN0gMEd6bMddsmhPwg/content), particularly Volume 3 instruction descriptions and encoding rules.

## Scalar semantics validated against native execution (P1)

Measured by `crates/ghidrust-lift/tests/native_diff.rs`: the same bytes are decoded, lifted, interpreted by a test machine and executed natively via `asm!` (Windows x86-64 only, baseline ISA, run under the memory guard). Compared: rax/rcx/rdx (full 64 bits, so parent-register preservation and 32-bit zero extension), the architecturally defined flags per instruction, and memory unchanged. Instructions that would raise #DE are never executed natively; the lifted IR must emit a taken `Trap` exactly when the reference predicate says #DE.

| Instruction | Forms validated | Flags compared |
| --- | --- | --- |
| CMOVcc (16 cc) | r16/r32/r64 from reg and from [rsi] | all status flags unchanged |
| SETcc (16 cc) | r/m8 = al | all unchanged, upper rax preserved |
| MUL, IMUL (1 operand) | r8/16/32/64 and [rsi] | CF, OF |
| DIV, IDIV | r8/16/32/64, [rsi] qword/dword; #DE for zero divisor and quotient overflow (incl. MIN/-1) | none (all undefined) |
| IMUL (2 and 3 operand) | r16/32/64, [rsi], imm8/imm32 | CF, OF |
| SHL, SHR, SAR | reg, imm8 counts below operand width, 8/16/32/64 | CF, SF, ZF, PF; OF at count 1 |
| ROL, ROR, RCL, RCR | reg, imm8, 8/16/32/64 including counts equal to or above the width | CF; OF at count 1; SF/ZF/PF/AF unchanged |
| CDQ, CQO | native compared | unchanged |

### Additions (second P1 pass)

| Instruction | Forms validated natively | Compared |
| --- | --- | --- |
| TEST AL/AX/EAX/RAX, imm (A8/A9) | imm8, imm16, imm32, sign-extended imm32 to RAX | CF PF ZF SF OF, rax |
| JMP [rip+disp] (FF /4, with and without REX.W) | decode and lift only (not executed): target address and 8-byte load | not applicable |
| LAHF, SAHF | all flag combinations; needs CPUID.80000001H:ECX.LAHF-SAHF, asserted by the test | rax, flags (SAHF leaves OF) |
| PUSHF, POPF | pushed value (bits 0,1,2,4,6,7,10,11 and IF), stack balance; POPF fed sanitized values only | CF PF AF ZF SF DF OF; excluded: TF/AC/NT/RF/IOPL/ID (POPF with TF would single-step) |
| SHL/SHR/SAR by 1, by CL, count 0, counts above width | register r8/16/32/64 and memory byte/word/dword/qword; imm counts 9, 12, 17, 31, 33, 65 | CF PF ZF SF; OF at masked count 1; all flags unchanged at masked count 0 |
| AH/CH/DH/BH operands | MOV, MOVZX/MOVSX source, ADD/SUB/CMP/AND/OR/XOR/TEST, imm forms; parent bits preserved | rax/rcx/rdx full 64 bits, flags |
| GS-relative memory (65h) | gs:[disp32], gs:[rsi], gs:[rsi+disp] against the real TEB; LEA ignores the segment | rax and flags |
| FS-relative memory (64h) | decode and lift only, with a synthetic base register `seg_off::FS`; not executed (Windows x64 user FS base is not guaranteed) | not applicable |
| MOVS/CMPS/STOS/LODS/SCAS b/w/d/q, with and without REP/REPE/REPNE | direction flag clear and set; counts 0, 1, 3, 5; matching and mismatching buffers; 67h variants via ESI/EDI/ECX with garbage in the upper halves | rax rcx rsi rdi, flags, all buffer bytes |

The IR has no AH register. AH/CH/DH/BH are expanded to pseudo registers (`X86Reg::Ah..Bh`, register offsets 16..19) read with `Subpiece` and written back by masking and merging into the parent 64-bit register. REP string instructions are modeled as the architectural loop (count test, one element, decrement, ZF test for CMPS/SCAS, branch back to the instruction). Segment bases are the register-space varnodes `seg_off::FS` (0x20) and `seg_off::GS` (0x21).

| ROL/ROR/RCL/RCR by 1, by CL, memory destinations (byte/word/dword/qword), immediate counts 3, 5, 9, 17, 63, 65 on memory | `rotates_by_cl_and_memory_match_native` (validate/semantics) | CF; OF at masked count 1; PF/ZF/SF/AF unchanged; all flags unchanged at masked count 0 |
| CBW/CWDE/CDQE | `cdq_cqo_match_native` | rax, flags unchanged |
| POPCNT r16/32/64, reg and [rsi] | `popcnt_lzcnt_tzcnt_bsf_bsr_match_native` | rax, CF PF AF ZF SF OF |
| LZCNT, TZCNT r16/32/64, reg and [rsi] | same | rax, CF, ZF (OF SF PF AF undefined, not compared) |
| BSF, BSR r16/32/64, reg and [rsi] | `bsf_bsr_match_native` | rax including the zero-source case (destination unchanged, full 64 bits, as observed on the Zen 3 host), ZF |

Remaining limitations: FS/GS override on string instructions is rejected by the decoder (not implemented: requires decoder segment-prefix plumbing for string operands and a native-comparable FS base); 66h PUSHF/POPF are decoded but not lifted (rare in real code, needs a 16-bit stack slot model); IF/TF/AC and other system flags are not modeled; the FS base was not validated natively; the native tests run only on Windows x86-64 hosts with LAHF/SAHF support.

## Decoder coverage found by partial-result triage (fix/boundaries-coverage)

Source: batch-decompile of `sqlite-release.exe` (SQLite 3.54 amalgamation, MinGW-w64 GCC 15.2.0 -O2, open source) and the open-source ripgrep `rg.exe` (codex 0.172.0 bundle), campaign `Ghidrust-val-final-20261128-152418` as "before", the same binaries re-run with this branch as "after" (4 workers, `memory_guard.py` 4 GiB, no cap hit; peak committed 58 MB sqlite, 149 MB rg). The `partial_reason` field gives the root cause. "New" = function not in the stabilization-integrated baseline (171 sqlite, 157 rg).

Partial results before (sqlite 178, rg 230), by root cause:

| Root cause | sqlite | rg | Where | Fixed here |
|---|---|---|---|---|
| Boundary: non-.pdata function walked linearly past its end. 171 sqlite and 1 rg were import thunks decoded until the end of `.text` (`oob: no bytes`); rg call-target functions ran into the next function or data | 171 | 1 + part of the decode stops and budget stops below | `ghidrust-core/src/disasm.rs` `disassemble_range_result` | Yes: import thunks bounded by their exact end, call-target functions stop at the next discovered entry or int3 padding |
| Decode stop, real opcode unhandled: SHLD imm (0F A4), SHRD CL (0F AD), 0F AE (fences, FXSAVE, LDMXCSR, XSAVE, CLFLUSH), 0F 01 (XGETBV etc.), PUSH imm (6A/68), JRCXZ/LOOP (E0-E3), POP r/m (8F /0) | 2 | 18 for 0F 01 (11), 0F AE (5), 0F A4 (1), 0F AD (1), plus PUSH/JRCXZ/POP stops (not separately counted) | `ghidrust-decode/src/arch/x86/legacy.rs` | Yes, with byte-level tests |
| Decode stop, bytes are not code (`(bad)` in objdump, invalid-in-64-bit opcodes 27 60 d5 ce 9a, VEX in data) after a function that did not end | 0 | 50 remaining | discovery/boundary of functions in a non-.pdata region of rg (0x1402xxxxx) | No, not decoder bugs |
| Instruction limit (4096) | 5 | 109 before, 19 after boundary fix | batch budget | Not touched (other agent) |

After this branch: sqlite 2580 ok / 35 fallback / 5 partial (all 5 budget, all common functions); rg 3580 ok / 125 fallback / 69 partial (19 budget, 46 decode in common functions, 4 decode in new functions). Transitions measured against the same function list (addresses identical, 2620 and 3774): sqlite 173 partial to ok (171 thunks, 2 SHLD); rg 160 partial to ok in the boundary-only build, then 1 more partial function became an unstructured fallback after the opcode additions (partial 70 to 69, fallback 124 to 125). Partial for new vs common after: sqlite 0 new, 5 common; rg 4 new, 65 common.

New decoder tests: `decode_double_shifts_fences_and_xgetbv`, `decode_push_imm_loop_and_pop_rm` (116 passed, 0 failed in `ghidrust-decode`). These forms are decoded only; none is lifted (they lift as unimplemented) and none is semantically validated.
