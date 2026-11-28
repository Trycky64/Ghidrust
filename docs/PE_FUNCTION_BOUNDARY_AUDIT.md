# PE function boundary audit (P5 reproduction, extra-function audit, rejected call targets)

Branch `validate/semantics`. All numbers below were measured in this pass; nothing is carried over from earlier reports. Scripts: `tools/pe_boundary_audit/`; examples: `crates/ghidrust-core/examples/func_audit.rs` and `reject_audit.rs`.

## 1. Boundary accuracy against `nm` symbols

Fixtures: zlib 1.3.x library sources plus `examples/zpipe.c` (open source), compiled with mingw-w64 gcc at -O0/-O1/-O2/-O3/-Os, each built twice: default (user functions get .pdata) and `-fno-asynchronous-unwind-tables -fno-unwind-tables` (the user code has no .pdata; the CRT objects keep theirs). Truth = distinct addresses of `nm` T/t symbols, minus the `.text` section symbol and `.l_*` assembler labels. Seed kinds in the result: Function Start Search analyzer, found = entry address present.

| Build | truth | missing (default, with .pdata) | extra (default) | missing (no user .pdata), before / after prologue fix | extra (no user .pdata), before / after |
|---|---|---|---|---|---|
| -O0 | 289 | 0 | 0 | 0 / 0 | 0 / 0 |
| -O1 | 272 | 0 | 0 | 45 / 19 | 35 / 9 |
| -O2 | 266 | 0 | 0 | 70 / 57 | 34 / 21 |
| -O3 | 257 | 0 | 0 | 77 / 67 | 38 / 28 |
| -Os | 272 | 0 | 0 | 52 / 40 | 29 / 17 |

Reading:
- With .pdata (the normal x64 case): 0 missing and 0 extra on all five fixtures. An earlier "2 extras on own mingw fixtures" is explained: `nm` lists `.weak.__register_frame_info.hmod_libgcc` (1 byte, `ret`) and `.weak.__deregister_frame_info.hmod_libgcc` (`xor eax,eax; ret`) with a leading dot, which a naive "skip dot-names" truth filter drops. They are real functions with their own .pdata records, so the 2 extras are true positives. I could not reproduce the figures "107/107, 103/105, 101/101" because those fixtures are not identified; the numbers above are what this pass measured.
- Without .pdata the analyzer must rely on direct-call targets and prologue patterns. Missing functions are functions that nothing calls and that do not start with a recognized prologue (library exports never called by zpipe, e.g. `compress2`, `get_crc_table`). The extras were prologue seeds on a `sub rsp, imm` that follows a run of `push`/`mov` register saves (GCC emits `push r15..rbx; mov rbx,rcx; sub rsp,N`), so the seed landed a few bytes inside the real function. Fix in this branch: `function_start.rs::push_run_start` backs the seed up over the contiguous push / `mov r,r` / `mov [rsp+d8],r` run when the run starts right after padding (cc/90/00), a `ret`, or a `jmp`. The "before" column is the integration binary 6ee02d1, "after" is this branch. Residual extras are other mid-function patterns; those fixtures are artificial (MSVC and mingw always emit .pdata for non-leaf x64 code).

## 2. The 328 extra functions on SQLite-release and ripgrep

"Extra" = functions not from .pdata: SQLite-release.exe 171 (170 import thunks, 1 call target) + rg.exe 157 (131 call targets, 26 import thunks) = 328.

Method: all 328 were checked mechanically (independent of the analyzer: `objdump -d`, `pefile`, `nm`), and a random sample of 15 call targets plus 4 thunks (seed 7) was read by hand.

| Class | SQLite | rg | Evidence |
|---|---|---|---|
| True: IAT thunk (`jmp [rip+d]` or `48 ff 25`) | 170 | 26 | slot address found in the PE import table by pefile for 196/196; 0 bad |
| True: call target, symbol match | 1 | 0 | address is a `nm` symbol |
| True: call target, evidence (direct call/jmp references, entry right after ret/jmp/int3, no overlap with .pdata or other entries) | 0 | 130 | all 130 satisfy it |
| True after manual decode | 0 | 1 | 0x1402d2738: `xor r8d,r8d; jmp next` preceded by a jump table; objdump desynced, hand decode shows a valid leaf entry with a reference |
| Duplicate / overlap | 0 | 0 | no overlap with a .pdata range or another discovered entry |
| Probable false positive | 0 | 0 | |

Sample (15 rg call targets): all were plausible leaf functions (no .pdata because they use no stack): small getters/setters, `xor eax,eax; ret`, a wrapper `jmp` to a larger function, a function using a jump table. Sample size 15 of 131 by hand, 328 of 328 by script. Nothing was deleted. Caveat: "true" for call targets means "consistent with being a function entry"; a callee without symbols cannot be proven absolutely.

## 3. Call targets rejected because they fall inside a .pdata range (python311.dll)

python311.dll (PSF, taken from an Android Studio LLDB install): 12324 .pdata records, 5944 of them chained fragments (UNW_FLAG_CHAININFO).

- This pass: the analyzer reports 1054 rejected targets (integration binary: 1103; the earlier "6076" is not reproducible on this base). `reject_audit` (Rust, reusing the analyzer's own trace): 1024 references to targets strictly inside a .pdata range, 837 unique targets. An independent `objdump` + `pefile` scan (direct `call`/`jmp` only) found 932 unique targets referenced from outside the owning function and 0 direct `call` references.
- Categories (Rust, unique targets): 835 are tail `jmp`s from one function into the middle of another .pdata record that is a chained fragment (hot/cold split of the same logical function); 2 land at an instruction boundary right after a `ret`/`jmp`/`int3`, both are `lea rdx, str; call noreturn; int3` cold blocks inside a chained fragment (0x1800ce77e, 0x1800e4fd8). Independent scan: 893 into chained owners, 37 into non-chained owners (jmp to a shared tail or label), 2 cold blocks; 0 calls.
- Decision: none is a real function entry. They are interior jumps of split functions, so rejecting them is correct and no function was added or removed.
- Also measured: 1 pair of functions 1 byte apart remains in python311.dll (0x18022a4cf `ret` and 0x18022a4d0), both .pdata records (an epilogue fragment); left as is.

## 4. Branch fix/boundaries-coverage: re-measurement

### 4.1 Newly detected functions, documented sample

"499" is not reproducible. Comparing the final campaign output (`Ghidrust-val-final-20261128-152418`: sqlite 2620 functions, rg 3774) with the stabilization-integrated baseline (sqlite 2449, rg 3617), the new addresses are 171 (sqlite) and 157 (rg), 328 in total, with no function lost on either. Script: `tools/pe_boundary_audit/sample_new_functions.py` (pefile + `objdump -d` + `nm`, independent of the analyzer). Run with `--n 40 --seed 7` (seeded sample of 40 per binary) and `--n 0` (all).

| Binary | Scope | Legit thunk | Legit function (symbol, or refs + entry after ret/jmp/int3/padding) | Duplicate/overlap | False positive | Discovery error |
|---|---|---|---|---|---|---|
| sqlite-release | sample 40 of 171 | 40 | 0 | 0 | 0 | 0 |
| sqlite-release | all 171 | 170 | 1 (`nm` symbol) | 0 | 0 | 0 |
| rg | sample 40 of 157 | 8 | 32 | 0 | 0 | 0 |
| rg | all 157 | 25 | 130 | 0 | 0 | 2 (see below) |

The 2 rg "discovery errors" are linear-disassembly desyncs in `objdump`, not analyzer errors: 0x1402c7f9f is `ff 25` (IAT thunk) reached 1 byte into an objdump-decoded `add bh,bh`, with 32 direct calls to it; 0x1402d2738 has 1 direct call and was hand-decoded in section 2. Counting them as valid, the totals equal section 2 (196 thunks, 1 symbol, 131 call targets). "Legitimate" for call targets means consistent with a function entry; there are no symbols for rg.

### 4.2 Boundary vs `nm` on reproducible mingw fixtures

Generator: `tools/pe_boundary_audit/build_fixtures.sh <zlib-src> <out-dir>` (writes `BUILD_FLAGS.txt`), measurement: `tools/pe_boundary_audit/boundary_vs_symbols.py <ghidrust.exe> <fixture-dir>`. Sources: zlib (open source) 15 files + `examples/zpipe.c`. Compiler: gcc (MinGW-W64 x86_64-ucrt-posix-seh, Brecht Sanders r7) 15.2.0. Flags: `-O{0,1,2,3,s} -w -I<zlib>` (with .pdata) and the same plus `-fno-asynchronous-unwind-tables -fno-unwind-tables` (no user .pdata). Binaries are not committed. Analyzer: Function Start Search, this branch's `ghidrust.exe`. Truth = distinct `nm` T/t addresses minus `.text` and `.l_*`.

| Build | truth | missing / extra, with .pdata | missing / extra, no user .pdata |
|---|---|---|---|
| -O0 | 289 | 0 / 0 | 0 / 0 |
| -O1 | 272 | 0 / 0 | 19 / 9 |
| -O2 | 266 | 0 / 0 | 57 / 21 |
| -O3 | 257 | 0 / 0 | 67 / 28 |
| -Os | 272 | 0 / 0 | 40 / 17 |

These match section 1's "after" columns exactly; with .pdata the P5 claim (0 missing, 0 extra) holds on all five builds. All extras without .pdata are `prologue` seeds. Not fixed: uncalled functions without a recognized prologue (missing) and mid-function prologue seeds (extra).

### 4.3 Disassembly range for non-.pdata functions

Found while triaging partial results (see `X86_64_INSTRUCTION_COVERAGE.md`): `DisasmSession::disassemble_range_result` walked every non-.pdata function linearly, so each of the 171 sqlite import thunks was decoded to the end of `.text` (up to 3526 instructions) and reported partial. Import thunks are now bounded by their end; call-target functions stop at the next discovered entry or int3 padding. Result: sqlite partial 178 to 5, rg partial 230 to 69, no address added or removed.

## 5. Removal evidence: three rg functions dropped from the detected set

Binary: ripgrep `rg.exe` (open source, 3618 `.pdata` rows, image base 0x140000000; `.text` 0x140001000 +0x2e52d0, flags 0x60000020). `FUN_14029b988`, `FUN_1402c1ea0` and `FUN_1402c7ef0` were detected from `.pdata` rows in earlier campaigns and are no longer detected after `structural_jump_table_row` (commit f7dc8f8). Evidence below was measured with a stand-alone `.pdata` parser (struct unpack, no analyzer), `objdump -d -M intel` (never executing rg.exe) and `ghidrust.exe disasm/function-at`. A raw byte scan of `.text` for `E8/E9/0F 8x/EB/7x` rel targets and `lea r,[rip+d]` that resolve to each address found no hit for any of the three.

| | `FUN_14029b988` | `FUN_1402c1ea0` | `FUN_1402c7ef0` |
|---|---|---|---|
| Section | `.text` | `.text` | `.text` |
| `.pdata` row (index) | 2858: [0x14029b988, 0x14029b9e0), 0x58 bytes | 3021: [0x1402c1ea0, 0x1402c201c), 0x17c bytes | 3067: [0x1402c7ef0, 0x1402c7f9f), 0xaf bytes |
| Preceding row ends exactly at begin | yes (row begins 0x14029b961) | yes (row begins 0x1402c13a7) | yes (row begins 0x1402c76fc) |
| Unwind info (VA, bytes) | 0x1403f0a34: `21 00 00 00` + chained RUNTIME_FUNCTION {0x29b700, 0x29b72c} | 0x1403f2744: `21 00 00 00` + chain {0x2c1360, 0x2c13a7} | 0x1403f2a98: `21 00 00 00` + chain {0x2c76a0, 0x2c76fc} |
| Unwind meaning | version 1, flags 4 (UNW_FLAG_CHAININFO), prolog 0, 0 codes: a fragment of a parent function, not an entry | same | same |
| Direct call/jmp/jcc/`lea rip` to the start | none | none | none |
| Only code reference to the start | `0x14029b7bb: 8b 8c 87 88 b9 29 00 mov ecx,[rdi+rax*4+0x29b988]` then `add rcx,rdi; jmp rcx` (rdi = image base) | `0x1402c14bf: 8b 94 82 a0 1e 2c 00 mov edx,[rdx+rax*4+0x2c1ea0]` then `add rdx,rax` (rax = image base via `lea rax,[rip-..]` = 0x140000000) | `0x1402c779d: 8b 84 84 f0 7e 2c 00 mov eax,[r12+rax*4+0x2c7ef0]` then `add rax,r12; jmp rax` |
| Raw bytes (first 24) | `f7 b7 29 00 fd b7 29 00 03 b8 29 00 09 b8 29 00 0f b8 29 00 d9 b7 29 00` | `19 16 2c 00 87 16 2c 00 2f 1e 2c 00 f0 17 2c 00 00 18 2c 00 ec 17 2c 00` | `aa 77 2c 00 d1 77 2c 00 f1 77 2c 00 0b 78 2c 00 25 78 2c 00 6d 78 2c 00` |
| Row content as data | 22 four-byte RVA cells, all code targets 0x14029b7d9..0x14029b961, no tail bytes | RVA cells (0x2c1619, 0x2c1687, 0x2c1e2f, ...) followed by a byte index table and a second run of RVA cells; 0x17c bytes, no instruction | RVA cells (0x2c77aa, 0x2c77d1, 0x2c77f1, ...) followed by byte index data (`00`/`01`), 0xaf bytes |
| Decoded as code (engine `--linear`, objdump agrees for the first) | `div dword ptr [rdi-0x4802ffd7]; sub [rax],eax; add edi,[rax-0x47f6ffd7]; sub [rax],eax` | `sbb [rsi],edx; sub al,0; xchg [rsi],edx; sub al,0` | `stosb; ja 0x1402c7f1f; add cl,dl; ja 0x1402c7f23` |
| Engine now | `function-at`: no function contains 0x14029b988 | no function contains 0x1402c1ea0 | no function contains 0x1402c7ef0 |
| Verdict | removal supported | removal supported | removal supported |

Each address is the base of an image-relative switch table (the `mov reg,[base+idx*4+TABLE_RVA]` pattern, with a byte index table for the larger two), each cell targets code inside the preceding function, the unwind data is a chained fragment, and the garbage decode (`div`/`sbb`/`stosb` on RVA bytes) shows the bytes are not code. Nothing references the start as a call or tail-call target. Evidence is sufficient for all three, so none was restored. Not measured: the pre-f7dc8f8 analyzer output for these rows was not rerun; the claim is only that the current engine detects none and that the bytes are table data.
