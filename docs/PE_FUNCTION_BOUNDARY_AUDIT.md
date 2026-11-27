# PE function boundary audit (P5 reproduction, extra-function audit, rejected call targets)

Branch `validate/semantics`. All numbers below were measured in this pass; nothing is carried over from earlier reports. Scripts: `tools/pe_boundary_audit/`; examples: `crates/ghidrust-core/examples/func_audit.rs` and `reject_audit.rs`.

## 1. Boundary accuracy against `nm` symbols

Fixtures: zlib 1.3.x library sources plus `examples/zpipe.c` (open source), compiled with mingw-w64 gcc at -O0/-O1/-O2/-O3/-Os, each built twice: default (user functions get .pdata) and `-fno-asynchronous-unwind-tables -fno-unwind-tables` (the user code has no .pdata; the CRT objects keep theirs). Truth = distinct addresses of `nm` T/t symbols, minus the `.text` section symbol and `.l_*` assembler labels. Seed kinds in the result: Function Start Search analyzer, found = entry address present.

| Build | truth | found-missing (default, with .pdata) | extra (default) | missing (no user .pdata), before / after prologue fix | extra (no user .pdata), before / after |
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
