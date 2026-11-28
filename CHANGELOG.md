# Changelog

All notable changes to this community continuation of [oofz/Ghidrust](https://github.com/oofz/Ghidrust). Entries describe only what the repository history and the documents under `docs/` show. Measurements are specific to the binaries named in those documents.

## v0.2.0-rc.5 (release candidate)

Supersedes v0.2.0-rc.4. Product code is unchanged.

### Fixed

- Release packaging: the Linux binary is now built on ubuntu-22.04 (older glibc) instead of the newest runner image, because the rc.4 Linux binary required GLIBC 2.43 and did not start on Ubuntu 24.04. The release workflow now smoke-tests the packaged binaries before publishing: Linux on ubuntu-22.04 and ubuntu-24.04 (`--version`, `list-functions`, and a clean refusal of unguarded `batch-decompile`), Windows (`--version`, `list-functions`, guarded `batch-decompile`, memory-cap probe).

## v0.2.0-rc.4 (release candidate)

Supersedes v0.2.0-rc.3. Product code is identical to rc.2 and rc.3.

### Fixed

- Test only: the addr32 zero-count repeated string-op differential test now checks exact 64-bit values. The model must leave RCX/RSI/RDI unchanged (the REP pseudocode runs no iteration and writes nothing); the native result is compared exactly with a probe of the host, because some CPUs clear the upper halves in hardware (observed on a Windows CI host) while others preserve them. No lifter change.

## v0.2.0-rc.3 (release candidate)

Supersedes v0.2.0-rc.2, whose tagged commit had a failing CI run on Windows (a differential test, not product code). Product code is identical to rc.2.

### Fixed

- Test only: the addr32 string-instruction differential test no longer fails on hosts that zero-extend ECX/ESI/EDI on a zero-count repeated string op; the expectation is derived from a native probe.

## v0.2.0-rc.2 (release candidate)

### Added

- `ghidrust list-functions <path> [-out FILE] [-json]`: lists discovered functions (same `Function Start Search` discovery as `analyze`), as JSONL with `entry`, `end`, `name`, `size`, for pipelines that need a deterministic function manifest before per-address work.

### Fixed

- Issue #8: `--no-resume`, `--function-timeout-seconds` and `--max-insns-per-fn` are now listed in `ghidrust --help`, documented in the README, and covered by tests of their behaviour.

## v0.2.0-rc.1 (release candidate)

### Measured results (supersede all earlier numbers)

`batch-decompile --workers 2`, no instruction cap, release build, under the 4 GiB memory guard, all with exit code 0 and no memory-cap hit:

| Binary | Functions | ok | unstructured_fallback | partial | failed |
|--------|----------:|---:|----------------------:|--------:|-------:|
| sqlite-release | 2,620 | 2,113 | 507 | 0 | 0 |
| sqlite-debug | 4,115 | 3,901 | 214 | 0 | 0 |
| ripgrep 15.2.0 | 3,771 | 2,953 | 818 | 0 | 0 |

Workspace tests: 834 passed, 0 failed, 4 ignored. Fallback counts are higher than before the structuring audit by design (see Fixed).

### Fixed

- Structuring correctness (semantic audit): region trees are now verified against the control-flow graph, loop condition polarity and loop exit are corrected, and any mismatch falls back to the unstructured goto form. The previous structurer produced wrong control flow on 95 of 190 audited test functions; after the fix 41 of 190 are fallbacks. Fallback counts are therefore higher than in earlier reports, by design. Earlier coverage and fallback numbers in older documents are superseded.

- Decompiler stack overflow and region explosion on large control-flow graphs: structuring now charges a per-function construction budget and bounds loop bodies, so shared switch destinations and convergent subgraphs are no longer rebuilt repeatedly. On SQLite this removed the worker crashes and reduced the worst function from 21.97 MB of pseudocode ([docs/NATIVE_BATCH_REAL_BINARY_VALIDATION.md](docs/NATIVE_BATCH_REAL_BINARY_VALIDATION.md)).
- Linear disassembly no longer runs past the end of non-`.pdata` functions: import thunks and call-target functions are bounded by their exact end or the next entry. In one campaign this turned 173 SQLite and 160 ripgrep partial results into complete ones ([docs/X86_64_INSTRUCTION_COVERAGE.md](docs/X86_64_INSTRUCTION_COVERAGE.md)).
- Inline jump tables and out-of-function jump-table cells are treated as data or rejected after decode and dispatch validation.
- Decoder: SHLD/SHRD, fences, XGETBV, FXSAVE/XSAVE family, PUSH imm, JRCXZ/LOOP, POP r/m, ARM64 CBZ/CBNZ/TBZ/TBNZ and MOVN/MOVZ/MOVK masks, and scalar EVEX forms with embedded rounding.

### Added

- Adaptive per-function instruction budget with reported limits; hitting it yields a `partial` result, distinct from an unstructured fallback and from an error.
- Native batch engine (`ghidrust batch-decompile`): worker processes, durable JSONL output, checkpoint and resume, per-function timeout. Exit code 1 on partial or failed results is intentional and documented.
- Memory guard (`tools/memory_guard.py`): Windows Job Object with a hard cap; a cap hit fails loudly with `MEMORY_CAP_HIT` and a non-zero exit. Batch refuses to run without it.
- x86-64 scalar lifting with differential tests against native execution: CMOVcc, SETcc, MUL/IMUL/DIV/IDIV with `#DE`, shifts and rotates (immediate, 1, CL, memory), LAHF/SAHF, PUSHF/POPF, string instructions with REP, AH..BH, FS/GS, 67h addressing, POPCNT/LZCNT/TZCNT/BSF/BSR.
- x86-64 extension lifting: table-driven SSE through AVX-512, MMX, x87 and BMI decoder; lifting of SSE..AVX2 integer, logic, move, shuffle and basic float operations, x87 stack, AES-NI, PCLMULQDQ, SHA, BMI/BMI2, EVEX masks, rounding and `vpternlog`. Compared natively where the host supports the instruction, otherwise against a reference model. See [docs/X86_EXTENSIONS_COVERAGE.md](docs/X86_EXTENSIONS_COVERAGE.md).
- PE function discovery: recursive discovery from call targets, switch-table tracing, import thunks, and prologue seed correction. Audit of 328 additional functions on SQLite and ripgrep with no false positive found ([docs/PE_FUNCTION_BOUNDARY_AUDIT.md](docs/PE_FUNCTION_BOUNDARY_AUDIT.md)).
- Structuring improvements: loop bodies confined, join-less if chains flattened.
- Shared wgpu device across GPU paths (experimental).

### Changed

- `ghidrust-decomp`: the wgpu instance, adapter and device lifetime in the GPU decompile path is serialized within the process. One test run had exited with 0xc0000409 after 66 passing tests; 16 reruns did not reproduce it, so the cause is a suspected graphics-driver teardown race, not a proven root cause.
- Native differential test for 32-bit-address REP string instructions accepts either RCX upper-bit behaviour when the count is zero (it differs between CPUs).
- Test isolation: tests that wrote generated files into `fixtures/` now use temporary directories; the GUI network detection tests use an isolated rules directory; a test checks the feature matrix against the committed documents. `scripts/Test-WorkspaceGuarded.ps1` runs the workspace tests under the memory cap.

### Known limitations

See the Limitations section of the [README](README.md): FMA3, x87 transcendentals and AVX-512 mask operations are not lifted; AVX-512 is not verified natively; the decompiler is not Hex-Rays class; coverage is not universal.
