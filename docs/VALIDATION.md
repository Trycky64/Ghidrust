# Validation on open-source binaries

Moved from the README. Numbers and caveats are unchanged. See also [../README.md](../README.md#benchmarks) for the reproducible timing benchmark.

Ghidrust is validated against three open-source benchmark binaries (no proprietary software is used):

- **sqlite-debug**: SQLite 3.54.1 shell, built with MinGW-w64 GCC 15.2.0 at `-O0` (the compiler identification string is embedded in the binary).
- **sqlite-release**: SQLite 3.54.1 shell, built with the same MinGW-w64 GCC 15.2.0 toolchain at `-O2`. An earlier document called this binary an MSVC build; that was wrong.
- **ripgrep**: ripgrep 15.2.0 `rg.exe`, the official Windows build (Rust, MSVC target).

**Numbers from before the structuring audit are superseded.** An earlier version of this project reported zero structuring problems and high coverage. A semantic audit later showed that the earlier structurer produced wrong control flow on 95 of 190 audited test functions. The audit fix verifies each region tree against the control-flow graph and falls back to an unstructured goto form on any mismatch, which leaves 41 of 190 audited functions as fallbacks. Correctness was chosen over coverage, so fallback counts are higher than before. The per-status results of the v0.2.0-rc.1 `batch-decompile` campaigns are below; older tables under `docs/` predate the audit and are marked as such.

Measured on the v0.2.0-rc.1 release build (`cargo build --release --workspace --locked`), `ghidrust batch-decompile --workers 2 --format jsonl` with no instruction cap, run under the memory guard (4 GiB job). These numbers supersede every earlier number in this repository:

| Binary | Functions | ok | unstructured_fallback | partial | failed | Exit code |
|--------|----------:|---:|----------------------:|--------:|-------:|----------:|
| sqlite-release (MinGW-w64 GCC 15.2.0, `-O2`) | 2,620 | 2,113 | 507 (19.4%) | 0 | 0 | 0 |
| sqlite-debug (MinGW-w64 GCC 15.2.0, `-O0`) | 4,115 | 3,901 | 214 (5.2%) | 0 | 0 | 0 |
| ripgrep 15.2.0 `rg.exe` | 3,771 | 2,953 | 818 (21.7%) | 0 | 0 | 0 |

Fallback counts are much higher than in earlier reports because the structurer now rejects any region tree that does not match the control-flow graph instead of emitting wrong structured code. A fallback is a correct goto-form listing, not a failure. These runs are one build on one machine; counts can change with the binary and the function-discovery result (the ripgrep function count differs slightly from an earlier campaign).

Workspace tests on the same revision (per crate, under the memory guard): 834 passed, 0 failed, 4 ignored.

Function discovery on those binaries: 328 functions beyond `.pdata` (SQLite 171, ripgrep 157) were checked mechanically against `objdump`, `pefile` and `nm`, with no false positive found; see [docs/PE_FUNCTION_BOUNDARY_AUDIT.md](docs/PE_FUNCTION_BOUNDARY_AUDIT.md). Boundary accuracy on mingw builds of zlib: 0 missing and 0 extra functions when `.pdata` is present; without `.pdata` it misses and over-reports some functions (tables in the audit).

Instruction semantics: lifted x86-64 instructions are compared against native execution on the host CPU where the host supports them. Examples from [docs/X86_EXTENSIONS_COVERAGE.md](docs/X86_EXTENSIONS_COVERAGE.md): 821 SSE..AVX2 and BMI cases, 462 x87 cases (3,672 comparisons), 220 AES, CLMUL, SHA and BMI cases (2,272 comparisons), with 0 mismatches. Across 15,937 corpus rows, all decode; 7,725 lift without an unimplemented operation. Details and per-family status (instruction coverage only; its batch tables are superseded) are in [docs/X86_64_INSTRUCTION_COVERAGE.md](docs/X86_64_INSTRUCTION_COVERAGE.md) and [docs/X86_EXTENSIONS_COVERAGE.md](docs/X86_EXTENSIONS_COVERAGE.md).
