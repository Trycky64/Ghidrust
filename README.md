# Ghidrust

Ghidrust is a reverse-engineering engine written in Rust. It loads PE, ELF and raw binaries, disassembles and lifts x86-64 code to an IR, runs a set of analyzers, and decompiles functions to pseudo-C. It is driven from a command line, a stdio MCP server for AI agents, or an experimental egui GUI.

> **Project status.** This repository is an independent community continuation of [oofz/Ghidrust](https://github.com/oofz/Ghidrust) (Apache License 2.0). It is not the official successor of that project and is not affiliated with or endorsed by its author. Names of the crates, executables and commands are unchanged from upstream. See [LICENSE](LICENSE).

Ghidrust is inspired by [Ghidra](https://github.com/NationalSecurityAgency/ghidra) but is not a fork or wrapper of it. Loaders, decoders, analyzers and the decompiler are implemented in this repository.

## What it does

Verified against `ghidrust --help` and the source of the `ghidrust-cli` crate:

| Area | Commands | Notes |
|------|----------|-------|
| Loading and inspection | `load`, `bytes`, `strings`, `imports`, `tree`, `inventory`, `function-at`, `list-functions`, `function create` | PE, ELF, raw blobs; string extraction in ASCII and UTF-16 |
| Disassembly | `disasm`, `decode-support`, `decode-query` | Multi-architecture decoder; x86-64 is the deep path (see Limitations) |
| Cross references | `xrefs` (`--to`, `--from`, `--string`, `--import`, `--calls`) | |
| Analysis | `analyzers`, `analyze`, `project create/open/import/list/analyze/export` | Auto Analysis style analyzers; saved projects |
| Decompilation | `decompile` (stages 0, 0.5, 1), `decompile-bench`, `batch-decompile` | Typed pseudo-C with expression folding |
| Crypto and strings | `crypt-constants`, `crypto-capabilities`, `recover-strings`, `decode bake`, `decode magic` | Constant and routine detection, decoded or stack strings, recipe-based decoding |
| Runtime | `process ...` | Process listing, attach or launch, memory read, breakpoints, stepping |
| Network | `net ...` (Ghidnet) | Socket attribution, capture replay, in-tree rule engine for detection |
| Game metadata | `il2cpp ...`, `unity-inventory`, `rtti` | IL2CPP metadata mapping, Unity install inventory, MSVC RTTI |
| Experimental GPU | `gpu-decompile`, `bulk-bench`, `re-bench`, `rtti-gpu-bench` | wgpu compute, optional, may fall back to CPU |
| Agents | `mcp` | stdio MCP server exposing the same capabilities |

Run `ghidrust --help` for the full usage text. Subcommands print their own usage when given invalid arguments; they do not have per-command `--help` pages.

## Validation on open-source binaries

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

## Limitations

Please read these before relying on the output.

- Coverage is not universal and is not 100 percent. The percentages above are measured on specific binaries and say nothing about arbitrary input.
- Functions that cannot be fully structured fall back to unstructured goto-style output. `batch-decompile` reports them separately (`unstructured_fallback`), as well as `partial` results (an instruction budget or a decode stop) and `failed` ones.
- Some instructions are decoded but not lifted; the lifter emits `Unimplemented` and the decompiler output around them is incomplete. Unlifted families include FMA3 (60 mnemonics), x87 transcendentals (`fsin`, `fcos`, `fptan`, `fpatan`, `f2xm1`, `fyl2x`, ...), x87 environment instructions, AVX-512 mask (k) operations, gathers and scatters, and many SSE conversions, float min/max, compares and blends.
- AVX-512 (EVEX) lifting is verified against a reference model, not natively, because the development host has no AVX-512. Treat it as unverified on real hardware.
- The decompiler targets x86-64 PE files first. ELF, Mach-O and other architectures have decoding support but much less analysis and validation. Native differential tests only run on Windows x86-64.
- Output is pseudo-C that is useful for triage and reading, but the decompiler is not Hex-Rays class: types, names, structure recovery and switch or loop reconstruction are limited. The semantic validation covers selected instructions, not whole-function equivalence.
- Ghidrust analyzes and can launch untrusted binaries (the `process` commands). Run it in an isolated machine or VM.
- The GPU path is experimental.

## Install and build

Requirements: a stable Rust toolchain (edition 2021) and `cargo`. Python 3 is needed for the batch memory guard on Windows.

### Windows

```powershell
git clone https://github.com/Trycky64/Ghidrust.git
cd Ghidrust
cargo build --release
.\target\release\ghidrust.exe --version
```

To build the GUI as well: `cargo build --release -p ghidrust-cli -p ghidrust-gui`.

### Linux

```bash
git clone https://github.com/Trycky64/Ghidrust.git
cd Ghidrust
cargo build --release -p ghidrust-cli
./target/release/ghidrust --version
```

The Linux CI job builds and tests the CLI and libraries (the GUI is excluded there). `batch-decompile`, the memory guard and the native differential tests are Windows-only today.

## CLI quick start

```bash
ghidrust load sample.exe --json                 # format, sections, entry point
ghidrust analyzers                              # list analyzers
ghidrust analyze sample.exe --json              # run Auto Analysis
ghidrust imports sample.exe --dll kernel32.dll
ghidrust strings sample.exe --filter http --limit 20
ghidrust xrefs sample.exe --string "error"
ghidrust disasm sample.exe --addr 0x140001000 --count 40 --pretty
ghidrust function-at sample.exe --addr 0x140001000
ghidrust list-functions sample.exe --json            # JSONL manifest, one function per line
ghidrust decompile sample.exe --addr 0x140001000     # typed pseudo-C
```

Projects keep imported files and analysis results:

```bash
ghidrust project create ./proj --name demo
ghidrust project import ./proj sample.exe
ghidrust project analyze ./proj
ghidrust project export ./proj
```

Add `--json` to most commands for machine-readable output.

`ghidrust list-functions <path> [-out FILE] [-json]` prints every function found by the `Function Start Search` analyzer (the same discovery used by `analyze` and `function-at`), sorted by entry address. With `-json` the output is JSONL, one object per line, with fields `entry` and `end` (hex strings), `name` and `size` (bytes):

```json
{"entry":"0x140001000","end":"0x140001008","name":"FUN_140001000","size":8}
```

Without `-json` it prints `functions: N` followed by one line per function. `-out FILE` also writes the same text to a file. Exit code 2 for a missing argument, 1 for an unreadable binary.

## Batch decompilation

`ghidrust batch-decompile <path>` decompiles every function of a binary, in parallel, with checkpointing and resume:

```powershell
python tools\memory_guard.py --memory-gib 4 --headroom-mib 256 --timeout 600 -- `
  .\target\release\ghidrust.exe batch-decompile sample.exe `
  --workers 8 --output out --format jsonl --resume
```

- Options: `--address HEX` (restrict to given functions), `--workers N`, `--memory-budget-gb`, `--output DIR`, `--checkpoint FILE`, `--format jsonl|c`, `--resume`, `--no-resume`, `--function-timeout-seconds N`, `--max-insns-per-fn N`, `--min-function-size N`, `--max-functions N`. All are listed in `ghidrust --help`.
  - `--no-resume` discards any existing checkpoint and output for the target and decompiles every selected function again; `--resume` (the default when a checkpoint exists) skips functions already completed.
  - `--function-timeout-seconds N` (default 120) is the wall-clock limit for one function in a worker. A function that exceeds it is reported as `failed` and the worker is restarted; 0 is rejected.
  - `--max-insns-per-fn N` caps the instructions decoded per function (default 0 = adaptive budget with a hard ceiling). A function cut by the cap is reported `partial`, not `ok`; 0 or a non-number is rejected with exit code 2.
- It must run under `tools/memory_guard.py`, which puts the process in a Windows Job Object with a hard memory cap. Without it, the command refuses to start.
- Each worker is a separate process (`ghidrust-batch-worker`), so a crash or timeout in one function does not lose the others. Results are written durably and a rerun with `--resume` skips completed functions.
- **Exit code.** The command exits 0 only when every function is complete or an unstructured fallback. It exits **1** when any function is `partial` or `failed`. This is intentional: results are still fully written to `--output`, and the code tells automation that the run needs review.
- Scripts: `scripts/Invoke-GhidrustNativeBatch.ps1` runs a manifest of binaries. See [docs/NATIVE_BATCH_SCALABILITY.md](docs/NATIVE_BATCH_SCALABILITY.md) and [docs/NATIVE_BATCH_REAL_BINARY_VALIDATION.md](docs/NATIVE_BATCH_REAL_BINARY_VALIDATION.md).

## MCP

`ghidrust mcp` runs a stdio MCP server (JSON-RPC over stdin and stdout). There is no network port. Build the CLI first, then register the absolute path of the binary.

**Claude Code**

```bash
claude mcp add ghidrust -- /path/to/Ghidrust/target/release/ghidrust mcp
```

or in `.mcp.json`:

```json
{
  "mcpServers": {
    "ghidrust": {
      "command": "/path/to/Ghidrust/target/release/ghidrust",
      "args": ["mcp"]
    }
  }
}
```

**Codex** (`~/.codex/config.toml`)

```toml
[mcp_servers.ghidrust]
command = "/path/to/Ghidrust/target/release/ghidrust"
args = ["mcp"]
```

On Windows use the path to `ghidrust.exe` with forward slashes. Restart the client after editing the configuration, then call the `server_info` tool to confirm the server is running the binary you built. Tools include `load`, `analyze`, `disassemble`, `decompile`, `get_xrefs_to`, `list_strings`, `list_imports`, `read_bytes`, `process_*`, `net_*` and `il2cpp_*`; the client lists them through `tools/list`.

## Documentation

- [docs/ROADMAP.md](docs/ROADMAP.md), [docs/GHIDRA_FEATURE_MATRIX.md](docs/GHIDRA_FEATURE_MATRIX.md)
- [docs/IL2CPP.md](docs/IL2CPP.md), [docs/READABILITY_RUBRIC.md](docs/READABILITY_RUBRIC.md)
- [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), [CHANGELOG.md](CHANGELOG.md)

## License

Apache License 2.0, as upstream. See [LICENSE](LICENSE).
