<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/banner-light.svg">
  <img alt="Ghidrust: reverse engineering and decompilation engine in Rust" src="assets/banner-light.svg" width="100%">
</picture>

**A reverse engineering engine written in Rust. It loads PE and ELF binaries, disassembles x86-64, runs analyzers, and decompiles functions to pseudo-C from the command line or through an MCP server.**

[![CI](https://img.shields.io/github/actions/workflow/status/Trycky64/Ghidrust/ci.yml?branch=main&label=CI)](https://github.com/Trycky64/Ghidrust/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Trycky64/Ghidrust?include_prereleases&label=release)](https://github.com/Trycky64/Ghidrust/releases)
[![License](https://img.shields.io/github/license/Trycky64/Ghidrust)](LICENSE)
![Platforms](https://img.shields.io/badge/platforms-Windows%20%7C%20Linux-lightgrey)
[![Stars](https://img.shields.io/github/stars/Trycky64/Ghidrust?style=flat)](https://github.com/Trycky64/Ghidrust/stargazers)
[![Issues](https://img.shields.io/github/issues/Trycky64/Ghidrust)](https://github.com/Trycky64/Ghidrust/issues)

[Download](https://github.com/Trycky64/Ghidrust/releases) · [Documentation](#documentation) · [Contribute](CONTRIBUTING.md) · [Open issues](https://github.com/Trycky64/Ghidrust/issues)

</div>

> **Status: pre-release.** The current release is a release candidate (`v0.2.0-rc.5`). Decompiler output is useful for triage and reading, not for recompilation. Read [Limitations](#limitations) before relying on it.
>
> This repository is an independent community continuation of [oofz/Ghidrust](https://github.com/oofz/Ghidrust) (Apache License 2.0). It is not the official successor of that project and is not affiliated with or endorsed by its author. Crate, executable and command names are unchanged from upstream.

<div align="center">

![Ghidrust CLI demo on ripgrep and SQLite](assets/demo.gif)

<sub>Real output from `ghidrust 0.2.0-rc.5` on official ripgrep 15.2.0 and SQLite 3.54.1 Windows builds. No proprietary binaries.</sub>

</div>

## Features

Ghidrust is inspired by [Ghidra](https://github.com/NationalSecurityAgency/ghidra) but is not a fork or wrapper of it. Loaders, decoders, analyzers and the decompiler are implemented in this repository. The table was checked against `ghidrust --help` and the `ghidrust-cli` source.

| Area | Commands | Notes |
|------|----------|-------|
| Loading and inspection | `load`, `bytes`, `strings`, `imports`, `tree`, `inventory`, `function-at`, `list-functions`, `function create` | PE, ELF, raw blobs; ASCII and UTF-16 strings |
| Disassembly | `disasm`, `decode-support`, `decode-query` | Multi-architecture decoder; x86-64 is the deep path |
| Cross references | `xrefs` (`--to`, `--from`, `--string`, `--import`, `--calls`) | |
| Analysis | `analyzers`, `analyze`, `project create/open/import/list/analyze/export` | Auto Analysis style analyzers; saved projects |
| Decompilation | `decompile`, `decompile-bench`, `batch-decompile` | Typed pseudo-C with expression folding |
| Crypto and strings | `crypt-constants`, `crypto-capabilities`, `recover-strings`, `decode bake`, `decode magic` | Constant and routine detection, decoded and stack strings |
| Runtime | `process ...` | Process listing, attach or launch, memory read, breakpoints, stepping |
| Network | `net ...` | Socket attribution, capture replay, rule engine |
| Game metadata | `il2cpp ...`, `unity-inventory`, `rtti` | IL2CPP mapping, Unity install inventory, MSVC RTTI |
| Experimental GPU | `gpu-decompile`, `bulk-bench`, `re-bench`, `rtti-gpu-bench` | wgpu compute, may fall back to CPU |
| Agents | `mcp` | stdio MCP server exposing the same capabilities |

Run `ghidrust --help` for the full usage text. Subcommands print their own usage on invalid arguments; there are no per-command `--help` pages.

## Install

Download the latest archive from the [releases page](https://github.com/Trycky64/Ghidrust/releases) and verify it against `SHA256SUMS.txt`.

**Windows**

```powershell
Expand-Archive ghidrust-v0.2.0-rc.5-Windows.zip -DestinationPath .
.\ghidrust-v0.2.0-rc.5-Windows\ghidrust.exe --version
```

**Linux**

```bash
tar -xzf ghidrust-v0.2.0-rc.5-Linux.tar.gz
./ghidrust-v0.2.0-rc.5-Linux/ghidrust --version
```

The archives also include `ghidrust-batch-worker` (needed by `batch-decompile`), `ghidrust-gui` and `ghidrust-netcap`. To build from source, see [docs/BUILDING.md](docs/BUILDING.md). `batch-decompile`, its memory guard and the native differential tests are Windows-only today.

## CLI examples

```bash
ghidrust load sample.exe --json                 # format, sections, entry point
ghidrust analyze sample.exe --json              # run Auto Analysis
ghidrust imports sample.exe --dll kernel32.dll
ghidrust strings sample.exe --filter http --limit 20
ghidrust xrefs sample.exe --string "error"
ghidrust disasm sample.exe --addr 0x140001000 --count 40 --pretty
ghidrust list-functions sample.exe --json       # JSONL, one function per line
ghidrust decompile sample.exe --addr 0x140001000
```

Add `--json` to most commands for machine-readable output. Projects, the `list-functions` format and exit codes are described in [docs/CLI.md](docs/CLI.md).

## Batch decompilation

`ghidrust batch-decompile` decompiles every function of a binary in parallel, with checkpointing and resume. Each worker is a separate process, so one crashing function does not lose the others. It must run under `tools/memory_guard.py`, which applies a hard memory cap through a Windows Job Object.

```powershell
python tools\memory_guard.py --memory-gib 4 --headroom-mib 256 --timeout 600 -- `
  .\ghidrust.exe batch-decompile sample.exe --workers 8 --output out --format jsonl --resume
```

Each function ends as `ok`, `unstructured_fallback` (a correct goto-form listing), `partial` (cut by a budget or decode stop) or `failed`. The command exits 1 if any function is `partial` or `failed`, so automation can flag runs for review. Options and details: [docs/BATCH_DECOMPILE.md](docs/BATCH_DECOMPILE.md).

## MCP for AI agents

`ghidrust mcp` runs a stdio MCP server (JSON-RPC over stdin and stdout, no network port). Register the absolute path of the binary.

**Claude Code**

```bash
claude mcp add ghidrust -- /path/to/ghidrust mcp
```

**Codex** (`~/.codex/config.toml`)

```toml
[mcp_servers.ghidrust]
command = "/path/to/ghidrust"
args = ["mcp"]
```

Restart the client, then call the `server_info` tool to confirm which binary is running. Tool list, `.mcp.json` form and Windows path notes: [docs/MCP.md](docs/MCP.md).

## Benchmarks

Wall-clock time of `ghidrust batch-decompile` over every function of two open-source binaries, from the v0.2.0-rc.5 release build, median of 3 runs, `--no-resume`, under the memory guard (4 GiB cap).

| Binary | Functions | 1 worker | 8 workers | ok | unstructured_fallback | partial | failed |
|--------|----------:|---------:|----------:|---:|----------------------:|--------:|-------:|
| ripgrep 15.2.0 `rg.exe` (official, MSVC) | 3,771 | 14.8 s | 3.6 s | 2,953 | 818 (21.7%) | 0 | 0 |
| SQLite 3.54.1 `sqlite3.exe` (official) | 12,988 | 22.0 s | 4.7 s | 11,367 | 1,616 (12.4%) | 5 | 0 |

- Machine: AMD Ryzen 9 5950X (16 cores, 32 threads), 32 GB RAM, Windows 11. One machine, one build; results will differ elsewhere.
- Time covers analysis, function discovery and decompilation of the whole run, measured by the script's own timer.
- Speed says nothing about correctness. The `unstructured_fallback` column is the cost of rejecting any region tree that does not match the control-flow graph. See [docs/VALIDATION.md](docs/VALIDATION.md) for the semantic audit and instruction-level checks.
- The SQLite run exits 1 because of the 5 `partial` functions (see [Batch decompilation](#batch-decompilation)).
- Raw data: [docs/benchmarks/batch-decompile-2026-11-29.json](docs/benchmarks/batch-decompile-2026-11-29.json).

Reproduce:

```powershell
cargo build --release -p ghidrust-cli --locked
python scripts/bench_batch.py --exe target/release/ghidrust.exe `
  --binary path\to\rg.exe --binary path\to\sqlite3.exe --workers 1 8 --repeats 3 --json bench.json
```

Binaries: [ripgrep 15.2.0 release](https://github.com/BurntSushi/ripgrep/releases/tag/15.2.0) (`x86_64-pc-windows-msvc`) and `sqlite-tools-win-x64-3540100.zip` from [sqlite.org](https://www.sqlite.org/download.html). Function counts for ripgrep match the earlier validation campaign in [docs/VALIDATION.md](docs/VALIDATION.md).

## Limitations

- Coverage is not universal. The percentages above are measured on specific binaries and say nothing about arbitrary input.
- Functions that cannot be fully structured fall back to goto-style output. `batch-decompile` reports them separately, along with `partial` and `failed` results.
- Some instructions are decoded but not lifted. The lifter emits `Unimplemented` and the output around them is incomplete. Unlifted families include FMA3 (60 mnemonics), x87 transcendentals (`fsin`, `fcos`, `fptan`, `fpatan`, `f2xm1`, `fyl2x`, ...), x87 environment instructions, AVX-512 mask (k) operations, gathers and scatters, and many SSE conversions, float min/max, compares and blends.
- AVX-512 (EVEX) lifting is verified against a reference model, not natively, because the development host has no AVX-512. Treat it as unverified on real hardware.
- The decompiler targets x86-64 PE files first. ELF, Mach-O and other architectures have decoding support but much less analysis and validation. Native differential tests only run on Windows x86-64.
- Output is pseudo-C for triage and reading. The decompiler is not Hex-Rays class: types, names, structure recovery and switch or loop reconstruction are limited. Semantic validation covers selected instructions, not whole-function equivalence.
- Ghidrust analyzes and can launch untrusted binaries (`process` commands). Run it in an isolated machine or VM.
- The GPU path is experimental.

## Roadmap

There is no committed schedule. These are the open areas, taken from the limitations above and the issue tracker. Pick one and comment on the issue first.

- Reduce unstructured fallbacks: [#9](https://github.com/Trycky64/Ghidrust/issues/9)
- Document `batch-decompile` options in `ghidrust --help`: [#8](https://github.com/Trycky64/Ghidrust/issues/8)
- Investigate the intermittent `0xc0000409` crash in `ghidrust-decomp`: [#7](https://github.com/Trycky64/Ghidrust/issues/7)
- Lift the remaining instruction families (FMA3, x87 transcendentals, AVX-512 masks, gathers and scatters)
- Deeper ELF and non-x86 analysis, and validation on those targets
- Analyzer parity with Ghidra: [docs/GHIDRA_FEATURE_MATRIX.md](docs/GHIDRA_FEATURE_MATRIX.md), [docs/ROADMAP.md](docs/ROADMAP.md)

## Documentation

- [Building from source](docs/BUILDING.md), [CLI reference](docs/CLI.md), [Batch decompilation](docs/BATCH_DECOMPILE.md), [MCP server](docs/MCP.md)
- [Validation and audits](docs/VALIDATION.md), [PE function boundary audit](docs/PE_FUNCTION_BOUNDARY_AUDIT.md), [x86-64 instruction coverage](docs/X86_64_INSTRUCTION_COVERAGE.md), [x86 extensions coverage](docs/X86_EXTENSIONS_COVERAGE.md)
- [Native batch scalability](docs/NATIVE_BATCH_SCALABILITY.md), [real-binary validation](docs/NATIVE_BATCH_REAL_BINARY_VALIDATION.md)
- [IL2CPP](docs/IL2CPP.md), [readability rubric](docs/READABILITY_RUBRIC.md), [Ghidra feature matrix](docs/GHIDRA_FEATURE_MATRIX.md)
- [Contributing](CONTRIBUTING.md), [Security](SECURITY.md), [Changelog](CHANGELOG.md)

## Contributing

Pull requests go through review; `main` is protected. Use only open-source or self-built binaries as test inputs. Start with [CONTRIBUTING.md](CONTRIBUTING.md) and the [open issues](https://github.com/Trycky64/Ghidrust/issues).

## Credits

- [oofz/Ghidrust](https://github.com/oofz/Ghidrust): the original project this repository continues.
- [Ghidra](https://github.com/NationalSecurityAgency/ghidra) (NSA): the reference for analyzer behavior. This project is not a fork or wrapper of it.
- [ripgrep](https://github.com/BurntSushi/ripgrep) and [SQLite](https://www.sqlite.org/): open-source binaries used for validation, benchmarks and the demo.

## License

Apache License 2.0, as upstream. See [LICENSE](LICENSE).
