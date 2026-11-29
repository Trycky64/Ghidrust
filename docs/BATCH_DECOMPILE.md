# Batch decompilation

Moved from the README.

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
