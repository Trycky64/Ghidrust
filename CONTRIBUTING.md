# Contributing to Ghidrust

Ghidrust is an independent community continuation of [oofz/Ghidrust](https://github.com/oofz/Ghidrust), licensed under Apache 2.0. By contributing you agree that your contribution is licensed under the same terms.

## Pull request workflow

- `main` is protected. All changes go through a pull request; do not push to `main`.
- Branch from `main` (for example `fix/short-name` or `feat/short-name`) and open a PR against it.
- Draft PRs are welcome for early feedback.
- Pull requests are never merged automatically. A maintainer reviews and merges them by hand.
- Keep a PR focused on one topic, explain what changed and how you checked it, and do not rewrite shared history.
- Use only open-source or self-built binaries as test inputs. Do not attach proprietary software, private binaries or personal paths to issues or PRs.

## Build and test

```bash
cargo build --release
cargo test --workspace --lib                       # library tests (what CI runs)
cargo test -p ghidrust-cli --test eval_crypto_fixtures
cargo test -p <crate>                              # one crate, including integration tests
```

On Linux, exclude the GUI crate: `cargo test --workspace --exclude ghidrust-gui --lib`.

## Coding conventions

- `cargo fmt --all` before every commit.
- `cargo clippy --workspace --all-targets` must not introduce new warnings or errors.
- Keep crate, executable and command names stable.
- Add tests with the change. Decoder changes need byte-level tests; lifter changes should be compared against native execution where the host allows it, and any new claim of coverage must be backed by a test or a measurement documented under `docs/`.
- Write public documents in English and do not state coverage you have not measured.
- Do not commit generated binaries, local paths, credentials or e-mail addresses.

## Memory safety for native tests

Some tests decode, lift and execute real machine code, and batch tests process large binaries. A defect can consume all memory of the host. Run these tests under a memory limit:

```powershell
# Windows: runs each crate's tests inside a 4 GiB Job Object
powershell -File scripts\Test-WorkspaceGuarded.ps1
# one command under the guard
powershell -File scripts\Invoke-Guarded.ps1 -Timeout 900 -Cwd . -Log guard.jsonl cargo test -j 4 -p ghidrust-lift
python tools\memory_guard.py --memory-gib 4 -- cargo test -p ghidrust-batch
```

Build first, outside the guard, so the compiler does not count against the cap. A cap hit is reported as `MEMORY_CAP_HIT` with a non-zero exit code; treat it as a failure to fix, not to retry with a larger cap. On Linux use an equivalent limit, for example `systemd-run --user --scope -p MemoryMax=4G cargo test -p ghidrust-lift` or `ulimit -v`.

Tests must not depend on files installed on your machine. Use temporary directories and fixtures from `fixtures/`, and point `GHIDRUST_RULES_DIR` at an empty directory when testing network detection.

## Reporting issues

Open a GitHub issue with the command, the input (if it is open source), the output and your OS. For security problems, see [SECURITY.md](SECURITY.md).
