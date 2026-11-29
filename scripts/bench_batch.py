#!/usr/bin/env python3
"""Reproducible wall-clock benchmark for `ghidrust batch-decompile` (Windows only).

Usage:
    python scripts/bench_batch.py --exe target/release/ghidrust.exe \
        --binary rg.exe --binary sqlite3.exe --workers 1 8 --repeats 3 \
        --json bench-results.json

Each run uses a fresh output directory and --no-resume, under tools/memory_guard.py.
Reported numbers are wall-clock seconds of the whole command (includes analysis
and function discovery), parsed from nothing but this script's own timer, plus the
status counts printed by the tool's final summary line.
"""
import argparse, json, os, platform, re, shutil, statistics, subprocess, sys, tempfile, time
from pathlib import Path

SUMMARY = re.compile(
    r"\[batch\] (\d+) attempted: (\d+) complete, (\d+) unstructured fallback, (\d+) partial, (\d+) failed"
)


def run_once(exe, guard, binary, workers):
    out = Path(tempfile.mkdtemp(prefix="ghidrust-bench-"))
    try:
        cmd = [
            sys.executable, str(guard), "--memory-gib", "4", "--headroom-mib", "256",
            "--timeout", "1800", "--", str(exe), "batch-decompile", str(binary),
            "--workers", str(workers), "--output", str(out), "--format", "jsonl", "--no-resume",
        ]
        t0 = time.perf_counter()
        p = subprocess.run(cmd, capture_output=True, text=True)
        wall = time.perf_counter() - t0
        text = p.stdout + p.stderr
        m = SUMMARY.search(text)
        counts = dict(zip(["attempted", "complete", "unstructured_fallback", "partial", "failed"],
                          map(int, m.groups()))) if m else None
        return {"wall_s": round(wall, 2), "exit_code": p.returncode, "counts": counts}
    finally:
        shutil.rmtree(out, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--exe", required=True)
    ap.add_argument("--binary", action="append", required=True)
    ap.add_argument("--workers", type=int, nargs="+", default=[1, 8])
    ap.add_argument("--repeats", type=int, default=3)
    ap.add_argument("--json")
    a = ap.parse_args()
    guard = Path(__file__).resolve().parent.parent / "tools" / "memory_guard.py"
    exe = Path(a.exe).resolve()
    results = []
    for b in a.binary:
        for w in a.workers:
            runs = [run_once(exe, guard, Path(b).resolve(), w) for _ in range(a.repeats)]
            walls = [r["wall_s"] for r in runs]
            results.append({"binary": os.path.basename(b), "workers": w, "runs": runs,
                            "median_wall_s": statistics.median(walls),
                            "min_wall_s": min(walls), "max_wall_s": max(walls)})
            print(results[-1]["binary"], "workers", w, "median", results[-1]["median_wall_s"], "s",
                  runs[0]["counts"], flush=True)
    meta = {"os": platform.platform(), "cpu_count": os.cpu_count(), "python": platform.python_version()}
    doc = {"machine": meta, "results": results}
    if a.json:
        Path(a.json).write_text(json.dumps(doc, indent=2) + "\n")


if __name__ == "__main__":
    main()
