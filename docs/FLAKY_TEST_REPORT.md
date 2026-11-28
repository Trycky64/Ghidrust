# Flaky test check (integration/ghidrust-rc)

Each test was run 5 times sequentially under `scripts/Invoke-Guarded.ps1` (4 GiB job cap, build done beforehand under the build mutex). No run hit MEMORY_CAP_HIT.

| Test | Pass | Result |
|---|---|---|
| `ghidrust-gui` `network::tests::run_detect_on_path_via_worker` | 0/5 | fails every time (not a flake) |
| `ghidrust-gui` `network::tests::run_detect_clears_prior_alerts_immediately` | 0/5 | fails every time (not a flake) |
| `ghidrust-net-capture` `session::tests::replay_capture_produces_flows_and_files` | 5/5 | pass |
| `ghidrust-cli` `--test eval_analysis_decompile` (includes gpu-decompile) | 5/5 | pass |

Failure output (identical in all 10 runs, ~23 s each):

    panicked at crates\ghidrust-gui\src\network.rs:1966:9:
    network job did not finish: status=Detect... err=None

Cause: environment dependence, not randomness. `load_active_ruleset()` reads the active pack from `GHIDRUST_RULES_DIR` or `%APPDATA%\ghidrust\rules`. On this machine that holds a 56 MB ET Open 7.0.3 install, so in a debug build ruleset loading plus detection takes longer than the test's fixed 10 s drain loop (2000 x 5 ms). With `GHIDRUST_RULES_DIR` pointing at an empty directory both tests passed 5/5 each. The tests therefore pass or fail depending on the user's installed rules pack, which is a test-isolation defect (not fixed here). The earlier single pass most likely ran before that pack was installed.
