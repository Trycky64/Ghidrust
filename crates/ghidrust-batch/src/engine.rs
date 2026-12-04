//! Core batch decompilation engine.

use crate::checkpoint::Checkpoint;
use crate::function_filter::{FunctionFilter, FunctionStartAnalysis};
use crate::memory;
use crate::output::{OutputFormat, OutputWriter};
use crossbeam_channel::bounded;
use ghidrust_core::{disassemble_range, load_path, run_analyzers, Instruction};
use ghidrust_decomp::{decompile_instructions_stage1_with_hints, structure_hints_from};
use ghidrust_types::CallConv;
use rayon::prelude::*;
use serde::Serialize;
use std::panic::{self, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;

/// Configuration for a batch decompilation run.
#[derive(Debug, Clone)]
pub struct BatchConfig {
    /// Path to the binary to decompile.
    pub binary_path: PathBuf,
    /// Number of parallel workers (0 = auto based on cores).
    pub workers: usize,
    /// Memory budget in GB.
    pub memory_budget_gb: f64,
    /// Output directory.
    pub output_dir: PathBuf,
    /// Checkpoint file path.
    pub checkpoint_path: Option<PathBuf>,
    /// Whether to use Stage-1 decompiler (default: true).
    pub stage1: bool,
    /// Output format.
    pub format: OutputFormat,
    /// Resume from existing checkpoint.
    pub resume: bool,
    /// Function filter.
    pub filter: FunctionFilter,
    /// Maximum instructions per function for disassembly.
    pub max_insns_per_fn: usize,
    /// Calling convention.
    pub conv: CallConv,
}

impl Default for BatchConfig {
    fn default() -> Self {
        Self {
            binary_path: PathBuf::new(),
            workers: 0,
            memory_budget_gb: 24.0,
            output_dir: PathBuf::from("batch_output"),
            checkpoint_path: None,
            stage1: true,
            format: OutputFormat::Jsonl,
            resume: false,
            filter: FunctionFilter::default(),
            max_insns_per_fn: 4096,
            conv: CallConv::Windows,
        }
    }
}

/// Result for one function.
#[derive(Debug, Clone, Serialize)]
pub struct FunctionOutcome {
    pub address: u64,
    pub name: String,
    pub pseudo_c: Option<String>,
    pub error: Option<String>,
    pub insn_count: usize,
    pub decompile_us: u128,
    pub goto_count: usize,
    pub leaf_count: usize,
}

/// Summary of a batch decompilation run.
#[derive(Debug, Clone, Serialize)]
pub struct BatchResult {
    pub binary: String,
    pub total_functions: usize,
    pub attempted: usize,
    pub succeeded: usize,
    pub failed: usize,
    pub skipped_checkpoint: usize,
    pub skipped_filter: usize,
    pub total_wall_ms: f64,
    pub total_decompile_us: u128,
    pub throughput_fn_per_sec: f64,
    pub peak_committed_mb: f64,
    pub workers: usize,
    pub function_analysis: Option<FunctionStartAnalysis>,
}

/// Prepared function data for parallel decompilation.
struct PreparedFunction {
    name: String,
    entry: u64,
    insns: Vec<Instruction>,
}

/// The batch decompilation engine.
pub struct BatchEngine {
    config: BatchConfig,
}

impl BatchEngine {
    pub fn new(config: BatchConfig) -> Self {
        Self { config }
    }

    /// Run the batch decompilation.
    pub fn run(&self) -> Result<BatchResult, String> {
        let wall_start = Instant::now();

        // 1. Determine worker count.
        let workers = if self.config.workers == 0 {
            let cores = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4);
            // Use up to half the logical cores to leave headroom, capped at 16.
            (cores / 2).max(1).min(16)
        } else {
            self.config.workers
        };
        eprintln!("[batch] workers: {workers}");

        // 2. Load binary.
        eprintln!("[batch] loading: {}", self.config.binary_path.display());
        let load_start = Instant::now();
        let mut prog =
            load_path(&self.config.binary_path).map_err(|e| format!("load error: {e}"))?;
        let load_ms = load_start.elapsed().as_millis();
        eprintln!("[batch] loaded in {load_ms}ms");

        // 3. Run analyzers.
        eprintln!("[batch] running analyzers...");
        let analyze_start = Instant::now();
        let _ = run_analyzers(&mut prog, &[]).map_err(|e| format!("analyzer error: {e}"))?;
        let analyze_ms = analyze_start.elapsed().as_millis();
        eprintln!(
            "[batch] analysis done in {analyze_ms}ms, {} functions detected",
            prog.analysis.functions.len()
        );

        // 4. Function start analysis.
        let fn_analysis = FunctionStartAnalysis::analyze(&prog.analysis.functions);
        eprintln!("{}", fn_analysis.summary());

        // 5. Apply filter.
        let filtered = self.config.filter.apply(&prog.analysis.functions);
        let skipped_filter = prog.analysis.functions.len() - filtered.len();
        eprintln!(
            "[batch] after filter: {} functions ({} filtered out)",
            filtered.len(),
            skipped_filter
        );

        // 6. Load checkpoint.
        let ckpt_path = self
            .config
            .checkpoint_path
            .clone()
            .unwrap_or_else(|| self.config.output_dir.join("batch_checkpoint.txt"));
        let mut checkpoint = Checkpoint::new(&ckpt_path);
        let mut skipped_checkpoint = 0;
        if self.config.resume {
            match checkpoint.load() {
                Ok(n) => {
                    skipped_checkpoint = n;
                    eprintln!("[batch] resuming: {n} functions already completed");
                }
                Err(e) => eprintln!("[batch] warning: checkpoint load failed: {e}"),
            }
        }
        checkpoint
            .open_for_append()
            .map_err(|e| format!("checkpoint open error: {e}"))?;

        // 7. Build target list (excluding checkpointed).
        let targets: Vec<(String, u64)> = filtered
            .into_iter()
            .filter(|f| !checkpoint.is_completed(f.entry))
            .map(|f| (f.name.clone(), f.entry))
            .collect();
        let attempted = targets.len();
        eprintln!("[batch] targets to decompile: {attempted}");

        if attempted == 0 {
            return Ok(BatchResult {
                binary: prog.name.clone(),
                total_functions: prog.analysis.functions.len(),
                attempted: 0,
                succeeded: 0,
                failed: 0,
                skipped_checkpoint,
                skipped_filter,
                total_wall_ms: wall_start.elapsed().as_secs_f64() * 1000.0,
                total_decompile_us: 0,
                throughput_fn_per_sec: 0.0,
                peak_committed_mb: memory::current_committed_bytes() as f64 / (1024.0 * 1024.0),
                workers,
                function_analysis: Some(fn_analysis),
            });
        }

        // 8. Open output writer.
        let ext = match self.config.format {
            OutputFormat::Jsonl => "jsonl",
            OutputFormat::CFile => "c",
        };
        let output_path = self
            .config
            .output_dir
            .join(format!("{}.{ext}", prog.name.replace('.', "_")));
        let output = if self.config.resume {
            OutputWriter::open_append(&output_path, self.config.format)
        } else {
            OutputWriter::open(&output_path, self.config.format)
        }
        .map_err(|e| format!("output open error: {e}"))?;

        // 9. Pre-disassemble serially (Program decode isn't thread-safe).
        eprintln!("[batch] pre-disassembling {} functions...", targets.len());
        let disasm_start = Instant::now();
        let mut prepared: Vec<PreparedFunction> = Vec::with_capacity(targets.len());
        let mut disasm_errors = 0usize;
        for (name, entry) in &targets {
            match disassemble_range(&prog, *entry, self.config.max_insns_per_fn) {
                Ok(insns) => prepared.push(PreparedFunction {
                    name: name.clone(),
                    entry: *entry,
                    insns,
                }),
                Err(_) => {
                    disasm_errors += 1;
                }
            }
        }
        let disasm_ms = disasm_start.elapsed().as_millis();
        eprintln!(
            "[batch] disassembled {} functions in {disasm_ms}ms ({disasm_errors} errors)",
            prepared.len()
        );

        // 10. Build shared analysis hints once.
        let hints = structure_hints_from(&prog);
        let _emit_hints = ghidrust_decomp::EmitHints::from_program(&prog);
        let conv = self.config.conv;

        // 11. Build rayon thread pool.
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(workers)
            .stack_size(8 * 1024 * 1024) // 8 MiB per worker (recursion is bounded)
            .build()
            .map_err(|e| format!("thread pool error: {e}"))?;

        // 12. Parallel decompile with streaming output via channel.
        let (tx, rx) = bounded::<FunctionOutcome>(workers * 4);
        let succeeded = Arc::new(AtomicUsize::new(0));
        let failed = Arc::new(AtomicUsize::new(0));
        let total_decomp_us = Arc::new(AtomicU64::new(0));
        let peak_rss = Arc::new(AtomicU64::new(0));

        let succeeded_clone = succeeded.clone();
        let failed_clone = failed.clone();
        let total_decomp_us_clone = total_decomp_us.clone();
        let peak_rss_clone = peak_rss.clone();

        // Writer thread: drains channel and writes to disk.
        let writer_handle = std::thread::spawn(move || {
            let mut ckpt = checkpoint;
            let mut out = output;
            let mut count = 0usize;
            for outcome in rx {
                let addr = outcome.address;
                let is_ok = outcome.error.is_none();
                if let Err(e) = out.write_outcome(&outcome) {
                    eprintln!("[batch] write error: {e}");
                }
                if is_ok {
                    if let Err(e) = ckpt.record(addr) {
                        eprintln!("[batch] checkpoint error: {e}");
                    }
                }
                count += 1;
                if count % 1000 == 0 {
                    let rss_mb = memory::current_committed_bytes() as f64 / (1024.0 * 1024.0);
                    eprintln!(
                        "[batch] progress: {count}/{} done, RSS={rss_mb:.0}MB",
                        count
                    );
                }
            }
            if let Err(e) = out.finish() {
                eprintln!("[batch] output finalize error: {e}");
            }
            (ckpt, out)
        });

        // Fan out decompilation.
        let budget_gb = self.config.memory_budget_gb;
        pool.install(|| {
            prepared.par_iter().for_each(|pf| {
                // Memory check: if over budget, skip to avoid OOM.
                if memory::is_over_budget(budget_gb) {
                    let outcome = FunctionOutcome {
                        address: pf.entry,
                        name: pf.name.clone(),
                        pseudo_c: None,
                        error: Some("skipped: memory budget exceeded".to_string()),
                        insn_count: pf.insns.len(),
                        decompile_us: 0,
                        goto_count: 0,
                        leaf_count: 0,
                    };
                    failed_clone.fetch_add(1, Ordering::Relaxed);
                    let _ = tx.send(outcome);
                    return;
                }

                let t0 = Instant::now();
                let result = panic::catch_unwind(AssertUnwindSafe(|| {
                    decompile_instructions_stage1_with_hints(
                        &pf.name, pf.entry, &pf.insns, conv, &hints,
                    )
                }));
                let elapsed_us = t0.elapsed().as_micros();

                let outcome = match result {
                    Ok((decomp, stage1)) => {
                        succeeded_clone.fetch_add(1, Ordering::Relaxed);
                        let gc = ghidrust_structure::goto_count(&stage1.structure.region);
                        let lc = ghidrust_structure::region_leaf_count(&stage1.structure.region);
                        FunctionOutcome {
                            address: pf.entry,
                            name: pf.name.clone(),
                            pseudo_c: Some(decomp.pseudo_c),
                            error: None,
                            insn_count: pf.insns.len(),
                            decompile_us: elapsed_us,
                            goto_count: gc,
                            leaf_count: lc,
                        }
                    }
                    Err(panic_info) => {
                        let msg = if let Some(s) = panic_info.downcast_ref::<String>() {
                            s.clone()
                        } else if let Some(s) = panic_info.downcast_ref::<&str>() {
                            s.to_string()
                        } else {
                            "unknown panic".to_string()
                        };
                        failed_clone.fetch_add(1, Ordering::Relaxed);
                        FunctionOutcome {
                            address: pf.entry,
                            name: pf.name.clone(),
                            pseudo_c: None,
                            error: Some(format!("panic: {msg}")),
                            insn_count: pf.insns.len(),
                            decompile_us: elapsed_us,
                            goto_count: 0,
                            leaf_count: 0,
                        }
                    }
                };
                total_decomp_us_clone.fetch_add(elapsed_us as u64, Ordering::Relaxed);

                // Track peak RSS.
                let rss = memory::current_committed_bytes();
                peak_rss_clone.fetch_max(rss, Ordering::Relaxed);

                let _ = tx.send(outcome);
            });
        });

        // Drop sender to signal writer thread to finish.
        drop(tx);
        let (_ckpt, _out) = writer_handle.join().map_err(|_| "writer thread panicked")?;

        let wall_ms = wall_start.elapsed().as_secs_f64() * 1000.0;
        let succ = succeeded.load(Ordering::Relaxed);
        let fail = failed.load(Ordering::Relaxed) + disasm_errors;
        let decomp_us = total_decomp_us.load(Ordering::Relaxed) as u128;
        let peak_rss_val = peak_rss.load(Ordering::Relaxed);
        let throughput = if wall_ms > 0.0 {
            (succ + fail) as f64 / (wall_ms / 1000.0)
        } else {
            0.0
        };

        eprintln!(
            "[batch] done: {succ} succeeded, {fail} failed, {:.1} fn/s, peak RSS {:.0}MB",
            throughput,
            peak_rss_val as f64 / (1024.0 * 1024.0)
        );
        eprintln!("[batch] output: {}", output_path.display());

        Ok(BatchResult {
            binary: prog.name.clone(),
            total_functions: prog.analysis.functions.len(),
            attempted,
            succeeded: succ,
            failed: fail,
            skipped_checkpoint,
            skipped_filter,
            total_wall_ms: wall_ms,
            total_decompile_us: decomp_us,
            throughput_fn_per_sec: throughput,
            peak_committed_mb: peak_rss_val as f64 / (1024.0 * 1024.0),
            workers,
            function_analysis: Some(fn_analysis),
        })
    }
}
