//! Behaviour of the `batch-decompile` options `--no-resume`,
//! `--function-timeout-seconds` and `--max-insns-per-fn` (issue #8), and their
//! presence in `ghidrust --help`. Runs against a synthetic PE.
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// Batch decompilation refuses to run outside a memory-capped Windows Job
/// Object (a deliberate safety feature). These tests therefore need
/// `tools/memory_guard.py`. Without it they skip with an explicit message,
/// unless GHIDRUST_REQUIRE_GUARD=1 is set (as in CI's guarded step), in which
/// case a missing guard is a hard failure.
fn guard_available(test: &str) -> bool {
    if std::env::var_os("GHIDRUST_MEMORY_GUARD_JOB").is_some() {
        return true;
    }
    if std::env::var("GHIDRUST_REQUIRE_GUARD").as_deref() == Ok("1") {
        panic!("{test}: GHIDRUST_REQUIRE_GUARD=1 but not running under tools/memory_guard.py");
    }
    eprintln!("SKIPPED {test}: not running under tools/memory_guard.py (protected batch mode needs a Windows Job Object)");
    false
}

const CODE_OK: [u8; 8] = [0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x5d, 0xc3];

fn batch(input: &Path, out: &Path, extra: &[&str]) -> Output {
    Command::new(PathBuf::from(env!("CARGO_BIN_EXE_ghidrust")))
        .arg("batch-decompile")
        .arg(input)
        .args(["--workers", "1", "--output"])
        .arg(out)
        .args(extra)
        .output()
        .expect("run ghidrust batch-decompile")
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn fixture() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let root = tempfile::tempdir().unwrap();
    let input = root.path().join("synthetic-pe.exe");
    std::fs::write(&input, synthetic_pe(CODE_OK)).unwrap();
    let out = root.path().join("out");
    (root, input, out)
}

#[test]
fn help_lists_batch_options() {
    let o = Command::new(PathBuf::from(env!("CARGO_BIN_EXE_ghidrust")))
        .arg("--help")
        .output()
        .unwrap();
    let all = format!("{}{}", String::from_utf8_lossy(&o.stdout), stderr(&o));
    for opt in [
        "--no-resume",
        "--function-timeout-seconds",
        "--max-insns-per-fn",
        "--min-function-size",
        "--max-functions",
    ] {
        assert!(
            all.contains(opt),
            "--help does not list {opt}:
{all}"
        );
    }
}

#[test]
fn no_resume_reprocesses_while_resume_skips() {
    if !guard_available("no_resume_reprocesses_while_resume_skips") {
        return;
    }
    let (_root, input, out) = fixture();
    let first = batch(&input, &out, &["--no-resume"]);
    assert!(stderr(&first).contains("1 attempted"), "{}", stderr(&first));
    let resumed = batch(&input, &out, &["--resume"]);
    assert!(
        stderr(&resumed).contains("0 attempted"),
        "{}",
        stderr(&resumed)
    );
    let fresh = batch(&input, &out, &["--no-resume"]);
    assert!(stderr(&fresh).contains("1 attempted"), "{}", stderr(&fresh));
    assert_eq!(fresh.status.code(), Some(0), "{}", stderr(&fresh));
}

#[test]
fn max_insns_per_fn_limits_disassembly_and_reports_partial() {
    if !guard_available("max_insns_per_fn_limits_disassembly_and_reports_partial") {
        return;
    }
    let (_root, input, out) = fixture();
    let limited = batch(&input, &out, &["--no-resume", "--max-insns-per-fn", "2"]);
    assert!(
        stderr(&limited).contains("1 partial"),
        "{}",
        stderr(&limited)
    );
    assert_eq!(limited.status.code(), Some(1), "{}", stderr(&limited));
    let unlimited = batch(&input, &out, &["--no-resume"]);
    assert_eq!(unlimited.status.code(), Some(0), "{}", stderr(&unlimited));
    assert!(
        stderr(&unlimited).contains("0 partial"),
        "{}",
        stderr(&unlimited)
    );
}

#[test]
fn max_insns_per_fn_rejects_zero_and_garbage() {
    let (_root, input, out) = fixture();
    for bad in ["0", "abc"] {
        let o = batch(&input, &out, &["--max-insns-per-fn", bad]);
        assert_eq!(o.status.code(), Some(2), "{bad}: {}", stderr(&o));
        assert!(
            stderr(&o).contains("invalid batch option/value"),
            "{}",
            stderr(&o)
        );
    }
}

#[test]
fn function_timeout_is_validated_and_accepted() {
    let (_root, input, out) = fixture();
    let garbage = batch(&input, &out, &["--function-timeout-seconds", "abc"]);
    assert_eq!(garbage.status.code(), Some(2), "{}", stderr(&garbage));
    let zero = batch(&input, &out, &["--function-timeout-seconds", "0"]);
    assert_eq!(zero.status.code(), Some(1), "{}", stderr(&zero));
    assert!(
        stderr(&zero).contains("greater than zero"),
        "{}",
        stderr(&zero)
    );
}

#[test]
fn function_timeout_value_is_accepted_for_a_real_run() {
    if !guard_available("function_timeout_value_is_accepted_for_a_real_run") {
        return;
    }
    let (_root, input, out) = fixture();
    let o = batch(
        &input,
        &out,
        &["--no-resume", "--function-timeout-seconds", "30"],
    );
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert!(stderr(&o).contains("1 complete"), "{}", stderr(&o));
}

fn synthetic_pe(code: [u8; 8]) -> Vec<u8> {
    let mut data = vec![0u8; 0x800];
    data[0..2].copy_from_slice(b"MZ");
    data[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    data[0x80..0x84].copy_from_slice(b"PE\0\0");
    let coff = 0x84;
    data[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
    data[coff + 2..coff + 4].copy_from_slice(&2u16.to_le_bytes());
    data[coff + 16..coff + 18].copy_from_slice(&0xf0u16.to_le_bytes());
    let opt = coff + 20;
    data[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    data[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes());
    data[opt + 24..opt + 32].copy_from_slice(&0x1400_00000u64.to_le_bytes());
    data[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
    let exception = opt + 112 + 3 * 8;
    data[exception..exception + 4].copy_from_slice(&0x2000u32.to_le_bytes());
    data[exception + 4..exception + 8].copy_from_slice(&12u32.to_le_bytes());
    let section = opt + 0xf0;
    write_section(
        &mut data,
        section,
        b".text\0\0\0",
        0x1000,
        0x1000,
        0x200,
        0x400,
        0x6000_0020,
    );
    write_section(
        &mut data,
        section + 40,
        b".pdata\0\0",
        0x1000,
        0x2000,
        0x200,
        0x600,
        0x4000_0040,
    );
    data[0x400..0x408].copy_from_slice(&code);
    data[0x600..0x604].copy_from_slice(&0x1000u32.to_le_bytes());
    data[0x604..0x608].copy_from_slice(&0x1008u32.to_le_bytes());
    data[0x608..0x60c].copy_from_slice(&0x200cu32.to_le_bytes());
    data[0x60c] = 1;
    data[0x60d] = 4;
    data
}

#[allow(clippy::too_many_arguments)]
fn write_section(
    data: &mut [u8],
    offset: usize,
    name: &[u8; 8],
    vsize: u32,
    va: u32,
    raw_size: u32,
    file_offset: u32,
    characteristics: u32,
) {
    data[offset..offset + 8].copy_from_slice(name);
    data[offset + 8..offset + 12].copy_from_slice(&vsize.to_le_bytes());
    data[offset + 12..offset + 16].copy_from_slice(&va.to_le_bytes());
    data[offset + 16..offset + 20].copy_from_slice(&raw_size.to_le_bytes());
    data[offset + 20..offset + 24].copy_from_slice(&file_offset.to_le_bytes());
    data[offset + 36..offset + 40].copy_from_slice(&characteristics.to_le_bytes());
}
