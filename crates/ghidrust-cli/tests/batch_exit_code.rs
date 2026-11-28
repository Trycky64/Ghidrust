//! `ghidrust batch-decompile` exit-code contract: exit 0 only when every
//! function is complete (or an unstructured fallback); exit 1 when any
//! function is partial or failed. Results are still written to --output.
use std::path::PathBuf;
use std::process::Command;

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

fn run(code: [u8; 8]) -> (Option<i32>, String, String) {
    let root = tempfile::tempdir().unwrap();
    let input = root.path().join("synthetic-pe.exe");
    std::fs::write(&input, synthetic_pe(code)).unwrap();
    let out = root.path().join("out");
    let output = Command::new(PathBuf::from(env!("CARGO_BIN_EXE_ghidrust")))
        .arg("batch-decompile")
        .arg(&input)
        .args(["--workers", "1", "--no-resume", "--output"])
        .arg(&out)
        .output()
        .expect("run ghidrust batch-decompile");
    let jsonl = std::fs::read_to_string(out.join("synthetic-pe_exe.jsonl")).unwrap_or_default();
    (
        output.status.code(),
        jsonl,
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn exit_zero_when_all_functions_complete() {
    if !guard_available("exit_zero_when_all_functions_complete") {
        return;
    }
    let (code, jsonl, stderr) = run([0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x5d, 0xc3]);
    assert!(
        jsonl.contains("\"status\":\"ok\""),
        "{jsonl}
{stderr}"
    );
    assert_eq!(code, Some(0), "{stderr}");
}

#[test]
fn exit_one_when_any_function_is_partial() {
    if !guard_available("exit_one_when_any_function_is_partial") {
        return;
    }
    // xor eax,eax; four undecodable 0x06 bytes; pop rbp; ret
    let (code, jsonl, stderr) = run([0x31, 0xc0, 0x06, 0x06, 0x06, 0x06, 0x5d, 0xc3]);
    assert!(
        jsonl.contains("\"status\":\"partial\""),
        "{jsonl}
{stderr}"
    );
    assert!(stderr.contains("1 partial"), "{stderr}");
    assert_eq!(code, Some(1), "{stderr}");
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
