//! `ghidrust list-functions` contract: JSONL, one object per function with
//! `entry`, `end`, `name`, `size`. Uses a synthetic PE (no real binaries).
use std::path::PathBuf;
use std::process::{Command, Output};

fn ghidrust(args: &[&std::ffi::OsStr]) -> Output {
    Command::new(PathBuf::from(env!("CARGO_BIN_EXE_ghidrust")))
        .args(args)
        .output()
        .expect("run ghidrust")
}

fn fixture() -> (tempfile::TempDir, PathBuf) {
    let root = tempfile::tempdir().unwrap();
    let input = root.path().join("synthetic-pe.exe");
    std::fs::write(
        &input,
        synthetic_pe([0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x5d, 0xc3]),
    )
    .unwrap();
    (root, input)
}

#[test]
fn jsonl_matches_pipeline_contract() {
    let (_root, input) = fixture();
    let out = ghidrust(&[
        "list-functions".as_ref(),
        input.as_os_str(),
        "-json".as_ref(),
    ]);
    assert_eq!(out.status.code(), Some(0));
    let text = String::from_utf8(out.stdout).unwrap();
    let rows: Vec<serde_json::Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).expect("each line is a JSON object"))
        .collect();
    assert!(!rows.is_empty(), "no functions: {text}");
    for r in &rows {
        for k in ["entry", "end", "name", "size"] {
            assert!(r.get(k).is_some(), "missing {k}: {r}");
        }
        assert!(r["entry"].as_str().unwrap().starts_with("0x"));
        assert!(r["size"].is_u64());
    }
    assert_eq!(rows[0]["entry"], "0x140001000");
    assert_eq!(rows[0]["end"], "0x140001008");
    assert_eq!(rows[0]["size"], 8);
}

#[test]
fn output_is_deterministic_and_out_file_matches_stdout() {
    let (root, input) = fixture();
    let out_file = root.path().join("manifest.jsonl");
    let a = ghidrust(&[
        "list-functions".as_ref(),
        input.as_os_str(),
        "-json".as_ref(),
        "-out".as_ref(),
        out_file.as_os_str(),
    ]);
    let b = ghidrust(&[
        "list-functions".as_ref(),
        input.as_os_str(),
        "-json".as_ref(),
    ]);
    assert_eq!(a.stdout, b.stdout);
    assert_eq!(std::fs::read(&out_file).unwrap(), a.stdout);
}

#[test]
fn entries_agree_with_function_at() {
    let (_root, input) = fixture();
    let out = ghidrust(&[
        "list-functions".as_ref(),
        input.as_os_str(),
        "-json".as_ref(),
    ]);
    let text = String::from_utf8(out.stdout).unwrap();
    let first: serde_json::Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
    let fa = ghidrust(&[
        "function-at".as_ref(),
        input.as_os_str(),
        "-addr".as_ref(),
        first["entry"].as_str().unwrap().as_ref(),
        "-json".as_ref(),
    ]);
    assert_eq!(fa.status.code(), Some(0));
    let v: serde_json::Value = serde_json::from_slice(&fa.stdout).unwrap();
    assert_eq!(v["entry"], first["entry"]);
    assert_eq!(v["end"], first["end"]);
}

#[test]
fn text_mode_and_errors() {
    let (root, input) = fixture();
    let out = ghidrust(&["list-functions".as_ref(), input.as_os_str()]);
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).starts_with("functions: "));
    assert_eq!(
        ghidrust(&["list-functions".as_ref()]).status.code(),
        Some(2)
    );
    let missing = root.path().join("nope.exe");
    assert_eq!(
        ghidrust(&[
            "list-functions".as_ref(),
            missing.as_os_str(),
            "-json".as_ref()
        ])
        .status
        .code(),
        Some(1)
    );
}

#[test]
fn help_lists_command() {
    let out = ghidrust(&["--help".as_ref()]);
    let all = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(all.contains("list-functions"), "{all}");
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
