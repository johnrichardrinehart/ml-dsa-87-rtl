//! Post-place-and-route area assertions and RV32IC stack-headroom verification.

use std::fs;
use std::path::{Path, PathBuf};

fn parse_tag_count_before_slash(txt: &str, tag: &str, path: &Path) -> u32 {
    let mut rest = txt;
    while let Some(idx) = rest.find(tag) {
        let after_tag = &rest[idx + tag.len()..];
        let ws_len = after_tag
            .bytes()
            .take_while(u8::is_ascii_whitespace)
            .count();
        if ws_len > 0 {
            let after_ws = &after_tag[ws_len..];
            let digit_len = after_ws.bytes().take_while(u8::is_ascii_digit).count();
            if digit_len > 0 && after_ws.as_bytes().get(digit_len) == Some(&b'/') {
                return after_ws[..digit_len].parse::<u32>().unwrap_or_else(|e| {
                    panic!("Failed to parse {tag} count in {}: {e}", path.display())
                });
            }
        }
        rest = after_tag;
    }
    panic!("Missing '{tag} <count>/' in {}", path.display());
}

fn parse_pnr_util(path: &Path) -> (u32, u32) {
    let txt = fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("Failed to read {}: {e}", path.display()));
    let lc = parse_tag_count_before_slash(&txt, "ICESTORM_LC:", path);
    let ram = parse_tag_count_before_slash(&txt, "ICESTORM_RAM:", path);
    (lc, ram)
}

pub fn run_check_pnr_cli(args: &[String]) {
    assert_eq!(
        args.len(),
        4,
        "Usage: --check-pnr <c0_nextpnr.log> <ch_nextpnr.log> <r0_nextpnr.log> <rh_nextpnr.log>"
    );
    let (circt_def_lc, circt_def_ram) = parse_pnr_util(Path::new(&args[0]));
    let (circt_hard_lc, circt_hard_ram) = parse_pnr_util(Path::new(&args[1]));
    let (rv32_def_lc, rv32_def_ram) = parse_pnr_util(Path::new(&args[2]));
    let (rv32_hard_lc, rv32_hard_ram) = parse_pnr_util(Path::new(&args[3]));

    println!(
        "Default  (0x00): CIRCT={circt_def_lc} LC / {circt_def_ram} EBR vs RV32IC={rv32_def_lc} LC / {rv32_def_ram} EBR"
    );
    println!(
        "Hardened (0x7F): CIRCT={circt_hard_lc} LC / {circt_hard_ram} EBR vs RV32IC={rv32_hard_lc} LC / {rv32_hard_ram} EBR"
    );

    assert!(
        circt_def_lc < rv32_def_lc && circt_def_ram < rv32_def_ram,
        "CPU-free CIRCT default must use strictly fewer LCs and EBRs than RV32IC"
    );
    assert!(
        circt_hard_lc < rv32_hard_lc && circt_hard_ram < rv32_hard_ram,
        "CPU-free CIRCT hardened must use strictly fewer LCs and EBRs than RV32IC"
    );
}

fn parse_lower_hex_after_prefix(txt: &str, prefix: &str, path: &Path) -> u32 {
    let mut rest = txt;
    while let Some(idx) = rest.find(prefix) {
        let after = &rest[idx + prefix.len()..];
        let hex_len = after
            .bytes()
            .take_while(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            .count();
        if hex_len > 0 {
            return u32::from_str_radix(&after[..hex_len], 16).unwrap_or_else(|e| {
                panic!("Invalid hex after '{prefix}' in {}: {e}", path.display())
            });
        }
        rest = after;
    }
    panic!("Missing '{prefix}<hex>' in {}", path.display());
}

fn parse_rom_end(path: &Path) -> u32 {
    let txt = fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("Failed to read {}: {e}", path.display()));
    parse_lower_hex_after_prefix(&txt, "end=0x", path)
}

fn collect_matching_logs(work_dir: &Path, prefix: &str) -> Vec<PathBuf> {
    let entries = fs::read_dir(work_dir)
        .unwrap_or_else(|e| panic!("Failed to read directory {}: {e}", work_dir.display()));
    let mut out = Vec::new();
    for entry in entries {
        let entry = entry.unwrap_or_else(|e| {
            panic!(
                "Failed to read directory entry in {}: {e}",
                work_dir.display()
            )
        });
        let name = entry.file_name();
        if let Some(s) = name.to_str() {
            let is_log = Path::new(s)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("log"));
            if s.starts_with(prefix) && is_log {
                out.push(entry.path());
            }
        }
    }
    out.sort();
    assert!(
        !out.is_empty(),
        "No {prefix}*.log files found in {}",
        work_dir.display()
    );
    out
}

fn min_verified_sp(logs: &[PathBuf], end_addr: u32) -> u32 {
    let mut min_sp = u32::MAX;
    for path in logs {
        let txt = fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("Failed to read {}: {e}", path.display()));
        let sp = parse_lower_hex_after_prefix(&txt, "min_sp=0x", path);
        assert!(
            sp > end_addr,
            "{}: stack 0x{sp:x} <= end 0x{end_addr:x}",
            path.display()
        );
        min_sp = min_sp.min(sp);
    }
    min_sp
}

pub fn run_check_stack_cli(args: &[String]) {
    assert_eq!(
        args.len(),
        3,
        "Usage: --check-stack <rv32_default_rom_stats> <rv32_hardened_rom_stats> <work_dir>"
    );
    let end_default = parse_rom_end(Path::new(&args[0]));
    let end_hardened = parse_rom_end(Path::new(&args[1]));
    let work_dir = Path::new(&args[2]);

    let default_logs = collect_matching_logs(work_dir, "r00_");
    let hardened_logs = collect_matching_logs(work_dir, "r7f_");

    let min_default_sp = min_verified_sp(&default_logs, end_default);
    let min_hardened_sp = min_verified_sp(&hardened_logs, end_hardened);

    println!(
        "RV32IC stack headroom OK: default margin={} B (min_sp=0x{min_default_sp:04x} > end=0x{end_default:04x}), hardened margin={} B (min_sp=0x{min_hardened_sp:04x} > end=0x{end_hardened:04x})",
        min_default_sp - end_default,
        min_hardened_sp - end_hardened
    );
}
