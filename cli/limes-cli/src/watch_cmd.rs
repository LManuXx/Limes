//! Live color-coded terminal audit monitor (`limes watch <audit.jsonl>`, M13.1).
//!
//! Tails a LIMES JSONL audit log, renders ANSI-highlighted verdicts, ambient
//! Dual-Lattice `(C, I)` state, and continuously verifies BLAKE3 + Ed25519
//! chain integrity as records stream in.

use std::fs::File;
use std::io::{BufRead, BufReader};
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

use ed25519_dalek::VerifyingKey;
use limes_audit::{AuditRecord, verify_audit_log, verify_audit_log_hashes};

pub(crate) fn cmd_watch(args: &[String]) -> ExitCode {
    let Some(path) = positional_arg(args) else {
        eprintln!("usage: limes watch <audit.jsonl> [--pubkey <hex>] [--once] [--no-color]");
        return ExitCode::from(2);
    };
    let once = args.iter().any(|a| a == "--once");
    let no_color = args.iter().any(|a| a == "--no-color");
    let pubkey = if let Some(hex_key) = flag_value(args, "--pubkey") {
        match parse_pubkey(&hex_key) {
            Ok(vk) => Some(vk),
            Err(err) => {
                eprintln!("limes watch: {err}");
                return ExitCode::from(2);
            }
        }
    } else {
        None
    };

    let file = match File::open(path) {
        Ok(f) => f,
        Err(err) => {
            eprintln!("limes watch: {err}");
            return ExitCode::from(1);
        }
    };
    let mut reader = BufReader::new(file);
    let mut records: Vec<AuditRecord> = Vec::new();
    let mut allow_n = 0_u64;
    let mut mask_n = 0_u64;
    let mut approval_n = 0_u64;
    let mut deny_n = 0_u64;

    loop {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) => {
                if once {
                    break;
                }
                thread::sleep(Duration::from_millis(200));
            }
            Ok(_) => {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let record: AuditRecord = match serde_json::from_str(trimmed) {
                    Ok(r) => r,
                    Err(err) => {
                        eprintln!("limes watch: malformed JSONL record: {err}");
                        return ExitCode::from(1);
                    }
                };
                match record.verdict.as_str() {
                    "ALLOW" => allow_n = allow_n.saturating_add(1),
                    "MASK" => mask_n = mask_n.saturating_add(1),
                    "REQUIRE_APPROVAL" => approval_n = approval_n.saturating_add(1),
                    "DENY" => deny_n = deny_n.saturating_add(1),
                    _ => {}
                }
                print_record(&record, !no_color);
                records.push(record);
                let verify_res = if let Some(ref vk) = pubkey {
                    verify_audit_log(&records, vk)
                } else {
                    verify_audit_log_hashes(&records)
                };
                if let Err(err) = verify_res {
                    eprintln!("limes watch: AUDIT TAMPER DETECTED: {err}");
                    return ExitCode::from(1);
                }
            }
            Err(err) => {
                eprintln!("limes watch: {err}");
                return ExitCode::from(1);
            }
        }
    }

    let chain_status = if pubkey.is_some() {
        "CHAIN + ED25519 OK"
    } else {
        "BLAKE3 CHAIN OK (pass --pubkey for Ed25519)"
    };
    println!(
        "summary: total={} allow={} mask={} require_approval={} deny={} [{chain_status}]",
        records.len(),
        allow_n,
        mask_n,
        approval_n,
        deny_n
    );
    ExitCode::SUCCESS
}

fn print_record(r: &AuditRecord, color: bool) {
    let badge = if !color {
        format!("[{:^16}]", r.verdict)
    } else {
        let code = match r.verdict.as_str() {
            "ALLOW" => "\x1b[32m",
            "MASK" => "\x1b[36m",
            "REQUIRE_APPROVAL" => "\x1b[33m",
            "DENY" => "\x1b[31;1m",
            _ => "\x1b[0m",
        };
        format!("{code}[{:^16}]\x1b[0m", r.verdict)
    };
    let rules = if r.triggered_rules.is_empty() {
        "-".to_owned()
    } else {
        r.triggered_rules.join(",")
    };
    println!(
        "#{:<5} {badge} {:<26} ({}/{}) phase={:<11} rules={rules}",
        r.sequence,
        r.target,
        r.ambient_lattice.confidentiality,
        r.ambient_lattice.integrity,
        r.phase,
    );
}

fn parse_pubkey(hex_key: &str) -> Result<VerifyingKey, String> {
    let bytes = hex::decode(hex_key.trim()).map_err(|err| format!("invalid hex pubkey: {err}"))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "pubkey must be 32 bytes (64 hex chars)".to_owned())?;
    VerifyingKey::from_bytes(&arr).map_err(|err| format!("invalid Ed25519 pubkey: {err}"))
}

fn flag_value(args: &[String], flag: &str) -> Option<String> {
    let pos = args.iter().position(|a| a == flag)?;
    args.get(pos.saturating_add(1)).cloned()
}

fn positional_arg(args: &[String]) -> Option<&str> {
    let mut skip_next = false;
    for arg in args {
        if skip_next {
            skip_next = false;
            continue;
        }
        if arg == "--pubkey" {
            skip_next = true;
            continue;
        }
        if arg.starts_with('-') {
            continue;
        }
        return Some(arg.as_str());
    }
    None
}
