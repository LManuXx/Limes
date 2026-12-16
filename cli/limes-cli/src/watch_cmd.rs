//! Live color-coded terminal audit monitor (`limes watch <audit.jsonl>`, M13.1).
//!
//! Tails a LIMES JSONL audit log one complete line at a time. Each record is
//! checked against the previous digest and then discarded, so memory stays
//! bounded for a long-running proxy. A line that has not reached `\n` yet is
//! buffered, not parsed.

use std::fs::File;
use std::io::{ErrorKind, Read};
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

use ed25519_dalek::VerifyingKey;
use limes_audit::{AuditRecord, verify_next_record};

const MAX_PENDING_LINE: usize = 1_048_576;

pub(crate) fn cmd_watch(args: &[String]) -> ExitCode {
    let Some(path) = positional_arg(args) else {
        eprintln!(
            "usage: limes watch <audit.jsonl> [--pubkey <hex>] [--once] [--wait] [--no-color]"
        );
        return ExitCode::from(2);
    };
    let once = args.iter().any(|a| a == "--once");
    let wait = args.iter().any(|a| a == "--wait");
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

    let mut file = match open_audit(path, wait) {
        Ok(file) => file,
        Err(err) => {
            eprintln!("limes watch: {err}");
            return ExitCode::from(1);
        }
    };
    let mut pending: Vec<u8> = Vec::new();
    let mut prev_hash = [0_u8; 32];
    let mut expected_seq = 1_u64;
    let mut allow_n = 0_u64;
    let mut mask_n = 0_u64;
    let mut approval_n = 0_u64;
    let mut deny_n = 0_u64;
    let mut total = 0_u64;

    loop {
        let mut buf = [0_u8; 8192];
        match file.read(&mut buf) {
            Ok(0) => {
                if once {
                    break;
                }
                thread::sleep(Duration::from_millis(200));
            }
            Ok(n) => {
                let Some(chunk) = buf.get(..n) else {
                    eprintln!("limes watch: short read");
                    return ExitCode::from(1);
                };
                pending.extend_from_slice(chunk);
                if pending.len() > MAX_PENDING_LINE {
                    eprintln!("limes watch: line exceeds 1 MiB without a newline");
                    return ExitCode::from(1);
                }
                while let Some(pos) = pending.iter().position(|byte| *byte == b'\n') {
                    let line: Vec<u8> = pending.drain(..=pos).collect();
                    let trimmed = match std::str::from_utf8(&line) {
                        Ok(text) => text.trim(),
                        Err(err) => {
                            eprintln!("limes watch: malformed JSONL record: {err}");
                            return ExitCode::from(1);
                        }
                    };
                    if trimmed.is_empty() {
                        continue;
                    }
                    let record: AuditRecord = match serde_json::from_str(trimmed) {
                        Ok(record) => record,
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
                    match verify_next_record(&record, expected_seq, &prev_hash, pubkey.as_ref()) {
                        Ok(digest) => {
                            prev_hash = digest;
                            expected_seq = expected_seq.saturating_add(1);
                            total = total.saturating_add(1);
                        }
                        Err(err) => {
                            eprintln!("limes watch: AUDIT TAMPER DETECTED: {err}");
                            return ExitCode::from(1);
                        }
                    }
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
        "summary: total={total} allow={allow_n} mask={mask_n} require_approval={approval_n} deny={deny_n} [{chain_status}]",
    );
    ExitCode::SUCCESS
}

fn open_audit(path: &str, wait: bool) -> Result<File, String> {
    loop {
        match File::open(path) {
            Ok(file) => return Ok(file),
            Err(err) if wait && err.kind() == ErrorKind::NotFound => {
                thread::sleep(Duration::from_millis(200));
            }
            Err(err) => return Err(err.to_string()),
        }
    }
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::io::Write;

    use ed25519_dalek::SigningKey;
    use limes_audit::{AuditEvent, AuditLogger};

    use super::*;

    fn event(verdict: &str) -> AuditEvent {
        AuditEvent {
            timestamp_ms: 1,
            session_id: "s".to_owned(),
            principal_id: "p".to_owned(),
            capability_kind: "tool".to_owned(),
            target: "shell::bash".to_owned(),
            phase: "before_call".to_owned(),
            confidentiality: "PUBLIC".to_owned(),
            integrity: "TRUSTED_USER".to_owned(),
            verdict: verdict.to_owned(),
            triggered_rules: Vec::new(),
        }
    }

    #[test]
    fn incremental_watch_detects_tamper_and_ignores_a_partial_line() {
        let dir =
            std::env::temp_dir().join(format!("limes-watch-{}-{}", std::process::id(), line!()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("audit.jsonl");
        let mut logger = AuditLogger::new(SigningKey::from_bytes(&[9_u8; 32]), b"policy");
        let mut body = String::new();
        for idx in 0..2_000 {
            let verdict = if idx == 10 { "DENY" } else { "ALLOW" };
            let record = logger.append(event(verdict), &[]).unwrap();
            body.push_str(&serde_json::to_string(&record).unwrap());
            body.push('\n');
        }
        std::fs::write(&path, &body).unwrap();
        let pubkey = hex::encode(logger.verifying_key().to_bytes());
        let clean = cmd_watch(&[
            path.display().to_string(),
            "--once".to_owned(),
            "--no-color".to_owned(),
            "--pubkey".to_owned(),
            pubkey.clone(),
        ]);
        assert_eq!(clean, ExitCode::SUCCESS);

        let mut tampered_body = String::new();
        for (idx, line) in body.lines().enumerate() {
            if idx == 1998 {
                tampered_body
                    .push_str(&line.replace("\"verdict\":\"ALLOW\"", "\"verdict\":\"DENY\""));
            } else {
                tampered_body.push_str(line);
            }
            tampered_body.push('\n');
        }
        std::fs::write(&path, tampered_body).unwrap();
        let dirty = cmd_watch(&[
            path.display().to_string(),
            "--once".to_owned(),
            "--no-color".to_owned(),
            "--pubkey".to_owned(),
            pubkey,
        ]);
        assert_eq!(dirty, ExitCode::from(1));

        let partial = dir.join("partial.jsonl");
        let mut file = File::create(&partial).unwrap();
        file.write_all(b"{\"sequence\":1").unwrap();
        let held = cmd_watch(&[
            partial.display().to_string(),
            "--once".to_owned(),
            "--no-color".to_owned(),
        ]);
        assert_eq!(held, ExitCode::SUCCESS);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
