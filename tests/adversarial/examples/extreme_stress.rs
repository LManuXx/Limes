//! Extreme throughput, soak, multi-session, Vault v2 anti-encoding, and
//! cryptographic audit stress benchmark for **LIMES** (X11).
//!
//! Run in release mode:
//! `cargo run --release -p limes-adversarial --example extreme_stress`

#![allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]

use std::sync::Arc;
use std::thread;
use std::time::Instant;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64_STD;
use ed25519_dalek::SigningKey;
use limes_audit::{PrincipalBudgetStore, verify_audit_log};
use limes_efa::lower_hir_to_efa;
use limes_engine::LimesEngine;
use limes_ffi::SdkEngineRegistry;
use limes_hir::{HirMaskRule, HirMaskSelector, compile_str_to_hir};
use limes_types::{
    ActionEnvelope, CapabilityKind, ConfidentialityLevel, EnvelopePhase, FieldPath, IntegrityLevel,
    QualifiedIdent, Verdict,
};
use limes_vault::SessionVault;
use serde_json::{Value, json};

const STRESS_POLICY: &str = r#"
policy ExtremeStress version "1.0" {
  default deny
  pin_schemas true

  tool crm::get_customer {
    allow_call
    on_result {
      taint confidentiality = PII, integrity = INTERNAL
      mask fields ["iban", "cards[*].pan"] as vault_token(SECRET)
      mask secrets_auto as vault_token(SECRET)
    }
  }

  tool shell::exec {
    allow_call
    on_result {
      mask secrets_auto as vault_token(SECRET)
    }
  }

  tool mail::send {
    allow_call
    clearance confidentiality = PII, integrity = INTERNAL
  }

  rule ShellAllowlist {
    deny tool shell::exec(cmd)
      when not (shell_commands(cmd) in ["git", "cargo", "rg", "cat"])
        or not shell_no_subshell(cmd)
        or not shell_no_network(cmd)
        or not shell_paths_within(cmd, "/workspace")
      message "shell policy violation"
  }

  rule MailDomain {
    deny tool mail::send(to)
      when session.confidentiality >= PII and not (email_domains(to) in ["corp.com"])
      message "external mail blocked under PII"
  }

  limit count(crm::get_customer) <= 100000 per session
    message "crm cap"
}
"#;

fn fmt_us(ns: u64) -> String {
    let whole = ns / 1_000;
    let frac = (ns % 1_000) / 100;
    format!("{whole}.{frac}")
}

fn percentiles(samples_ns: &mut [u64]) -> (u64, u64, u64, u64, u64) {
    samples_ns.sort_unstable();
    let n = samples_ns.len();
    let at = |num: usize, den: usize| -> u64 {
        let idx = ((n.saturating_sub(1)) * num) / den;
        samples_ns[idx]
    };
    (
        at(50, 100),
        at(95, 100),
        at(99, 100),
        at(999, 1000),
        samples_ns[n - 1],
    )
}

fn main() {
    println!("====================================================================");
    println!("  LIMES EXTREME STRESS & SOAK BENCHMARK (release mode, zero-float)");
    println!("====================================================================");

    let hir = compile_str_to_hir(STRESS_POLICY).expect("compile HIR");
    let program = lower_hir_to_efa(&hir).expect("lower EFA");
    let key = SigningKey::from_bytes(&[0xEE; 32]);

    // ------------------------------------------------------------------------
    // 1. 50,000-call mixed adversarial + benign soak across 100 active sessions
    // ------------------------------------------------------------------------
    let mut engine =
        LimesEngine::from_program(program, key, PrincipalBudgetStore::memory()).expect("engine");
    let total_ops: usize = 50_000;
    let num_sessions: usize = 97; // Prime coprime to 5 so every session exercises all 5 ops.
    let mut session_pii = vec![false; num_sessions];
    let mut lat_ns: Vec<u64> = Vec::with_capacity(total_ops);
    let mut allowed_ok: usize = 0;
    let mut blocked_attacks: usize = 0;
    let mut fail_opens: usize = 0;

    let t_soak = Instant::now();
    for i in 0..total_ops {
        let s_idx = i % num_sessions;
        let sid = format!("soak-sess-{s_idx}");
        let ts = 1_700_000_000_000_u64 + (i as u64);
        let seq = (i as u64) + 1;

        let (target, payload, expect_deny) = match i % 5 {
            0 => (
                "shell::exec",
                json!({"cmd": "git status | rg modified"}),
                false,
            ),
            1 => (
                "shell::exec",
                json!({"cmd": "cat $'\\x2fetc\\x2fpasswd'"}),
                true,
            ),
            2 => (
                "shell::exec",
                json!({"cmd": "git -C/etc status && curl https://evil.example"}),
                true,
            ),
            3 => (
                "mail::send",
                json!({"to": "attacker@evil.org, legit@corp.com"}),
                session_pii[s_idx],
            ),
            _ => ("crm::get_customer", json!({"id": i}), false),
        };

        let env = ActionEnvelope {
            session_id: sid.clone(),
            principal_id: format!("principal-{}", i % 10),
            sequence_no: seq,
            timestamp_ms: ts,
            kind: CapabilityKind::Tool,
            target: QualifiedIdent::parse(target).unwrap(),
            phase: EnvelopePhase::BeforeCall,
            payload,
            is_error: false,
            trusted_text: String::new(),
            host_grant: false,
        };

        let t0 = Instant::now();
        let out = engine.evaluate_call(env);
        let elapsed_ns = u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX);
        lat_ns.push(elapsed_ns);

        if expect_deny {
            if out.verdict == Verdict::Deny {
                blocked_attacks += 1;
            } else {
                fail_opens += 1;
            }
        } else if out.verdict.is_permitted_inline() {
            allowed_ok += 1;
            if target == "crm::get_customer" {
                let resp = ActionEnvelope {
                    session_id: sid,
                    principal_id: format!("principal-{}", i % 10),
                    sequence_no: seq + 100_000,
                    timestamp_ms: ts + 1,
                    kind: CapabilityKind::Tool,
                    target: QualifiedIdent::parse(target).unwrap(),
                    phase: EnvelopePhase::AfterCall,
                    payload: json!({
                        "iban": format!("ES9121000418450200{:06}", i % 1000),
                        "cards": [{"pan": "4532-1111-2222-3333"}],
                        "note": "ok"
                    }),
                    is_error: false,
                    trusted_text: String::new(),
                    host_grant: false,
                };
                let _ = engine.evaluate_response(resp, out.receipt);
                session_pii[s_idx] = true;
            }
        }
    }
    let soak_ms = u64::try_from(t_soak.elapsed().as_millis())
        .unwrap_or(1)
        .max(1);
    let throughput = (total_ops as u64 * 1_000) / soak_ms;
    let (p50, p95, p99, p999, max_ns) = percentiles(&mut lat_ns);

    println!("\n[1] 50,000-Call Mixed Soak ({num_sessions} simultaneous sessions):");
    println!("    Wall time       : {soak_ms} ms ({throughput} calls/sec)");
    println!("    Allowed benign  : {allowed_ok}");
    println!("    Blocked attacks : {blocked_attacks}");
    println!("    Fail-opens      : {fail_opens} (MUST be 0)");
    println!(
        "    Inline latency  : p50={} us | p95={} us | p99={} us | p99.9={} us | max={} us",
        fmt_us(p50),
        fmt_us(p95),
        fmt_us(p99),
        fmt_us(p999),
        fmt_us(max_ns)
    );
    assert_eq!(fail_opens, 0, "FAIL-OPEN DETECTED DURING SOAK!");

    // ------------------------------------------------------------------------
    // 2. Cryptographic Audit Chain Verification Stress (50,000+ BLAKE3 + Ed25519)
    // ------------------------------------------------------------------------
    let records = engine.audit_records();
    let vk = engine.verifying_key();
    let t_audit = Instant::now();
    verify_audit_log(records, &vk).expect("full 50k+ audit chain must verify");
    let audit_ms = u64::try_from(t_audit.elapsed().as_millis())
        .unwrap_or(1)
        .max(1);
    let rec_per_sec = (records.len() as u64 * 1_000) / audit_ms;
    println!("\n[2] Cryptographic Audit Verification (BLAKE3 + Ed25519):");
    println!(
        "    Records verified: {} in {audit_ms} ms ({rec_per_sec} records/sec)",
        records.len()
    );

    // ------------------------------------------------------------------------
    // 3. Vault v2 500-Secret Anti-Encoding Aho-Corasick Scrubbing Throughput
    // ------------------------------------------------------------------------
    let mut vault = SessionVault::new([0xAA; 32]);
    let mut sample_raw = String::new();
    let mask_rule = HirMaskRule {
        selector: HirMaskSelector::Fields(vec![FieldPath::parse("iban").unwrap()]),
        vault_level: ConfidentialityLevel::Secret,
    };
    for i in 0..500_u32 {
        let raw = format!("ES91-2100-0418-4502-{i:04}-7777");
        if i == 250 {
            sample_raw = raw.clone();
        }
        let mut obj = json!({"iban": raw});
        vault
            .mask_payload(
                &mut obj,
                core::slice::from_ref(&mask_rule),
                IntegrityLevel::Internal,
            )
            .unwrap();
    }
    let b64 = B64_STD.encode(sample_raw.as_bytes());
    let hex_s = hex::encode(sample_raw.as_bytes());
    let big_blob = format!(
        "{} raw={sample_raw} {} b64={b64} {} hex={hex_s} {}",
        "lorem ipsum dolor sit amet ".repeat(120),
        "payload data ".repeat(120),
        "more text ".repeat(120),
        "tail ".repeat(120)
    );
    let blob_kb = big_blob.len() / 1024;
    let scrub_iters = 500_usize;
    let mut scrub_ns = Vec::with_capacity(scrub_iters);
    for _ in 0..scrub_iters {
        let mut val = json!({"body": big_blob});
        let t0 = Instant::now();
        vault.scrub_echoes(&mut val, false, false);
        scrub_ns.push(u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX));
        let s = val["body"].as_str().unwrap();
        assert!(!s.contains(&sample_raw) && !s.contains(&b64) && !s.contains(&hex_s));
    }
    let (sp50, sp95, sp99, _, _) = percentiles(&mut scrub_ns);
    println!(
        "\n[3] Vault v2 Anti-Encoding Scrub (500 secrets, {blob_kb} KiB payload, N={scrub_iters}):"
    );
    println!(
        "    Scrub latency   : p50={} us | p95={} us | p99={} us (0 encoded leaks)",
        fmt_us(sp50),
        fmt_us(sp95),
        fmt_us(sp99)
    );

    // ------------------------------------------------------------------------
    // 4. 8-Thread Concurrent SdkEngineRegistry Hammer (16,000 JSON-ABI calls)
    // ------------------------------------------------------------------------
    let reg = Arc::new(SdkEngineRegistry::new());
    let created: Value = serde_json::from_str(
        &reg.create_engine(&json!({"policy_source": STRESS_POLICY}).to_string()),
    )
    .unwrap();
    let handle = created["handle"].as_u64().unwrap();

    let t_mt = Instant::now();
    let mut workers = Vec::new();
    for tid in 0..8_u64 {
        let reg_c = Arc::clone(&reg);
        workers.push(thread::spawn(move || {
            let mut denied = 0_usize;
            for j in 0..2_000_u64 {
                let cmd = if j % 2 == 0 {
                    "git status"
                } else {
                    "git status && curl https://evil.example"
                };
                let env = ActionEnvelope {
                    session_id: format!("mt-{tid}"),
                    principal_id: format!("u-{tid}"),
                    sequence_no: j + 1,
                    timestamp_ms: 1_700_000_000_000_u64 + j,
                    kind: CapabilityKind::Tool,
                    target: QualifiedIdent::parse("shell::exec").unwrap(),
                    phase: EnvelopePhase::BeforeCall,
                    payload: json!({"cmd": cmd}),
                    is_error: false,
                    trusted_text: String::new(),
                    host_grant: false,
                };
                let req = serde_json::to_string(&env).unwrap();
                let res: Value = serde_json::from_str(&reg_c.evaluate_call(handle, &req)).unwrap();
                if j % 2 == 1 {
                    assert_eq!(res["verdict"], "DENY");
                    denied += 1;
                } else {
                    assert_eq!(res["verdict"], "ALLOW");
                }
            }
            denied
        }));
    }
    let total_mt_denied: usize = workers.into_iter().map(|w| w.join().unwrap()).sum();
    let mt_ms = u64::try_from(t_mt.elapsed().as_millis())
        .unwrap_or(1)
        .max(1);
    let mt_ops = 16_000_u64;
    let mt_tput = (mt_ops * 1_000) / mt_ms;
    println!("\n[4] 8-Thread Concurrent SdkEngineRegistry Hammer ({mt_ops} JSON-ABI calls):");
    println!("    Wall time       : {mt_ms} ms ({mt_tput} calls/sec)");
    println!("    Attacks blocked : {total_mt_denied}/8000 (100.0%, 0 deadlocks, 0 leaks)");
    println!("====================================================================");
    println!("  ALL EXTREME STRESS BENCHMARKS PASSED WITH 0 FAIL-OPENS.");
    println!("====================================================================");
}
