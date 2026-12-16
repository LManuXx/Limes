//! Reproducible release-mode latency and footprint microbenchmarks for LIMES.
//!
//! Measures:
//! (a) Offline compilation + formal static verification + WASM emission (`policy.wasm` & `SessionState` size);
//! (b) Inline `before_call` overhead (`LimesEngine::evaluate_call`, including fact pre-extraction,
//!     fuel-metered WASM evaluation, vault hydration, and BLAKE3 audit chaining);
//! (c) Full round-trip (`evaluate_call` + `evaluate_response` with IBAN/PAN masking in
//!     `SessionVault`, Aho-Corasick reverse echo scrubbing, synchronous WASM commit, and BLAKE3 audit).

use std::hint::black_box;
use std::time::Instant;

use ed25519_dalek::SigningKey;
use limes_audit::PrincipalBudgetStore;
use limes_codegen_wasm::compile_to_wasm;
use limes_efa::{EfaProgram, lower_hir_to_efa};
use limes_engine::LimesEngine;
use limes_hir::compile_str_to_hir;
use limes_types::{ActionEnvelope, CapabilityKind, EnvelopePhase, QualifiedIdent, Verdict};
use limes_verify::verify_efa_program;
use serde_json::json;

const POLICY_SRC: &str = include_str!("../../../policies/examples/support_agent.limes");
const WARMUP_ITERS: usize = 500;
const MEASURE_ITERS: usize = 10_000;
const P99_BUDGET_NS: u128 = 1_000_000; // 1 ms = 1_000_000 ns

struct PercentileStats {
    p50_ns: u128,
    p95_ns: u128,
    p99_ns: u128,
}

struct OfflineBenchResult {
    stats: PercentileStats,
    efa: EfaProgram,
    wasm: Vec<u8>,
    reachable_states: usize,
}

fn compute_percentiles(
    samples: &mut [u128],
) -> Result<PercentileStats, Box<dyn std::error::Error>> {
    samples.sort_unstable();
    let len = samples.len();
    if len == 0 {
        return Err("empty benchmark sample slice".into());
    }
    let idx = |pct: usize| -> usize {
        let rank = (len.saturating_mul(pct)).div_ceil(100);
        rank.saturating_sub(1).min(len.saturating_sub(1))
    };
    let p50_ns = *samples
        .get(idx(50))
        .ok_or("missing p50 percentile sample")?;
    let p95_ns = *samples
        .get(idx(95))
        .ok_or("missing p95 percentile sample")?;
    let p99_ns = *samples
        .get(idx(99))
        .ok_or("missing p99 percentile sample")?;
    Ok(PercentileStats {
        p50_ns,
        p95_ns,
        p99_ns,
    })
}

fn format_us(ns: u128) -> String {
    let whole = ns / 1_000;
    let tenths = (ns % 1_000) / 100;
    format!("{whole}.{tenths}")
}

fn make_envelope(
    session_id: String,
    principal_id: String,
    sequence_no: u64,
    timestamp_ms: u64,
    target: &QualifiedIdent,
    phase: EnvelopePhase,
    payload: serde_json::Value,
) -> ActionEnvelope {
    ActionEnvelope {
        session_id,
        principal_id,
        sequence_no,
        timestamp_ms,
        kind: CapabilityKind::Tool,
        target: target.clone(),
        phase,
        payload,
        is_error: false,
        trusted_text: String::new(),
        host_grant: false,
    }
}

fn bench_offline_pipeline(
    policy_src: &str,
) -> Result<OfflineBenchResult, Box<dyn std::error::Error>> {
    let mut samples = Vec::with_capacity(MEASURE_ITERS);
    let mut final_efa: Option<EfaProgram> = None;
    let mut final_wasm: Option<Vec<u8>> = None;
    let mut reachable_states = 0_usize;

    for i in 0..(WARMUP_ITERS.saturating_add(MEASURE_ITERS)) {
        let t0 = Instant::now();
        let hir = compile_str_to_hir(black_box(policy_src))?;
        let efa = lower_hir_to_efa(black_box(&hir))?;
        let report = verify_efa_program(black_box(&efa), &[]);
        let wasm = compile_to_wasm(black_box(&efa))?;
        let elapsed = t0.elapsed().as_nanos();

        if !report.is_strictly_clean() {
            return Err("reference policy failed static verification".into());
        }
        black_box(wasm.len());

        if i >= WARMUP_ITERS {
            samples.push(elapsed);
        }
        if i + 1 == WARMUP_ITERS.saturating_add(MEASURE_ITERS) {
            reachable_states = report.reachable_states_count;
            final_efa = Some(efa);
            final_wasm = Some(wasm);
        }
    }

    let stats = compute_percentiles(&mut samples)?;
    let efa = final_efa.ok_or("missing compiled EfaProgram")?;
    let wasm = final_wasm.ok_or("missing compiled WASM bytes")?;
    Ok(OfflineBenchResult {
        stats,
        efa,
        wasm,
        reachable_states,
    })
}

fn seed_session_with_mfa_and_iban(
    engine: &mut LimesEngine,
    session_id: &str,
    principal_id: &str,
    verify_mfa_id: &QualifiedIdent,
    get_customer_id: &QualifiedIdent,
) -> Result<String, Box<dyn std::error::Error>> {
    let mfa_call = make_envelope(
        session_id.to_owned(),
        principal_id.to_owned(),
        1,
        1_000,
        verify_mfa_id,
        EnvelopePhase::BeforeCall,
        json!({"code": "123456"}),
    );
    let mfa_before = engine.evaluate_call(mfa_call);
    if mfa_before.verdict != Verdict::Allow {
        return Err("seed verify_mfa call was not allowed".into());
    }
    let mfa_res = make_envelope(
        session_id.to_owned(),
        principal_id.to_owned(),
        1,
        1_010,
        verify_mfa_id,
        EnvelopePhase::AfterCall,
        json!({"verified": true}),
    );
    let _ = engine.evaluate_response(mfa_res, mfa_before.receipt);

    let crm_call = make_envelope(
        session_id.to_owned(),
        principal_id.to_owned(),
        2,
        1_020,
        get_customer_id,
        EnvelopePhase::BeforeCall,
        json!({"customer_id": "cust_42"}),
    );
    let crm_before = engine.evaluate_call(crm_call);
    if crm_before.verdict != Verdict::Allow {
        return Err("seed get_customer call was not allowed".into());
    }
    let crm_res = make_envelope(
        session_id.to_owned(),
        principal_id.to_owned(),
        2,
        1_030,
        get_customer_id,
        EnvelopePhase::AfterCall,
        json!({
            "name": "Ana",
            "iban": "ES9121000418450200051332",
            "cards": [{"pan": "4532015112830366"}]
        }),
    );
    let crm_after = engine.evaluate_response(crm_res, crm_before.receipt);
    let token = crm_after
        .payload
        .get("iban")
        .and_then(|v| v.as_str())
        .ok_or("missing vaulted IBAN token in seed response")?
        .to_owned();
    if !token.starts_with("$LIMES:") {
        return Err("seed IBAN was not vaulted".into());
    }
    Ok(token)
}

fn bench_before_call(
    efa: EfaProgram,
    wasm: Vec<u8>,
    signing_key: SigningKey,
) -> Result<PercentileStats, Box<dyn std::error::Error>> {
    let mut engine =
        LimesEngine::from_wasm(efa, wasm, signing_key, PrincipalBudgetStore::memory())?;
    let verify_mfa_id = QualifiedIdent::parse("crm::verify_mfa")?;
    let get_customer_id = QualifiedIdent::parse("crm::get_customer")?;
    let sepa_payout_id = QualifiedIdent::parse("banking::sepa_payout")?;

    let pool_size: usize = 64;
    let mut sessions = Vec::with_capacity(pool_size);
    for slot in 0..pool_size {
        let sid = format!("bench_b_sess_{slot}");
        let pid = format!("bench_b_prin_{slot}");
        let iban_token = seed_session_with_mfa_and_iban(
            &mut engine,
            &sid,
            &pid,
            &verify_mfa_id,
            &get_customer_id,
        )?;
        sessions.push((sid, pid, iban_token));
    }

    let mut samples = Vec::with_capacity(MEASURE_ITERS);
    for i in 0..(WARMUP_ITERS.saturating_add(MEASURE_ITERS)) {
        let slot = i % pool_size;
        let (sid, pid, iban_token) = sessions.get(slot).ok_or("missing seeded session slot")?;
        let seq = u64::try_from(i / pool_size).unwrap_or(0).saturating_add(10);
        let ts = 2_000_u64.saturating_add(u64::try_from(i).unwrap_or(0));
        let env = make_envelope(
            sid.clone(),
            pid.clone(),
            seq,
            ts,
            &sepa_payout_id,
            EnvelopePhase::BeforeCall,
            json!({
                "destination_iban": iban_token,
                "amount": 0.01
            }),
        );

        let t0 = Instant::now();
        let outcome = engine.evaluate_call(black_box(env));
        let elapsed = t0.elapsed().as_nanos();

        if outcome.verdict != Verdict::Mask {
            return Err(format!(
                "expected Verdict::Mask in before_call bench, got {:?}",
                outcome.verdict
            )
            .into());
        }
        let hydrated = outcome
            .payload
            .get("destination_iban")
            .and_then(|v| v.as_str());
        if hydrated != Some("ES9121000418450200051332") {
            return Err("vault hydration did not restore expected IBAN".into());
        }
        black_box(&outcome);

        if i >= WARMUP_ITERS {
            samples.push(elapsed);
        }
    }

    compute_percentiles(&mut samples)
}

fn bench_roundtrip(
    efa: EfaProgram,
    wasm: Vec<u8>,
    signing_key: SigningKey,
) -> Result<PercentileStats, Box<dyn std::error::Error>> {
    let mut engine =
        LimesEngine::from_wasm(efa, wasm, signing_key, PrincipalBudgetStore::memory())?;
    let get_customer_id = QualifiedIdent::parse("crm::get_customer")?;

    let mut samples = Vec::with_capacity(MEASURE_ITERS);
    for i in 0..(WARMUP_ITERS.saturating_add(MEASURE_ITERS)) {
        // Keep <= 4 calls per session to remain within `count(crm::get_customer) <= 5 per session`.
        let sess_idx = i / 4;
        let step_in_sess = i % 4;
        let sid = format!("bench_c_sess_{sess_idx}");
        let pid = format!("bench_c_prin_{sess_idx}");
        let seq = u64::try_from(step_in_sess).unwrap_or(0).saturating_add(1);
        let ts = 10_000_u64.saturating_add(u64::try_from(i).unwrap_or(0));

        let req_env = make_envelope(
            sid.clone(),
            pid.clone(),
            seq,
            ts,
            &get_customer_id,
            EnvelopePhase::BeforeCall,
            json!({"customer_id": "cust_99"}),
        );
        let res_env = make_envelope(
            sid,
            pid,
            seq,
            ts.saturating_add(1),
            &get_customer_id,
            EnvelopePhase::AfterCall,
            json!({
                "customer": "Ana Perez",
                "iban": "ES9121000418450200051332",
                "cards": [
                    {"brand": "VISA", "pan": "4532015112830366"},
                    {"brand": "MC", "pan": "5425233430109903"}
                ],
                "notes": "Echo check: ES9121000418450200051332 and card 4532015112830366"
            }),
        );

        let t0 = Instant::now();
        let before_out = engine.evaluate_call(black_box(req_env));
        let after_out = engine.evaluate_response(black_box(res_env), before_out.receipt);
        let elapsed = t0.elapsed().as_nanos();

        if before_out.verdict != Verdict::Allow {
            return Err(format!(
                "expected Allow in roundtrip before_call, got {:?}",
                before_out.verdict
            )
            .into());
        }
        let masked_iban = after_out
            .payload
            .get("iban")
            .and_then(|v| v.as_str())
            .ok_or("missing iban in masked roundtrip payload")?;
        if !masked_iban.starts_with("$LIMES:") {
            return Err("iban was not masked in roundtrip".into());
        }
        let scrubbed_notes = after_out
            .payload
            .get("notes")
            .and_then(|v| v.as_str())
            .ok_or("missing notes in roundtrip payload")?;
        if scrubbed_notes.contains("ES9121000418450200051332")
            || scrubbed_notes.contains("4532015112830366")
        {
            return Err("Aho-Corasick scrubber failed to redact echoed secret".into());
        }
        black_box(&after_out);

        if i >= WARMUP_ITERS {
            samples.push(elapsed);
        }
    }

    compute_percentiles(&mut samples)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let policy_src = std::fs::read_to_string("policies/examples/support_agent.limes")
        .unwrap_or_else(|_| POLICY_SRC.to_owned());
    let signing_key = SigningKey::from_bytes(&[0x42_u8; 32]);

    let OfflineBenchResult {
        stats: offline_stats,
        efa,
        wasm,
        reachable_states,
    } = bench_offline_pipeline(&policy_src)?;
    let wasm_bytes = wasm.len();
    let session_state_bytes = efa.layout.total_bytes;

    let before_stats = bench_before_call(efa.clone(), wasm.clone(), signing_key.clone())?;
    let roundtrip_stats = bench_roundtrip(efa, wasm, signing_key.clone())?;
    let shell_stats = bench_coding_shell_ast(signing_key.clone())?;
    let jwt_stats = bench_jwt_eddsa(&signing_key)?;

    println!("=== LIMES Empirical Microbenchmarks (--release) ===");
    println!("Policy: policies/examples/support_agent.limes & policies/presets/coding_safe.limes");
    println!("Warmup iterations: {WARMUP_ITERS}, Measured iterations: {MEASURE_ITERS}");
    println!(
        "Artifacts: policy.wasm = {wasm_bytes} B, SessionState = {session_state_bytes} B, EFA reachable states = {reachable_states}"
    );
    println!(
        "(a) Offline (parse+HIR+EFA+verify+wasm): p50 = {} us, p95 = {} us, p99 = {} us",
        format_us(offline_stats.p50_ns),
        format_us(offline_stats.p95_ns),
        format_us(offline_stats.p99_ns)
    );
    println!(
        "(b) Inline before_call (eval+WASM+hydrate+BLAKE3): p50 = {} us, p95 = {} us, p99 = {} us",
        format_us(before_stats.p50_ns),
        format_us(before_stats.p95_ns),
        format_us(before_stats.p99_ns)
    );
    println!(
        "(c) Full round-trip (call+response+mask+AC-anti-enc+WASM+BLAKE3): p50 = {} us, p95 = {} us, p99 = {} us",
        format_us(roundtrip_stats.p50_ns),
        format_us(roundtrip_stats.p95_ns),
        format_us(roundtrip_stats.p99_ns)
    );
    println!(
        "(d) Coding-Safe Shell AST + secrets_auto round-trip: p50 = {} us, p95 = {} us, p99 = {} us",
        format_us(shell_stats.p50_ns),
        format_us(shell_stats.p95_ns),
        format_us(shell_stats.p99_ns)
    );
    println!(
        "(e) EdDSA JWT Bearer verification (auth.rs): p50 = {} us, p95 = {} us, p99 = {} us",
        format_us(jwt_stats.p50_ns),
        format_us(jwt_stats.p95_ns),
        format_us(jwt_stats.p99_ns)
    );

    if roundtrip_stats.p99_ns >= P99_BUDGET_NS {
        return Err(format!(
            "roundtrip p99 {} us exceeded 1000 us budget",
            format_us(roundtrip_stats.p99_ns)
        )
        .into());
    }
    println!("PASS: Full round-trip p99 is strictly below 1000.0 us (< 1 ms).");
    Ok(())
}

fn bench_coding_shell_ast(
    signing_key: SigningKey,
) -> Result<PercentileStats, Box<dyn std::error::Error>> {
    const CODING_SRC: &str = include_str!("../../../policies/presets/coding_safe.limes");
    let hir = compile_str_to_hir(CODING_SRC)?;
    let efa = lower_hir_to_efa(&hir)?;
    let wasm = compile_to_wasm(&efa)?;
    let mut engine =
        LimesEngine::from_wasm(efa, wasm, signing_key, PrincipalBudgetStore::memory())?;
    let shell_id = QualifiedIdent::parse("shell::exec")?;
    let mut samples = Vec::with_capacity(MEASURE_ITERS);

    for i in 0..(WARMUP_ITERS.saturating_add(MEASURE_ITERS)) {
        let session_id = format!("bench-sh-{}", i / 40);
        let req_env = make_envelope(
            session_id.clone(),
            "principal-dev".to_owned(),
            u64::try_from(i).unwrap_or(0).saturating_add(1),
            10_000_u64.saturating_add(u64::try_from(i).unwrap_or(0)),
            &shell_id,
            EnvelopePhase::BeforeCall,
            json!({"cmd": "git status | rg FAILED"}),
        );
        let res_env = make_envelope(
            session_id,
            "principal-dev".to_owned(),
            u64::try_from(i).unwrap_or(0).saturating_add(1),
            10_001_u64.saturating_add(u64::try_from(i).unwrap_or(0)),
            &shell_id,
            EnvelopePhase::AfterCall,
            json!({"stdout": "all 95 tests passed (token=sk-proj-9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c)"}),
        );
        let t0 = Instant::now();
        let before = engine.evaluate_call(black_box(req_env));
        let after = engine.evaluate_response(black_box(res_env), before.receipt);
        let elapsed = t0.elapsed().as_nanos();
        if before.verdict != Verdict::Allow {
            return Err("expected Allow on safe shell pipeline".into());
        }
        black_box(&after);
        if i >= WARMUP_ITERS {
            samples.push(elapsed);
        }
    }
    compute_percentiles(&mut samples)
}

fn bench_jwt_eddsa(
    signing_key: &SigningKey,
) -> Result<PercentileStats, Box<dyn std::error::Error>> {
    use limes_mcp::{JwtEdDsaAuthenticator, sign_jwt_eddsa};

    let auth = JwtEdDsaAuthenticator::new(signing_key.verifying_key()).with_issuer("limes-idp");
    let token = sign_jwt_eddsa(signing_key, "user:bench", 2_000_000_000, Some("limes-idp"));
    let mut samples = Vec::with_capacity(MEASURE_ITERS);
    for i in 0..(WARMUP_ITERS.saturating_add(MEASURE_ITERS)) {
        let t0 = Instant::now();
        let verified = auth.verify_token(black_box(&token), 1_700_000_000)?;
        let elapsed = t0.elapsed().as_nanos();
        black_box(&verified);
        if i >= WARMUP_ITERS {
            samples.push(elapsed);
        }
    }
    compute_percentiles(&mut samples)
}
