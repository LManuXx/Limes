//! Declarative policy unit-test runner (`limes test <suite.json|dir>...`, V1.2).
//!
//! Executes reproducible multi-step scenarios against compiled `.limes` or
//! `limes.toml` policies using the real fuel-metered WASM `LimesEngine` so
//! security teams can regression-test policies in CI without writing Rust code.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use ed25519_dalek::SigningKey;
use limes_audit::PrincipalBudgetStore;
use limes_efa::lower_hir_to_efa;
use limes_engine::LimesEngine;
use limes_hir::compile_str_to_hir;
use limes_types::{ActionEnvelope, CapabilityKind, EnvelopePhase, QualifiedIdent};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::read_policy_source;

#[derive(Debug, Deserialize)]
struct PolicyTestSuite {
    policy: String,
    #[serde(default)]
    cases: Vec<PolicyTestCase>,
}

#[derive(Debug, Deserialize)]
struct PolicyTestCase {
    name: String,
    #[serde(default)]
    steps: Vec<PolicyTestStep>,
}

#[derive(Debug, Deserialize)]
struct PolicyTestStep {
    tool: String,
    #[serde(default = "default_args")]
    args: Value,
    #[serde(default = "default_session")]
    session: String,
    #[serde(default = "default_principal")]
    principal: String,
    #[serde(default)]
    trusted_text: String,
    #[serde(default)]
    result: Option<Value>,
    #[serde(default)]
    is_error: bool,
    expect_verdict: String,
    #[serde(default)]
    expect_rule_contains: Option<String>,
    #[serde(default)]
    expect_result_contains: Option<String>,
    #[serde(default)]
    expect_result_not_contains: Option<String>,
}

fn default_args() -> Value {
    json!({})
}

fn default_session() -> String {
    "test-session".to_owned()
}

fn default_principal() -> String {
    "test-principal".to_owned()
}

pub(crate) fn cmd_test(args: &[String]) -> ExitCode {
    let interpreter = args.windows(2).any(|w| {
        w.first().map(String::as_str) == Some("--runtime")
            && w.get(1).map(String::as_str) == Some("interpreter")
    }) || args.iter().any(|a| a == "--runtime=interpreter");

    let mut targets: Vec<PathBuf> = Vec::new();
    let mut skip_next = false;
    for arg in args {
        if skip_next {
            skip_next = false;
            continue;
        }
        if arg == "--runtime" {
            skip_next = true;
            continue;
        }
        if arg.starts_with('-') {
            continue;
        }
        let path = PathBuf::from(arg);
        if path.is_dir() {
            match collect_suite_files(&path) {
                Ok(mut files) => targets.append(&mut files),
                Err(err) => {
                    eprintln!("limes test: {err}");
                    return ExitCode::from(1);
                }
            }
        } else {
            targets.push(path);
        }
    }

    if targets.is_empty() {
        eprintln!("usage: limes test <suite.test.json | dir>... [--runtime interpreter]");
        return ExitCode::from(2);
    }

    let mut total_cases = 0_usize;
    let mut passed_cases = 0_usize;
    let mut failed_cases = 0_usize;

    for suite_path in &targets {
        match run_suite(suite_path, interpreter) {
            Ok((passed, failed)) => {
                passed_cases = passed_cases.saturating_add(passed);
                failed_cases = failed_cases.saturating_add(failed);
                total_cases = total_cases.saturating_add(passed).saturating_add(failed);
            }
            Err(err) => {
                eprintln!("limes test: {}: {err}", suite_path.display());
                failed_cases = failed_cases.saturating_add(1);
            }
        }
    }

    println!(
        "\nlimes test summary: {passed_cases} passed, {failed_cases} failed ({total_cases} total across {} suite(s))",
        targets.len()
    );
    if failed_cases == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn collect_suite_files(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let entries = fs::read_dir(dir)
        .map_err(|err| format!("cannot read directory {}: {err}", dir.display()))?;
    let mut files = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file()
            && path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("json"))
        {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

fn resolve_policy_path(suite_path: &Path, raw_policy: &str) -> PathBuf {
    let direct = PathBuf::from(raw_policy);
    if direct.is_absolute() || direct.is_file() {
        return direct;
    }
    if let Some(parent) = suite_path.parent() {
        let joined = parent.join(raw_policy);
        if joined.is_file() {
            return joined;
        }
    }
    direct
}

fn run_suite(suite_path: &Path, interpreter: bool) -> Result<(usize, usize), String> {
    let raw =
        fs::read_to_string(suite_path).map_err(|err| format!("cannot read test suite: {err}"))?;
    let suite: PolicyTestSuite =
        serde_json::from_str(&raw).map_err(|err| format!("invalid test suite JSON: {err}"))?;
    let policy_path = resolve_policy_path(suite_path, &suite.policy);
    let policy_str = policy_path
        .to_str()
        .ok_or_else(|| "policy path is not valid UTF-8".to_owned())?;
    let source = read_policy_source(policy_str)?;
    let hir = compile_str_to_hir(&source).map_err(|err| format!("policy HIR error: {err}"))?;
    let program = lower_hir_to_efa(&hir).map_err(|err| format!("policy EFA error: {err}"))?;

    println!("suite {} (policy: {})", suite_path.display(), suite.policy);
    let mut passed = 0_usize;
    let mut failed = 0_usize;

    for case in &suite.cases {
        match run_case(&program, case, interpreter) {
            Ok(()) => {
                println!("  ok   {}", case.name);
                passed = passed.saturating_add(1);
            }
            Err(reason) => {
                println!("  FAIL {} -> {reason}", case.name);
                failed = failed.saturating_add(1);
            }
        }
    }
    Ok((passed, failed))
}

fn run_case(
    program: &limes_efa::EfaProgram,
    case: &PolicyTestCase,
    interpreter: bool,
) -> Result<(), String> {
    let key = SigningKey::from_bytes(&[0x5A; 32]);
    let mut engine = if interpreter {
        LimesEngine::from_program_interpreted(program.clone(), key, PrincipalBudgetStore::memory())
    } else {
        LimesEngine::from_program(program.clone(), key, PrincipalBudgetStore::memory())
    }
    .map_err(|err| format!("engine init failed: {err}"))?;

    let mut seq = 1_u64;
    let mut ts = 1_000_000_u64;

    for (idx, step) in case.steps.iter().enumerate() {
        let target = QualifiedIdent::parse(&step.tool)
            .map_err(|err| format!("step {}: invalid tool '{}': {err}", idx + 1, step.tool))?;
        let before = ActionEnvelope {
            session_id: step.session.clone(),
            principal_id: step.principal.clone(),
            sequence_no: seq,
            timestamp_ms: ts,
            kind: CapabilityKind::Tool,
            target: target.clone(),
            phase: EnvelopePhase::BeforeCall,
            payload: step.args.clone(),
            is_error: false,
            trusted_text: step.trusted_text.clone(),
        };
        seq = seq.saturating_add(1);
        ts = ts.saturating_add(100);

        let outcome = engine.evaluate_call(before);
        let actual_verdict = outcome.verdict.to_string();
        if !actual_verdict.eq_ignore_ascii_case(&step.expect_verdict) {
            return Err(format!(
                "step {} ({}): expected verdict {}, got {} (rules: {:?})",
                idx + 1,
                step.tool,
                step.expect_verdict,
                actual_verdict,
                outcome.triggered_rules
            ));
        }

        if let Some(ref expected_rule) = step.expect_rule_contains {
            let joined = outcome.triggered_rules.join(",");
            let violation_rule = outcome
                .violation
                .as_ref()
                .map(|v| v.rule_id.as_str())
                .unwrap_or("");
            if !joined.contains(expected_rule) && !violation_rule.contains(expected_rule) {
                return Err(format!(
                    "step {} ({}): expected rule containing '{}', got rules=[{joined}] violation='{violation_rule}'",
                    idx + 1,
                    step.tool,
                    expected_rule
                ));
            }
        }

        if outcome.verdict.is_permitted_inline() {
            let result_payload = step.result.clone().unwrap_or_else(|| json!({}));
            let after = ActionEnvelope {
                session_id: step.session.clone(),
                principal_id: step.principal.clone(),
                sequence_no: seq,
                timestamp_ms: ts,
                kind: CapabilityKind::Tool,
                target,
                phase: EnvelopePhase::AfterCall,
                payload: result_payload,
                is_error: step.is_error,
                trusted_text: String::new(),
            };
            seq = seq.saturating_add(1);
            ts = ts.saturating_add(50);

            let after_out = engine.evaluate_response(after, outcome.receipt);
            let rendered = after_out.payload.to_string();
            if let Some(ref needle) = step.expect_result_contains
                && !rendered.contains(needle)
            {
                return Err(format!(
                    "step {} ({}): expected result containing '{}', got {rendered}",
                    idx + 1,
                    step.tool,
                    needle
                ));
            }
            if let Some(ref forbidden) = step.expect_result_not_contains
                && rendered.contains(forbidden)
            {
                return Err(format!(
                    "step {} ({}): result unexpectedly contained forbidden '{}': {rendered}",
                    idx + 1,
                    step.tool,
                    forbidden
                ));
            }
        }
    }
    Ok(())
}
