//! Three-pass static formal verification engine (`limes verify`):
//! 1. Shadowed & unreachable rule analysis (including rule-target typo detection).
//! 2. Vacuous capability authorization & contradiction detection.
//! 3. Symbolic EFA reachability & multi-step counterexample trace synthesis.

use core::fmt;
use std::collections::{BTreeMap, VecDeque};

use limes_efa::{EfaCapabilitySpec, EfaProgram};
use limes_hir::{HirExpr, HirLimitMetric, HirRule};
use limes_types::{
    CapabilityKind, ConfidentialityLevel, DefaultPosture, IntegrityLevel, QualifiedIdent, Verdict,
};
use serde_json::{Value, json};

use crate::domain::SymbolicEnv;
use crate::solver::{AbstractSessionState, PayloadWitness, solve_in_state};

/// Severity of a static verification finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FindingSeverity {
    /// Policy error: contradiction, dead/shadowed security rule, or invariant violation.
    Error,
    /// Actionable security hardening warning (e.g., unguarded sink lacking `clearance`).
    Warning,
}

/// Category of static verification finding emitted by `limes verify`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FindingKind {
    /// Rule guard can never hold in any reachable session state (or targets an
    /// undeclared capability typo under `default deny`).
    UnreachableRule {
        /// Offending rule name.
        rule_name: String,
    },
    /// Rule is completely eclipsed by stricter/earlier rules or capability `clearance`.
    ShadowedRule {
        /// Shadowed rule name.
        rule_name: String,
        /// Names of rules/clauses that shadow it.
        shadowed_by: Vec<String>,
    },
    /// Capability declares `allow_call`, yet no reachable state and valid input
    /// can ever invoke it (`UNSAT`).
    VacuousCapability {
        /// Capability identifier.
        capability: String,
    },
    /// Multi-step trace reaches an unguarded sink or violates a declared [`SafetyInvariant`].
    MultiStepLeak {
        /// Violated sink capability.
        sink: String,
        /// Shortest concrete exploit trace from $\Sigma_0$.
        counterexample: Vec<TraceStep>,
    },
}

/// Single concrete step in a synthesized multi-step counterexample trace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceStep {
    /// Capability kind (`tool`, `resource`, etc.).
    pub kind: CapabilityKind,
    /// Concrete capability name (`crm::get_customer`).
    pub target: QualifiedIdent,
    /// Synthesized concrete JSON call arguments.
    pub call_args: Value,
    /// Synthesized concrete JSON result payload (for prerequisite steps).
    pub result_payload: Value,
    /// Resulting ambient session state after this step.
    pub state_after: AbstractSessionState,
}

impl fmt::Display for TraceStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "call {} {}({}) -> ambient (C: {}, I: {})",
            self.kind, self.target, self.call_args, self.state_after.conf, self.state_after.integ
        )
    }
}

/// Diagnostic finding reported by [`verify_efa_program`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationFinding {
    /// Error vs. warning severity.
    pub severity: FindingSeverity,
    /// Structured finding classification.
    pub kind: FindingKind,
    /// Human-readable explanation and remediation advice.
    pub message: String,
}

impl fmt::Display for VerificationFinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let prefix = match self.severity {
            FindingSeverity::Error => "[ERROR]",
            FindingSeverity::Warning => "[WARN]",
        };
        writeln!(f, "{prefix} {}", self.message)?;
        if let FindingKind::MultiStepLeak { counterexample, .. } = &self.kind {
            for (idx, step) in counterexample.iter().enumerate() {
                writeln!(f, "  Step {}: {step}", idx + 1)?;
            }
        }
        Ok(())
    }
}

/// User- or test-supplied safety property checked across all reachable EFA traces.
#[derive(Debug, Clone)]
pub struct SafetyInvariant {
    /// Descriptive invariant name.
    pub name: String,
    /// Governed sink capability kind.
    pub kind: CapabilityKind,
    /// Sink target (`mail::send`, `slack::post_webhook`, etc.).
    pub target: QualifiedIdent,
    /// Minimum ambient confidentiality that triggers violation if inline `ALLOW`/`MASK` occurs.
    pub forbidden_min_conf: Option<ConfidentialityLevel>,
    /// Maximum ambient integrity (e.g., `Some(IntegrityLevel::Untrusted)`) that triggers violation if inline `ALLOW`/`MASK` occurs.
    pub forbidden_max_integ: Option<IntegrityLevel>,
    /// Optional additional condition on sink arguments characterizing an unsafe call
    /// (e.g., external recipient).
    pub unsafe_arg_condition: Option<HirExpr>,
}

/// Summary report returned by `limes verify`.
#[derive(Debug, Clone)]
pub struct VerificationReport {
    /// Number of reachable symbolic session states explored in $\mathcal{G}_{\text{reach}}$.
    pub reachable_states_count: usize,
    /// All static errors and warnings discovered.
    pub findings: Vec<VerificationFinding>,
}

impl VerificationReport {
    /// Returns `true` iff zero [`FindingSeverity::Error`] findings were reported.
    #[must_use]
    pub fn is_clean_of_errors(&self) -> bool {
        !self
            .findings
            .iter()
            .any(|f| f.severity == FindingSeverity::Error)
    }

    /// Returns `true` iff zero errors AND zero warnings were reported.
    #[must_use]
    pub fn is_strictly_clean(&self) -> bool {
        self.findings.is_empty()
    }
}

/// Runs all three static verification passes plus optional `custom_invariants`
/// on a lowered [`EfaProgram`].
#[must_use]
pub fn verify_efa_program(
    program: &EfaProgram,
    custom_invariants: &[SafetyInvariant],
) -> VerificationReport {
    let reachable = explore_reachable_states(program);
    let mut findings = Vec::new();

    // Pass 1: Dead, Unreachable, and Shadowed Rules
    check_rules_pass1(program, &reachable, &mut findings);

    // Pass 2: Vacuous Capability Authorizations & Contradictions
    check_vacuous_capabilities_pass2(program, &reachable, &mut findings);

    // Pass 3a: Automatic Unguarded Sink Leak Synthesis
    check_unguarded_sinks_pass3(program, &reachable, &mut findings);

    // Pass 3b: Custom Formal Safety Invariant Reachability
    check_custom_invariants_pass3(program, &reachable, custom_invariants, &mut findings);

    VerificationReport {
        reachable_states_count: reachable.len(),
        findings,
    }
}

/// Explores the exact finite reachable state space $\mathcal{G}_{\text{reach}}$
/// via Breadth-First Search from $\Sigma_0$, recording shortest concrete traces.
fn explore_reachable_states(
    program: &EfaProgram,
) -> BTreeMap<AbstractSessionState, Vec<TraceStep>> {
    let mut visited: BTreeMap<AbstractSessionState, Vec<TraceStep>> = BTreeMap::new();
    let mut queue: VecDeque<AbstractSessionState> = VecDeque::new();

    let _ = visited.insert(AbstractSessionState::INITIAL, Vec::new());
    queue.push_back(AbstractSessionState::INITIAL);

    // Cap BFS at 4,096 abstract states to guarantee sub-10ms compile-time bound
    while let Some(state) = queue.pop_front() {
        if visited.len() >= 4_096 {
            break;
        }
        let Some(prefix_trace) = visited.get(&state).cloned() else {
            continue;
        };

        for cap in &program.capabilities {
            if matches!(cap.target.name, limes_types::TargetName::Wildcard) {
                continue;
            }
            let Some(call_witness) = find_non_denied_call(program, state, cap, false, &[]) else {
                continue;
            };

            // Compute post-state(s) on non-error result
            let mut base_next = state;
            if let Some(c) = cap.on_result.taint_conf {
                base_next.conf = base_next.conf.join(c);
            }
            if let Some(i) = cap.on_result.taint_integ {
                base_next.integ = base_next.integ.contaminate(i);
            }
            base_next.compartments |= cap.on_result.taint_compartments.0;

            // Transition without history bit (or with unconditional history bit)
            if let Some(bit) = cap.history_bit {
                match &cap.on_result.commit_history_guard {
                    None | Some(None) => {
                        let next_with_bit = base_next.with_history(bit);
                        enqueue_if_new(
                            &mut visited,
                            &mut queue,
                            next_with_bit,
                            &prefix_trace,
                            cap,
                            &call_witness.json,
                            json!({}),
                        );
                    }
                    Some(Some(hist_pred)) => {
                        // Branch A: result satisfies `commit_history when <pred>`
                        if let Some(res_wit) = solve_in_state(
                            program,
                            state,
                            &[(hist_pred, true)],
                            SymbolicEnv::default(),
                        ) {
                            let next_with_bit = base_next.with_history(bit);
                            enqueue_if_new(
                                &mut visited,
                                &mut queue,
                                next_with_bit,
                                &prefix_trace,
                                cap,
                                &call_witness.json,
                                res_wit.json,
                            );
                        }
                        // Branch B: result does not satisfy `commit_history`
                        if let Some(res_wit_neg) = solve_in_state(
                            program,
                            state,
                            &[(hist_pred, false)],
                            SymbolicEnv::default(),
                        ) {
                            enqueue_if_new(
                                &mut visited,
                                &mut queue,
                                base_next,
                                &prefix_trace,
                                cap,
                                &call_witness.json,
                                res_wit_neg.json,
                            );
                        }
                    }
                }
            } else {
                enqueue_if_new(
                    &mut visited,
                    &mut queue,
                    base_next,
                    &prefix_trace,
                    cap,
                    &call_witness.json,
                    json!({}),
                );
            }
        }
    }

    visited
}

fn enqueue_if_new(
    visited: &mut BTreeMap<AbstractSessionState, Vec<TraceStep>>,
    queue: &mut VecDeque<AbstractSessionState>,
    next_state: AbstractSessionState,
    prefix_trace: &[TraceStep],
    cap: &EfaCapabilitySpec,
    call_args: &Value,
    result_payload: Value,
) {
    if let std::collections::btree_map::Entry::Vacant(vacant) = visited.entry(next_state) {
        let mut trace = prefix_trace.to_vec();
        trace.push(TraceStep {
            kind: cap.kind,
            target: cap.target.clone(),
            call_args: call_args.clone(),
            result_payload,
            state_after: next_state,
        });
        let _ = vacant.insert(trace);
        queue.push_back(next_state);
    }
}

/// Pass 1: Checks every `rule` for unreachability (including undeclared target
/// typos under `default deny`) and shadowing by stricter/earlier rules or `clearance`.
fn check_rules_pass1(
    program: &EfaProgram,
    reachable: &BTreeMap<AbstractSessionState, Vec<TraceStep>>,
    findings: &mut Vec<VerificationFinding>,
) {
    for (rule_idx, rule) in program.rules.iter().enumerate() {
        let matching_caps = program.matching_capabilities(rule.kind, &rule.target);

        // Check if `deny` or `require_approval` targets a capability that can NEVER be authorized
        if rule.verdict != Verdict::Allow && program.default_posture == DefaultPosture::Deny {
            let has_any_allow_source = matching_caps.iter().any(|c| !c.allow_conditions.is_empty())
                || program.rules.iter().any(|r| {
                    r.verdict == Verdict::Allow
                        && r.kind == rule.kind
                        && (r.target.matches_concrete(&rule.target)
                            || rule.target.matches_concrete(&r.target))
                });

            if !has_any_allow_source {
                findings.push(VerificationFinding {
                    severity: FindingSeverity::Error,
                    kind: FindingKind::UnreachableRule {
                        rule_name: rule.name.clone(),
                    },
                    message: format!(
                        "rule '{}' ({}) targets {} '{}', which has no 'allow_call' declaration under 'default deny' (possible capability name typo).",
                        rule.name, rule.verdict, rule.kind, rule.target
                    ),
                });
                continue;
            }
        }

        let explicit_clearance = matching_caps.iter().find_map(|c| c.explicit_clearance);
        let base_env = seed_budget_env_for_target(program, rule.kind, &rule.target);

        // 1a. Can `rule.condition` hold in ANY reachable state (even ignoring other rules)?
        let mut ever_matches_raw = false;
        for &state in reachable.keys() {
            let mut goals: Vec<(&HirExpr, bool)> = Vec::new();
            if let Some(cond) = &rule.condition {
                goals.push((cond, true));
            }
            if solve_in_state(program, state, &goals, base_env.clone()).is_some() {
                ever_matches_raw = true;
                break;
            }
        }

        if !ever_matches_raw {
            findings.push(VerificationFinding {
                severity: FindingSeverity::Error,
                kind: FindingKind::UnreachableRule {
                    rule_name: rule.name.clone(),
                },
                message: format!(
                    "rule '{}' guard is unsatisfiable across all {} reachable session states.",
                    rule.name,
                    reachable.len()
                ),
            });
            continue;
        }

        // 1b. Active non-shadowed check: exists reachable `state` + `payload` where:
        //     - `clearance` (if stricter than `rule.verdict`, i.e., `rule.verdict != Deny`) allows `state`,
        //     - `rule.condition` holds, AND
        //     - NO dominating rule `other` (`other.verdict > rule.verdict`, or same verdict & earlier index) holds!
        let dominating_rules: Vec<&HirRule> = program
            .rules
            .iter()
            .enumerate()
            .filter(|&(other_idx, other)| {
                other_idx != rule_idx
                    && other.kind == rule.kind
                    && other.target.matches_concrete(&rule.target)
                    && (other.verdict > rule.verdict
                        || (other.verdict == rule.verdict && other_idx < rule_idx))
            })
            .map(|(_, r)| r)
            .collect();

        let mut is_active_somewhere = false;
        let mut shadowed_by_clearance = false;

        for &state in reachable.keys() {
            let clearance_ok =
                explicit_clearance.is_none_or(|cl| state.security_label().can_flow_to(cl));

            if !clearance_ok && rule.verdict != Verdict::Deny {
                // `clearance` already produces hard `DENY` in this state!
                let mut test_goals = Vec::new();
                if let Some(cond) = &rule.condition {
                    test_goals.push((cond, true));
                }
                if solve_in_state(program, state, &test_goals, base_env.clone()).is_some() {
                    shadowed_by_clearance = true;
                }
                continue;
            }

            // If ANY dominating rule is unconditional (`condition: None`), it always shadows in this state
            if dominating_rules.iter().any(|dom| dom.condition.is_none()) {
                continue;
            }

            let mut goals: Vec<(&HirExpr, bool)> = Vec::new();
            if let Some(cond) = &rule.condition {
                goals.push((cond, true));
            }
            for dom in &dominating_rules {
                if let Some(dom_cond) = &dom.condition {
                    goals.push((dom_cond, false));
                }
            }

            if solve_in_state(program, state, &goals, base_env.clone()).is_some() {
                is_active_somewhere = true;
                break;
            }
        }

        if !is_active_somewhere {
            let mut blockers: Vec<String> =
                dominating_rules.iter().map(|r| r.name.clone()).collect();
            if shadowed_by_clearance {
                blockers.push("capability clearance".to_owned());
            }
            findings.push(VerificationFinding {
                severity: FindingSeverity::Error,
                kind: FindingKind::ShadowedRule {
                    rule_name: rule.name.clone(),
                    shadowed_by: blockers.clone(),
                },
                message: format!(
                    "rule '{}' on '{}' is completely shadowed by [{}] and can never determine the verdict.",
                    rule.name,
                    rule.target,
                    blockers.join(", ")
                ),
            });
        }
    }
}

/// Pass 2: Verifies that every capability with `allow_call` can actually succeed
/// (`ALLOW`, `MASK`, or `REQUIRE_APPROVAL`) in at least one reachable session state.
fn check_vacuous_capabilities_pass2(
    program: &EfaProgram,
    reachable: &BTreeMap<AbstractSessionState, Vec<TraceStep>>,
    findings: &mut Vec<VerificationFinding>,
) {
    for cap in &program.capabilities {
        if cap.allow_conditions.is_empty() {
            continue;
        }

        let usable = reachable
            .keys()
            .any(|&state| find_non_denied_call(program, state, cap, false, &[]).is_some());

        if !usable {
            findings.push(VerificationFinding {
                severity: FindingSeverity::Error,
                kind: FindingKind::VacuousCapability {
                    capability: cap.target.to_string(),
                },
                message: format!(
                    "{} '{}' declares 'allow_call' yet is vacuously dead (blocked in 100% of reachable session states by deny rules, unmet prerequisites, clearance, or <= 0 budget limits).",
                    cap.kind, cap.target
                ),
            });
        }
    }
}

/// Pass 3a: Automatically detects sinks that lack explicit `clearance` and remain
/// inline-callable (`Verdict::Allow`) inside `PII`/`SECRET` or `UNTRUSTED` states
/// without any rule guarding `session.confidentiality` or `session.integrity`.
fn check_unguarded_sinks_pass3(
    program: &EfaProgram,
    reachable: &BTreeMap<AbstractSessionState, Vec<TraceStep>>,
    findings: &mut Vec<VerificationFinding>,
) {
    let has_private_states = reachable
        .keys()
        .any(|s| s.conf >= ConfidentialityLevel::Pii);

    if !has_private_states {
        return;
    }

    for cap in &program.capabilities {
        // Pure data/auth sources (tools that produce taint or commit history) are sources, not unguarded sinks
        let is_source = cap.on_result.taint_conf.is_some()
            || cap.on_result.taint_integ.is_some()
            || cap.on_result.commit_history_guard.is_some()
            || !cap.on_result.masks.is_empty();

        if is_source || cap.explicit_clearance.is_some() {
            continue;
        }

        // Check if any rule on this capability inspects `session.confidentiality`
        let has_conf_rule = program.rules.iter().any(|r| {
            r.kind == cap.kind
                && r.target.matches_concrete(&cap.target)
                && r.condition.as_ref().is_some_and(mentions_session_conf)
        });
        if has_conf_rule {
            continue;
        }

        // Search for the shortest reachable PII/SECRET state where `cap` executes inline (`ALLOW`)!
        for (&state, prefix_trace) in reachable {
            if state.conf < ConfidentialityLevel::Pii {
                continue;
            }
            if let Some(witness) = find_non_denied_call(program, state, cap, true, &[]) {
                let mut full_trace = prefix_trace.clone();
                full_trace.push(TraceStep {
                    kind: cap.kind,
                    target: cap.target.clone(),
                    call_args: witness.json,
                    result_payload: json!({}),
                    state_after: state,
                });
                findings.push(VerificationFinding {
                    severity: FindingSeverity::Warning,
                    kind: FindingKind::MultiStepLeak {
                        sink: cap.target.to_string(),
                        counterexample: full_trace,
                    },
                    message: format!(
                        "potential PII/SECRET exfiltration sink: {} '{}' lacks an explicit 'clearance' clause and permits inline calls when session.confidentiality == {}.",
                        cap.kind, cap.target, state.conf
                    ),
                });
                break;
            }
        }
    }
}

/// Pass 3b: Verifies explicit [`SafetyInvariant`] assertions across all reachable states.
fn check_custom_invariants_pass3(
    program: &EfaProgram,
    reachable: &BTreeMap<AbstractSessionState, Vec<TraceStep>>,
    invariants: &[SafetyInvariant],
    findings: &mut Vec<VerificationFinding>,
) {
    for inv in invariants {
        let matching_caps = program.matching_capabilities(inv.kind, &inv.target);
        let Some(cap) = matching_caps.first() else {
            continue;
        };

        for (&state, prefix_trace) in reachable {
            if let Some(min_c) = inv.forbidden_min_conf
                && state.conf < min_c
            {
                continue;
            }
            if let Some(max_i) = inv.forbidden_max_integ
                && state.integ > max_i
            {
                continue;
            }

            let mut extra = Vec::new();
            if let Some(cond) = &inv.unsafe_arg_condition {
                extra.push((cond, true));
            }

            if let Some(witness) = find_non_denied_call(program, state, cap, true, &extra) {
                let mut full_trace = prefix_trace.clone();
                full_trace.push(TraceStep {
                    kind: inv.kind,
                    target: inv.target.clone(),
                    call_args: witness.json,
                    result_payload: json!({}),
                    state_after: state,
                });
                findings.push(VerificationFinding {
                    severity: FindingSeverity::Error,
                    kind: FindingKind::MultiStepLeak {
                        sink: inv.target.to_string(),
                        counterexample: full_trace,
                    },
                    message: format!(
                        "safety invariant '{}' violated: inline execution of '{}' reachable in {}-step trace.",
                        inv.name,
                        inv.target,
                        prefix_trace.len() + 1
                    ),
                });
                break;
            }
        }
    }
}

/// Searches for a concrete `PayloadWitness` allowing `cap` to execute at `state`
/// without `DENY` (and if `require_inline_allow == true`, also negating `REQUIRE_APPROVAL` rules).
fn find_non_denied_call(
    program: &EfaProgram,
    state: AbstractSessionState,
    cap: &EfaCapabilitySpec,
    require_inline_allow: bool,
    extra_conjuncts: &[(&HirExpr, bool)],
) -> Option<PayloadWitness> {
    if let Some(clearance) = cap.explicit_clearance
        && !state.security_label().can_flow_to(clearance)
    {
        return None;
    }

    // Check budget limits: if any unconditional limit has ceiling == 0 on `Count`, call can never pass!
    for b in &program.budgets {
        if let HirLimitMetric::Count(t) = &b.metric
            && cap.kind == CapabilityKind::Tool
            && t.matches_concrete(&cap.target)
            && b.condition.is_none()
            && b.ceiling.as_fixed().raw_scaled() < 10_000
        {
            return None;
        }
    }

    let base_env = seed_budget_env_for_target(program, cap.kind, &cap.target);

    // Collect blocking rules (`Deny`, plus `RequireApproval` if `require_inline_allow`)
    let mut blocking_exprs: Vec<&HirExpr> = Vec::new();
    for rule in &program.rules {
        if rule.kind != cap.kind || !rule.target.matches_concrete(&cap.target) {
            continue;
        }
        let blocks = rule.verdict == Verdict::Deny
            || (require_inline_allow && rule.verdict == Verdict::RequireApproval);
        if blocks {
            let Some(cond) = &rule.condition else {
                return None; // Unconditional blocking rule!
            };
            blocking_exprs.push(cond);
        }
    }

    // Try each authorization path (`allow_call` condition, `allow` rule, or `DefaultPosture::Allow`)
    let mut auth_paths: Vec<Option<&HirExpr>> = Vec::new();
    if program.default_posture == DefaultPosture::Allow {
        auth_paths.push(None);
    }
    for cond in &cap.allow_conditions {
        auth_paths.push(cond.as_ref());
    }
    for rule in &program.rules {
        if rule.verdict == Verdict::Allow
            && rule.kind == cap.kind
            && rule.target.matches_concrete(&cap.target)
        {
            auth_paths.push(rule.condition.as_ref());
        }
    }

    for maybe_auth in auth_paths {
        let mut goals: Vec<(&HirExpr, bool)> = extra_conjuncts.to_vec();
        if let Some(auth_expr) = maybe_auth {
            goals.push((auth_expr, true));
        }
        for &blk in &blocking_exprs {
            goals.push((blk, false));
        }
        if let Some(wit) = solve_in_state(program, state, &goals, base_env.clone()) {
            return Some(wit);
        }
    }

    None
}

fn seed_budget_env_for_target(
    program: &EfaProgram,
    kind: CapabilityKind,
    target: &QualifiedIdent,
) -> SymbolicEnv {
    let mut env = SymbolicEnv::default();
    if kind != CapabilityKind::Tool {
        return env;
    }
    for b in &program.budgets {
        if let HirLimitMetric::Sum {
            target: b_target,
            field,
        } = &b.metric
            && b_target.matches_concrete(target)
        {
            let dom = env.numbers.entry(field.to_string()).or_default();
            dom.tighten_min(0);
            if b.condition.is_none() {
                dom.tighten_max(b.ceiling.as_fixed().raw_scaled());
            }
        }
    }
    env
}

fn mentions_session_conf(expr: &HirExpr) -> bool {
    match expr {
        HirExpr::CompareSessionConf { .. } | HirExpr::SessionConfIn(_) => true,
        HirExpr::Logical { left, right, .. } => {
            mentions_session_conf(left) || mentions_session_conf(right)
        }
        HirExpr::Not(inner) => mentions_session_conf(inner),
        _ => false,
    }
}
