//! Deterministic Reference Monitor EFA state machine (`before_call` and
//! `after_call` small-step operational semantics).

use std::collections::VecDeque;

use limes_extractors::{
    bounded_token_in, canonical_lexical_path, email_domains_all_in, extract_url_host,
    extract_url_scheme, path_is_control_plane, path_is_secret, path_within, powershell_safe,
    shell_commands_in, shell_no_network, shell_no_secret_exposure, shell_no_subshell,
    shell_paths_within, sql_is_readonly, url_is_public_host, windows_path_within,
};
use limes_hir::{HirConst, HirExpr, HirLimitMetric, HirScalar};
use limes_syntax::{CompOp, LogicalOp};
use limes_types::{
    ActionEnvelope, BudgetDelta, CompartmentMask, ConfidentialityLevel, DefaultPosture, FixedI64,
    IntegrityLevel, LimesError, SecurityLabel, StructuredViolation, VaultTokenHandle, Verdict,
    WindowSpec, two_phase_within_limit,
};
use serde_json::Value;

use crate::model::{
    BudgetSlotId, EfaProgram, HistoryBitId, WINDOW_RING_CAPACITY, sliding_bucket_end_ms,
};

/// Lookup trait allowing the EFA evaluator to query security labels of symbolic
/// `$LIMES:<TAG>:<NONCE>$` handles stored in `limes-vault` without coupling
/// `limes-efa` to cryptographic vault storage internals.
pub trait VaultLabelLookup {
    /// Returns the [`SecurityLabel`] bound to `handle` in the current session,
    /// or `None` if the handle is unknown/forged.
    fn lookup_token_label(&self, handle: &VaultTokenHandle) -> Option<SecurityLabel>;
}

/// Empty vault lookup used when no vault tokens have been issued yet.
#[derive(Debug, Clone, Copy, Default)]
pub struct EmptyVaultLookup;

impl VaultLabelLookup for EmptyVaultLookup {
    fn lookup_token_label(&self, _handle: &VaultTokenHandle) -> Option<SecurityLabel> {
        None
    }
}

/// Runtime state of a single budget register slot (`count` or `sum`).
#[derive(Debug, Clone, Default)]
pub struct BudgetSlotState {
    /// Confirmed spend/count inside the active window.
    pub committed: BudgetDelta,
    /// In-flight reserved spend/count from concurrent unresolved `before_call`s.
    pub inflight: BudgetDelta,
    /// Bounded circular history `(timestamp_ms, delta)` for sliding temporal windows.
    pub sliding_entries: VecDeque<(u64, BudgetDelta)>,
}

impl BudgetSlotState {
    fn evict_expired(&mut self, now_ms: u64, window: WindowSpec) {
        if let WindowSpec::SlidingMs(win_ms) = window {
            let cutoff = now_ms.saturating_sub(win_ms);
            while let Some(&(ts, delta)) = self.sliding_entries.front() {
                if ts <= cutoff {
                    let _ = self.sliding_entries.pop_front();
                    let new_raw = self
                        .committed
                        .as_fixed()
                        .raw_scaled()
                        .saturating_sub(delta.as_fixed().raw_scaled());
                    self.committed =
                        BudgetDelta::try_new(FixedI64::from_scaled(core::cmp::max(0, new_raw)))
                            .unwrap_or(BudgetDelta::ZERO);
                } else {
                    break;
                }
            }
        }
    }
}

/// Mutable per-session state $\Sigma_s$ of an Extended Finite Automaton.
#[derive(Debug, Clone)]
pub struct EfaSessionState {
    /// Current ambient context security label $\ell_{\text{ctx}} = (c_{\text{ctx}}, i_{\text{ctx}})$.
    pub ambient_label: SecurityLabel,
    /// 256-bit `called_before` prerequisite bitmap.
    pub history_bitmap: [u64; 4],
    /// Fixed vector of two-phase budget registers.
    pub budget_slots: Vec<BudgetSlotState>,
}

impl EfaSessionState {
    /// Initializes a clean session state $\Sigma_0$ (`(PUBLIC, TRUSTED_USER)`, zeroed registers).
    #[must_use]
    pub fn new(program: &EfaProgram) -> Self {
        Self {
            ambient_label: SecurityLabel::CLEAN_SESSION_START,
            history_bitmap: [0_u64; 4],
            budget_slots: vec![BudgetSlotState::default(); program.budgets.len()],
        }
    }

    /// Checks whether `bit` has been committed in `history_bitmap`.
    #[must_use]
    pub fn is_history_set(&self, bit: HistoryBitId) -> bool {
        let idx = usize::from(bit.0);
        let word_idx = idx / 64;
        let bit_offset = idx % 64;
        self.history_bitmap
            .get(word_idx)
            .is_some_and(|w| (w & (1_u64 << bit_offset)) != 0)
    }

    /// Sets `bit` in `history_bitmap`.
    pub fn set_history_bit(&mut self, bit: HistoryBitId) {
        let idx = usize::from(bit.0);
        let word_idx = idx / 64;
        let bit_offset = idx % 64;
        if let Some(word) = self.history_bitmap.get_mut(word_idx) {
            *word |= 1_u64 << bit_offset;
        }
    }

    /// Raises ambient session integrity up to `target_integrity` (never lowering
    /// confidentiality!) and optionally clears bits in `clear_compartments`.
    ///
    /// Must only be called after cryptographic `EndorsementToken` verification
    /// (M6.1).
    pub fn endorse_integrity(
        &mut self,
        target_integrity: IntegrityLevel,
        clear_compartments: CompartmentMask,
    ) {
        self.ambient_label.integrity = self.ambient_label.integrity.max_trust(target_integrity);
        self.ambient_label.compartments =
            CompartmentMask(self.ambient_label.compartments.0 & !clear_compartments.0);
    }

    /// Releases previously reserved `inflight` budget deltas without committing
    /// them (used when an in-flight call is aborted, reset, or fails hydration
    /// before reaching the upstream tool).
    pub fn release_inflight_receipt(&mut self, receipt: &ReservationReceipt) {
        for &(slot_id, delta) in &receipt.reservations {
            if let Some(slot) = self.budget_slots.get_mut(usize::from(slot_id.0)) {
                let next_raw = slot
                    .inflight
                    .as_fixed()
                    .raw_scaled()
                    .saturating_sub(delta.as_fixed().raw_scaled());
                slot.inflight =
                    BudgetDelta::try_new(FixedI64::from_scaled(core::cmp::max(0, next_raw)))
                        .unwrap_or(BudgetDelta::ZERO);
            }
        }
    }
}

/// Two-phase reservation receipt produced by `evaluate_before_call` and consumed
/// by `evaluate_after_call` to commit or release in-flight budget deltas.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReservationReceipt {
    /// `(BudgetSlotId, reserved_delta)` pairs reserved for this in-flight call.
    pub reservations: Vec<(BudgetSlotId, BudgetDelta)>,
    /// The matching response must redact diagnostics because this call hydrated a short secret.
    pub tracked_short: bool,
}

/// Complete decision output of `evaluate_before_call`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BeforeCallOutcome {
    /// Final lattice-supremum verdict (`ALLOW`, `MASK`, `REQUIRE_APPROVAL`, `DENY`).
    pub verdict: Verdict,
    /// Triggered rule identifiers for cryptographic audit logging.
    pub triggered_rules: Vec<String>,
    /// Exact top-level argument fields eligible for symbolic vault hydration (only when `ALLOW`/`MASK`).
    pub approved_hydration_fields: Vec<String>,
    /// Active budget reservation receipt (empty if `DENY`).
    pub receipt: ReservationReceipt,
    /// Structured LLM error/escalation payload when `verdict` is `DENY` or `REQUIRE_APPROVAL`.
    pub violation: Option<StructuredViolation>,
}

/// Evaluates an outbound `before_call` [`ActionEnvelope`] against `program`,
/// atomically reserving two-phase budgets when permitted (`[E-Call-Allow]` / `[E-Call-Deny]`).
#[must_use]
pub fn evaluate_before_call(
    program: &EfaProgram,
    state: &mut EfaSessionState,
    envelope: &ActionEnvelope,
    vault: &dyn VaultLabelLookup,
) -> BeforeCallOutcome {
    let matching_caps = program.matching_capabilities(envelope.kind, &envelope.target);

    // 1. Base authorization check (`default deny` vs `default allow` + `allow_call` clauses)
    let mut explicitly_allowed = false;
    for cap in &matching_caps {
        for maybe_cond in &cap.allow_conditions {
            match maybe_cond {
                None => {
                    explicitly_allowed = true;
                }
                Some(cond) => {
                    match eval_bool_expr(
                        cond,
                        state,
                        program,
                        &envelope.payload,
                        vault,
                        &envelope.trusted_text,
                    ) {
                        Ok(true) => explicitly_allowed = true,
                        Ok(false) => {}
                        Err(err) => {
                            return deny_outcome(
                                "FailClosedGuardError",
                                false,
                                None,
                                err.to_string(),
                            );
                        }
                    }
                }
            }
        }
    }

    let mut matching_allow_rule = false;
    let mut current_verdict = Verdict::Allow;
    let mut triggered_rules = Vec::new();
    let mut winning_message: Option<(String, String, bool)> = None;

    // 2. Evaluate all applicable `rule` declarations under Most-Restrictive-Wins
    for rule in &program.rules {
        if rule.kind != envelope.kind || !rule.target.matches_concrete(&envelope.target) {
            continue;
        }
        let matched = match &rule.condition {
            None => true,
            Some(cond) => match eval_bool_expr(
                cond,
                state,
                program,
                &envelope.payload,
                vault,
                &envelope.trusted_text,
            ) {
                Ok(b) => b,
                Err(err) => {
                    return deny_outcome("FailClosedRuleError", false, None, err.to_string());
                }
            },
        };
        if matched {
            triggered_rules.push(rule.name.clone());
            if rule.verdict == Verdict::Allow {
                matching_allow_rule = true;
            }
            if rule.verdict > current_verdict || winning_message.is_none() {
                let retryable = rule.condition.as_ref().is_some_and(contains_called_before);
                let msg = rule
                    .message
                    .clone()
                    .unwrap_or_else(|| format!("LIMES policy rule '{}' triggered.", rule.name));
                winning_message = Some((rule.name.clone(), msg, retryable));
            }
            current_verdict = current_verdict.combine(rule.verdict);
        }
    }

    let authorized = explicitly_allowed
        || matching_allow_rule
        || program.default_posture == DefaultPosture::Allow;
    if !authorized {
        return deny_outcome(
            "DefaultDenyZeroTrust",
            false,
            None,
            format!(
                "LIMES Zero-Trust: {} '{}' is not authorized by policy '{}'.",
                envelope.kind, envelope.target, program.name
            ),
        );
    }

    if current_verdict == Verdict::Deny {
        let (rule_id, msg, retryable) = winning_message.unwrap_or_else(|| {
            (
                "PolicyDeny".to_owned(),
                "Action denied by LIMES policy.".to_owned(),
                false,
            )
        });
        return deny_outcome(&rule_id, retryable, None, msg);
    }

    // 3. Split-Plane Dual-Lattice Clearance & Symbolic Vault Handle Verification
    let explicit_clearance = matching_caps.iter().find_map(|c| c.explicit_clearance);
    let mut hydrated_fields: Vec<String> = Vec::new();
    for cap in &matching_caps {
        for f in &cap.hydrated_fields {
            if !hydrated_fields.contains(f) {
                hydrated_fields.push(f.clone());
            }
        }
    }

    if let Err(violation_msg) = check_split_plane_arguments(
        state.ambient_label,
        explicit_clearance,
        &hydrated_fields,
        &envelope.payload,
        vault,
        &mut current_verdict,
    ) {
        return deny_outcome("SplitPlaneLatticeViolation", false, None, violation_msg);
    }

    // 4. Two-Phase Non-Negative Budget Check & Atomic Reservation (`committed + inflight + delta <= ceiling`)
    let mut pending_reservations: Vec<(BudgetSlotId, BudgetDelta)> = Vec::new();
    for budget in &program.budgets {
        let applies_target = match &budget.metric {
            HirLimitMetric::Count(t) | HirLimitMetric::Sum { target: t, .. } => {
                envelope.kind == limes_types::CapabilityKind::Tool
                    && t.matches_concrete(&envelope.target)
            }
        };
        if !applies_target {
            continue;
        }

        if let Some(cond) = &budget.condition {
            match eval_bool_expr(
                cond,
                state,
                program,
                &envelope.payload,
                vault,
                &envelope.trusted_text,
            ) {
                Ok(true) => {}
                Ok(false) => continue,
                Err(err) => {
                    return deny_outcome("FailClosedBudgetGuard", false, None, err.to_string());
                }
            }
        }

        let delta = match extract_budget_delta(&budget.metric, &envelope.payload) {
            Ok(d) => d,
            Err(err) => {
                return deny_outcome("InvalidBudgetDelta", false, None, err.to_string());
            }
        };

        let Some(slot_state) = state.budget_slots.get_mut(usize::from(budget.slot_id.0)) else {
            return deny_outcome(
                "CorruptRegisterSlot",
                false,
                None,
                "missing budget register slot".to_owned(),
            );
        };
        slot_state.evict_expired(envelope.timestamp_ms, budget.window);
        if let WindowSpec::SlidingMs(win_ms) = budget.window {
            let bucket_end = sliding_bucket_end_ms(envelope.timestamp_ms, win_ms);
            let can_coalesce = slot_state
                .sliding_entries
                .back()
                .is_some_and(|&(ts, _)| ts == bucket_end);
            if slot_state.sliding_entries.len() >= WINDOW_RING_CAPACITY && !can_coalesce {
                return deny_outcome(
                    "SlidingWindowAccountingFull",
                    false,
                    None,
                    "LIMES sliding window cannot track another in-window bucket without forgetting spend."
                        .to_owned(),
                );
            }
        }

        match two_phase_within_limit(
            slot_state.committed,
            slot_state.inflight,
            delta,
            budget.ceiling,
        ) {
            Ok(true) => {
                pending_reservations.push((budget.slot_id, delta));
            }
            Ok(false) => {
                let msg = budget.message.clone().unwrap_or_else(|| {
                    format!(
                        "LIMES stateful budget limit exceeded on '{}' (ceiling <= {}).",
                        envelope.target,
                        budget.ceiling.as_fixed()
                    )
                });
                return deny_outcome("StatefulBudgetExceeded", false, None, msg);
            }
            Err(err) => {
                return deny_outcome("BudgetArithmeticOverflow", false, None, err.to_string());
            }
        }
    }

    // Only reserve in-flight budget if we are proceeding (or holding for HITL approval)
    for &(slot_id, delta) in &pending_reservations {
        if let Some(slot_state) = state.budget_slots.get_mut(usize::from(slot_id.0)) {
            match slot_state.inflight.checked_add(delta) {
                Ok(updated) => slot_state.inflight = updated,
                Err(err) => {
                    return deny_outcome("BudgetArithmeticOverflow", false, None, err.to_string());
                }
            }
        }
    }

    let violation = if current_verdict == Verdict::RequireApproval {
        let (rule_id, msg, _) = winning_message.unwrap_or_else(|| {
            (
                "RequireHumanApproval".to_owned(),
                "Action requires Human-in-the-Loop approval.".to_owned(),
                true,
            )
        });
        Some(StructuredViolation {
            limes_decision: Verdict::RequireApproval,
            rule_id,
            retryable: true,
            remediation_hint: Some("Await out-of-band human principal approval.".to_owned()),
            policy_message: msg,
        })
    } else {
        None
    };

    BeforeCallOutcome {
        verdict: current_verdict,
        triggered_rules,
        approved_hydration_fields: if current_verdict.is_permitted_inline() {
            hydrated_fields
        } else {
            Vec::new()
        },
        receipt: ReservationReceipt {
            reservations: pending_reservations,
            tracked_short: false,
        },
        violation,
    }
}

/// Commits Phase 2 of an invocation (`after_call`), synchronously updating
/// two-phase budgets, `called_before` history bits (gated by `!is_error` and
/// `commit_history`), and the ambient session Dual Lattice $\ell_{\text{ctx}}$.
pub fn evaluate_after_call(
    program: &EfaProgram,
    state: &mut EfaSessionState,
    envelope: &ActionEnvelope,
    receipt: &ReservationReceipt,
    vault: &dyn VaultLabelLookup,
) {
    // 1. Commit reserved in-flight budgets (Anti-DoS accounting)
    for &(slot_id, delta) in &receipt.reservations {
        let idx = usize::from(slot_id.0);
        if let (Some(spec), Some(slot_state)) =
            (program.budgets.get(idx), state.budget_slots.get_mut(idx))
        {
            let rem_inflight = slot_state
                .inflight
                .as_fixed()
                .raw_scaled()
                .saturating_sub(delta.as_fixed().raw_scaled());
            slot_state.inflight =
                BudgetDelta::try_new(FixedI64::from_scaled(core::cmp::max(0, rem_inflight)))
                    .unwrap_or(BudgetDelta::ZERO);

            slot_state.evict_expired(envelope.timestamp_ms, spec.window);
            if let Ok(new_comm) = slot_state.committed.checked_add(delta) {
                slot_state.committed = new_comm;
                if let WindowSpec::SlidingMs(win_ms) = spec.window {
                    let bucket_end = sliding_bucket_end_ms(envelope.timestamp_ms, win_ms);
                    if let Some((last_ts, last_delta)) = slot_state.sliding_entries.back_mut()
                        && *last_ts == bucket_end
                    {
                        if let Ok(merged) = last_delta.checked_add(delta) {
                            *last_delta = merged;
                        }
                    } else if slot_state.sliding_entries.len() < WINDOW_RING_CAPACITY {
                        slot_state.sliding_entries.push_back((bucket_end, delta));
                    }
                }
            }
        }
    }

    // 2. Apply capability `on_result` or `on_error` effects synchronously
    let matching_caps = program.matching_capabilities(envelope.kind, &envelope.target);
    for cap in matching_caps {
        let effects = if envelope.is_error {
            &cap.on_error
        } else {
            &cap.on_result
        };

        if let Some(conf) = effects.taint_conf {
            state.ambient_label.confidentiality = state.ambient_label.confidentiality.join(conf);
        }
        if let Some(integ) = effects.taint_integ {
            state.ambient_label.integrity = state.ambient_label.integrity.contaminate(integ);
        }
        if effects.taint_compartments.0 != 0 {
            state.ambient_label.compartments = state
                .ambient_label
                .compartments
                .union(effects.taint_compartments);
        }

        // Invariant #9: `called_before` history bits NEVER commit on error, and
        // respect optional `commit_history when <expr>` result guards!
        if !envelope.is_error
            && let Some(bit) = cap.history_bit
        {
            let should_commit = match &cap.on_result.commit_history_guard {
                None | Some(None) => true,
                Some(Some(pred)) => eval_bool_expr(
                    pred,
                    state,
                    program,
                    &envelope.payload,
                    vault,
                    &envelope.trusted_text,
                )
                .unwrap_or(false),
            };
            if should_commit {
                state.set_history_bit(bit);
            }
        }
    }
}

fn check_split_plane_arguments(
    ambient_label: SecurityLabel,
    explicit_clearance: Option<SecurityLabel>,
    hydrated_fields: &[String],
    payload: &Value,
    vault: &dyn VaultLabelLookup,
    current_verdict: &mut Verdict,
) -> Result<(), String> {
    // Check ambient lattice against explicit clearance if present
    if let Some(clearance) = explicit_clearance
        && !ambient_label.can_flow_to(clearance)
    {
        return Err(format!(
            "ambient session label {ambient_label} violates capability clearance {clearance}"
        ));
    }

    // Inspect all JSON string leaves for `$LIMES:` symbolic capability markers
    match payload {
        Value::Object(map) => {
            for (field_key, val) in map {
                let is_hydratable_top_scalar =
                    hydrated_fields.iter().any(|allowed| allowed == field_key);
                inspect_json_for_vault_tokens(
                    val,
                    is_hydratable_top_scalar,
                    ambient_label,
                    explicit_clearance,
                    vault,
                    current_verdict,
                )?;
            }
        }
        other => {
            inspect_json_for_vault_tokens(
                other,
                false,
                ambient_label,
                explicit_clearance,
                vault,
                current_verdict,
            )?;
        }
    }

    Ok(())
}

fn inspect_json_for_vault_tokens(
    node: &Value,
    allow_exact_hydration_here: bool,
    ambient_label: SecurityLabel,
    explicit_clearance: Option<SecurityLabel>,
    vault: &dyn VaultLabelLookup,
    current_verdict: &mut Verdict,
) -> Result<(), String> {
    match node {
        Value::String(s) => {
            if !VaultTokenHandle::contains_marker(s) {
                return Ok(());
            }
            // Exact-Scalar Hydration Enforcement (§3.3): reject string concatenation / forged handles!
            let handle = VaultTokenHandle::parse(s).map_err(|_| {
                "vault token marker '$LIMES:' detected inside interpolated string or malformed handle (exact scalar match required)".to_owned()
            })?;
            let Some(tok_label) = vault.lookup_token_label(&handle) else {
                return Err(format!(
                    "unrecognized or cross-session forged vault capability handle '{handle}'"
                ));
            };
            if !allow_exact_hydration_here {
                return Err(format!(
                    "symbolic vault token '{handle}' passed to a field without 'hydrate fields' authorization"
                ));
            }
            let Some(clearance) = explicit_clearance else {
                return Err(format!(
                    "symbolic vault token '{handle}' cannot hydrate on a capability without explicit clearance"
                ));
            };
            let eff_label = ambient_label.contaminate(tok_label);
            if !eff_label.can_flow_to(clearance) {
                return Err(format!(
                    "effective argument label {eff_label} for vault token '{handle}' violates sink clearance {clearance}"
                ));
            }
            *current_verdict = current_verdict.combine(Verdict::Mask);
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                inspect_json_for_vault_tokens(
                    item,
                    false,
                    ambient_label,
                    explicit_clearance,
                    vault,
                    current_verdict,
                )?;
            }
            Ok(())
        }
        Value::Object(map) => {
            for val in map.values() {
                inspect_json_for_vault_tokens(
                    val,
                    false,
                    ambient_label,
                    explicit_clearance,
                    vault,
                    current_verdict,
                )?;
            }
            Ok(())
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => Ok(()),
    }
}

fn extract_budget_delta(
    metric: &HirLimitMetric,
    payload: &Value,
) -> Result<BudgetDelta, LimesError> {
    match metric {
        HirLimitMetric::Count(_) => {
            let one = FixedI64::from_integer(1)?;
            BudgetDelta::try_new(one)
        }
        HirLimitMetric::Sum { field, .. } => {
            let values = field.extract(payload);
            if values.is_empty() {
                return Err(LimesError::InvalidFixedPointLiteral {
                    input: field.to_string(),
                    reason: "summed budget field is missing from tool arguments",
                });
            }
            let mut total = BudgetDelta::ZERO;
            for v in values {
                let fx = json_value_to_fixed(v)?;
                let delta = BudgetDelta::try_new(fx)?;
                total = total.checked_add(delta)?;
            }
            Ok(total)
        }
    }
}

fn eval_bool_expr(
    expr: &HirExpr,
    state: &EfaSessionState,
    program: &EfaProgram,
    payload: &Value,
    vault: &dyn VaultLabelLookup,
    trusted: &str,
) -> Result<bool, LimesError> {
    match expr {
        HirExpr::BoolLit(b) => Ok(*b),
        HirExpr::Logical { left, op, right } => {
            let l = eval_bool_expr(left, state, program, payload, vault, trusted)?;
            match op {
                LogicalOp::And => {
                    if !l {
                        Ok(false)
                    } else {
                        eval_bool_expr(right, state, program, payload, vault, trusted)
                    }
                }
                LogicalOp::Or => {
                    if l {
                        Ok(true)
                    } else {
                        eval_bool_expr(right, state, program, payload, vault, trusted)
                    }
                }
            }
        }
        HirExpr::Not(inner) => Ok(!eval_bool_expr(
            inner, state, program, payload, vault, trusted,
        )?),
        HirExpr::CompareSessionConf { op, level } => {
            Ok(cmp_ord(state.ambient_label.confidentiality, *level, *op))
        }
        HirExpr::CompareSessionInteg { op, level } => {
            Ok(cmp_ord(state.ambient_label.integrity, *level, *op))
        }
        HirExpr::SessionConfIn(levels) => Ok(levels.contains(&state.ambient_label.confidentiality)),
        HirExpr::SessionIntegIn(levels) => Ok(levels.contains(&state.ambient_label.integrity)),
        HirExpr::SessionHasCompartment(bit_mask) => {
            Ok((state.ambient_label.compartments.0 & *bit_mask) != 0)
        }
        HirExpr::CalledBefore(target) => Ok(program
            .layout
            .history_bit_for(target)
            .is_some_and(|bit| state.is_history_set(bit))),
        HirExpr::HasVaultLabel { field, level } => {
            let extracted = field.extract(payload);
            let mut found = false;
            for item in extracted {
                if let Value::String(s) = item
                    && let Ok(handle) = VaultTokenHandle::parse(s)
                    && let Some(lbl) = vault.lookup_token_label(&handle)
                    && lbl.confidentiality >= *level
                {
                    found = true;
                }
            }
            Ok(found)
        }
        HirExpr::EmailDomainsIn {
            header,
            allowed_domains,
        } => {
            let s = eval_string_scalar(header, payload)?;
            let refs: Vec<&str> = allowed_domains.iter().map(String::as_str).collect();
            email_domains_all_in(&s, &refs)
        }
        HirExpr::PathWithin {
            candidate,
            sandbox_root,
        } => {
            let cand = eval_string_scalar(candidate, payload)?;
            let root = eval_string_scalar(sandbox_root, payload)?;
            path_within(&cand, &root)
        }
        HirExpr::StartsWith { haystack, prefix } => {
            let h = eval_string_scalar(haystack, payload)?;
            let p = eval_string_scalar(prefix, payload)?;
            Ok(h.starts_with(&p))
        }
        HirExpr::EndsWith { haystack, suffix } => {
            let h = eval_string_scalar(haystack, payload)?;
            let s = eval_string_scalar(suffix, payload)?;
            Ok(h.ends_with(&s))
        }
        HirExpr::Matches { haystack, regex } => {
            let h = eval_string_scalar(haystack, payload)?;
            Ok(regex.is_match(&h))
        }
        HirExpr::CompareScalar { left, op, right } => {
            let lv = eval_const_value(left, payload)?;
            let rv = eval_const_value(right, payload)?;
            compare_consts(&lv, *op, &rv)
        }
        HirExpr::ScalarIn {
            operand,
            candidates,
        } => {
            let val = eval_const_value(operand, payload)?;
            Ok(candidates.iter().any(|c| c == &val))
        }
        HirExpr::ShellCommandsIn {
            command,
            allowed_commands,
        } => {
            let cmd = eval_string_scalar(command, payload)?;
            let refs: Vec<&str> = allowed_commands.iter().map(String::as_str).collect();
            shell_commands_in(&cmd, &refs)
        }
        HirExpr::ShellNoSubshell(command) => {
            let cmd = eval_string_scalar(command, payload)?;
            shell_no_subshell(&cmd)
        }
        HirExpr::ShellNoNetwork(command) => {
            let cmd = eval_string_scalar(command, payload)?;
            shell_no_network(&cmd)
        }
        HirExpr::ShellNoSecretExposure(command) => {
            let cmd = eval_string_scalar(command, payload)?;
            shell_no_secret_exposure(&cmd)
        }
        HirExpr::ShellPathsWithin {
            command,
            sandbox_root,
        } => {
            let cmd = eval_string_scalar(command, payload)?;
            let root = eval_string_scalar(sandbox_root, payload)?;
            shell_paths_within(&cmd, &root)
        }
        HirExpr::InTrustedText(value) => Ok(
            optional_string(value, payload).is_some_and(|text| bounded_token_in(trusted, &text))
        ),
        HirExpr::ArgPresent(value) => Ok(scalar_is_present(value, payload)),
        HirExpr::PathIsSecret(path) => path_is_secret(&eval_string_scalar(path, payload)?),
        HirExpr::PathIsControlPlane(path) => {
            path_is_control_plane(&eval_string_scalar(path, payload)?)
        }
        HirExpr::SqlIsReadOnly(sql) => sql_is_readonly(&eval_string_scalar(sql, payload)?),
        HirExpr::UrlIsPublicHost(url) => url_is_public_host(&eval_string_scalar(url, payload)?),
        HirExpr::WindowsPathWithin {
            candidate,
            sandbox_root,
        } => {
            let cand = eval_string_scalar(candidate, payload)?;
            let root = eval_string_scalar(sandbox_root, payload)?;
            windows_path_within(&cand, &root)
        }
        HirExpr::PowershellSafe(cmd) => powershell_safe(&eval_string_scalar(cmd, payload)?),
    }
}

fn optional_string(scalar: &HirScalar, payload: &Value) -> Option<String> {
    match scalar {
        HirScalar::Const(HirConst::Str(text)) => Some(text.clone()),
        HirScalar::Field(path) => match path.extract(payload).as_slice() {
            [Value::String(text)] => Some(text.clone()),
            _ => None,
        },
        _ => None,
    }
}

fn scalar_is_present(scalar: &HirScalar, payload: &Value) -> bool {
    match scalar {
        HirScalar::Const(HirConst::Str(text)) => !text.is_empty(),
        HirScalar::Field(path) => matches!(
            path.extract(payload).as_slice(),
            [Value::String(_) | Value::Number(_) | Value::Bool(_)]
        ),
        _ => false,
    }
}

fn eval_string_scalar(scalar: &HirScalar, payload: &Value) -> Result<String, LimesError> {
    match eval_const_value(scalar, payload)? {
        HirConst::Str(s) => Ok(s),
        _ => Err(LimesError::ExtractorFailure {
            extractor: "scalar_type",
            reason: "expected string value in JSON payload".to_owned(),
        }),
    }
}

fn eval_const_value(scalar: &HirScalar, payload: &Value) -> Result<HirConst, LimesError> {
    match scalar {
        HirScalar::Const(c) => Ok(c.clone()),
        HirScalar::Field(path) => {
            let vals = path.extract(payload);
            let Some(first) = vals.first() else {
                return Err(LimesError::ExtractorFailure {
                    extractor: "field_lookup",
                    reason: format!("missing required field '{path}' in payload"),
                });
            };
            if vals.len() != 1 {
                return Err(LimesError::ExtractorFailure {
                    extractor: "field_lookup",
                    reason: format!(
                        "field '{path}' matched multiple values where a single scalar was expected"
                    ),
                });
            }
            match first {
                Value::String(s) => Ok(HirConst::Str(s.clone())),
                Value::Bool(b) => Ok(HirConst::Bool(*b)),
                Value::Number(_) => Ok(HirConst::Number(json_value_to_fixed(first)?)),
                _ => Err(LimesError::ExtractorFailure {
                    extractor: "field_lookup",
                    reason: format!("field '{path}' is not a scalar string/number/bool"),
                }),
            }
        }
        HirScalar::UrlHost(inner) => {
            let raw = eval_string_scalar(inner, payload)?;
            Ok(HirConst::Str(extract_url_host(&raw)?))
        }
        HirScalar::UrlScheme(inner) => {
            let raw = eval_string_scalar(inner, payload)?;
            Ok(HirConst::Str(extract_url_scheme(&raw)?))
        }
        HirScalar::CanonicalPath(inner) => {
            let raw = eval_string_scalar(inner, payload)?;
            Ok(HirConst::Str(canonical_lexical_path(&raw)?))
        }
        HirScalar::Len(inner) => {
            if let HirScalar::Field(path) = inner.as_ref() {
                let vals = path.extract(payload);
                if let Some(Value::Array(arr)) = vals.first()
                    && vals.len() == 1
                {
                    let len_i64 =
                        i64::try_from(arr.len()).map_err(|_| LimesError::ArithmeticOverflow)?;
                    return Ok(HirConst::Number(FixedI64::from_integer(len_i64)?));
                }
            }
            let s = eval_string_scalar(inner, payload)?;
            let len_i64 =
                i64::try_from(s.chars().count()).map_err(|_| LimesError::ArithmeticOverflow)?;
            Ok(HirConst::Number(FixedI64::from_integer(len_i64)?))
        }
    }
}

fn json_value_to_fixed(val: &Value) -> Result<FixedI64, LimesError> {
    // Parse from serde_json's exact textual representation of the JSON number token
    // so IEEE-754 binary floats are NEVER used!
    match val {
        Value::Number(num) => FixedI64::parse_decimal(&num.to_string()),
        _ => Err(LimesError::InvalidFixedPointLiteral {
            input: val.to_string(),
            reason: "expected JSON numeric value",
        }),
    }
}

fn compare_consts(lhs: &HirConst, op: CompOp, rhs: &HirConst) -> Result<bool, LimesError> {
    match (lhs, rhs) {
        (HirConst::Number(a), HirConst::Number(b)) => Ok(cmp_ord(*a, *b, op)),
        (HirConst::Str(a), HirConst::Str(b)) => Ok(cmp_ord(a, b, op)),
        (HirConst::Bool(a), HirConst::Bool(b)) => match op {
            CompOp::Eq => Ok(a == b),
            CompOp::Ne => Ok(a != b),
            _ => Err(LimesError::ExtractorFailure {
                extractor: "compare",
                reason: "ordering operator used on boolean values".to_owned(),
            }),
        },
        _ => Err(LimesError::ExtractorFailure {
            extractor: "compare",
            reason: "runtime scalar type mismatch in comparison".to_owned(),
        }),
    }
}

fn cmp_ord<T: Ord>(a: T, b: T, op: CompOp) -> bool {
    match op {
        CompOp::Eq => a == b,
        CompOp::Ne => a != b,
        CompOp::Lt => a < b,
        CompOp::Le => a <= b,
        CompOp::Gt => a > b,
        CompOp::Ge => a >= b,
    }
}

fn contains_called_before(expr: &HirExpr) -> bool {
    match expr {
        HirExpr::CalledBefore(_) => true,
        HirExpr::Logical { left, right, .. } => {
            contains_called_before(left) || contains_called_before(right)
        }
        HirExpr::Not(inner) => contains_called_before(inner),
        _ => false,
    }
}

fn deny_outcome(
    rule_id: &str,
    retryable: bool,
    hint: Option<String>,
    message: String,
) -> BeforeCallOutcome {
    BeforeCallOutcome {
        verdict: Verdict::Deny,
        triggered_rules: vec![rule_id.to_owned()],
        approved_hydration_fields: Vec::new(),
        receipt: ReservationReceipt {
            reservations: Vec::new(),
            tracked_short: false,
        },
        violation: Some(StructuredViolation {
            limes_decision: Verdict::Deny,
            rule_id: rule_id.to_owned(),
            retryable,
            remediation_hint: hint,
            policy_message: message,
        }),
    }
}

// Keep unused-import lint clean if ConfidentialityLevel only used via SecurityLabel
const _: ConfidentialityLevel = ConfidentialityLevel::Public;
