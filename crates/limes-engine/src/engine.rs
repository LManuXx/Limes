//! Session actor: one WASM evaluation at a time per `session_id`.

use std::collections::BTreeMap;

use blake3::Hasher;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier};
use limes_audit::{AuditEvent, AuditLogger, BudgetSnapshot, PrincipalBudgetStore, to_jcs_bytes};
use limes_codegen_wasm::{
    FUEL_PER_CALL, OUT_LEN, WASM_FRAME_ADDR, WASM_OUT_ADDR, WASM_STATE_ADDR, compile_to_wasm,
    decode_decision, encode_after_frame, encode_before_frame, image_from_bytes, release_inflight,
    write_image,
};
use limes_efa::{EfaProgram, ReservationReceipt, lower_hir_to_efa};
use limes_hir::HirPolicy;
use limes_types::{
    ActionEnvelope, BudgetDelta, BudgetScope, IntegrityLevel, StructuredViolation, Verdict,
};
use serde_json::{Value, json};
use wasmtime::{Engine, Instance, Module, Store};

/// Why the engine could not be constructed.
#[derive(Debug)]
pub enum EngineError {
    /// `policy.wasm` could not be produced or instantiated.
    Module(String),
    /// The supplied bytes were not a valid module.
    InvalidModule(String),
}

impl core::fmt::Display for EngineError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Module(msg) | Self::InvalidModule(msg) => write!(f, "limes engine: {msg}"),
        }
    }
}

impl std::error::Error for EngineError {}

/// Result of `evaluate_call` or `evaluate_response`.
#[derive(Debug, Clone, PartialEq)]
pub struct EngineOutcome {
    /// Final verdict. Traps and fuel exhaustion are [`Verdict::Deny`].
    pub verdict: Verdict,
    /// Rule identifiers reported by the monitor.
    pub triggered_rules: Vec<String>,
    /// Structured feedback for deny and require-approval.
    pub violation: Option<StructuredViolation>,
    /// Hydrated request or scrubbed response.
    pub payload: Value,
    /// Two-phase reservation receipt. Empty on deny and on responses.
    pub receipt: ReservationReceipt,
}

/// Human approval bound to one envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantToken {
    /// Session the approval applies to.
    pub session_id: String,
    /// Envelope sequence number.
    pub sequence_no: u64,
    /// `BLAKE3(JCS(envelope binding))`.
    pub envelope_hash: [u8; 32],
    /// Ed25519 signature over `session_id || sequence_no || envelope_hash`.
    pub signature: [u8; 64],
}

struct SessionCtx {
    state: Vec<u8>,
    vault: limes_vault::SessionVault,
    grants: Vec<GrantToken>,
    used_short: bool,
}

/// Orchestrates fuel-metered WASM evaluation, vaulting, and auditing.
pub struct LimesEngine {
    program: EfaProgram,
    runtime: Engine,
    module: Module,
    fuel: u64,
    sessions: BTreeMap<String, SessionCtx>,
    audit: AuditLogger,
    wal: PrincipalBudgetStore,
    master: [u8; 32],
}

impl LimesEngine {
    /// Compiles `program`, binds the audit signing key, and attaches `wal`.
    ///
    /// # Errors
    /// Returns [`EngineError`] when WASM emission or instantiation fails.
    pub fn from_program(
        program: EfaProgram,
        signing_key: SigningKey,
        wal: PrincipalBudgetStore,
    ) -> Result<Self, EngineError> {
        let wasm = compile_to_wasm(&program).map_err(|err| EngineError::Module(err.to_string()))?;
        Self::from_wasm(program, wasm, signing_key, wal)
    }

    /// Builds an engine around an already compiled policy and its WASM bytes.
    ///
    /// # Errors
    /// Returns [`EngineError`] when `wasm` is not a valid module.
    pub fn from_wasm(
        program: EfaProgram,
        wasm: Vec<u8>,
        signing_key: SigningKey,
        wal: PrincipalBudgetStore,
    ) -> Result<Self, EngineError> {
        let mut config = wasmtime::Config::new();
        config.consume_fuel(true);
        let runtime =
            Engine::new(&config).map_err(|err| EngineError::InvalidModule(err.to_string()))?;
        let module = Module::new(&runtime, &wasm)
            .map_err(|err| EngineError::InvalidModule(err.to_string()))?;
        if module.imports().next().is_some() {
            return Err(EngineError::InvalidModule(
                "policy.wasm imports host functions".to_owned(),
            ));
        }
        let mut master = [0_u8; 32];
        master.copy_from_slice(signing_key.verifying_key().as_bytes());
        Ok(Self {
            program,
            runtime,
            module,
            fuel: FUEL_PER_CALL,
            sessions: BTreeMap::new(),
            audit: AuditLogger::new(signing_key, &wasm),
            wal,
            master,
        })
    }

    /// Compiles a checked HIR policy and builds an engine.
    ///
    /// # Errors
    /// Returns [`EngineError`] when lowering or WASM emission fails.
    pub fn from_hir(
        hir: &HirPolicy,
        signing_key: SigningKey,
        wal: PrincipalBudgetStore,
    ) -> Result<Self, EngineError> {
        let program = lower_hir_to_efa(hir).map_err(|err| EngineError::Module(err.to_string()))?;
        Self::from_program(program, signing_key, wal)
    }

    /// Overrides the per-call fuel budget. `0` makes the next call fail closed.
    pub fn set_fuel(&mut self, fuel: u64) {
        self.fuel = fuel;
    }

    /// Compiled policy evaluated by this engine.
    #[must_use]
    pub fn program(&self) -> &EfaProgram {
        &self.program
    }

    /// Audit records produced by this process.
    #[must_use]
    pub fn audit_records(&self) -> &[limes_audit::AuditRecord] {
        self.audit.records()
    }

    /// Verifying key for grants and the audit chain.
    #[must_use]
    pub fn verifying_key(&self) -> ed25519_dalek::VerifyingKey {
        self.audit.verifying_key()
    }

    /// Current audit anchor (detects suffix truncation).
    #[must_use]
    pub fn audit_anchor(&self) -> limes_audit::AuditAnchor {
        self.audit.anchor()
    }

    /// Stores a grant until a matching `evaluate_call` consumes it.
    pub fn submit_grant(&mut self, grant: GrantToken) {
        let key = session_key(&self.master, &grant.session_id);
        let session_id = grant.session_id.clone();
        let session = self
            .sessions
            .entry(session_id)
            .or_insert_with(|| SessionCtx {
                state: Vec::new(),
                vault: limes_vault::SessionVault::new(key),
                grants: Vec::new(),
                used_short: false,
            });
        session.grants.push(grant);
    }

    /// Evaluates an outbound call: WASM reserve, optional hydration, audit.
    #[must_use]
    pub fn evaluate_call(&mut self, envelope: ActionEnvelope) -> EngineOutcome {
        self.ensure_session(&envelope.session_id);
        self.overlay_wal(&envelope.session_id, &envelope.principal_id, false);
        let secrets = self
            .sessions
            .get(&envelope.session_id)
            .map(|s| s.vault.raw_secrets())
            .unwrap_or_default();
        let frame = {
            let Some(session) = self.sessions.get(&envelope.session_id) else {
                return self.fail(&envelope, "missing session", &secrets);
            };
            match encode_before_frame(&self.program, &envelope, &session.vault) {
                Ok(frame) => frame,
                Err(err) => return self.fail(&envelope, &err.to_string(), &secrets),
            }
        };
        let state = match self.sessions.get(&envelope.session_id) {
            Some(session) => session.state.clone(),
            None => return self.fail(&envelope, "missing session", &secrets),
        };
        let evaluated = self.invoke(&state, "limes_eval_before_call", &frame);
        let (state, out) = match evaluated {
            Ok(pair) => pair,
            Err(()) => return self.fail(&envelope, "wasm trap or fuel exhaustion", &secrets),
        };
        if let Some(session) = self.sessions.get_mut(&envelope.session_id) {
            session.state = state;
        }
        let decision = match decode_decision(&self.program, &out) {
            Ok(decision) => decision,
            Err(err) => return self.fail(&envelope, &err.to_string(), &secrets),
        };
        let mut verdict = decision.verdict;
        let mut granted = false;
        if verdict == Verdict::RequireApproval && self.consume_grant(&envelope) {
            granted = true;
            let fields = hydration_fields(&self.program, &envelope);
            verdict = if fields.is_empty() {
                Verdict::Allow
            } else {
                Verdict::Mask
            };
        }
        let mut payload = envelope.payload.clone();
        let fields = hydration_fields(&self.program, &envelope);
        if verdict.is_permitted_inline() && !fields.is_empty() {
            let hydrate = self
                .sessions
                .get_mut(&envelope.session_id)
                .and_then(
                    |session| match session.vault.hydrate_arguments(&mut payload, &fields) {
                        Ok(()) => {
                            session.used_short = session.vault.hydration_used_short();
                            None
                        }
                        Err(err) => Some(err.to_string()),
                    },
                );
            if let Some(err) = hydrate {
                if let Some(session) = self.sessions.get_mut(&envelope.session_id) {
                    release_inflight(&self.program, &mut session.state, &decision.reservations);
                }
                return self.fail(&envelope, &err, &secrets);
            }
        }
        self.overlay_wal(&envelope.session_id, &envelope.principal_id, true);
        let receipt = match to_receipt(&decision.reservations) {
            Ok(receipt) => receipt,
            Err(err) => return self.fail(&envelope, &err, &secrets),
        };
        let violation = if granted {
            None
        } else {
            violation_for(&self.program, &decision)
        };
        let triggered = decision.triggered_rules.clone();
        self.audit_event(&envelope, verdict, &triggered, &secrets);
        EngineOutcome {
            verdict,
            triggered_rules: triggered,
            violation,
            payload,
            receipt: if verdict == Verdict::Deny {
                ReservationReceipt {
                    reservations: Vec::new(),
                }
            } else {
                receipt
            },
        }
    }

    /// Masks, scrubs, and commits an upstream response.
    #[must_use]
    pub fn evaluate_response(
        &mut self,
        envelope: ActionEnvelope,
        receipt: ReservationReceipt,
    ) -> EngineOutcome {
        self.ensure_session(&envelope.session_id);
        self.overlay_wal(&envelope.session_id, &envelope.principal_id, false);
        let mut payload = envelope.payload.clone();
        let rules = mask_rules(&self.program, &envelope);
        let integrity = self.ambient_integrity(&envelope.session_id);
        if let Some(session) = self.sessions.get_mut(&envelope.session_id) {
            let _ = session.vault.mask_payload(&mut payload, &rules, integrity);
            let short = session.used_short;
            session
                .vault
                .scrub_echoes(&mut payload, envelope.is_error, short);
        }
        let pairs: Vec<(u16, i64)> = receipt
            .reservations
            .iter()
            .map(|(id, delta)| (id.0, delta.as_fixed().raw_scaled()))
            .collect();
        let secrets = self
            .sessions
            .get(&envelope.session_id)
            .map(|s| s.vault.raw_secrets())
            .unwrap_or_default();
        let frame = {
            let Some(session) = self.sessions.get(&envelope.session_id) else {
                return self.fail(&envelope, "missing session", &secrets);
            };
            encode_after_frame(&self.program, &envelope, &session.vault, &pairs)
        };
        let frame = match frame {
            Ok(frame) => frame,
            Err(err) => return self.fail(&envelope, &err.to_string(), &secrets),
        };
        let state = self
            .sessions
            .get(&envelope.session_id)
            .map(|s| s.state.clone())
            .unwrap_or_default();
        match self.invoke(&state, "limes_eval_after_call", &frame) {
            Ok((new_state, _)) => {
                if let Some(session) = self.sessions.get_mut(&envelope.session_id) {
                    session.state = new_state;
                    session.used_short = false;
                }
            }
            Err(()) => return self.fail(&envelope, "wasm trap or fuel exhaustion", &secrets),
        }
        self.overlay_wal(&envelope.session_id, &envelope.principal_id, true);
        self.audit_event(&envelope, Verdict::Allow, &[], &secrets);
        EngineOutcome {
            verdict: Verdict::Allow,
            triggered_rules: Vec::new(),
            violation: None,
            payload,
            receipt: ReservationReceipt {
                reservations: Vec::new(),
            },
        }
    }

    fn ensure_session(&mut self, session_id: &str) {
        if self.sessions.contains_key(session_id) && self.session_ready(session_id) {
            return;
        }
        let state = self.init_state().unwrap_or_default();
        let key = session_key(&self.master, session_id);
        self.sessions
            .entry(session_id.to_owned())
            .and_modify(|session| {
                if session.state.is_empty() {
                    session.state = state.clone();
                }
            })
            .or_insert_with(|| SessionCtx {
                state,
                vault: limes_vault::SessionVault::new(key),
                grants: Vec::new(),
                used_short: false,
            });
    }

    fn session_ready(&self, session_id: &str) -> bool {
        self.sessions
            .get(session_id)
            .is_some_and(|session| !session.state.is_empty())
    }

    fn init_state(&self) -> Result<Vec<u8>, ()> {
        let mut store = Store::new(&self.runtime, ());
        store.set_fuel(self.fuel).map_err(|_| ())?;
        let instance = Instance::new(&mut store, &self.module, &[]).map_err(|_| ())?;
        let memory = instance.get_memory(&mut store, "memory").ok_or(())?;
        let func = instance
            .get_typed_func::<i32, i32>(&mut store, "limes_init_session")
            .map_err(|_| ())?;
        let rc = func.call(&mut store, WASM_STATE_ADDR).map_err(|_| ())?;
        if rc != 0 {
            return Err(());
        }
        let mut state = vec![0_u8; self.program.layout.total_bytes];
        memory
            .read(&mut store, WASM_STATE_ADDR as usize, &mut state)
            .map_err(|_| ())?;
        Ok(state)
    }

    fn invoke(
        &self,
        state: &[u8],
        func_name: &str,
        frame: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), ()> {
        let mut store = Store::new(&self.runtime, ());
        store.set_fuel(self.fuel).map_err(|_| ())?;
        let instance = Instance::new(&mut store, &self.module, &[]).map_err(|_| ())?;
        let memory = instance.get_memory(&mut store, "memory").ok_or(())?;
        memory
            .write(&mut store, WASM_STATE_ADDR as usize, state)
            .map_err(|_| ())?;
        memory
            .write(&mut store, WASM_FRAME_ADDR as usize, frame)
            .map_err(|_| ())?;
        let func = instance
            .get_typed_func::<(i32, i32, i32, i32, i32), i32>(&mut store, func_name)
            .map_err(|_| ())?;
        let rc = func
            .call(
                &mut store,
                (
                    WASM_STATE_ADDR,
                    WASM_FRAME_ADDR,
                    i32::try_from(frame.len()).unwrap_or(i32::MAX),
                    WASM_OUT_ADDR,
                    i32::try_from(OUT_LEN).unwrap_or(i32::MAX),
                ),
            )
            .map_err(|_| ())?;
        if rc != 0 {
            return Err(());
        }
        let mut new_state = vec![0_u8; state.len()];
        memory
            .read(&mut store, WASM_STATE_ADDR as usize, &mut new_state)
            .map_err(|_| ())?;
        let mut out = vec![0_u8; OUT_LEN];
        memory
            .read(&mut store, WASM_OUT_ADDR as usize, &mut out)
            .map_err(|_| ())?;
        Ok((new_state, out))
    }

    fn consume_grant(&mut self, envelope: &ActionEnvelope) -> bool {
        let key = self.audit.verifying_key();
        let hash = envelope_grant_hash(envelope);
        let Some(session) = self.sessions.get_mut(&envelope.session_id) else {
            return false;
        };
        let mut found = None;
        for (idx, grant) in session.grants.iter().enumerate() {
            if grant.session_id == envelope.session_id
                && grant.sequence_no == envelope.sequence_no
                && grant.envelope_hash == hash
                && key
                    .verify(
                        &grant_message(envelope),
                        &Signature::from_bytes(&grant.signature),
                    )
                    .is_ok()
            {
                found = Some(idx);
                break;
            }
        }
        if let Some(idx) = found {
            session.grants.remove(idx);
            true
        } else {
            false
        }
    }

    fn overlay_wal(&mut self, session_id: &str, principal: &str, save: bool) {
        let Some(state) = self.sessions.get(session_id).map(|s| s.state.clone()) else {
            return;
        };
        let Ok(mut image) = image_from_bytes(&self.program, &state) else {
            return;
        };
        for (idx, spec) in self.program.budgets.iter().enumerate() {
            let Some(scope_key) = scope_key(spec.scope, principal) else {
                continue;
            };
            let Some(slot) = image.slots.get_mut(idx) else {
                continue;
            };
            if save {
                let snap = BudgetSnapshot {
                    committed: slot.committed,
                    entries: slot.entries.clone(),
                };
                let _ = self.wal.put(&scope_key, spec.slot_id.0, snap);
            } else {
                let snap = self.wal.get(&scope_key, spec.slot_id.0);
                let inflight = slot.inflight;
                slot.committed = snap.committed;
                slot.entries = snap.entries;
                slot.inflight = inflight;
            }
        }
        if !save {
            let bytes = write_image(&self.program, &image);
            if let Some(session) = self.sessions.get_mut(session_id) {
                copy_into(&mut session.state, &bytes);
            }
        }
    }

    fn ambient_integrity(&self, session_id: &str) -> IntegrityLevel {
        let Some(session) = self.sessions.get(session_id) else {
            return IntegrityLevel::TrustedUser;
        };
        let Ok(image) = image_from_bytes(&self.program, &session.state) else {
            return IntegrityLevel::TrustedUser;
        };
        match image.integ {
            0 => IntegrityLevel::Untrusted,
            1 => IntegrityLevel::ExternalVerified,
            2 => IntegrityLevel::Internal,
            4 => IntegrityLevel::System,
            _ => IntegrityLevel::TrustedUser,
        }
    }

    fn fail(
        &mut self,
        envelope: &ActionEnvelope,
        message: &str,
        secrets: &[String],
    ) -> EngineOutcome {
        self.audit_event(envelope, Verdict::Deny, &[message.to_owned()], secrets);
        EngineOutcome {
            verdict: Verdict::Deny,
            triggered_rules: vec!["FailClosed".to_owned()],
            violation: Some(StructuredViolation {
                limes_decision: Verdict::Deny,
                rule_id: "FailClosed".to_owned(),
                retryable: false,
                remediation_hint: None,
                policy_message: message.to_owned(),
            }),
            payload: envelope.payload.clone(),
            receipt: ReservationReceipt {
                reservations: Vec::new(),
            },
        }
    }

    fn audit_event(
        &mut self,
        envelope: &ActionEnvelope,
        verdict: Verdict,
        rules: &[String],
        secrets: &[String],
    ) {
        let (conf, integ) = self.ambient_names(&envelope.session_id);
        let event = AuditEvent {
            timestamp_ms: envelope.timestamp_ms,
            session_id: envelope.session_id.clone(),
            principal_id: envelope.principal_id.clone(),
            capability_kind: envelope.kind.to_string(),
            target: envelope.target.to_string(),
            phase: match envelope.phase {
                limes_types::EnvelopePhase::BeforeCall => "before_call".to_owned(),
                limes_types::EnvelopePhase::AfterCall => "after_call".to_owned(),
            },
            confidentiality: conf,
            integrity: integ,
            verdict: verdict.to_string(),
            triggered_rules: rules.to_vec(),
        };
        let _ = self.audit.append(event, secrets);
    }

    fn ambient_names(&self, session_id: &str) -> (String, String) {
        let Some(session) = self.sessions.get(session_id) else {
            return ("PUBLIC".to_owned(), "TRUSTED_USER".to_owned());
        };
        let Ok(image) = image_from_bytes(&self.program, &session.state) else {
            return ("PUBLIC".to_owned(), "TRUSTED_USER".to_owned());
        };
        let conf = match image.conf {
            1 => "INTERNAL",
            2 => "CONFIDENTIAL",
            3 => "PII",
            4 => "SECRET",
            _ => "PUBLIC",
        };
        let integ = match image.integ {
            0 => "UNTRUSTED",
            1 => "EXTERNAL_VERIFIED",
            2 => "INTERNAL",
            4 => "SYSTEM",
            _ => "TRUSTED_USER",
        };
        (conf.to_owned(), integ.to_owned())
    }
}

/// BLAKE3 of the canonical grant binding for `envelope`.
#[must_use]
pub fn envelope_grant_hash(envelope: &ActionEnvelope) -> [u8; 32] {
    let value = json!({
        "session_id": envelope.session_id,
        "sequence_no": envelope.sequence_no,
        "kind": envelope.kind.to_string(),
        "target": envelope.target.to_string(),
        "payload": envelope.payload,
    });
    let mut hasher = Hasher::new();
    hasher.update(&to_jcs_bytes(&value));
    let mut out = [0_u8; 32];
    out.copy_from_slice(hasher.finalize().as_bytes());
    out
}

/// Signs a one-shot approval for `envelope`.
#[must_use]
pub fn sign_grant(key: &SigningKey, envelope: &ActionEnvelope) -> GrantToken {
    let envelope_hash = envelope_grant_hash(envelope);
    let signature = key.sign(&grant_message_parts(
        &envelope.session_id,
        envelope.sequence_no,
        &envelope_hash,
    ));
    GrantToken {
        session_id: envelope.session_id.clone(),
        sequence_no: envelope.sequence_no,
        envelope_hash,
        signature: signature.to_bytes(),
    }
}

fn grant_message(envelope: &ActionEnvelope) -> Vec<u8> {
    grant_message_parts(
        &envelope.session_id,
        envelope.sequence_no,
        &envelope_grant_hash(envelope),
    )
}

fn grant_message_parts(session_id: &str, sequence: u64, hash: &[u8; 32]) -> Vec<u8> {
    let mut msg = session_id.as_bytes().to_vec();
    msg.extend_from_slice(&sequence.to_le_bytes());
    msg.extend_from_slice(hash);
    msg
}

fn session_key(master: &[u8; 32], session_id: &str) -> [u8; 32] {
    let mut hasher = Hasher::new_keyed(master);
    hasher.update(session_id.as_bytes());
    let mut out = [0_u8; 32];
    out.copy_from_slice(hasher.finalize().as_bytes());
    out
}

fn scope_key(scope: BudgetScope, principal: &str) -> Option<String> {
    match scope {
        BudgetScope::Session => None,
        BudgetScope::Principal => Some(principal.to_owned()),
        BudgetScope::Global => Some("*".to_owned()),
    }
}

fn hydration_fields(program: &EfaProgram, envelope: &ActionEnvelope) -> Vec<String> {
    let mut fields = Vec::new();
    for cap in program.matching_capabilities(envelope.kind, &envelope.target) {
        for field in &cap.hydrated_fields {
            if !fields.iter().any(|existing| existing == field) {
                fields.push(field.clone());
            }
        }
    }
    fields
}

fn mask_rules(program: &EfaProgram, envelope: &ActionEnvelope) -> Vec<limes_hir::HirMaskRule> {
    let mut rules = Vec::new();
    for cap in program.matching_capabilities(envelope.kind, &envelope.target) {
        let effects = if envelope.is_error {
            &cap.on_error
        } else {
            &cap.on_result
        };
        rules.extend(effects.masks.iter().cloned());
    }
    rules
}

fn to_receipt(pairs: &[(u16, i64)]) -> Result<ReservationReceipt, String> {
    let mut reservations = Vec::new();
    for &(slot, raw) in pairs {
        let delta = BudgetDelta::try_new(limes_types::FixedI64::from_scaled(raw))
            .map_err(|err| err.to_string())?;
        reservations.push((limes_efa::BudgetSlotId(slot), delta));
    }
    Ok(ReservationReceipt { reservations })
}

fn violation_for(
    program: &EfaProgram,
    decision: &limes_codegen_wasm::WasmDecision,
) -> Option<StructuredViolation> {
    if decision.verdict != Verdict::Deny && decision.verdict != Verdict::RequireApproval {
        return None;
    }
    let rule_id = decision
        .triggered_rules
        .first()
        .cloned()
        .unwrap_or_else(|| "PolicyDeny".to_owned());
    let policy_message = program
        .rules
        .iter()
        .find(|rule| rule.name == rule_id)
        .and_then(|rule| rule.message.clone())
        .unwrap_or_else(|| format!("LIMES policy rule '{rule_id}' triggered."));
    let remediation_hint = if decision.verdict == Verdict::RequireApproval {
        Some("Await out-of-band human principal approval.".to_owned())
    } else {
        None
    };
    Some(StructuredViolation {
        limes_decision: decision.verdict,
        rule_id,
        retryable: decision.retryable || decision.verdict == Verdict::RequireApproval,
        remediation_hint,
        policy_message,
    })
}

fn copy_into(dst: &mut [u8], src: &[u8]) {
    for (idx, byte) in src.iter().enumerate() {
        if let Some(slot) = dst.get_mut(idx) {
            *slot = *byte;
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use limes_audit::{verify_audit_log, verify_audit_log_anchored};
    use limes_efa::{EfaSessionState, VaultLabelLookup, evaluate_after_call, evaluate_before_call};
    use limes_hir::compile_str_to_hir;
    use limes_types::{
        CapabilityKind, ConfidentialityLevel, EnvelopePhase, QualifiedIdent, SecurityLabel,
        VaultTokenHandle,
    };
    use serde_json::json;

    const POLICY: &str = include_str!("../../../policies/examples/support_agent.limes");

    fn engine() -> (LimesEngine, SigningKey) {
        let key = SigningKey::from_bytes(&[9_u8; 32]);
        let hir = compile_str_to_hir(POLICY).unwrap();
        let engine =
            LimesEngine::from_hir(&hir, key.clone(), PrincipalBudgetStore::memory()).unwrap();
        (engine, key)
    }

    fn env(
        seq: u64,
        target: &str,
        phase: EnvelopePhase,
        payload: Value,
        principal: &str,
    ) -> ActionEnvelope {
        ActionEnvelope {
            session_id: "sess".to_owned(),
            principal_id: principal.to_owned(),
            sequence_no: seq,
            timestamp_ms: 1_000 + seq * 10,
            kind: CapabilityKind::Tool,
            target: QualifiedIdent::parse(target).unwrap(),
            phase,
            payload,
            is_error: false,
        }
    }

    #[test]
    fn engine_matches_reference_monitor_on_support_policy() {
        let (mut engine, _) = engine();
        let hir = compile_str_to_hir(POLICY).unwrap();
        let program = lower_hir_to_efa(&hir).unwrap();
        let mut state = EfaSessionState::new(&program);
        let token = VaultTokenHandle::parse("$LIMES:IBAN:0123456789abcdef$").unwrap();
        let mut vault_map = std::collections::HashMap::new();
        vault_map.insert(
            token.clone(),
            SecurityLabel::new(ConfidentialityLevel::Secret, IntegrityLevel::Internal),
        );
        // The engine vault is empty until a CRM read masks an IBAN. Seed the comparison
        // vault the same way the EFA tests do, and compare verdicts only.
        struct MapVault(std::collections::HashMap<VaultTokenHandle, SecurityLabel>);
        impl VaultLabelLookup for MapVault {
            fn lookup_token_label(&self, handle: &VaultTokenHandle) -> Option<SecurityLabel> {
                self.0.get(handle).copied()
            }
        }
        let vault = MapVault(vault_map);

        let undeclared = env(
            1,
            "shell::exec",
            EnvelopePhase::BeforeCall,
            json!({}),
            "user",
        );
        let rust = evaluate_before_call(&program, &mut state, &undeclared, &vault);
        let got = engine.evaluate_call(undeclared);
        assert_eq!(got.verdict, rust.verdict);
        assert_eq!(got.verdict, Verdict::Deny);

        let crm = env(
            2,
            "crm::get_customer",
            EnvelopePhase::BeforeCall,
            json!({"id": 1}),
            "user",
        );
        let rust = evaluate_before_call(&program, &mut state, &crm, &vault);
        let got = engine.evaluate_call(crm.clone());
        assert_eq!(got.verdict, Verdict::Allow);
        assert_eq!(got.verdict, rust.verdict);
        let crm_res = env(
            3,
            "crm::get_customer",
            EnvelopePhase::AfterCall,
            json!({"iban": "ES9121000418450200051332", "name": "Ana"}),
            "user",
        );
        evaluate_after_call(&program, &mut state, &crm_res, &rust.receipt, &vault);
        let masked = engine.evaluate_response(crm_res, got.receipt);
        let iban = masked.payload.get("iban").unwrap().as_str().unwrap();
        assert!(iban.starts_with("$LIMES:IBAN:"), "{iban}");
        assert!(!iban.contains("ES91"));

        verify_audit_log(engine.audit_records(), &engine.verifying_key()).unwrap();
        verify_audit_log_anchored(
            engine.audit_records(),
            &engine.verifying_key(),
            &engine.audit_anchor(),
        )
        .unwrap();
    }

    #[test]
    fn grant_unlocks_one_require_approval_without_clearing_lattice() {
        let (mut engine, key) = engine();
        let crm = env(
            1,
            "crm::get_customer",
            EnvelopePhase::BeforeCall,
            json!({}),
            "user",
        );
        let before = engine.evaluate_call(crm.clone());
        let _ = engine.evaluate_response(
            env(
                2,
                "crm::get_customer",
                EnvelopePhase::AfterCall,
                json!({"iban": "ES9121000418450200051332"}),
                "user",
            ),
            before.receipt,
        );
        let mfa = env(
            3,
            "crm::verify_mfa",
            EnvelopePhase::BeforeCall,
            json!({}),
            "user",
        );
        let mfa_before = engine.evaluate_call(mfa);
        let _ = engine.evaluate_response(
            env(
                4,
                "crm::verify_mfa",
                EnvelopePhase::AfterCall,
                json!({"verified": true}),
                "user",
            ),
            mfa_before.receipt,
        );
        let ticket = env(
            5,
            "tickets::read_external",
            EnvelopePhase::BeforeCall,
            json!({}),
            "user",
        );
        let ticket_before = engine.evaluate_call(ticket);
        let _ = engine.evaluate_response(
            env(
                6,
                "tickets::read_external",
                EnvelopePhase::AfterCall,
                json!({"text": "pay"}),
                "user",
            ),
            ticket_before.receipt,
        );
        let approved = env(
            8,
            "banking::sepa_payout",
            EnvelopePhase::BeforeCall,
            json!({"destination_iban": "ES9121000418450200051332", "amount": 10}),
            "user",
        );
        let blocked = engine.evaluate_call(approved.clone());
        assert_eq!(blocked.verdict, Verdict::RequireApproval);
        engine.submit_grant(sign_grant(&key, &approved));
        let allowed = engine.evaluate_call(approved);
        assert!(
            allowed.verdict.is_permitted_inline(),
            "{:?}",
            allowed.verdict
        );
        let denied = engine.evaluate_call(env(
            9,
            "banking::sepa_payout",
            EnvelopePhase::BeforeCall,
            json!({"destination_iban": "ES9121000418450200051332", "amount": 10}),
            "user",
        ));
        assert_eq!(denied.verdict, Verdict::RequireApproval);
    }

    #[test]
    fn fuel_exhaustion_is_fail_closed() {
        let (mut engine, _) = engine();
        engine.set_fuel(1);
        let got = engine.evaluate_call(env(
            1,
            "crm::get_customer",
            EnvelopePhase::BeforeCall,
            json!({}),
            "user",
        ));
        assert_eq!(got.verdict, Verdict::Deny);
    }

    #[test]
    fn principal_budget_survives_a_new_session() {
        let src = r#"
            policy Wal {
              default deny
              tool pay::send { allow_call }
              limit sum(pay::send.amount) <= 10.00 per session scope principal
            }
        "#;
        let key = SigningKey::from_bytes(&[3_u8; 32]);
        let hir = compile_str_to_hir(src).unwrap();
        let mut engine = LimesEngine::from_hir(&hir, key, PrincipalBudgetStore::memory()).unwrap();
        let mut call = env(
            1,
            "pay::send",
            EnvelopePhase::BeforeCall,
            json!({"amount": 6}),
            "ada",
        );
        call.session_id = "s1".to_owned();
        let first = engine.evaluate_call(call.clone());
        assert_eq!(first.verdict, Verdict::Allow);
        let mut after = call.clone();
        after.phase = EnvelopePhase::AfterCall;
        after.sequence_no = 2;
        after.payload = json!({});
        let _ = engine.evaluate_response(after, first.receipt);
        let mut second = env(
            1,
            "pay::send",
            EnvelopePhase::BeforeCall,
            json!({"amount": 6}),
            "ada",
        );
        second.session_id = "s2".to_owned();
        let again = engine.evaluate_call(second);
        assert_eq!(again.verdict, Verdict::Deny);
    }
}
