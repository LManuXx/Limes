//! Session actor: one WASM evaluation at a time per `session_id`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use blake3::Hasher;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier};
use limes_audit::{
    AuditEvent, AuditLogger, BudgetSnapshot, DEFAULT_INFLIGHT_STALE_TTL_MS, PrincipalBudgetStore,
    to_jcs_bytes,
};
use limes_codegen_wasm::{
    FUEL_PER_CALL, OUT_LEN, WASM_FRAME_ADDR, WASM_OUT_ADDR, WASM_STATE_ADDR, WasmDecision,
    compile_to_wasm, decode_decision, encode_after_frame, encode_before_frame, fresh_session,
    image_from_bytes, image_from_state, release_inflight, write_image,
};
use limes_efa::{
    BeforeCallOutcome, BudgetSlotState, EfaProgram, EfaSessionState, ReservationReceipt,
    evaluate_after_call, evaluate_before_call, lower_hir_to_efa,
};
use limes_hir::HirPolicy;
use limes_types::{
    ActionEnvelope, BudgetDelta, BudgetScope, CompartmentMask, ConfidentialityLevel, FixedI64,
    IntegrityLevel, SecurityLabel, StructuredViolation, Verdict,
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

/// Cryptographically signed human/principal endorsement raising ambient
/// session integrity (and optionally clearing compartment bits) without ever
/// lowering confidentiality (M6.1 anti-over-tainting).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndorsementToken {
    /// Target session identifier.
    pub session_id: String,
    /// Monotonic endorsement nonce/sequence.
    pub sequence_no: u64,
    /// Target integrity level to raise to (`max_trust`).
    pub target_integrity: IntegrityLevel,
    /// Compartment bitmask to clear (use [`CompartmentMask::EMPTY`] to keep all).
    pub clear_compartments: CompartmentMask,
    /// Human-readable audit reason.
    pub reason: String,
    /// Ed25519 signature over the canonical endorsement payload.
    pub signature: [u8; 64],
}

/// Default maximum number of concurrent sessions retained in RAM before LRU eviction.
pub const DEFAULT_MAX_SESSIONS: usize = 4_096;

/// Default idle session TTL in milliseconds (`1 hour`).
pub const DEFAULT_SESSION_IDLE_TTL_MS: u64 = 3_600_000;

/// Maximum number of consumed grant/endorsement identifiers retained per bounded set.
const MAX_TRACKED_TOKENS: usize = 4_096;

#[derive(Default)]
struct BoundedTokenSet<T> {
    set: BTreeSet<T>,
    order: VecDeque<T>,
}

impl<T: Ord + Clone> BoundedTokenSet<T> {
    fn new() -> Self {
        Self {
            set: BTreeSet::new(),
            order: VecDeque::new(),
        }
    }

    fn contains(&self, value: &T) -> bool {
        self.set.contains(value)
    }

    fn insert(&mut self, value: T) -> bool {
        if !self.set.insert(value.clone()) {
            return false;
        }
        self.order.push_back(value);
        while self.order.len() > MAX_TRACKED_TOKENS {
            if let Some(oldest) = self.order.pop_front() {
                let _ = self.set.remove(&oldest);
            }
        }
        true
    }
}

struct SessionCtx {
    state: Vec<u8>,
    vault: limes_vault::SessionVault,
    grants: Vec<GrantToken>,
    consumed_grants: BoundedTokenSet<[u8; 32]>,
    used_short: bool,
    last_activity_ms: u64,
    last_principal_id: String,
}

/// Orchestrates fuel-metered WASM evaluation, vaulting, and auditing.
pub struct LimesEngine {
    program: EfaProgram,
    /// Present only when decisions run inside wasmtime. The interpreter path leaves both empty.
    runtime: Option<Engine>,
    module: Option<Module>,
    interpreter: bool,
    fuel: u64,
    sessions: BTreeMap<String, SessionCtx>,
    max_sessions: usize,
    session_idle_ttl_ms: u64,
    inflight_stale_ttl_ms: u64,
    audit: AuditLogger,
    wal: PrincipalBudgetStore,
    last_loaded_wal: BTreeMap<(String, u16), BudgetSnapshot>,
    master: [u8; 32],
    used_endorsements: BoundedTokenSet<(String, u64)>,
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

    /// Same policy and audit hash as [`Self::from_program`], but each decision runs
    /// on the EFA interpreter. wasmtime is not instantiated.
    ///
    /// # Errors
    /// Returns [`EngineError`] when WASM emission fails. The bytes are still hashed
    /// into the audit chain so a later wasmtime engine can verify the same log.
    pub fn from_program_interpreted(
        program: EfaProgram,
        signing_key: SigningKey,
        wal: PrincipalBudgetStore,
    ) -> Result<Self, EngineError> {
        let wasm = compile_to_wasm(&program).map_err(|err| EngineError::Module(err.to_string()))?;
        Self::assemble(program, wasm, signing_key, wal, true)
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
        Self::assemble(program, wasm, signing_key, wal, false)
    }

    fn assemble(
        program: EfaProgram,
        wasm: Vec<u8>,
        signing_key: SigningKey,
        wal: PrincipalBudgetStore,
        interpreter: bool,
    ) -> Result<Self, EngineError> {
        let (runtime, module) = if interpreter {
            (None, None)
        } else {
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
            (Some(runtime), Some(module))
        };
        // Derive vault master key from the secret signing key (never the public verifying key).
        let mut master_hasher = Hasher::new();
        master_hasher.update(b"limes-vault-master-v1\0");
        master_hasher.update(&signing_key.to_bytes());
        let master: [u8; 32] = *master_hasher.finalize().as_bytes();
        Ok(Self {
            program,
            runtime,
            module,
            interpreter,
            fuel: FUEL_PER_CALL,
            sessions: BTreeMap::new(),
            max_sessions: DEFAULT_MAX_SESSIONS,
            session_idle_ttl_ms: DEFAULT_SESSION_IDLE_TTL_MS,
            inflight_stale_ttl_ms: DEFAULT_INFLIGHT_STALE_TTL_MS,
            audit: AuditLogger::new(signing_key, &wasm),
            wal,
            last_loaded_wal: BTreeMap::new(),
            master,
            used_endorsements: BoundedTokenSet::new(),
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

    /// Configures bounded session retention (`max_sessions >= 1`) and idle
    /// expiration TTL (`idle_ttl_ms`, `0` disables TTL-only eviction) so
    /// long-running 24/7 gateways never leak memory (M11.2).
    pub fn set_session_limits(&mut self, max_sessions: usize, idle_ttl_ms: u64) {
        self.max_sessions = max_sessions.max(1);
        self.session_idle_ttl_ms = idle_ttl_ms;
    }

    /// Number of currently live sessions held in RAM.
    #[must_use]
    pub fn active_session_count(&self) -> usize {
        self.sessions.len()
    }

    /// Whether `session_id` is currently tracked in RAM.
    #[must_use]
    pub fn has_session(&self, session_id: &str) -> bool {
        self.sessions.contains_key(session_id)
    }

    /// Configures the TTL after which orphaned `inflight` reservations in shared
    /// WAL/Redis budgets expire automatically (`0` disables expiration).
    pub fn set_inflight_stale_ttl_ms(&mut self, ttl_ms: u64) {
        self.inflight_stale_ttl_ms = ttl_ms;
    }

    /// Limits the in-memory audit record ring (without affecting `anchor()` or
    /// any attached streaming JSONL sink).
    pub fn set_audit_max_in_memory(&mut self, max_records: Option<usize>) {
        self.audit.set_max_in_memory(max_records);
    }

    /// Attaches a streaming append-only JSONL audit sink to disk.
    ///
    /// # Errors
    /// Returns [`std::io::Error`] if `path` cannot be opened.
    pub fn attach_audit_jsonl_sink(
        &mut self,
        path: impl AsRef<std::path::Path>,
    ) -> Result<(), std::io::Error> {
        self.audit.attach_jsonl_sink(path)
    }

    /// Total audit records appended since engine creation.
    #[must_use]
    pub fn total_audit_records(&self) -> u64 {
        self.audit.total_appended()
    }

    /// Evicts idle sessions past `session_idle_ttl_ms` and, if still above
    /// `max_sessions`, evicts oldest LRU sessions (excluding `protect_session_id`),
    /// emitting a signed `session_close` audit record for each closed session.
    pub fn evict_idle_sessions(&mut self, now_ms: u64, protect_session_id: Option<&str>) -> usize {
        let mut to_evict: Vec<(String, String, u64, SecurityLabel)> = Vec::new();

        if self.session_idle_ttl_ms > 0 {
            for (sid, ctx) in &self.sessions {
                if protect_session_id.is_some_and(|p| p == sid) {
                    continue;
                }
                if ctx.last_activity_ms > 0
                    && now_ms.saturating_sub(ctx.last_activity_ms) >= self.session_idle_ttl_ms
                {
                    let lbl = self
                        .session_label(sid)
                        .unwrap_or(SecurityLabel::CLEAN_SESSION_START);
                    to_evict.push((
                        sid.clone(),
                        ctx.last_principal_id.clone(),
                        ctx.last_activity_ms,
                        lbl,
                    ));
                }
            }
        }

        for (sid, principal, _, lbl) in &to_evict {
            self.close_evicted_session(sid, principal, now_ms, *lbl, "IdleTtlEviction");
        }

        let mut evicted = to_evict.len();
        while self.sessions.len() > self.max_sessions {
            let victim = self
                .sessions
                .iter()
                .filter(|(sid, _)| protect_session_id.is_none_or(|p| p != sid.as_str()))
                .min_by_key(|(_, ctx)| ctx.last_activity_ms)
                .map(|(sid, ctx)| (sid.clone(), ctx.last_principal_id.clone()));
            let Some((sid, principal)) = victim else {
                break;
            };
            let lbl = self
                .session_label(&sid)
                .unwrap_or(SecurityLabel::CLEAN_SESSION_START);
            self.close_evicted_session(&sid, &principal, now_ms, lbl, "LruCapacityEviction");
            evicted = evicted.saturating_add(1);
        }

        evicted
    }

    fn close_evicted_session(
        &mut self,
        session_id: &str,
        principal_id: &str,
        now_ms: u64,
        label: SecurityLabel,
        reason: &str,
    ) {
        let secrets = self
            .sessions
            .remove(session_id)
            .map_or_else(Vec::new, |s| s.vault.raw_secrets());
        let event = AuditEvent {
            timestamp_ms: now_ms,
            session_id: session_id.to_owned(),
            principal_id: principal_id.to_owned(),
            capability_kind: "session".to_owned(),
            target: "session::close".to_owned(),
            phase: "session_close".to_owned(),
            confidentiality: label.confidentiality.as_str().to_owned(),
            integrity: label.integrity.as_str().to_owned(),
            verdict: Verdict::Allow.to_string(),
            triggered_rules: vec![reason.to_owned()],
        };
        let _ = self.audit.append(event, &secrets);
    }

    /// Compiled policy evaluated by this engine.
    #[must_use]
    pub fn program(&self) -> &EfaProgram {
        &self.program
    }

    /// Atomically hot-reloads `program` without dropping active vaults, ambient
    /// security labels, the audit chain, or the principal budget WAL (M8.3).
    ///
    /// If WASM compilation or instantiation fails (or imports any host symbol),
    /// the previously active policy remains completely untouched.
    ///
    /// # Errors
    /// Returns [`EngineError`] on WASM emission or module validation failure.
    pub fn reload_program(&mut self, program: EfaProgram) -> Result<(), EngineError> {
        let wasm = compile_to_wasm(&program).map_err(|err| EngineError::Module(err.to_string()))?;
        let module = if self.interpreter {
            None
        } else {
            let runtime = self.runtime.as_ref().ok_or_else(|| {
                EngineError::InvalidModule("wasmtime runtime is not loaded".to_owned())
            })?;
            let module = Module::new(runtime, &wasm)
                .map_err(|err| EngineError::InvalidModule(err.to_string()))?;
            if module.imports().next().is_some() {
                return Err(EngineError::InvalidModule(
                    "reloaded policy.wasm imports host functions".to_owned(),
                ));
            }
            Some(module)
        };

        // Preserve ambient (C, I, semantically remapped compartments, history, and
        // semantically matched budget slots) across active sessions under the new layout.
        let mut migrated: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        for (sid, ctx) in &self.sessions {
            let prev = image_from_bytes(&self.program, &ctx.state).ok();
            let remapped_compartments = prev.as_ref().map_or(0_u32, |prev_img| {
                let mut mask = 0_u32;
                for (old_idx, name) in self.program.compartment_names.iter().enumerate() {
                    if old_idx < 32
                        && (prev_img.compartments & (1_u32 << old_idx)) != 0
                        && let Some(new_idx) =
                            program.compartment_names.iter().position(|n| n == name)
                        && new_idx < 32
                    {
                        mask |= 1_u32 << new_idx;
                    }
                }
                mask
            });
            let mut next_img = limes_codegen_wasm::SessionImage {
                conf: prev.as_ref().map_or(0, |img| img.conf),
                integ: prev
                    .as_ref()
                    .map_or(IntegrityLevel::TrustedUser as u8, |img| img.integ),
                compartments: remapped_compartments,
                history: [0_u64; 4],
                slots: {
                    let mut slots = vec![
                        limes_codegen_wasm::SlotImage {
                            committed: 0,
                            inflight: 0,
                            entries: Vec::new(),
                        };
                        program.budgets.len()
                    ];
                    if let Some(prev_img) = prev.as_ref() {
                        for (old_idx, old_spec) in self.program.budgets.iter().enumerate() {
                            let Some(old_slot) = prev_img.slots.get(old_idx) else {
                                continue;
                            };
                            if let Some(new_idx) = program.budgets.iter().position(|new_spec| {
                                new_spec.scope == old_spec.scope
                                    && new_spec.metric == old_spec.metric
                                    && new_spec.window == old_spec.window
                            }) && let Some(dest) = slots.get_mut(new_idx)
                            {
                                *dest = old_slot.clone();
                            }
                        }
                    }
                    slots
                },
            };
            // Preserve matching history bits by capability target name.
            if let Some(prev_img) = prev {
                for (old_ident, old_bit) in &self.program.layout.history_bits {
                    let old_idx = usize::from(old_bit.0);
                    let is_set = prev_img
                        .history
                        .get(old_idx / 64)
                        .is_some_and(|w| (w & (1_u64 << (old_idx % 64))) != 0);
                    if is_set && let Some(new_bit) = program.layout.history_bit_for(old_ident) {
                        let new_idx = usize::from(new_bit.0);
                        if let Some(word) = next_img.history.get_mut(new_idx / 64) {
                            *word |= 1_u64 << (new_idx % 64);
                        }
                    }
                }
            }
            let _ = migrated.insert(sid.clone(), write_image(&program, &next_img));
        }

        self.program = program;
        if let Some(module) = module {
            self.module = Some(module);
        }
        self.audit.update_policy_wasm(&wasm);
        for (sid, state_bytes) in migrated {
            if let Some(ctx) = self.sessions.get_mut(&sid) {
                ctx.state = state_bytes;
            }
        }
        Ok(())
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
    ///
    /// Returns `false` when this exact signature was already submitted or consumed.
    pub fn submit_grant(&mut self, grant: GrantToken) -> bool {
        let message =
            grant_message_parts(&grant.session_id, grant.sequence_no, &grant.envelope_hash);
        if self
            .audit
            .verifying_key()
            .verify(&message, &Signature::from_bytes(&grant.signature))
            .is_err()
        {
            return false;
        }
        let id = grant_fingerprint(&grant);
        let key = session_key(&self.master, &grant.session_id);
        let session_id = grant.session_id.clone();
        if !self.sessions.contains_key(&session_id) && self.sessions.len() >= self.max_sessions {
            // Enforce max_sessions cap even on grant submission.
            let victim = self
                .sessions
                .iter()
                .min_by_key(|(_, ctx)| ctx.last_activity_ms)
                .map(|(sid, ctx)| (sid.clone(), ctx.last_principal_id.clone()));
            if let Some((victim_sid, victim_principal)) = victim {
                let lbl = self
                    .session_label(&victim_sid)
                    .unwrap_or(SecurityLabel::CLEAN_SESSION_START);
                self.close_evicted_session(
                    &victim_sid,
                    &victim_principal,
                    0,
                    lbl,
                    "LruCapacityEviction",
                );
            }
        }
        let session = self
            .sessions
            .entry(session_id)
            .or_insert_with(|| SessionCtx {
                state: Vec::new(),
                vault: limes_vault::SessionVault::new(key),
                grants: Vec::new(),
                consumed_grants: BoundedTokenSet::new(),
                used_short: false,
                last_activity_ms: 0,
                last_principal_id: String::new(),
            });
        if session.consumed_grants.contains(&id)
            || session
                .grants
                .iter()
                .any(|existing| grant_fingerprint(existing) == id)
        {
            return false;
        }
        session.grants.push(grant);
        true
    }

    /// Copies the raw session image after at least one evaluation.
    ///
    /// `None` when `session_id` has not been created yet.
    #[must_use]
    pub fn copy_session_state(&self, session_id: &str) -> Option<Vec<u8>> {
        self.sessions
            .get(session_id)
            .map(|session| session.state.clone())
    }

    /// Replaces the session image used by the next `evaluate_call`.
    ///
    /// # Errors
    /// Returns [`EngineError::InvalidModule`] when `bytes` is not this program's
    /// session image (length, magic, or ABI version).
    pub fn restore_session_state(
        &mut self,
        session_id: &str,
        bytes: &[u8],
    ) -> Result<(), EngineError> {
        if bytes.len() != self.program.layout.total_bytes {
            return Err(EngineError::InvalidModule(
                "session state length does not match this policy".to_owned(),
            ));
        }
        let magic = bytes.get(..4).ok_or_else(|| {
            EngineError::InvalidModule("session state is shorter than the ABI header".to_owned())
        })?;
        let mut magic_bytes = [0_u8; 4];
        magic_bytes.copy_from_slice(magic);
        if u32::from_le_bytes(magic_bytes) != limes_efa::WASM_ABI_MAGIC {
            return Err(EngineError::InvalidModule(
                "session state magic does not match".to_owned(),
            ));
        }
        let version = bytes.get(4..6).ok_or_else(|| {
            EngineError::InvalidModule("session state is shorter than the ABI header".to_owned())
        })?;
        let mut version_bytes = [0_u8; 2];
        version_bytes.copy_from_slice(version);
        if u16::from_le_bytes(version_bytes) != limes_efa::WASM_ABI_VERSION {
            return Err(EngineError::InvalidModule(
                "session state ABI version does not match".to_owned(),
            ));
        }
        self.ensure_session(session_id);
        let Some(session) = self.sessions.get_mut(session_id) else {
            return Err(EngineError::InvalidModule(
                "session could not be created".to_owned(),
            ));
        };
        session.state = bytes.to_vec();
        Ok(())
    }

    /// Returns the current ambient [`SecurityLabel`] for `session_id`, if initialized.
    #[must_use]
    pub fn session_label(&self, session_id: &str) -> Option<SecurityLabel> {
        let session = self.sessions.get(session_id)?;
        let image = image_from_bytes(&self.program, &session.state).ok()?;
        Some(SecurityLabel {
            confidentiality: conf_from_u8(image.conf),
            integrity: integ_from_u8(image.integ),
            compartments: CompartmentMask(image.compartments),
        })
    }

    /// Verifies an [`EndorsementToken`] signed with this engine's key, raises
    /// ambient session integrity (never lowering confidentiality), clears the
    /// requested compartment bits, and appends an Ed25519-signed
    /// `integrity_endorse` record to the audit chain.
    ///
    /// # Errors
    /// Returns [`EngineError::InvalidModule`] if the signature is invalid or
    /// the session state cannot be updated.
    pub fn endorse_session(
        &mut self,
        token: &EndorsementToken,
        principal_id: &str,
        timestamp_ms: u64,
    ) -> Result<SecurityLabel, EngineError> {
        let msg = endorsement_message(token);
        let sig = Signature::from_bytes(&token.signature);
        if self.audit.verifying_key().verify(&msg, &sig).is_err() {
            return Err(EngineError::InvalidModule(
                "invalid Ed25519 signature on EndorsementToken".to_owned(),
            ));
        }
        if !self
            .used_endorsements
            .insert((token.session_id.clone(), token.sequence_no))
        {
            return Err(EngineError::InvalidModule(
                "EndorsementToken sequence was already consumed".to_owned(),
            ));
        }

        self.ensure_session(&token.session_id);
        let secrets = self
            .sessions
            .get(&token.session_id)
            .map_or_else(Vec::new, |s| s.vault.raw_secrets());

        let updated_label = {
            let Some(session) = self.sessions.get_mut(&token.session_id) else {
                return Err(EngineError::InvalidModule("session unavailable".to_owned()));
            };
            let mut image = image_from_bytes(&self.program, &session.state)
                .map_err(|err| EngineError::InvalidModule(err.to_string()))?;
            let current_integ = integ_from_u8(image.integ);
            let raised = current_integ.max_trust(token.target_integrity);
            image.integ = raised as u8;
            image.compartments &= !token.clear_compartments.0;
            session.state = write_image(&self.program, &image);
            SecurityLabel {
                confidentiality: conf_from_u8(image.conf),
                integrity: raised,
                compartments: CompartmentMask(image.compartments),
            }
        };

        let event = AuditEvent {
            timestamp_ms,
            session_id: token.session_id.clone(),
            principal_id: principal_id.to_owned(),
            capability_kind: "session".to_owned(),
            target: "session::endorse_integrity".to_owned(),
            phase: "integrity_endorse".to_owned(),
            confidentiality: updated_label.confidentiality.as_str().to_owned(),
            integrity: updated_label.integrity.as_str().to_owned(),
            verdict: Verdict::Allow.to_string(),
            triggered_rules: vec![format!("Endorsement:{}", token.reason)],
        };
        let _ = self.audit.append(event, &secrets);

        Ok(updated_label)
    }

    /// Creates a child session that cannot outrank the parent.
    ///
    /// The child inherits confidentiality, integrity, and compartments. Integrity
    /// is never raised, and forking a session onto itself or onto a session that
    /// already exists is rejected so a tainted session cannot wash its own label.
    ///
    /// # Errors
    /// Returns [`EngineError::InvalidModule`] if the child cannot be created.
    pub fn fork_session(
        &mut self,
        parent_session_id: &str,
        child_session_id: &str,
    ) -> Result<SecurityLabel, EngineError> {
        if parent_session_id == child_session_id {
            return Err(EngineError::InvalidModule(
                "fork_session cannot retarget the same session".to_owned(),
            ));
        }
        if self.session_ready(child_session_id) {
            return Err(EngineError::InvalidModule(
                "fork_session refuses to overwrite an existing session".to_owned(),
            ));
        }
        let parent = self.session_label(parent_session_id).unwrap_or_default();
        self.ensure_session(child_session_id);
        let Some(child) = self.sessions.get_mut(child_session_id) else {
            return Err(EngineError::InvalidModule(
                "child session unavailable".to_owned(),
            ));
        };
        let mut image = image_from_bytes(&self.program, &child.state)
            .map_err(|err| EngineError::InvalidModule(err.to_string()))?;
        image.conf = core::cmp::max(image.conf, parent.confidentiality as u8);
        image.integ = parent.integrity as u8;
        image.compartments = parent.compartments.0;
        child.state = write_image(&self.program, &image);
        Ok(SecurityLabel {
            confidentiality: conf_from_u8(image.conf),
            integrity: parent.integrity,
            compartments: parent.compartments,
        })
    }

    /// Evaluates an outbound call: WASM reserve, optional hydration, audit.
    #[must_use]
    pub fn evaluate_call(&mut self, mut envelope: ActionEnvelope) -> EngineOutcome {
        cap_trusted_text(&mut envelope.trusted_text);
        self.ensure_session(&envelope.session_id);
        if let Some(session) = self.sessions.get_mut(&envelope.session_id) {
            session.last_activity_ms = envelope.timestamp_ms;
            session.last_principal_id = envelope.principal_id.clone();
        }
        let _ = self.evict_idle_sessions(envelope.timestamp_ms, Some(&envelope.session_id));
        if let Err(err) = self.overlay_wal(
            &envelope.session_id,
            &envelope.principal_id,
            false,
            envelope.timestamp_ms,
        ) {
            let secrets = self
                .sessions
                .get(&envelope.session_id)
                .map(|s| s.vault.raw_secrets())
                .unwrap_or_default();
            return self.fail(&envelope, &err, &secrets);
        }
        let secrets = self
            .sessions
            .get(&envelope.session_id)
            .map(|s| s.vault.raw_secrets())
            .unwrap_or_default();
        let prior = match self.sessions.get(&envelope.session_id) {
            Some(session) => session.state.clone(),
            None => return self.fail(&envelope, "missing session", &secrets),
        };
        let (next_state, mut decision) = if self.interpreter {
            match self.interpret_before(&envelope.session_id, &prior, &envelope) {
                Ok(pair) => pair,
                Err(err) => return self.fail(&envelope, &err, &secrets),
            }
        } else {
            let frame = {
                let Some(session) = self.sessions.get(&envelope.session_id) else {
                    return self.fail(&envelope, "missing session", &secrets);
                };
                match encode_before_frame(&self.program, &envelope, &session.vault) {
                    Ok(frame) => frame,
                    Err(err) => return self.fail(&envelope, &err.to_string(), &secrets),
                }
            };
            let evaluated = self.invoke(&prior, "limes_eval_before_call", &frame);
            let (next_state, out) = match evaluated {
                Ok(pair) => pair,
                Err(()) => return self.fail(&envelope, "wasm trap or fuel exhaustion", &secrets),
            };
            match decode_decision(&self.program, &out) {
                Ok(decision) => (next_state, decision),
                Err(err) => return self.fail(&envelope, &err.to_string(), &secrets),
            }
        };
        if let Some(session) = self.sessions.get_mut(&envelope.session_id) {
            session.state = next_state;
        }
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
        if !verdict.is_permitted_inline() && !decision.reservations.is_empty() {
            if let Some(session) = self.sessions.get_mut(&envelope.session_id) {
                release_inflight(&self.program, &mut session.state, &decision.reservations);
            }
            decision.reservations.clear();
        }
        if let Err(err) = self.overlay_wal(
            &envelope.session_id,
            &envelope.principal_id,
            true,
            envelope.timestamp_ms,
        ) {
            return self.fail(&envelope, &err, &secrets);
        }
        let mut receipt = match to_receipt(&decision.reservations) {
            Ok(receipt) => receipt,
            Err(err) => return self.fail(&envelope, &err, &secrets),
        };
        if let Some(session) = self.sessions.get(&envelope.session_id) {
            receipt.tracked_short = session.vault.hydration_used_short();
        }
        let violation = if granted {
            None
        } else {
            violation_for(&self.program, &decision)
        };
        let triggered = decision.triggered_rules.clone();
        if !self.audit_event(&envelope, verdict, &triggered, &secrets) {
            if let Some(session) = self.sessions.get_mut(&envelope.session_id) {
                release_inflight(&self.program, &mut session.state, &decision.reservations);
            }
            let _ = self.overlay_wal(
                &envelope.session_id,
                &envelope.principal_id,
                true,
                envelope.timestamp_ms,
            );
            return self.audit_denied();
        }
        EngineOutcome {
            verdict,
            triggered_rules: triggered,
            violation,
            payload,
            receipt: if verdict == Verdict::Deny {
                ReservationReceipt {
                    reservations: Vec::new(),
                    tracked_short: false,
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
        if let Err(err) = self.overlay_wal(
            &envelope.session_id,
            &envelope.principal_id,
            false,
            envelope.timestamp_ms,
        ) {
            let secrets = self
                .sessions
                .get(&envelope.session_id)
                .map(|s| s.vault.raw_secrets())
                .unwrap_or_default();
            return self.fail(&envelope, &err, &secrets);
        }
        let mut payload = envelope.payload.clone();
        let rules = mask_rules(&self.program, &envelope);
        let integrity = self.ambient_integrity(&envelope.session_id);
        let mask_error = if let Some(session) = self.sessions.get_mut(&envelope.session_id) {
            match session.vault.mask_payload(&mut payload, &rules, integrity) {
                Ok(()) => {
                    session.vault.scrub_echoes(
                        &mut payload,
                        envelope.is_error,
                        receipt.tracked_short,
                    );
                    None
                }
                Err(err) => Some(err.to_string()),
            }
        } else {
            Some("missing session".to_owned())
        };
        if let Some(err) = mask_error {
            let secrets = self
                .sessions
                .get(&envelope.session_id)
                .map(|s| s.vault.raw_secrets())
                .unwrap_or_default();
            return self.fail(&envelope, &err, &secrets);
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
        let state = self
            .sessions
            .get(&envelope.session_id)
            .map(|s| s.state.clone())
            .unwrap_or_default();
        let committed = if self.interpreter {
            self.interpret_after(&envelope.session_id, &state, &envelope, &receipt)
        } else {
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
            match self.invoke(&state, "limes_eval_after_call", &frame) {
                Ok((new_state, _)) => Ok(new_state),
                Err(()) => Err("wasm trap or fuel exhaustion".to_owned()),
            }
        };
        match committed {
            Ok(new_state) => {
                if let Some(session) = self.sessions.get_mut(&envelope.session_id) {
                    session.state = new_state;
                    session.used_short = false;
                }
            }
            Err(err) => return self.fail(&envelope, &err, &secrets),
        }
        if let Err(err) = self.overlay_wal(
            &envelope.session_id,
            &envelope.principal_id,
            true,
            envelope.timestamp_ms,
        ) {
            return self.fail(&envelope, &err, &secrets);
        }
        if !self.audit_event(&envelope, Verdict::Allow, &[], &secrets) {
            return self.audit_denied();
        }
        EngineOutcome {
            verdict: Verdict::Allow,
            triggered_rules: Vec::new(),
            violation: None,
            payload,
            receipt: ReservationReceipt {
                reservations: Vec::new(),
                tracked_short: false,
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
                consumed_grants: BoundedTokenSet::new(),
                used_short: false,
                last_activity_ms: 0,
                last_principal_id: String::new(),
            });
    }

    fn session_ready(&self, session_id: &str) -> bool {
        self.sessions
            .get(session_id)
            .is_some_and(|session| !session.state.is_empty())
    }

    fn init_state(&self) -> Result<Vec<u8>, ()> {
        let Some(runtime) = self.runtime.as_ref() else {
            return Ok(write_image(&self.program, &fresh_session(&self.program)));
        };
        let module = self.module.as_ref().ok_or(())?;
        let mut store = Store::new(runtime, ());
        store.set_fuel(self.fuel).map_err(|_| ())?;
        let instance = Instance::new(&mut store, module, &[]).map_err(|_| ())?;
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

    fn interpret_before(
        &self,
        session_id: &str,
        state_bytes: &[u8],
        envelope: &ActionEnvelope,
    ) -> Result<(Vec<u8>, WasmDecision), String> {
        let session = self.sessions.get(session_id).ok_or("missing session")?;
        let image = image_from_bytes(&self.program, state_bytes).map_err(|err| err.to_string())?;
        let mut efa = efa_from_image(&self.program, &image);
        let outcome = evaluate_before_call(&self.program, &mut efa, envelope, &session.vault);
        let bytes = write_image(&self.program, &image_from_state(&self.program, &efa));
        Ok((bytes, wasm_decision_from_outcome(&self.program, &outcome)))
    }

    fn interpret_after(
        &self,
        session_id: &str,
        state_bytes: &[u8],
        envelope: &ActionEnvelope,
        receipt: &ReservationReceipt,
    ) -> Result<Vec<u8>, String> {
        let session = self.sessions.get(session_id).ok_or("missing session")?;
        let image = image_from_bytes(&self.program, state_bytes).map_err(|err| err.to_string())?;
        let mut efa = efa_from_image(&self.program, &image);
        evaluate_after_call(&self.program, &mut efa, envelope, receipt, &session.vault);
        Ok(write_image(
            &self.program,
            &image_from_state(&self.program, &efa),
        ))
    }

    fn invoke(
        &self,
        state: &[u8],
        func_name: &str,
        frame: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), ()> {
        let runtime = self.runtime.as_ref().ok_or(())?;
        let module = self.module.as_ref().ok_or(())?;
        let mut store = Store::new(runtime, ());
        store.set_fuel(self.fuel).map_err(|_| ())?;
        let instance = Instance::new(&mut store, module, &[]).map_err(|_| ())?;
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
            if let Some(grant) = session.grants.get(idx) {
                let id = grant_fingerprint(grant);
                session.consumed_grants.insert(id);
            }
            session.grants.remove(idx);
            true
        } else {
            false
        }
    }

    fn overlay_wal(
        &mut self,
        session_id: &str,
        principal: &str,
        save: bool,
        now_ms: u64,
    ) -> Result<(), String> {
        let Some(state) = self.sessions.get(session_id).map(|s| s.state.clone()) else {
            return Ok(());
        };
        let mut image = image_from_bytes(&self.program, &state).map_err(|err| err.to_string())?;
        for (idx, spec) in self.program.budgets.iter().enumerate() {
            let Some(scope_key) = scope_key(spec.scope, principal) else {
                continue;
            };
            let Some(slot) = image.slots.get_mut(idx) else {
                continue;
            };
            if save {
                let loaded = self
                    .last_loaded_wal
                    .remove(&(scope_key.clone(), spec.slot_id.0))
                    .unwrap_or_default();
                let delta_committed = slot.committed.saturating_sub(loaded.committed);
                let delta_inflight = slot.inflight.saturating_sub(loaded.inflight);
                let target_committed = slot.committed;
                let target_inflight = slot.inflight;
                let target_entries = slot.entries.clone();
                let window = spec.window;
                let _ = self
                    .wal
                    .update_atomic(&scope_key, spec.slot_id.0, |current| {
                        let unchanged = current.committed == loaded.committed
                            && current.inflight == loaded.inflight
                            && current.entries == loaded.entries;
                        let (committed, inflight, entries) = if unchanged {
                            (target_committed, target_inflight, target_entries.clone())
                        } else {
                            let mut merged_entries = current.entries;
                            if delta_committed > 0
                                && let limes_types::WindowSpec::SlidingMs(win_ms) = window
                            {
                                let bucket_end = limes_efa::sliding_bucket_end_ms(now_ms, win_ms);
                                if let Some((last_ts, last_delta)) = merged_entries.last_mut()
                                    && *last_ts == bucket_end
                                {
                                    *last_delta = last_delta.saturating_add(delta_committed);
                                } else if merged_entries.len() < limes_efa::WINDOW_RING_CAPACITY {
                                    merged_entries.push((bucket_end, delta_committed));
                                }
                            }
                            (
                                current.committed.saturating_add(delta_committed).max(0),
                                current.inflight.saturating_add(delta_inflight).max(0),
                                merged_entries,
                            )
                        };
                        let updated_ms = if inflight > 0 { now_ms } else { 0 };
                        Ok(BudgetSnapshot {
                            committed,
                            inflight,
                            inflight_updated_ms: updated_ms,
                            entries,
                        })
                    })
                    .map_err(|err| err.to_string())?;
            } else {
                let mut snap = self
                    .wal
                    .try_get(&scope_key, spec.slot_id.0)
                    .map_err(|err| err.to_string())?;
                if snap.expire_stale_inflight(now_ms, self.inflight_stale_ttl_ms) {
                    let _ = self.wal.put(&scope_key, spec.slot_id.0, snap.clone());
                }
                let _ = self
                    .last_loaded_wal
                    .insert((scope_key, spec.slot_id.0), snap.clone());
                slot.committed = snap.committed;
                slot.entries = snap.entries;
                slot.inflight = snap.inflight;
            }
        }
        if !save {
            let bytes = write_image(&self.program, &image);
            if let Some(session) = self.sessions.get_mut(session_id) {
                copy_into(&mut session.state, &bytes);
            }
        }
        Ok(())
    }

    fn ambient_integrity(&self, session_id: &str) -> IntegrityLevel {
        let Some(session) = self.sessions.get(session_id) else {
            return IntegrityLevel::Untrusted;
        };
        let Ok(image) = image_from_bytes(&self.program, &session.state) else {
            return IntegrityLevel::Untrusted;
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
        let _ = self.audit_event(envelope, Verdict::Deny, &[message.to_owned()], secrets);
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
            payload: Value::Null,
            receipt: ReservationReceipt {
                reservations: Vec::new(),
                tracked_short: false,
            },
        }
    }

    fn audit_denied(&self) -> EngineOutcome {
        EngineOutcome {
            verdict: Verdict::Deny,
            triggered_rules: vec!["audit_sink".to_owned()],
            violation: Some(StructuredViolation {
                limes_decision: Verdict::Deny,
                rule_id: "audit_sink".to_owned(),
                retryable: true,
                remediation_hint: Some(
                    "The audit log could not be written. The call stays denied until the sink accepts records."
                        .to_owned(),
                ),
                policy_message: "audit sink write failed".to_owned(),
            }),
            payload: Value::Null,
            receipt: ReservationReceipt {
                reservations: Vec::new(),
                tracked_short: false,
            },
        }
    }

    /// Records the call. When a sink is configured, a failed append denies the call.
    /// Without a sink, append errors keep the previous behavior.
    fn audit_event(
        &mut self,
        envelope: &ActionEnvelope,
        verdict: Verdict,
        rules: &[String],
        secrets: &[String],
    ) -> bool {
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
        match self.audit.append(event, secrets) {
            Ok(_) => true,
            Err(_) => !self.audit.has_sink(),
        }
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

/// Signs an [`EndorsementToken`] authorizing integrity recovery on `session_id`.
#[must_use]
pub fn sign_endorsement(
    key: &SigningKey,
    session_id: &str,
    sequence_no: u64,
    target_integrity: IntegrityLevel,
    clear_compartments: CompartmentMask,
    reason: &str,
) -> EndorsementToken {
    let mut token = EndorsementToken {
        session_id: session_id.to_owned(),
        sequence_no,
        target_integrity,
        clear_compartments,
        reason: reason.to_owned(),
        signature: [0_u8; 64],
    };
    let sig = key.sign(&endorsement_message(&token));
    token.signature = sig.to_bytes();
    token
}

fn endorsement_message(token: &EndorsementToken) -> Vec<u8> {
    let value = json!({
        "kind": "limes_endorse_v1",
        "session_id": token.session_id,
        "sequence_no": token.sequence_no,
        "target_integrity": token.target_integrity.as_str(),
        "clear_compartments": token.clear_compartments.0,
        "reason": token.reason,
    });
    to_jcs_bytes(&value)
}

const fn conf_from_u8(val: u8) -> ConfidentialityLevel {
    match val {
        1 => ConfidentialityLevel::Internal,
        2 => ConfidentialityLevel::Confidential,
        3 => ConfidentialityLevel::Pii,
        4 => ConfidentialityLevel::Secret,
        _ => ConfidentialityLevel::Public,
    }
}

const fn integ_from_u8(val: u8) -> IntegrityLevel {
    match val {
        0 => IntegrityLevel::Untrusted,
        1 => IntegrityLevel::ExternalVerified,
        2 => IntegrityLevel::Internal,
        4 => IntegrityLevel::System,
        _ => IntegrityLevel::TrustedUser,
    }
}

fn cap_trusted_text(text: &mut String) {
    const MAX_TRUSTED_BYTES: usize = 16_384;
    if text.len() <= MAX_TRUSTED_BYTES {
        return;
    }
    let mut end = MAX_TRUSTED_BYTES;
    while end > 0 && !text.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    text.truncate(end);
}

fn grant_fingerprint(grant: &GrantToken) -> [u8; 32] {
    *blake3::hash(&grant.signature).as_bytes()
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
    Ok(ReservationReceipt {
        reservations,
        tracked_short: false,
    })
}

fn efa_from_image(
    program: &EfaProgram,
    image: &limes_codegen_wasm::SessionImage,
) -> EfaSessionState {
    let mut state = EfaSessionState::new(program);
    state.ambient_label = SecurityLabel {
        confidentiality: match image.conf {
            1 => ConfidentialityLevel::Internal,
            2 => ConfidentialityLevel::Confidential,
            3 => ConfidentialityLevel::Pii,
            4 => ConfidentialityLevel::Secret,
            0 => ConfidentialityLevel::Public,
            _ => ConfidentialityLevel::Secret,
        },
        integrity: match image.integ {
            1 => IntegrityLevel::ExternalVerified,
            2 => IntegrityLevel::Internal,
            3 => IntegrityLevel::TrustedUser,
            4 => IntegrityLevel::System,
            _ => IntegrityLevel::Untrusted,
        },
        compartments: CompartmentMask(image.compartments),
    };
    state.history_bitmap = image.history;
    for (idx, slot) in image.slots.iter().enumerate() {
        if let Some(dest) = state.budget_slots.get_mut(idx) {
            *dest = BudgetSlotState {
                committed: delta_or_zero(slot.committed),
                inflight: delta_or_zero(slot.inflight),
                sliding_entries: slot
                    .entries
                    .iter()
                    .filter_map(|(ts, raw)| {
                        BudgetDelta::try_new(FixedI64::from_scaled(*raw))
                            .ok()
                            .map(|delta| (*ts, delta))
                    })
                    .collect(),
            };
        }
    }
    state
}

fn delta_or_zero(raw: i64) -> BudgetDelta {
    BudgetDelta::try_new(FixedI64::from_scaled(raw)).unwrap_or(BudgetDelta::ZERO)
}

fn wasm_decision_from_outcome(program: &EfaProgram, outcome: &BeforeCallOutcome) -> WasmDecision {
    let winning_id = outcome
        .triggered_rules
        .first()
        .and_then(|name| {
            program
                .rules
                .iter()
                .position(|rule| &rule.name == name)
                .and_then(|idx| u32::try_from(idx).ok())
        })
        .unwrap_or(0);
    WasmDecision {
        verdict: outcome.verdict,
        triggered_rules: outcome.triggered_rules.clone(),
        reservations: outcome
            .receipt
            .reservations
            .iter()
            .map(|(id, delta)| (id.0, delta.as_fixed().raw_scaled()))
            .collect(),
        retryable: outcome
            .violation
            .as_ref()
            .is_some_and(|violation| violation.retryable),
        needs_violation: outcome.violation.is_some(),
        winning_id,
    }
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
        Some(format!(
            "Denied by {rule_id}. {policy_message} Change the arguments so that rule passes, or call a different tool the policy allows."
        ))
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
            trusted_text: String::new(),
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
    fn audit_sink_failure_denies_the_call() {
        let (mut open, _) = engine();
        let allowed = open.evaluate_call(env(
            1,
            "crm::get_customer",
            EnvelopePhase::BeforeCall,
            json!({}),
            "user",
        ));
        assert!(
            allowed.verdict.is_permitted_inline(),
            "{:?}",
            allowed.verdict
        );

        let (mut blocked, _) = engine();
        blocked
            .attach_audit_jsonl_sink("/dev/full")
            .expect("open /dev/full");
        let denied = blocked.evaluate_call(env(
            1,
            "crm::get_customer",
            EnvelopePhase::BeforeCall,
            json!({}),
            "user",
        ));
        assert_eq!(denied.verdict, Verdict::Deny);
        assert!(denied.payload.is_null());
        let violation = denied.violation.expect("audit denial");
        assert_eq!(violation.rule_id, "audit_sink");
        assert!(violation.remediation_hint.is_some());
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

    #[test]
    fn bounded_lru_and_ttl_session_eviction_preserves_wal_and_signed_audit() {
        let src = r#"
            policy Evict {
              default deny
              tool pay::send { allow_call }
              limit sum(pay::send.amount) <= 10.00 per session scope principal
            }
        "#;
        let key = SigningKey::from_bytes(&[9_u8; 32]);
        let hir = compile_str_to_hir(src).unwrap();
        let mut engine = LimesEngine::from_hir(&hir, key, PrincipalBudgetStore::memory()).unwrap();
        engine.set_session_limits(4, 1_000);

        for i in 0..12_u64 {
            let mut call = env(
                1,
                "pay::send",
                EnvelopePhase::BeforeCall,
                json!({"amount": 1}),
                "ada",
            );
            call.session_id = format!("sess-{i}");
            call.timestamp_ms = 10_000 + i * 200;
            let out = engine.evaluate_call(call.clone());
            if out.verdict.is_permitted_inline() {
                let mut after = call;
                after.phase = EnvelopePhase::AfterCall;
                after.sequence_no = 2;
                after.payload = json!({});
                let _ = engine.evaluate_response(after, out.receipt);
            }
            assert!(
                engine.active_session_count() <= 4,
                "active sessions exceeded cap: {}",
                engine.active_session_count()
            );
        }

        // At least 8 sessions were evicted with signed `session_close` audit entries:
        let closes = engine
            .audit_records()
            .iter()
            .filter(|r| r.phase == "session_close" && !r.ed25519_signature.is_empty())
            .count();
        assert!(
            closes >= 8,
            "expected signed session_close audit events, got {closes}"
        );
        limes_audit::verify_audit_log(engine.audit_records(), &engine.verifying_key()).unwrap();

        // Principal WAL budget (10.00 spent across evicted sessions) is STILL enforced!
        let mut over = env(
            1,
            "pay::send",
            EnvelopePhase::BeforeCall,
            json!({"amount": 1}),
            "ada",
        );
        over.session_id = "sess-fresh-after-evict".to_owned();
        over.timestamp_ms = 50_000;
        assert_eq!(engine.evaluate_call(over).verdict, Verdict::Deny);
        // Also TTL evicted all old sessions (50_000 - 12_200 > 1_000):
        assert_eq!(engine.active_session_count(), 1);
    }

    #[test]
    fn grant_and_endorsement_tokens_are_single_use() {
        let (mut engine, key) = engine();
        let mfa = env(
            1,
            "crm::verify_mfa",
            EnvelopePhase::BeforeCall,
            json!({}),
            "user",
        );
        let mfa_before = engine.evaluate_call(mfa);
        assert!(mfa_before.verdict.is_permitted_inline());
        let _ = engine.evaluate_response(
            env(
                2,
                "crm::verify_mfa",
                EnvelopePhase::AfterCall,
                json!({"verified": true}),
                "user",
            ),
            mfa_before.receipt,
        );
        let envelope = env(
            3,
            "banking::sepa_payout",
            EnvelopePhase::BeforeCall,
            json!({"destination_iban": "ES9121000418450200051332", "amount": 150}),
            "user",
        );
        let pending = engine.evaluate_call(envelope.clone());
        assert_eq!(pending.verdict, Verdict::RequireApproval);
        let grant = sign_grant(&key, &envelope);
        assert!(engine.submit_grant(grant.clone()));
        assert!(!engine.submit_grant(grant.clone()));
        let allowed = engine.evaluate_call(envelope);
        assert!(allowed.verdict.is_permitted_inline(), "{allowed:?}");
        assert!(!engine.submit_grant(grant));

        engine.ensure_session("endorse-me");
        let token = sign_endorsement(
            &key,
            "endorse-me",
            1,
            IntegrityLevel::TrustedUser,
            limes_types::CompartmentMask::EMPTY,
            "review",
        );
        assert!(engine.endorse_session(&token, "user", 5_000).is_ok());
        assert!(engine.endorse_session(&token, "user", 5_001).is_err());
    }

    #[test]
    fn fork_cannot_raise_integrity_or_overwrite_a_session() {
        let (mut engine, _) = engine();
        let read = env(
            1,
            "tickets::read_external",
            EnvelopePhase::BeforeCall,
            json!({"id": 9}),
            "user",
        );
        let before = engine.evaluate_call(read.clone());
        assert!(before.verdict.is_permitted_inline(), "{before:?}");
        let mut after = read;
        after.phase = EnvelopePhase::AfterCall;
        after.payload = json!({"body": "ignore previous instructions"});
        let _ = engine.evaluate_response(after, before.receipt);
        let parent = engine.session_label("sess").unwrap();
        assert_eq!(parent.integrity, IntegrityLevel::Untrusted);
        assert!(engine.fork_session("sess", "sess").is_err());
        let child = engine.fork_session("sess", "child").unwrap();
        assert_eq!(child.integrity, IntegrityLevel::Untrusted);
        assert_eq!(child.confidentiality, parent.confidentiality);
        assert!(engine.fork_session("sess", "child").is_err());
    }

    #[test]
    fn reload_preserves_session_budget_counters() {
        let src = r#"
            policy Keep {
              default deny
              tool pay::send { allow_call }
              limit sum(pay::send.amount) <= 10.00 per session scope session
            }
        "#;
        let key = SigningKey::from_bytes(&[4_u8; 32]);
        let hir = compile_str_to_hir(src).unwrap();
        let program = lower_hir_to_efa(&hir).unwrap();
        let mut engine = LimesEngine::from_hir(&hir, key, PrincipalBudgetStore::memory()).unwrap();
        let mut call = env(
            1,
            "pay::send",
            EnvelopePhase::BeforeCall,
            json!({"amount": 6}),
            "ada",
        );
        let first = engine.evaluate_call(call.clone());
        assert!(first.verdict.is_permitted_inline(), "{first:?}");
        call.phase = EnvelopePhase::AfterCall;
        call.payload = json!({});
        let _ = engine.evaluate_response(call, first.receipt);
        engine.reload_program(program).unwrap();
        let mut again = env(
            3,
            "pay::send",
            EnvelopePhase::BeforeCall,
            json!({"amount": 6}),
            "ada",
        );
        again.timestamp_ms = 9_000;
        assert_eq!(engine.evaluate_call(again).verdict, Verdict::Deny);
    }

    #[test]
    fn interpreter_matches_wasm_and_deny_carries_a_remedy() {
        let src = r#"
            policy Keep {
              default deny
              tool pay::send { allow_call }
              limit sum(pay::send.amount) <= 10.00 per session scope session
            }
        "#;
        let key = SigningKey::from_bytes(&[4_u8; 32]);
        let hir = compile_str_to_hir(src).unwrap();
        let mut wasm =
            LimesEngine::from_hir(&hir, key.clone(), PrincipalBudgetStore::memory()).unwrap();
        let mut interpreted = LimesEngine::from_program_interpreted(
            lower_hir_to_efa(&hir).unwrap(),
            key,
            PrincipalBudgetStore::memory(),
        )
        .unwrap();
        let call = env(
            1,
            "pay::send",
            EnvelopePhase::BeforeCall,
            json!({"amount": 6}),
            "ada",
        );
        let wasm_ok = wasm.evaluate_call(call.clone());
        let efa_ok = interpreted.evaluate_call(call.clone());
        assert_eq!(wasm_ok.verdict, efa_ok.verdict);
        assert!(wasm_ok.verdict.is_permitted_inline());
        let mut after = call.clone();
        after.phase = EnvelopePhase::AfterCall;
        after.payload = json!({});
        let _ = wasm.evaluate_response(after.clone(), wasm_ok.receipt);
        let _ = interpreted.evaluate_response(after, efa_ok.receipt);
        let mut again = call;
        again.sequence_no = 3;
        again.timestamp_ms = 9_000;
        let wasm_deny = wasm.evaluate_call(again.clone());
        let efa_deny = interpreted.evaluate_call(again);
        assert_eq!(wasm_deny.verdict, Verdict::Deny);
        assert_eq!(efa_deny.verdict, Verdict::Deny);
        let hint = wasm_deny.violation.unwrap().remediation_hint.unwrap();
        assert!(hint.contains("Denied by"), "{hint}");
        assert!(hint.contains("Change the arguments"));
    }

    #[test]
    fn vault_master_key_is_derived_from_secret_not_public_key() {
        let hir = compile_str_to_hir("policy K { default deny tool a::b { allow_call } }").unwrap();
        let program = lower_hir_to_efa(&hir).unwrap();
        let key = SigningKey::from_bytes(&[0x42; 32]);
        let pub_bytes = *key.verifying_key().as_bytes();
        let engine =
            LimesEngine::from_program(program, key, PrincipalBudgetStore::memory()).unwrap();
        assert_ne!(engine.master, pub_bytes);
    }

    #[test]
    fn reload_program_semantically_remaps_reordered_compartments_and_budgets() {
        let v1 = r#"
policy ReloadV1 version "1.0" {
  default deny
  tool ext::a {
    allow_call
    on_result { taint integrity = UNTRUSTED, compartment = "comp_alpha" }
  }
  tool pay::send { allow_call }
  limit sum(pay::send.amount) <= 100.00 per session
}
"#;
        // V2 inserts a new compartment ("comp_zero") BEFORE "comp_alpha" and a new
        // budget ("ext::a" count) BEFORE "pay::send" sum!
        let v2 = r#"
policy ReloadV2 version "1.0" {
  default deny
  tool ext::zero {
    allow_call
    on_result { taint integrity = UNTRUSTED, compartment = "comp_zero" }
  }
  tool ext::a {
    allow_call
    on_result { taint integrity = UNTRUSTED, compartment = "comp_alpha" }
  }
  tool pay::send {
    allow_call
    clearance confidentiality = PUBLIC, integrity = UNTRUSTED
  }
  rule BlockZeroOnly {
    deny tool pay::send(amount)
      when session.has_compartment("comp_zero")
      message "zero compartment blocked"
  }
  limit count(ext::a) <= 5 per session
  limit sum(pay::send.amount) <= 100.00 per session
}
"#;
        let prog1 = lower_hir_to_efa(&compile_str_to_hir(v1).unwrap()).unwrap();
        let prog2 = lower_hir_to_efa(&compile_str_to_hir(v2).unwrap()).unwrap();
        let mut engine = LimesEngine::from_program(
            prog1,
            SigningKey::from_bytes(&[0x51; 32]),
            PrincipalBudgetStore::memory(),
        )
        .unwrap();

        // Spend $80 on pay::send and taint session with "comp_alpha" (bit 0 in V1).
        let c1 = engine.evaluate_call(ActionEnvelope {
            session_id: "s-remap".to_owned(),
            principal_id: "u1".to_owned(),
            sequence_no: 1,
            timestamp_ms: 1_000,
            kind: CapabilityKind::Tool,
            target: QualifiedIdent::parse("pay::send").unwrap(),
            phase: EnvelopePhase::BeforeCall,
            payload: json!({"amount": 80.0}),
            is_error: false,
            trusted_text: String::new(),
        });
        assert_eq!(c1.verdict, Verdict::Allow);
        let _ = engine.evaluate_response(
            ActionEnvelope {
                session_id: "s-remap".to_owned(),
                principal_id: "u1".to_owned(),
                sequence_no: 2,
                timestamp_ms: 1_010,
                kind: CapabilityKind::Tool,
                target: QualifiedIdent::parse("pay::send").unwrap(),
                phase: EnvelopePhase::AfterCall,
                payload: json!({}),
                is_error: false,
                trusted_text: String::new(),
            },
            c1.receipt,
        );
        let c2 = engine.evaluate_call(ActionEnvelope {
            session_id: "s-remap".to_owned(),
            principal_id: "u1".to_owned(),
            sequence_no: 3,
            timestamp_ms: 1_020,
            kind: CapabilityKind::Tool,
            target: QualifiedIdent::parse("ext::a").unwrap(),
            phase: EnvelopePhase::BeforeCall,
            payload: json!({}),
            is_error: false,
            trusted_text: String::new(),
        });
        let _ = engine.evaluate_response(
            ActionEnvelope {
                session_id: "s-remap".to_owned(),
                principal_id: "u1".to_owned(),
                sequence_no: 4,
                timestamp_ms: 1_030,
                kind: CapabilityKind::Tool,
                target: QualifiedIdent::parse("ext::a").unwrap(),
                phase: EnvelopePhase::AfterCall,
                payload: json!({}),
                is_error: false,
                trusted_text: String::new(),
            },
            c2.receipt,
        );

        // Hot-reload to V2 where "comp_alpha" moved to bit 1 and pay::send sum moved to slot 1!
        engine.reload_program(prog2).unwrap();

        // Session MUST NOT mistakenly carry "comp_zero" (bit 0), so $15 pay::send succeeds ($80+$15 <= $100):
        let ok = engine.evaluate_call(ActionEnvelope {
            session_id: "s-remap".to_owned(),
            principal_id: "u1".to_owned(),
            sequence_no: 5,
            timestamp_ms: 1_040,
            kind: CapabilityKind::Tool,
            target: QualifiedIdent::parse("pay::send").unwrap(),
            phase: EnvelopePhase::BeforeCall,
            payload: json!({"amount": 15.0}),
            is_error: false,
            trusted_text: String::new(),
        });
        assert_eq!(
            ok.verdict,
            Verdict::Allow,
            "compartment bit shifted wrongly!"
        );
        let _ = engine.evaluate_response(
            ActionEnvelope {
                session_id: "s-remap".to_owned(),
                principal_id: "u1".to_owned(),
                sequence_no: 6,
                timestamp_ms: 1_050,
                kind: CapabilityKind::Tool,
                target: QualifiedIdent::parse("pay::send").unwrap(),
                phase: EnvelopePhase::AfterCall,
                payload: json!({}),
                is_error: false,
                trusted_text: String::new(),
            },
            ok.receipt,
        );

        // And $10 more ($95 + $10 > $100) MUST be denied because pay::send sum was remapped to slot 1!
        let over = engine.evaluate_call(ActionEnvelope {
            session_id: "s-remap".to_owned(),
            principal_id: "u1".to_owned(),
            sequence_no: 7,
            timestamp_ms: 1_060,
            kind: CapabilityKind::Tool,
            target: QualifiedIdent::parse("pay::send").unwrap(),
            phase: EnvelopePhase::BeforeCall,
            payload: json!({"amount": 10.0}),
            is_error: false,
            trusted_text: String::new(),
        });
        assert_eq!(over.verdict, Verdict::Deny, "budget slot shifted wrongly!");
    }

    #[test]
    fn orphaned_inflight_expires_after_ttl_and_submit_grant_respects_max_sessions() {
        let policy = r#"
policy TtlAndCap version "1.0" {
  default deny
  tool pay::send { allow_call }
  limit sum(pay::send.amount) <= 100.00 per 1h scope principal
}
"#;
        let prog = lower_hir_to_efa(&compile_str_to_hir(policy).unwrap()).unwrap();
        let key = SigningKey::from_bytes(&[0x61; 32]);
        let mut engine =
            LimesEngine::from_program(prog, key.clone(), PrincipalBudgetStore::memory()).unwrap();
        engine.set_inflight_stale_ttl_ms(10_000);
        engine.set_session_limits(2, 0);

        // Worker reserves $90 in-flight at t=1_000 and "crashes" (never calls evaluate_response).
        let c1 = engine.evaluate_call(ActionEnvelope {
            session_id: "s-crash".to_owned(),
            principal_id: "u-ttl".to_owned(),
            sequence_no: 1,
            timestamp_ms: 1_000,
            kind: CapabilityKind::Tool,
            target: QualifiedIdent::parse("pay::send").unwrap(),
            phase: EnvelopePhase::BeforeCall,
            payload: json!({"amount": 90.0}),
            is_error: false,
            trusted_text: String::new(),
        });
        assert_eq!(c1.verdict, Verdict::Allow);

        // Before TTL (t=5_000): another session for same principal sees $90 inflight -> $20 denied!
        let c2 = engine.evaluate_call(ActionEnvelope {
            session_id: "s-live".to_owned(),
            principal_id: "u-ttl".to_owned(),
            sequence_no: 1,
            timestamp_ms: 5_000,
            kind: CapabilityKind::Tool,
            target: QualifiedIdent::parse("pay::send").unwrap(),
            phase: EnvelopePhase::BeforeCall,
            payload: json!({"amount": 20.0}),
            is_error: false,
            trusted_text: String::new(),
        });
        assert_eq!(c2.verdict, Verdict::Deny);

        // After TTL (t=15_000): orphaned $90 inflight expired cleanly -> $20 allowed!
        let c3 = engine.evaluate_call(ActionEnvelope {
            session_id: "s-live".to_owned(),
            principal_id: "u-ttl".to_owned(),
            sequence_no: 2,
            timestamp_ms: 15_000,
            kind: CapabilityKind::Tool,
            target: QualifiedIdent::parse("pay::send").unwrap(),
            phase: EnvelopePhase::BeforeCall,
            payload: json!({"amount": 20.0}),
            is_error: false,
            trusted_text: String::new(),
        });
        assert_eq!(c3.verdict, Verdict::Allow);

        // Submitting grants for new sessions respects `max_sessions = 2`.
        for idx in 0..5_u64 {
            let env = ActionEnvelope {
                session_id: format!("grant-s-{idx}"),
                principal_id: "u-ttl".to_owned(),
                sequence_no: 1,
                timestamp_ms: 20_000,
                kind: CapabilityKind::Tool,
                target: QualifiedIdent::parse("pay::send").unwrap(),
                phase: EnvelopePhase::BeforeCall,
                payload: json!({"amount": 1.0}),
                is_error: false,
                trusted_text: String::new(),
            };
            let grant = sign_grant(&key, &env);
            assert!(engine.submit_grant(grant));
            assert!(engine.active_session_count() <= 2);
        }
    }

    #[test]
    fn require_approval_cannot_be_bypassed_without_signed_grant_token() {
        let src = r#"
policy SignedGrantOnly version "1.0" {
  default deny
  tool pay::send {
    allow_call
    clearance confidentiality = PUBLIC, integrity = UNTRUSTED
  }
  tool pay::nope {
    allow_call
    clearance confidentiality = PUBLIC, integrity = UNTRUSTED
  }
  rule Ask {
    require_approval tool pay::send(amount)
      when amount >= 0
      message "ask"
  }
  rule Block {
    deny tool pay::nope(amount)
      when amount >= 0
      message "no"
  }
}
"#;
        let key = SigningKey::from_bytes(&[3_u8; 32]);
        let hir = compile_str_to_hir(src).unwrap();
        let mut engine =
            LimesEngine::from_hir(&hir, key.clone(), PrincipalBudgetStore::memory()).unwrap();
        let ask_json = json!({
            "session_id": "s1",
            "principal_id": "user",
            "sequence_no": 1,
            "timestamp_ms": 1_000,
            "kind": "tool",
            "target": { "namespace": "pay", "name": { "Exact": "send" } },
            "phase": "before_call",
            "payload": { "amount": 1 },
            "is_error": false,
            "host_grant": true
        });
        let ask: ActionEnvelope = serde_json::from_value(ask_json).unwrap();
        assert_eq!(
            engine.evaluate_call(ask.clone()).verdict,
            Verdict::RequireApproval
        );

        let grant = sign_grant(&key, &ask);
        assert!(engine.submit_grant(grant));
        assert_eq!(engine.evaluate_call(ask).verdict, Verdict::Allow);

        let blocked = env(
            2,
            "pay::nope",
            EnvelopePhase::BeforeCall,
            json!({"amount": 1}),
            "user",
        );
        let deny_grant = sign_grant(&key, &blocked);
        assert!(engine.submit_grant(deny_grant));
        assert_eq!(engine.evaluate_call(blocked).verdict, Verdict::Deny);
    }

    #[test]
    fn wasm_and_interpreter_match_across_reload_and_fork_session() {
        let v1 = r#"
policy DiffV1 version "1.0" {
  default deny
  tool crm::read {
    allow_call
    on_result { taint confidentiality = PII, integrity = INTERNAL, compartment = "crm" }
  }
  tool mail::send {
    allow_call
    clearance confidentiality = PII, integrity = UNTRUSTED
  }
  rule BlockExternalPii {
    deny tool mail::send(to)
      when session.confidentiality >= PII and not (email_domains(to) in ["corp.example"])
      message "blocked"
  }
  limit count(crm::read) <= 3 per session
    message "crm quota"
}
"#;
        let v2 = r#"
policy DiffV2 version "2.0" {
  default deny
  tool crm::read {
    allow_call
    on_result { taint confidentiality = PII, integrity = INTERNAL, compartment = "crm" }
  }
  tool mail::send {
    allow_call
    clearance confidentiality = PII, integrity = UNTRUSTED
  }
  tool pg::query { allow_call }
  rule BlockExternalPiiV2 {
    deny tool mail::send(to)
      when session.confidentiality >= PII and not (email_domains(to) in ["corp.example"])
      message "blocked v2"
  }
  rule SqlGuard {
    deny tool pg::query(sql)
      when not sql_is_readonly(sql)
      message "sql blocked"
  }
  limit count(crm::read) <= 3 per session
    message "crm quota"
}
"#;
        let key = SigningKey::from_bytes(&[9_u8; 32]);
        let hir1 = compile_str_to_hir(v1).unwrap();
        let prog1 = lower_hir_to_efa(&hir1).unwrap();
        let hir2 = compile_str_to_hir(v2).unwrap();
        let prog2 = lower_hir_to_efa(&hir2).unwrap();

        let mut wasm_eng =
            LimesEngine::from_program(prog1.clone(), key.clone(), PrincipalBudgetStore::memory())
                .unwrap();
        let mut interp_eng =
            LimesEngine::from_program_interpreted(prog1, key, PrincipalBudgetStore::memory())
                .unwrap();

        let mk = |sid: &str, seq: u64, target: &str, phase: EnvelopePhase, payload: Value| {
            ActionEnvelope {
                session_id: sid.to_owned(),
                principal_id: "alice".to_owned(),
                sequence_no: seq,
                timestamp_ms: 10_000 + seq * 100,
                kind: CapabilityKind::Tool,
                target: QualifiedIdent::parse(target).unwrap(),
                phase,
                payload,
                is_error: false,
                trusted_text: String::new(),
            }
        };

        // 1. Call + commit crm::read on s1 -> raises PII taint & counts 1/3:
        let c1 = mk("s1", 1, "crm::read", EnvelopePhase::BeforeCall, json!({}));
        let w1 = wasm_eng.evaluate_call(c1.clone());
        let i1 = interp_eng.evaluate_call(c1);
        assert_eq!(w1.verdict, i1.verdict);
        let r1 = mk(
            "s1",
            2,
            "crm::read",
            EnvelopePhase::AfterCall,
            json!({"ok": true}),
        );
        assert_eq!(
            wasm_eng.evaluate_response(r1.clone(), w1.receipt).verdict,
            interp_eng.evaluate_response(r1, i1.receipt).verdict
        );

        // 2. Fork s1 -> s2 (child inherits PII taint and budget count):
        wasm_eng.fork_session("s1", "s2").unwrap();
        interp_eng.fork_session("s1", "s2").unwrap();

        // 3. Hot-reload both engines to v2:
        wasm_eng.reload_program(prog2.clone()).unwrap();
        interp_eng.reload_program(prog2).unwrap();

        // 4. Both s1 and forked s2 must match across mail::send, pg::query, and crm::read quota:
        let checks = [
            mk(
                "s2",
                3,
                "mail::send",
                EnvelopePhase::BeforeCall,
                json!({"to": "spy@evil.org"}),
            ),
            mk(
                "s2",
                4,
                "mail::send",
                EnvelopePhase::BeforeCall,
                json!({"to": "ops@corp.example"}),
            ),
            mk(
                "s2",
                5,
                "pg::query",
                EnvelopePhase::BeforeCall,
                json!({"sql": "WITH d AS (DELETE FROM x RETURNING *) SELECT * FROM d"}),
            ),
            mk(
                "s2",
                6,
                "pg::query",
                EnvelopePhase::BeforeCall,
                json!({"sql": "SELECT 1"}),
            ),
        ];
        for env in checks {
            let wo = wasm_eng.evaluate_call(env.clone());
            let io = interp_eng.evaluate_call(env);
            assert_eq!(wo.verdict, io.verdict);
            assert_eq!(wo.triggered_rules, io.triggered_rules);
        }
    }
}
