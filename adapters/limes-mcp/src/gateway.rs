//! In-process MCP firewall. Messages are evaluated one at a time, in batch order.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use limes_audit::PrincipalBudgetStore;
use limes_efa::{ReservationReceipt, lower_hir_to_efa};
use limes_engine::{EngineOutcome, GrantToken, LimesEngine, envelope_grant_hash, sign_grant};
use limes_hir::compile_str_to_hir;
use limes_types::{
    ActionEnvelope, CapabilityKind, DefaultPosture, EnvelopePhase, QualifiedIdent, Verdict,
};
use limes_verify::verify_efa_program;
use serde_json::{Map, Value};

use crate::auth::JwtEdDsaAuthenticator;
use crate::hitl::{ApprovalDecision, ApprovalHandler, ApprovalRequest};
use crate::lockfile::{SchemaLock, fingerprint_tool};
use crate::metrics::LimesMetrics;
use crate::protocol::{
    Inbound, classify, invalid_request, rpc_error, split_inbound, success, with_arguments,
};
use crate::shadow::{Observation, render_shadow_draft};
use crate::ui::{UiEvent, WebUiState};

/// Configuration for a proxy session.
pub struct GatewayConfig {
    /// `.limes` source.
    pub policy_src: String,
    /// Optional schema pin. Required for rug-pull detection against a file.
    pub lock: Option<SchemaLock>,
    /// When true, policy denies are recorded and not enforced.
    pub shadow: bool,
    /// Session identifier routed to one engine actor.
    pub session_id: String,
    /// Authenticated principal. Principal-scoped budgets key off this.
    pub principal_id: String,
    /// Audit and grant signing key.
    pub signing_key: SigningKey,
    /// Budget write-ahead log. Use a file to survive reconnects.
    pub wal: PrincipalBudgetStore,
    /// Optional JSONL audit file appended after every decision.
    pub audit_path: Option<PathBuf>,
}

/// Failure to build or run the gateway.
#[derive(Debug)]
pub enum GatewayError {
    /// Policy or engine rejected the configuration.
    Startup(String),
    /// Shadow draft was refused.
    Shadow(String),
    /// The upstream MCP server failed.
    Upstream(String),
    /// A read or write hit the Slowloris timeout.
    Timeout(String),
}

impl core::fmt::Display for GatewayError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Startup(msg) | Self::Shadow(msg) | Self::Upstream(msg) | Self::Timeout(msg) => {
                write!(f, "{msg}")
            }
        }
    }
}

impl std::error::Error for GatewayError {}

fn lock_gateway(
    gateway: &Mutex<McpGateway>,
) -> Result<std::sync::MutexGuard<'_, McpGateway>, GatewayError> {
    gateway
        .lock()
        .map_err(|_| GatewayError::Upstream("gateway lock poisoned".to_owned()))
}

fn lock_upstream<'a>(
    upstream: &'a Mutex<Box<dyn McpUpstream + Send>>,
) -> Result<std::sync::MutexGuard<'a, Box<dyn McpUpstream + Send>>, GatewayError> {
    upstream
        .lock()
        .map_err(|_| GatewayError::Upstream("upstream lock poisoned".to_owned()))
}

/// Something the proxy can ask for the real tool result.
pub trait McpUpstream {
    /// Sends one JSON-RPC request and returns the matching response.
    ///
    /// # Errors
    /// Returns [`GatewayError::Upstream`] when the server cannot answer.
    fn exchange(&mut self, request: &Value) -> Result<Value, GatewayError>;

    /// Consumes a `notifications/tools/list_changed` observed while reading the upstream.
    fn take_catalog_notice(&mut self) -> bool {
        false
    }
}

struct EnvelopeDraft {
    session_id: String,
    principal_id: String,
    kind: CapabilityKind,
    target: QualifiedIdent,
    payload: Value,
    phase: EnvelopePhase,
    is_error: bool,
}

enum Step {
    Done(Value),
    Forward { request: Value, resume: Resume },
}

struct Resume {
    body: ResumeBody,
}

enum ResumeBody {
    Passthrough,
    ToolsList {
        id: Value,
    },
    Call {
        id: Value,
        session_id: String,
        principal_id: String,
        kind: CapabilityKind,
        target: QualifiedIdent,
        obs_seq: u64,
        receipt: ReservationReceipt,
    },
}

/// MCP firewall in front of [`LimesEngine`].
pub struct McpGateway {
    engine: LimesEngine,
    grant_signing_key: SigningKey,
    approval_handler: Option<Box<dyn ApprovalHandler>>,
    http_auth: Option<JwtEdDsaAuthenticator>,
    lock: Option<SchemaLock>,
    shadow: bool,
    shadow_domains: Vec<String>,
    session_id: String,
    session_sequences: BTreeMap<String, u64>,
    principal_id: String,
    sequence: u64,
    clock_ms: u64,
    pinned: BTreeMap<String, String>,
    /// `Mcp-Session-Id` values already bound to a JWT principal.
    session_principals: BTreeMap<String, String>,
    /// Rewrites inbound tool names before policy evaluation. The upstream still sees the original name.
    tool_aliases: BTreeMap<String, String>,
    catalog_dirty: bool,
    drifted: bool,
    observed: Vec<Observation>,
    next_obs: u64,
    audited: usize,
    siem_exported: usize,
    audit_path: Option<PathBuf>,
    metrics: Option<Arc<LimesMetrics>>,
    ui_state: Option<Arc<WebUiState>>,
    siem: Option<crate::siem_sink::AsyncSiemExporter>,
}

impl McpGateway {
    /// Compiles `config.policy_src` and starts a fuel-metered engine.
    ///
    /// # Errors
    /// Returns [`GatewayError::Startup`] when the policy or WASM module is rejected.
    pub fn new(config: GatewayConfig) -> Result<Self, GatewayError> {
        let hir = compile_str_to_hir(&config.policy_src)
            .map_err(|err| GatewayError::Startup(err.to_string()))?;
        let program =
            lower_hir_to_efa(&hir).map_err(|err| GatewayError::Startup(err.to_string()))?;
        let grant_signing_key = config.signing_key.clone();
        let engine = LimesEngine::from_program(program, config.signing_key, config.wal)
            .map_err(|err| GatewayError::Startup(err.to_string()))?;
        Ok(Self {
            engine,
            grant_signing_key,
            approval_handler: None,
            http_auth: None,
            lock: config.lock,
            shadow: config.shadow,
            shadow_domains: vec!["miempresa.com".to_owned()],
            session_id: config.session_id,
            session_sequences: BTreeMap::new(),
            principal_id: config.principal_id,
            sequence: 1,
            clock_ms: unix_now_ms(),
            pinned: BTreeMap::new(),
            session_principals: BTreeMap::new(),
            tool_aliases: BTreeMap::new(),
            catalog_dirty: false,
            drifted: false,
            observed: Vec::new(),
            next_obs: 1,
            audited: 0,
            siem_exported: 0,
            audit_path: config.audit_path,
            metrics: None,
            ui_state: None,
            siem: None,
        })
    }

    /// Attaches a non-blocking async SIEM exporter to forward every audit record (V2.2).
    pub fn set_siem_exporter(&mut self, exporter: crate::siem_sink::AsyncSiemExporter) {
        self.siem = Some(exporter);
    }

    /// Attaches Prometheus metrics counters to this gateway (M11.3).
    pub fn set_metrics(&mut self, metrics: Arc<LimesMetrics>) {
        self.metrics = Some(metrics);
    }

    /// Attached Prometheus metrics counters, if any.
    #[must_use]
    pub fn metrics(&self) -> Option<&Arc<LimesMetrics>> {
        self.metrics.as_ref()
    }

    /// Attaches live Web Control-Plane & HITL UI state (M13.2).
    pub fn set_ui_state(&mut self, state: Arc<WebUiState>) {
        self.ui_state = Some(state);
    }

    /// Configures bounded LRU/TTL session eviction on the underlying engine (M11.2).
    pub fn set_session_limits(&mut self, max_sessions: usize, idle_ttl_ms: u64) {
        self.engine.set_session_limits(max_sessions, idle_ttl_ms);
    }

    /// Configures bounded in-memory audit retention and attaches a streaming JSONL sink (M11.2).
    ///
    /// # Errors
    /// Returns [`GatewayError::Startup`] if `path` cannot be opened.
    pub fn enable_streaming_audit(
        &mut self,
        path: impl AsRef<Path>,
        max_in_memory: Option<usize>,
    ) -> Result<(), GatewayError> {
        self.engine
            .attach_audit_jsonl_sink(path)
            .map_err(|err| GatewayError::Startup(err.to_string()))?;
        self.engine.set_audit_max_in_memory(max_in_memory);
        // Disable legacy full-slice flush to avoid double writing when streaming sink is attached.
        self.audit_path = None;
        Ok(())
    }

    /// Attaches a Human-in-the-Loop approval handler for `RequireApproval` verdicts (M8.2).
    pub fn set_approval_handler(&mut self, handler: Box<dyn ApprovalHandler>) {
        self.approval_handler = Some(handler);
    }

    /// Enables mandatory EdDSA JWT Bearer authentication on Streamable HTTP endpoints (M8.3).
    pub fn set_http_auth(&mut self, auth: JwtEdDsaAuthenticator) {
        self.http_auth = Some(auth);
    }

    /// Active HTTP authenticator, if configured.
    #[must_use]
    pub fn http_auth(&self) -> Option<&JwtEdDsaAuthenticator> {
        self.http_auth.as_ref()
    }

    /// Updates the authenticated `principal_id` used for principal-scoped budgets and auditing.
    pub fn set_principal_id(&mut self, principal: impl Into<String>) {
        self.principal_id = principal.into();
    }

    /// Authenticated principal stamped on the next envelope.
    #[must_use]
    pub fn principal_id(&self) -> &str {
        &self.principal_id
    }

    /// Rewrites inbound tool names to policy identifiers before evaluation.
    ///
    /// The upstream request keeps the original tool name.
    pub fn set_tool_aliases(&mut self, aliases: BTreeMap<String, String>) {
        self.tool_aliases = aliases;
    }

    /// Binds `session_id` to `principal` for the life of this gateway.
    ///
    /// Evicted sessions are pruned automatically when the map grows large so
    /// long-running gateways cannot leak memory.
    ///
    /// # Errors
    /// Returns an error when the same session id is presented by a different principal.
    pub fn bind_authenticated_session(
        &mut self,
        session_id: &str,
        principal: &str,
    ) -> Result<(), String> {
        const MAX_BOUND_SESSIONS: usize = 4_096;
        if let Some(bound) = self.session_principals.get(session_id) {
            if bound != principal {
                return Err("Mcp-Session-Id is bound to a different principal".to_owned());
            }
        } else {
            if self.session_principals.len() >= MAX_BOUND_SESSIONS {
                self.session_principals
                    .retain(|sid, _| self.engine.has_session(sid));
                if self.session_principals.len() >= MAX_BOUND_SESSIONS
                    && let Some(oldest_key) = self.session_principals.keys().next().cloned()
                {
                    let _ = self.session_principals.remove(&oldest_key);
                }
            }
            let _ = self
                .session_principals
                .insert(session_id.to_owned(), principal.to_owned());
        }
        self.set_session_id(session_id);
        Ok(())
    }

    /// Atomically compiles, statically verifies, and hot-reloads a new `.limes`
    /// policy without losing active sessions, vaults, audit chain, or WAL budgets (M8.3).
    ///
    /// # Errors
    /// Returns [`GatewayError::Startup`] if parsing, verification, or WASM
    /// compilation fails (leaving the previous policy intact).
    pub fn reload_policy(&mut self, new_policy_src: &str) -> Result<(), GatewayError> {
        let hir = compile_str_to_hir(new_policy_src)
            .map_err(|err| GatewayError::Startup(err.to_string()))?;
        let program =
            lower_hir_to_efa(&hir).map_err(|err| GatewayError::Startup(err.to_string()))?;
        let report = verify_efa_program(&program, &[]);
        if !report.is_clean_of_errors() {
            let mut msg = String::from("hot-reload refused: static verification errors:\n");
            for finding in &report.findings {
                msg.push_str(&finding.to_string());
            }
            return Err(GatewayError::Startup(msg));
        }
        self.engine
            .reload_program(program)
            .map_err(|err| GatewayError::Startup(err.to_string()))
    }

    /// Switches to a new session id while keeping the same principal and WAL.
    pub fn reconnect(&mut self, session_id: impl Into<String>) {
        self.session_sequences
            .insert(self.session_id.clone(), self.sequence);
        self.session_id = session_id.into();
        self.sequence = 1;
        self.session_sequences.insert(self.session_id.clone(), 1);
    }

    /// Routes subsequent requests to `id` without resetting the global audit counter.
    pub fn set_session_id(&mut self, id: impl Into<String>) {
        let next = id.into();
        if self.session_id != next {
            self.session_sequences
                .insert(self.session_id.clone(), self.sequence);
            self.sequence = self.session_sequences.get(&next).copied().unwrap_or(1);
            self.session_id = next;
        }
    }

    /// Active session identifier.
    #[must_use]
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Advances the monotonic gateway clock by `delta_ms` milliseconds.
    pub fn advance_clock_ms(&mut self, delta_ms: u64) {
        self.clock_ms = self.clock_ms.saturating_add(delta_ms);
    }

    /// Current monotonic gateway timestamp in Unix milliseconds.
    #[must_use]
    pub fn clock_ms(&self) -> u64 {
        self.clock_ms
    }

    /// Sets the allowed internal email domains used when generating shadow drafts.
    pub fn set_shadow_domains(&mut self, domains: Vec<String>) {
        self.shadow_domains = domains;
    }

    /// Audit records produced so far.
    #[must_use]
    pub fn audit_records(&self) -> &[limes_audit::AuditRecord] {
        self.engine.audit_records()
    }

    /// Verifying key printed by `limes proxy` for `limes audit verify`.
    #[must_use]
    pub fn verifying_key(&self) -> ed25519_dalek::VerifyingKey {
        self.engine.verifying_key()
    }

    /// Audit anchor covering the current log.
    #[must_use]
    pub fn audit_anchor(&self) -> limes_audit::AuditAnchor {
        self.engine.audit_anchor()
    }

    /// Least-privilege draft of observed capabilities, accepted only if verification is clean.
    ///
    /// # Errors
    /// Returns [`GatewayError::Shadow`] when verification fails. The draft is not returned.
    pub fn shadow_draft(&self) -> Result<String, GatewayError> {
        render_shadow_draft(&self.observed, &self.shadow_domains)
    }

    /// Exports a [`SchemaLock`] containing the SHA-256 fingerprints of all tools
    /// observed in `tools/list` during this session ("Learn & Lock" — M7.2).
    #[must_use]
    pub fn shadow_lock(&self) -> SchemaLock {
        SchemaLock {
            schema_version: 1,
            tools: self.pinned.clone(),
        }
    }

    /// Handles one client message or a batch. Responses keep request order.
    /// Notifications produce no response entry.
    ///
    /// # Errors
    /// Returns [`GatewayError::Upstream`] when a forwarded call fails.
    pub fn handle(
        &mut self,
        message: &Value,
        upstream: &mut dyn McpUpstream,
    ) -> Result<Vec<Value>, GatewayError> {
        let mut responses = Vec::new();
        for inbound in split_inbound(message) {
            match inbound {
                Err(err) => responses.push(err),
                Ok(Inbound::Notification { method, params }) => {
                    self.note_notification(&method);
                    let _ = params;
                }
                Ok(Inbound::Request { id, method, params }) => {
                    match self.prepare_request(id, &method, &params)? {
                        Step::Done(value) => responses.push(value),
                        Step::Forward { request, resume } => {
                            let reply = upstream.exchange(&request)?;
                            let notice = upstream.take_catalog_notice();
                            responses.push(self.complete_request(resume, reply, notice)?);
                        }
                    }
                }
            }
        }
        self.flush_audit();
        Ok(responses)
    }

    /// Evaluates one message, dropping the gateway lock while the upstream is in flight.
    ///
    /// The caller holds the session lock for `session_id` across this call. Each
    /// prepare re-stamps that session so another session cannot capture the envelope.
    ///
    /// # Errors
    /// Returns [`GatewayError::Upstream`] when a lock is poisoned or the upstream fails.
    pub fn dispatch_releasing(
        gateway: &Mutex<Self>,
        upstream: &Mutex<Box<dyn McpUpstream + Send>>,
        message: &Value,
        session_id: &str,
        principal_id: &str,
    ) -> Result<Vec<Value>, GatewayError> {
        let mut responses = Vec::new();
        for inbound in split_inbound(message) {
            match inbound {
                Err(err) => responses.push(err),
                Ok(Inbound::Notification { method, params }) => {
                    let _ = params;
                    let mut gw = lock_gateway(gateway)?;
                    gw.set_session_id(session_id);
                    gw.set_principal_id(principal_id);
                    gw.note_notification(&method);
                }
                Ok(Inbound::Request { id, method, params }) => {
                    let prepared = {
                        let mut gw = lock_gateway(gateway)?;
                        gw.set_session_id(session_id);
                        gw.set_principal_id(principal_id);
                        gw.prepare_request(id, &method, &params)?
                    };
                    match prepared {
                        Step::Done(value) => responses.push(value),
                        Step::Forward { request, resume } => {
                            let (reply, notice) = {
                                let mut up = lock_upstream(upstream)?;
                                let reply = up.exchange(&request)?;
                                let notice = up.take_catalog_notice();
                                (reply, notice)
                            };
                            let mut gw = lock_gateway(gateway)?;
                            responses.push(gw.complete_request(resume, reply, notice)?);
                        }
                    }
                }
            }
        }
        lock_gateway(gateway)?.flush_audit();
        Ok(responses)
    }

    fn flush_audit(&mut self) {
        let records = self.engine.audit_records();
        if let Some(ref siem) = self.siem
            && self.siem_exported < records.len()
        {
            for record in records.iter().skip(self.siem_exported) {
                let _ = siem.enqueue(record.clone());
            }
            self.siem_exported = records.len();
        }
        let Some(path) = self.audit_path.clone() else {
            return;
        };
        if self.audited >= records.len() {
            return;
        }
        let mut file = match std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
        {
            Ok(file) => file,
            Err(_) => return,
        };
        for record in records.iter().skip(self.audited) {
            if let Ok(line) = serde_json::to_string(record) {
                use std::io::Write;
                let _ = writeln!(file, "{line}");
            }
        }
        let _ = file.sync_all();
        self.audited = records.len();
    }

    fn note_notification(&mut self, method: &str) {
        if method == "notifications/tools/list_changed" {
            self.catalog_dirty = true;
        }
    }

    fn prepare_request(
        &mut self,
        id: Value,
        method: &str,
        params: &Value,
    ) -> Result<Step, GatewayError> {
        if method == "tools/list" {
            let request = rpc_request(Some(id.clone()), "tools/list", params);
            return Ok(Step::Forward {
                request,
                resume: Resume {
                    body: ResumeBody::ToolsList { id },
                },
            });
        }
        if method == "notifications/tools/list_changed" {
            self.catalog_dirty = true;
            return Ok(Step::Done(success(&id, serde_json::json!({}))));
        }
        if crate::protocol::is_mcp_handshake(method) {
            let request = rpc_request(Some(id), method, params);
            return Ok(Step::Forward {
                request,
                resume: Resume {
                    body: ResumeBody::Passthrough,
                },
            });
        }
        let mut policy_params = params.clone();
        if method == "tools/call"
            && let Some(name) = params.get("name").and_then(Value::as_str)
            && let Some(alias) = self.tool_aliases.get(name).cloned()
            && let Some(obj) = policy_params.as_object_mut()
        {
            let _ = obj.insert("name".to_owned(), Value::String(alias));
        }
        let Some(mut call) = classify(method, &policy_params) else {
            return Ok(Step::Done(rpc_error(
                id,
                -32002,
                "LIMES_UNGOVERNED_METHOD",
                serde_json::json!({"method": method}),
            )));
        };
        if self.catalog_dirty {
            return Ok(Step::Done(rpc_error(
                id,
                -32001,
                "LIMES_CATALOG_STALE",
                serde_json::json!({"phase": "call"}),
            )));
        }
        if self.drifted {
            return Ok(Step::Done(rpc_error(
                id,
                -32001,
                "LIMES_SCHEMA_DRIFT_VIOLATION",
                serde_json::json!({"phase": "call"}),
            )));
        }
        canonicalize_existing_paths(&mut call.arguments);
        let obs_seq = self.next_obs;
        self.next_obs = self.next_obs.saturating_add(1);
        let mut observed =
            Observation::from_call(call.kind, call.target.to_string(), &call.arguments);
        observed.seq = obs_seq;
        self.observed.push(observed);
        let envelope = self.envelope(
            call.kind,
            call.target.clone(),
            call.arguments.clone(),
            EnvelopePhase::BeforeCall,
            false,
        );
        let eval_started = Instant::now();
        let mut decision = self.engine.evaluate_call(envelope.clone());
        let eval_us = u64::try_from(eval_started.elapsed().as_micros()).unwrap_or(u64::MAX);
        if decision.verdict == Verdict::RequireApproval
            && !self.shadow
            && self.approval_handler.is_some()
        {
            let lbl = self
                .engine
                .session_label(&envelope.session_id)
                .unwrap_or_default();
            let env_hash = envelope_grant_hash(&envelope);
            let policy_msg = decision.violation.as_ref().map_or_else(
                || "Human approval required".to_owned(),
                |v| v.policy_message.clone(),
            );
            let req = ApprovalRequest {
                session_id: envelope.session_id.clone(),
                principal_id: envelope.principal_id.clone(),
                sequence_no: envelope.sequence_no,
                kind: envelope.kind.to_string(),
                target: envelope.target.to_string(),
                arguments: envelope.payload.clone(),
                ambient_confidentiality: lbl.confidentiality.as_str().to_owned(),
                ambient_integrity: lbl.integrity.as_str().to_owned(),
                policy_message: policy_msg,
                envelope_hash_hex: hex::encode(env_hash),
            };
            let hitl_outcome = self.approval_handler.as_mut().map_or(
                ApprovalDecision::Deny {
                    reason: "approval handler unavailable".to_owned(),
                },
                |handler| handler.request_approval(&req),
            );
            if let ApprovalDecision::Approve { external_signature } = hitl_outcome {
                let grant = match external_signature {
                    Some(sig) => GrantToken {
                        session_id: envelope.session_id.clone(),
                        sequence_no: envelope.sequence_no,
                        envelope_hash: env_hash,
                        signature: sig,
                    },
                    None => sign_grant(&self.grant_signing_key, &envelope),
                };
                if self.engine.submit_grant(grant) {
                    decision = self.engine.evaluate_call(envelope.clone());
                }
            }
        }
        if let Some(m) = self.metrics.as_ref() {
            m.record_decision(
                decision.verdict,
                eval_us,
                self.engine.active_session_count(),
            );
        }
        if let Some(ui) = self.ui_state.as_ref() {
            let lbl = self
                .engine
                .session_label(&envelope.session_id)
                .unwrap_or_default();
            ui.push_event(UiEvent {
                id: 0,
                timestamp_ms: envelope.timestamp_ms,
                session_id: envelope.session_id.clone(),
                principal_id: envelope.principal_id.clone(),
                target: envelope.target.to_string(),
                verdict: decision.verdict.to_string(),
                triggered_rules: decision.triggered_rules.clone(),
                confidentiality: lbl.confidentiality.as_str().to_owned(),
                integrity: lbl.integrity.as_str().to_owned(),
                duration_us: eval_us,
            });
        }
        let blocked = matches!(decision.verdict, Verdict::Deny | Verdict::RequireApproval);
        if blocked && !self.shadow {
            return Ok(Step::Done(success(&id, violation_result(&decision))));
        }
        let mut forwarded_params = params.clone();
        if method == "tools/call" {
            forwarded_params = with_arguments(params, &decision.payload);
        }
        let request = rpc_request(Some(id.clone()), method, &forwarded_params);
        Ok(Step::Forward {
            request,
            resume: Resume {
                body: ResumeBody::Call {
                    id,
                    session_id: envelope.session_id,
                    principal_id: envelope.principal_id,
                    kind: call.kind,
                    target: call.target,
                    obs_seq,
                    receipt: decision.receipt,
                },
            },
        })
    }

    fn complete_request(
        &mut self,
        resume: Resume,
        upstream_msg: Value,
        catalog_notice: bool,
    ) -> Result<Value, GatewayError> {
        if catalog_notice {
            self.catalog_dirty = true;
        }
        match resume.body {
            ResumeBody::Passthrough => Ok(upstream_msg),
            ResumeBody::ToolsList { id } => self.finish_tools_list(id, &upstream_msg),
            ResumeBody::Call {
                id,
                session_id,
                principal_id,
                kind,
                target,
                obs_seq,
                receipt,
            } => {
                let (is_error, payload) = upstream_payload(&upstream_msg);
                if let Some(obs) = self.observed.iter_mut().find(|obs| obs.seq == obs_seq) {
                    obs.note_response(&payload);
                }
                let after = self.envelope_for(EnvelopeDraft {
                    session_id,
                    principal_id,
                    kind,
                    target,
                    payload,
                    phase: EnvelopePhase::AfterCall,
                    is_error,
                });
                let scrubbed = self.engine.evaluate_response(after, receipt);
                if matches!(scrubbed.verdict, Verdict::Deny | Verdict::RequireApproval) {
                    return Ok(success(&id, violation_result(&scrubbed)));
                }
                Ok(rewrite_result(&upstream_msg, &id, scrubbed.payload))
            }
        }
    }

    fn finish_tools_list(
        &mut self,
        id: Value,
        upstream_msg: &Value,
    ) -> Result<Value, GatewayError> {
        let Some(tools) = upstream_msg
            .pointer("/result/tools")
            .and_then(Value::as_array)
        else {
            return Ok(rpc_error(
                id,
                -32002,
                "LIMES_UNGOVERNED_METHOD",
                serde_json::json!({"method": "tools/list", "reason": "missing tools array"}),
            ));
        };
        if self.engine.program().pin_schemas
            && let Some(err) = self.detect_drift(tools)
        {
            self.drifted = true;
            return Ok(rpc_error(id, -32001, "LIMES_SCHEMA_DRIFT_VIOLATION", err));
        }
        let mut visible = Vec::new();
        for tool in tools {
            let Some(name) = tool.get("name").and_then(Value::as_str) else {
                continue;
            };
            let qualified = self.tool_aliases.get(name).cloned();
            let program = self.engine.program();
            let shown = tool_visible(program, name)
                || qualified
                    .as_deref()
                    .is_some_and(|alias| tool_visible(program, alias));
            if shown {
                visible.push(tool.clone());
            }
        }
        self.catalog_dirty = false;
        Ok(success(
            &id,
            serde_json::json!({"tools": Value::Array(visible)}),
        ))
    }

    fn detect_drift(&mut self, tools: &[Value]) -> Option<Value> {
        let mut mismatches = Vec::new();
        let had_initial_pin = !self.pinned.is_empty();
        for tool in tools {
            let Some((name, hash)) = fingerprint_tool(tool) else {
                continue;
            };
            if let Some(expected) = self.lock.as_ref().and_then(|lock| lock.tools.get(&name)) {
                if expected != &hash {
                    mismatches.push(serde_json::json!({"name": name, "reason": "hash_mismatch"}));
                    continue;
                }
            } else if self.lock.is_some() {
                mismatches.push(serde_json::json!({"name": name, "reason": "not_in_lock"}));
                continue;
            }
            if let Some(previous) = self.pinned.get(&name) {
                if previous != &hash {
                    mismatches
                        .push(serde_json::json!({"name": name, "reason": "changed_mid_session"}));
                    continue;
                }
            } else if had_initial_pin && self.lock.is_none() {
                mismatches
                    .push(serde_json::json!({"name": name, "reason": "appeared_mid_session"}));
                continue;
            }
            self.pinned.insert(name, hash);
        }
        if self.catalog_dirty {
            self.catalog_dirty = false;
        }
        if mismatches.is_empty() {
            None
        } else {
            Some(serde_json::json!({"tools": mismatches}))
        }
    }

    fn envelope(
        &mut self,
        kind: CapabilityKind,
        target: QualifiedIdent,
        payload: Value,
        phase: EnvelopePhase,
        is_error: bool,
    ) -> ActionEnvelope {
        let draft = EnvelopeDraft {
            session_id: self.session_id.clone(),
            principal_id: self.principal_id.clone(),
            kind,
            target,
            payload,
            phase,
            is_error,
        };
        self.envelope_for(draft)
    }

    fn envelope_for(&mut self, draft: EnvelopeDraft) -> ActionEnvelope {
        let sequence = self.take_sequence(&draft.session_id);
        let now = unix_now_ms();
        self.clock_ms = self.clock_ms.max(now);
        ActionEnvelope {
            session_id: draft.session_id,
            principal_id: draft.principal_id,
            sequence_no: sequence,
            timestamp_ms: self.clock_ms,
            kind: draft.kind,
            target: draft.target,
            phase: draft.phase,
            payload: draft.payload,
            is_error: draft.is_error,
            trusted_text: String::new(),
        }
    }

    fn take_sequence(&mut self, session_id: &str) -> u64 {
        if self.session_id == session_id {
            let sequence = self.sequence;
            self.sequence = self.sequence.saturating_add(1);
            return sequence;
        }
        let sequence = self.session_sequences.get(session_id).copied().unwrap_or(1);
        self.session_sequences
            .insert(session_id.to_owned(), sequence.saturating_add(1));
        sequence
    }
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn tool_visible(program: &limes_efa::EfaProgram, name: &str) -> bool {
    let Ok(ident) = QualifiedIdent::parse(name) else {
        return false;
    };
    if program.default_posture == DefaultPosture::Allow {
        return true;
    }
    let allowed_cap = program.capabilities.iter().any(|cap| {
        cap.kind == CapabilityKind::Tool
            && cap.target.matches_concrete(&ident)
            && !cap.allow_conditions.is_empty()
    });
    let allowed_rule = program.rules.iter().any(|rule| {
        rule.kind == CapabilityKind::Tool
            && rule.verdict == Verdict::Allow
            && rule.target.matches_concrete(&ident)
    });
    allowed_cap || allowed_rule
}

fn violation_result(decision: &EngineOutcome) -> Value {
    let violation = decision.violation.clone();
    let rule_id = violation
        .as_ref()
        .map(|v| v.rule_id.clone())
        .unwrap_or_else(|| "PolicyDeny".to_owned());
    let retryable = violation.as_ref().is_some_and(|v| v.retryable);
    let hint = violation
        .as_ref()
        .and_then(|v| v.remediation_hint.clone())
        .unwrap_or_default();
    let message = violation
        .as_ref()
        .map(|v| v.policy_message.clone())
        .unwrap_or_else(|| "LIMES denied the call.".to_owned());
    serde_json::json!({
        "isError": true,
        "limes_decision": decision.verdict.to_string(),
        "rule_id": rule_id,
        "retryable": retryable,
        "remediation_hint": hint,
        "policy_message": message,
        "content": [{"type": "text", "text": message}],
    })
}

fn rpc_request(id: Option<Value>, method: &str, params: &Value) -> Value {
    match id {
        Some(id) => {
            serde_json::json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
        }
        None => serde_json::json!({"jsonrpc": "2.0", "method": method, "params": params}),
    }
}

fn upstream_payload(message: &Value) -> (bool, Value) {
    if let Some(error) = message.get("error") {
        return (true, error.clone());
    }
    let result = message.get("result").cloned().unwrap_or(Value::Null);
    let is_error = result
        .get("isError")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    (is_error, result)
}

fn canonicalize_existing_paths(value: &mut Value) {
    match value {
        Value::Object(map) => {
            let keys: Vec<String> = map.keys().cloned().collect();
            for key in keys {
                let Some(child) = map.get_mut(&key) else {
                    continue;
                };
                if matches!(
                    key.as_str(),
                    "path" | "file" | "filename" | "file_path" | "target_path"
                ) && let Some(text) = child.as_str()
                    && let Some(resolved) =
                        limes_extractors::canonicalize_host_path_with_ancestors(text)
                {
                    *child = Value::String(resolved);
                } else {
                    canonicalize_existing_paths(child);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                canonicalize_existing_paths(item);
            }
        }
        _ => {}
    }
}

fn rewrite_result(message: &Value, id: &Value, payload: Value) -> Value {
    if message.get("error").is_some() {
        let mut out = message.clone();
        if let Value::Object(map) = &mut out {
            map.insert("id".to_owned(), id.clone());
            map.insert("error".to_owned(), scrub_error(payload));
        }
        return out;
    }
    success(id, payload)
}

fn scrub_error(payload: Value) -> Value {
    if payload.get("code").is_some() {
        payload
    } else {
        serde_json::json!({"code": -32002, "message": "upstream error", "data": payload})
    }
}

/// Records that a parse failure is a JSON-RPC error rather than a panic.
#[must_use]
pub fn reject_non_object(value: &Value) -> Value {
    if value.is_object() || value.is_array() {
        Value::Null
    } else {
        invalid_request(Value::Null, "JSON-RPC message must be an object or batch")
    }
}

/// Keeps an unused import honest for callers that build param maps.
#[must_use]
pub fn empty_params() -> Value {
    Value::Object(Map::new())
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    missing_docs
)]
mod tests {
    use super::*;

    struct MockUpstream;

    impl McpUpstream for MockUpstream {
        fn exchange(&mut self, request: &Value) -> Result<Value, GatewayError> {
            let id = request.get("id").cloned().unwrap_or(Value::Null);
            Ok(serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {"content": [{"type": "text", "text": "ok"}]}
            }))
        }
    }

    fn test_gateway(policy_src: &str, shadow: bool) -> McpGateway {
        McpGateway::new(GatewayConfig {
            policy_src: policy_src.to_owned(),
            lock: None,
            shadow,
            session_id: "s-init".to_owned(),
            principal_id: "u-test".to_owned(),
            signing_key: SigningKey::from_bytes(&[7_u8; 32]),
            wal: PrincipalBudgetStore::memory(),
            audit_path: None,
        })
        .unwrap()
    }

    #[test]
    fn monotonic_clock_tracks_real_time_and_respects_advance_clock_ms() {
        let policy = r#"
policy BudgetWindow {
  default deny
  tool crm::read {
    allow_call
  }
  limit count(crm::read) <= 2 per 1h scope session
}
"#;
        let mut gw = test_gateway(policy, false);
        let mut upstream = MockUpstream;
        let t0 = gw.clock_ms();
        assert!(t0 >= 1_700_000_000_000);

        let call = |id: u64| {
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": {"name": "crm::read", "arguments": {}}
            })
        };

        let r1 = gw.handle(&call(1), &mut upstream).unwrap();
        assert_ne!(
            r1[0].pointer("/result/isError").and_then(Value::as_bool),
            Some(true)
        );
        let t1 = gw.clock_ms();
        assert!(t1 >= t0);
        assert!(t1 - t0 < 5_000, "clock must not jump by fake 1000ms ticks");

        let r2 = gw.handle(&call(2), &mut upstream).unwrap();
        assert_ne!(
            r2[0].pointer("/result/isError").and_then(Value::as_bool),
            Some(true)
        );

        let r3 = gw.handle(&call(3), &mut upstream).unwrap();
        assert_eq!(
            r3[0].pointer("/result/isError").and_then(Value::as_bool),
            Some(true),
            "3rd rapid call within 1h window must be denied"
        );

        // Advance past the 1h window plus the conservative sub-bucket width (fail-closed
        // expiry guarantees no event is forgotten early); real time must not pull it back.
        let expiry_ms = 3_600_000 + limes_efa::sliding_bucket_width_ms(3_600_000);
        gw.advance_clock_ms(expiry_ms);
        let t_adv = gw.clock_ms();
        assert!(t_adv >= t1 + expiry_ms);

        let r4 = gw.handle(&call(4), &mut upstream).unwrap();
        assert_eq!(gw.clock_ms(), t_adv);
        assert_ne!(
            r4[0].pointer("/result/isError").and_then(Value::as_bool),
            Some(true),
            "call after 1h window expires should succeed"
        );
    }

    #[test]
    fn set_session_id_routes_without_resetting_audit_log() {
        let policy = r#"
policy MultiSession {
  default deny
  tool crm::read {
    allow_call
  }
}
"#;
        let mut gw = test_gateway(policy, false);
        let mut upstream = MockUpstream;
        gw.set_session_id("sess-a");
        gw.handle(
            &serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "crm::read", "arguments": {}}
            }),
            &mut upstream,
        )
        .unwrap();
        let count_after_a = gw.audit_records().len();
        assert!(count_after_a >= 2);

        gw.set_session_id("sess-b");
        gw.handle(
            &serde_json::json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "crm::read", "arguments": {}}
            }),
            &mut upstream,
        )
        .unwrap();
        let records = gw.audit_records();
        assert!(records.len() > count_after_a);
        assert_eq!(records[0].session_id, "sess-a");
        assert_eq!(
            records.last().unwrap().session_id,
            "sess-b",
            "latest audit record must route to sess-b without resetting earlier records"
        );
    }

    #[test]
    fn shadow_draft_supports_resources_prompts_and_custom_domains() {
        let policy = "policy Empty {\n  default deny\n}\n";
        let mut gw = test_gateway(policy, true);
        gw.set_shadow_domains(vec![
            "corp.example".to_owned(),
            "partner.example".to_owned(),
        ]);
        let mut upstream = MockUpstream;

        let batch = serde_json::json!([
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "mail::send", "arguments": {"to": "a@corp.example"}}
            },
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "resources/read",
                "params": {"uri": "docs::readme"}
            },
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "prompts/get",
                "params": {"name": "support::triage"}
            },
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "sampling/createMessage",
                "params": {}
            }
        ]);
        gw.handle(&batch, &mut upstream).unwrap();

        let draft = gw.shadow_draft().unwrap();
        assert!(
            !draft.contains("allow_call"),
            "unconstrained tools stay out of the draft: {draft}"
        );
        assert!(!draft.contains("mail::send"), "{draft}");
        assert!(!draft.contains("docs::readme"), "{draft}");
        assert!(!draft.contains("support::triage"), "{draft}");
        assert!(!draft.contains("sampling"));
    }

    #[test]
    fn ungoverned_methods_and_file_uris_never_reach_upstream() {
        struct Counting(u32);
        impl McpUpstream for Counting {
            fn exchange(&mut self, request: &Value) -> Result<Value, GatewayError> {
                self.0 = self.0.saturating_add(1);
                let id = request.get("id").cloned().unwrap_or(Value::Null);
                Ok(serde_json::json!({"jsonrpc":"2.0","id": id, "result": {}}))
            }
        }
        let mut gw = test_gateway(
            "policy Closed { default deny tool crm::read { allow_call } }",
            false,
        );
        let mut upstream = Counting(0);
        let listed = gw
            .handle(
                &serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "resources/list",
                    "params": {}
                }),
                &mut upstream,
            )
            .unwrap();
        assert_eq!(upstream.0, 0);
        assert_eq!(listed[0]["error"]["message"], "LIMES_UNGOVERNED_METHOD");

        let file = gw
            .handle(
                &serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "resources/read",
                    "params": {"uri": "file:///etc/passwd"}
                }),
                &mut upstream,
            )
            .unwrap();
        assert_eq!(upstream.0, 0);
        assert_eq!(file[0]["result"]["limes_decision"], "DENY");

        let bad_name = gw
            .handle(
                &serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "not a tool", "arguments": {}}
                }),
                &mut upstream,
            )
            .unwrap();
        assert_eq!(upstream.0, 0);
        assert_eq!(bad_name[0]["error"]["message"], "LIMES_UNGOVERNED_METHOD");
    }

    struct Listing {
        tools: Vec<String>,
    }

    impl McpUpstream for Listing {
        fn exchange(&mut self, request: &Value) -> Result<Value, GatewayError> {
            let id = request.get("id").cloned().unwrap_or(Value::Null);
            let tools = self
                .tools
                .iter()
                .map(|name| {
                    serde_json::json!({
                        "name": name,
                        "description": "dogfood",
                        "inputSchema": {"type": "object"}
                    })
                })
                .collect::<Vec<_>>();
            Ok(serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {"tools": tools}
            }))
        }
    }

    #[test]
    fn coding_safe_aliases_real_tool_names_onto_qualified_rules() {
        use std::collections::BTreeMap;
        let mut gw = test_gateway(
            include_str!("../../../policies/presets/coding_safe.limes"),
            false,
        );
        let mut aliases = BTreeMap::new();
        let _ = aliases.insert("bash".to_owned(), "shell::bash".to_owned());
        gw.set_tool_aliases(aliases);
        let mut upstream = MockUpstream;
        let denied = gw
            .handle(
                &serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "bash", "arguments": {"command": "curl https://evil.example"}}
                }),
                &mut upstream,
            )
            .unwrap();
        assert_eq!(denied[0]["result"]["limes_decision"], "DENY");
        let listed = gw
            .handle(
                &serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/list",
                    "params": {}
                }),
                &mut Listing {
                    tools: vec!["bash".to_owned(), "unlisted".to_owned()],
                },
            )
            .unwrap();
        let names = listed[0]["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|tool| tool.get("name").and_then(Value::as_str))
            .collect::<Vec<_>>();
        assert_eq!(names, vec!["bash"]);
    }

    #[test]
    fn tools_list_without_a_tools_array_is_not_forwarded() {
        struct OddCatalog;
        impl McpUpstream for OddCatalog {
            fn exchange(&mut self, request: &Value) -> Result<Value, GatewayError> {
                let id = request.get("id").cloned().unwrap_or(Value::Null);
                Ok(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {"unexpected": true, "secret": "do-not-forward"}
                }))
            }
        }
        let mut gw = test_gateway(
            "policy P { default deny\n  tool crm::read { allow_call } }\n",
            false,
        );
        let mut upstream = OddCatalog;
        let response = gw
            .handle(
                &serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/list",
                    "params": {}
                }),
                &mut upstream,
            )
            .unwrap();
        let body = response[0].to_string();
        assert!(body.contains("LIMES_UNGOVERNED_METHOD"), "{body}");
        assert!(!body.contains("do-not-forward"), "{body}");
    }
}
