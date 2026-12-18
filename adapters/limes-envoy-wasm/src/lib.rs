//! Real deployable Proxy-Wasm v0.2.1 HTTP L7 filter for Envoy and Istio
//! (`wasm32-unknown-unknown` target — M9.3 + H4 hardening).
//!
//! Enforces `.limes` policies natively inside Envoy's V8/Wasmtime sandbox with
//! **zero WASI imports**:
//! - `proxy_on_configure`: compiles `.limes` source into an `EfaProgram` (fail-closed on error).
//! - `proxy_on_http_request_body`: accumulates multi-chunk bodies up to `MAX_BODY_BYTES`,
//!   parses MCP JSON-RPC calls, evaluates `limes_efa::evaluate_before_call` with
//!   real per-session [`SessionVault`] lookup & exact-scalar hydration, blocks denied
//!   calls with HTTP 403 local response, and records two-phase reservations.
//! - `proxy_on_http_response_body`: accumulates multi-chunk response bodies, runs
//!   [`SessionVault`] masking (`mask fields`, `mask pattern`, `secrets_auto`) +
//!   anti-encoding Aho–Corasick echo scrubbing, and commits `evaluate_after_call`.
//! - `proxy_on_done`: releases orphan in-flight budget reservations and cleans per-stream state.
//! - LRU session cap (`MAX_ENVOY_SESSIONS = 1_024`): prevents WASM linear-memory OOM DoS.

use std::cell::RefCell;
use std::collections::BTreeMap;

use limes_efa::{
    EfaProgram, EfaSessionState, ReservationReceipt, evaluate_after_call, evaluate_before_call,
    lower_hir_to_efa,
};
use limes_hir::{HirMaskRule, compile_str_to_hir};
use limes_types::{
    ActionEnvelope, CapabilityKind, ConfidentialityLevel, EnvelopePhase, QualifiedIdent,
};
use limes_vault::SessionVault;
use serde_json::{Value, json};

const ACTION_CONTINUE: u32 = 0;
const ACTION_PAUSE: u32 = 1;

const BUFFER_HTTP_REQUEST_BODY: u32 = 0;
const BUFFER_HTTP_RESPONSE_BODY: u32 = 1;
const BUFFER_PLUGIN_CONFIG: u32 = 4;

const HEADER_MAP_REQUEST: u32 = 0;
const MAX_BODY_BYTES: usize = 1_048_576;
const MAX_ENVOY_SESSIONS: usize = 1_024;

#[link(wasm_import_module = "env")]
unsafe extern "C" {
    fn proxy_get_buffer_bytes(
        buffer_type: u32,
        start: usize,
        max_size: usize,
        return_buffer_data: *mut *mut u8,
        return_buffer_size: *mut usize,
    ) -> u32;

    fn proxy_get_header_map_value(
        map_type: u32,
        key_data: *const u8,
        key_size: usize,
        return_value_data: *mut *mut u8,
        return_value_size: *mut usize,
    ) -> u32;

    fn proxy_send_local_response(
        status_code: u32,
        status_code_details_data: *const u8,
        status_code_details_size: usize,
        body_data: *const u8,
        body_size: usize,
        headers_data: *const u8,
        headers_size: usize,
        grpc_status: i32,
    ) -> u32;

    fn proxy_get_current_time_nanoseconds(return_time: *mut u64) -> u32;

    fn proxy_set_buffer_bytes(
        buffer_type: u32,
        start: usize,
        length: usize,
        data: *const u8,
        data_size: usize,
    ) -> u32;
}

struct PendingCall {
    session_id: String,
    principal_id: String,
    sequence_no: u64,
    kind: CapabilityKind,
    target: QualifiedIdent,
    receipt: ReservationReceipt,
    used_short_secret: bool,
}

struct EnvoySessionEntry {
    state: EfaSessionState,
    vault: SessionVault,
    sequence_no: u64,
    last_touch: u64,
}

#[derive(Default)]
struct FilterRuntime {
    program: Option<EfaProgram>,
    filter_seed: u64,
    touch_tick: u64,
    sessions: BTreeMap<String, EnvoySessionEntry>,
    stream_sessions: BTreeMap<u32, (String, String)>,
    req_body_sizes: BTreeMap<u32, usize>,
    resp_body_sizes: BTreeMap<u32, usize>,
    pending: BTreeMap<u32, PendingCall>,
}

enum ChunkStatus {
    Pause,
    Ready(usize),
    TooLarge,
}

impl FilterRuntime {
    fn configure(&mut self, raw_text: &str, seed_ns: u64) -> Result<(), &'static str> {
        let policy_source = if let Ok(obj) = serde_json::from_str::<Value>(raw_text) {
            obj.get("policy_source")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned()
        } else {
            raw_text.to_owned()
        };
        let hir = compile_str_to_hir(&policy_source).map_err(|_| "hir compilation failed")?;
        let program = lower_hir_to_efa(&hir).map_err(|_| "efa lowering failed")?;
        self.program = Some(program);
        self.filter_seed = self.filter_seed.wrapping_add(1).wrapping_add(seed_ns);
        self.touch_tick = 0;
        self.sessions.clear();
        self.stream_sessions.clear();
        self.req_body_sizes.clear();
        self.resp_body_sizes.clear();
        self.pending.clear();
        Ok(())
    }

    fn accumulate_request_chunk(
        &mut self,
        context_id: u32,
        chunk_size: usize,
        end_of_stream: bool,
    ) -> ChunkStatus {
        let total = {
            let entry = self.req_body_sizes.entry(context_id).or_insert(0);
            *entry = entry.saturating_add(chunk_size);
            *entry
        };
        if total > MAX_BODY_BYTES {
            let _ = self.req_body_sizes.remove(&context_id);
            return ChunkStatus::TooLarge;
        }
        if !end_of_stream {
            return ChunkStatus::Pause;
        }
        let _ = self.req_body_sizes.remove(&context_id);
        ChunkStatus::Ready(total)
    }

    fn accumulate_response_chunk(
        &mut self,
        context_id: u32,
        chunk_size: usize,
        end_of_stream: bool,
    ) -> ChunkStatus {
        let total = {
            let entry = self.resp_body_sizes.entry(context_id).or_insert(0);
            *entry = entry.saturating_add(chunk_size);
            *entry
        };
        if total > MAX_BODY_BYTES {
            let _ = self.resp_body_sizes.remove(&context_id);
            return ChunkStatus::TooLarge;
        }
        if !end_of_stream {
            return ChunkStatus::Pause;
        }
        let _ = self.resp_body_sizes.remove(&context_id);
        ChunkStatus::Ready(total)
    }

    fn evict_lru_if_full(&mut self, incoming_session_id: &str) {
        if self.sessions.contains_key(incoming_session_id)
            || self.sessions.len() < MAX_ENVOY_SESSIONS
        {
            return;
        }
        let oldest_key = self
            .sessions
            .iter()
            .min_by_key(|(_, entry)| entry.last_touch)
            .map(|(k, _)| k.clone());
        if let Some(key) = oldest_key {
            let _ = self.sessions.remove(&key);
        }
    }

    fn derive_vault_key(&self, session_id: &str, now_ms: u64, tick: u64) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"limes-envoy-vault-v2:");
        hasher.update(&self.filter_seed.to_le_bytes());
        hasher.update(&now_ms.to_le_bytes());
        hasher.update(&tick.to_le_bytes());
        hasher.update(session_id.as_bytes());
        *hasher.finalize().as_bytes()
    }

    fn evaluate_request_rpc(
        &mut self,
        context_id: u32,
        rpc: &mut Value,
        now_ms: u64,
    ) -> Result<bool, (&'static str, String)> {
        let (kind, target, mut arguments) = match extract_mcp_call(rpc) {
            Ok(Extracted::Handshake) => return Ok(false),
            Ok(Extracted::Call(kind, target, arguments)) => (kind, target, arguments),
            Err(reason) => return Err(("Ungoverned", reason.to_owned())),
        };

        if self.program.is_none() {
            return Err((
                "UnconfiguredFilter",
                "LIMES Envoy filter not configured".to_owned(),
            ));
        }

        let (session_id, principal_id) = self
            .stream_sessions
            .get(&context_id)
            .cloned()
            .unwrap_or_else(|| (format!("envoy-stream-{context_id}"), "envoy".to_owned()));

        self.evict_lru_if_full(&session_id);
        self.touch_tick = self.touch_tick.saturating_add(1);
        let tick = self.touch_tick;

        if !self.sessions.contains_key(&session_id) {
            let vault_key = self.derive_vault_key(&session_id, now_ms, tick);
            let Some(program) = self.program.as_ref() else {
                return Err((
                    "UnconfiguredFilter",
                    "LIMES Envoy filter not configured".to_owned(),
                ));
            };
            let _ = self.sessions.insert(
                session_id.clone(),
                EnvoySessionEntry {
                    state: EfaSessionState::new(program),
                    vault: SessionVault::new(vault_key),
                    sequence_no: 0,
                    last_touch: tick,
                },
            );
        }

        let Some(program) = self.program.as_ref() else {
            return Err((
                "UnconfiguredFilter",
                "LIMES Envoy filter not configured".to_owned(),
            ));
        };
        let Some(entry) = self.sessions.get_mut(&session_id) else {
            return Err(("SessionError", "missing Envoy session slot".to_owned()));
        };
        entry.last_touch = tick;
        entry.sequence_no = entry.sequence_no.saturating_add(1);
        let sequence_no = entry.sequence_no;

        let envelope = ActionEnvelope {
            session_id: session_id.clone(),
            principal_id: principal_id.clone(),
            sequence_no,
            timestamp_ms: now_ms,
            kind,
            target: target.clone(),
            phase: EnvelopePhase::BeforeCall,
            payload: arguments.clone(),
            is_error: false,
            trusted_text: String::new(),
        };

        let outcome = evaluate_before_call(program, &mut entry.state, &envelope, &entry.vault);
        if !outcome.verdict.is_permitted_inline() {
            let (rule, msg) = outcome.violation.map_or_else(
                || ("PolicyDenied".to_owned(), "Denied by LIMES policy".to_owned()),
                |v| (v.rule_id, v.policy_message),
            );
            return Err(("PolicyDenied", format!("{rule}: {msg}")));
        }

        let mut mutated_request = false;
        let mut used_short_secret = false;
        if !outcome.approved_hydration_fields.is_empty() {
            let before = arguments.clone();
            if let Err(err) = entry
                .vault
                .hydrate_arguments(&mut arguments, &outcome.approved_hydration_fields)
            {
                entry.state.release_inflight_receipt(&outcome.receipt);
                return Err(("InvalidVaultHandle", err.to_string()));
            }
            used_short_secret = entry.vault.hydration_used_short();
            if arguments != before {
                if let Some(params) = rpc.get_mut("params").and_then(Value::as_object_mut)
                    && kind == CapabilityKind::Tool
                {
                    let _ = params.insert("arguments".to_owned(), arguments);
                }
                mutated_request = true;
            }
        }

        let _ = self.pending.insert(
            context_id,
            PendingCall {
                session_id,
                principal_id,
                sequence_no,
                kind,
                target,
                receipt: outcome.receipt,
                used_short_secret,
            },
        );
        Ok(mutated_request)
    }

    fn process_response_rpc(
        &mut self,
        context_id: u32,
        full_body: &mut Value,
        now_ms: u64,
    ) -> Result<(), &'static str> {
        let is_error = full_body.get("error").is_some()
            || full_body
                .pointer("/result/isError")
                .and_then(Value::as_bool)
                .unwrap_or(false);
        let mut body_value = full_body
            .get("result")
            .cloned()
            .unwrap_or_else(|| full_body.clone());

        if let Some(pending) = self.pending.remove(&context_id)
            && let Some(program) = self.program.as_ref()
            && let Some(entry) = self.sessions.get_mut(&pending.session_id)
        {
            self.touch_tick = self.touch_tick.saturating_add(1);
            entry.last_touch = self.touch_tick;

            let rules = capability_mask_rules(program, pending.kind, &pending.target, is_error);
            let integrity = entry.state.ambient_label.integrity;
            if entry
                .vault
                .mask_payload(&mut body_value, &rules, integrity)
                .is_err()
            {
                // Fail-closed: commit error transition and redact whole payload if vault capacity exceeded.
                entry.state.release_inflight_receipt(&pending.receipt);
                return Err("VaultCapacityExceeded");
            }
            if rules.is_empty() {
                // Even if the policy omits explicit mask rules, auto-mask high-confidence
                // leaked secrets so Envoy responses never leak raw credentials.
                let _ = entry.vault.mask_auto_secrets(
                    &mut body_value,
                    ConfidentialityLevel::Secret,
                    integrity,
                );
            }
            entry
                .vault
                .scrub_echoes(&mut body_value, is_error, pending.used_short_secret);

            let envelope = ActionEnvelope {
                session_id: pending.session_id,
                principal_id: pending.principal_id,
                sequence_no: pending.sequence_no,
                timestamp_ms: now_ms,
                kind: pending.kind,
                target: pending.target,
                phase: EnvelopePhase::AfterCall,
                payload: body_value.clone(),
                is_error,
                trusted_text: String::new(),
            };
            evaluate_after_call(
                program,
                &mut entry.state,
                &envelope,
                &pending.receipt,
                &entry.vault,
            );

            if full_body.get("result").is_some() {
                if let Some(obj) = full_body.as_object_mut() {
                    let _ = obj.insert("result".to_owned(), body_value);
                }
            } else {
                *full_body = body_value;
            }
        }
        redact_pan_json(full_body);
        Ok(())
    }

    fn finish_stream(&mut self, context_id: u32) {
        let _ = self.stream_sessions.remove(&context_id);
        let _ = self.req_body_sizes.remove(&context_id);
        let _ = self.resp_body_sizes.remove(&context_id);
        if let Some(pending) = self.pending.remove(&context_id)
            && let Some(entry) = self.sessions.get_mut(&pending.session_id)
        {
            entry.state.release_inflight_receipt(&pending.receipt);
        }
    }
}

fn capability_mask_rules(
    program: &EfaProgram,
    kind: CapabilityKind,
    target: &QualifiedIdent,
    is_error: bool,
) -> Vec<HirMaskRule> {
    let mut rules = Vec::new();
    for cap in &program.capabilities {
        if cap.kind == kind && cap.target.matches_concrete(target) {
            let effects = if is_error {
                &cap.on_error
            } else {
                &cap.on_result
            };
            rules.extend(effects.masks.iter().cloned());
        }
    }
    rules
}

thread_local! {
    static RUNTIME: RefCell<FilterRuntime> = RefCell::new(FilterRuntime::default());
}

/// Proxy-Wasm ABI v0.2.1 marker symbol required by Envoy.
#[unsafe(no_mangle)]
pub extern "C" fn proxy_abi_version_0_2_1() {}

/// Heap allocator exported to the Proxy-Wasm host so Envoy can copy buffers into linear memory.
#[cfg(target_arch = "wasm32")]
#[unsafe(no_mangle)]
pub extern "C" fn malloc(size: usize) -> *mut u8 {
    let mut buf = Vec::<u8>::with_capacity(size);
    let ptr = buf.as_mut_ptr();
    core::mem::forget(buf);
    ptr
}

/// Context creation hook.
#[unsafe(no_mangle)]
pub extern "C" fn proxy_on_context_create(_context_id: u32, _root_context_id: u32) {}

/// Root configuration hook: compiles `.limes` policy source from plugin configuration.
/// Returns `1` on success or `0` fail-closed on any compilation error.
#[unsafe(no_mangle)]
pub extern "C" fn proxy_on_configure(_root_context_id: u32, config_size: usize) -> u32 {
    if config_size == 0 || config_size > MAX_BODY_BYTES {
        return 0;
    }
    let Some(bytes) = read_host_buffer(BUFFER_PLUGIN_CONFIG, config_size) else {
        return 0;
    };
    let Ok(raw_text) = core::str::from_utf8(&bytes) else {
        return 0;
    };
    let seed_ns = host_time_ns();
    RUNTIME.with(|rt| {
        let mut rt = rt.borrow_mut();
        u32::from(rt.configure(raw_text, seed_ns).is_ok())
    })
}

/// Captures `mcp-session-id` header on request start.
#[unsafe(no_mangle)]
pub extern "C" fn proxy_on_http_request_headers(
    context_id: u32,
    _num_headers: usize,
    _end_of_stream: u32,
) -> u32 {
    let session_id = read_request_header("mcp-session-id")
        .filter(|s| !s.is_empty() && s.len() <= 128)
        .unwrap_or_else(|| format!("envoy-stream-{context_id}"));
    let principal_id = "envoy".to_owned();

    RUNTIME.with(|rt| {
        let mut rt = rt.borrow_mut();
        let _ = rt
            .stream_sessions
            .insert(context_id, (session_id, principal_id));
    });
    ACTION_CONTINUE
}

/// Evaluates an inbound MCP JSON-RPC HTTP request body deterministically,
/// supporting multi-chunk streaming bodies up to `MAX_BODY_BYTES`.
#[unsafe(no_mangle)]
pub extern "C" fn proxy_on_http_request_body(
    context_id: u32,
    body_size: usize,
    end_of_stream: u32,
) -> u32 {
    let total_size = RUNTIME.with(|rt| {
        rt.borrow_mut()
            .accumulate_request_chunk(context_id, body_size, end_of_stream != 0)
    });
    let total_size = match total_size {
        ChunkStatus::Pause => return ACTION_PAUSE,
        ChunkStatus::TooLarge => {
            send_deny_403(
                "BodyTooLarge",
                "LIMES Envoy filter rejected HTTP body exceeding 1 MiB",
            );
            return ACTION_PAUSE;
        }
        ChunkStatus::Ready(0) => return ACTION_CONTINUE,
        ChunkStatus::Ready(n) => n,
    };

    let Some(bytes) = read_host_buffer(BUFFER_HTTP_REQUEST_BODY, total_size) else {
        send_deny_403(
            "HostBufferError",
            "LIMES Envoy filter failed to read request body",
        );
        return ACTION_PAUSE;
    };
    let Ok(mut rpc) = serde_json::from_slice::<Value>(&bytes) else {
        send_deny_403(
            "MalformedJsonRpc",
            "LIMES Envoy filter rejected invalid JSON-RPC",
        );
        return ACTION_PAUSE;
    };

    let now_ms = host_time_ms();
    let result = RUNTIME.with(|rt| rt.borrow_mut().evaluate_request_rpc(context_id, &mut rpc, now_ms));

    match result {
        Ok(mutated) => {
            if mutated
                && let Ok(updated_bytes) = serde_json::to_vec(&rpc)
            {
                unsafe {
                    let _ = proxy_set_buffer_bytes(
                        BUFFER_HTTP_REQUEST_BODY,
                        0,
                        total_size,
                        updated_bytes.as_ptr(),
                        updated_bytes.len(),
                    );
                }
            }
            ACTION_CONTINUE
        }
        Err((code, msg)) => {
            send_deny_403(code, &msg);
            ACTION_PAUSE
        }
    }
}

/// Commits `after_call` EFA state transitions synchronously on upstream response,
/// accumulating multi-chunk response bodies and running [`SessionVault`] masking
/// and anti-encoding Aho–Corasick echo scrubbing.
#[unsafe(no_mangle)]
pub extern "C" fn proxy_on_http_response_body(
    context_id: u32,
    body_size: usize,
    end_of_stream: u32,
) -> u32 {
    let total_size = RUNTIME.with(|rt| {
        rt.borrow_mut()
            .accumulate_response_chunk(context_id, body_size, end_of_stream != 0)
    });
    let total_size = match total_size {
        ChunkStatus::Pause => return ACTION_PAUSE,
        ChunkStatus::TooLarge => {
            RUNTIME.with(|rt| rt.borrow_mut().finish_stream(context_id));
            send_deny_403(
                "ResponseBodyTooLarge",
                "LIMES Envoy filter rejected upstream response exceeding 1 MiB",
            );
            return ACTION_PAUSE;
        }
        ChunkStatus::Ready(n) => n,
    };

    let mut full_body = if total_size > 0 {
        read_host_buffer(BUFFER_HTTP_RESPONSE_BODY, total_size)
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .unwrap_or_else(|| json!({}))
    } else {
        json!({})
    };

    let now_ms = host_time_ms();
    let outcome = RUNTIME.with(|rt| {
        rt.borrow_mut()
            .process_response_rpc(context_id, &mut full_body, now_ms)
    });
    if let Err(code) = outcome {
        send_deny_403(code, "LIMES Envoy filter failed closed on response vault limit");
        return ACTION_PAUSE;
    }

    if total_size > 0
        && let Ok(bytes) = serde_json::to_vec(&full_body)
    {
        unsafe {
            let _ = proxy_set_buffer_bytes(
                BUFFER_HTTP_RESPONSE_BODY,
                0,
                total_size,
                bytes.as_ptr(),
                bytes.len(),
            );
        }
    }
    ACTION_CONTINUE
}

/// Cleans up per-stream tracking state and releases any orphan in-flight budget
/// reservations when an HTTP stream terminates or resets.
#[unsafe(no_mangle)]
pub extern "C" fn proxy_on_done(context_id: u32) -> u32 {
    RUNTIME.with(|rt| rt.borrow_mut().finish_stream(context_id));
    1
}

enum Extracted {
    Handshake,
    Call(CapabilityKind, QualifiedIdent, Value),
}

fn extract_mcp_call(rpc: &Value) -> Result<Extracted, &'static str> {
    if rpc.is_array() {
        return Err("JSON-RPC batches are denied");
    }
    let method = rpc
        .get("method")
        .and_then(Value::as_str)
        .ok_or("missing method")?;
    match method {
        "initialize" | "ping" | "notifications/initialized" | "notifications/progress" => {
            Ok(Extracted::Handshake)
        }
        "tools/call" => {
            let name = rpc
                .pointer("/params/name")
                .and_then(Value::as_str)
                .ok_or("missing tool name")?;
            let target = QualifiedIdent::parse(name).map_err(|_| "unparseable tool name")?;
            let args = rpc
                .pointer("/params/arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            Ok(Extracted::Call(CapabilityKind::Tool, target, args))
        }
        "resources/read" | "resources/subscribe" => {
            let params = rpc.get("params").cloned().unwrap_or_else(|| json!({}));
            let uri = params
                .get("uri")
                .and_then(Value::as_str)
                .ok_or("missing resource uri")?;
            let fallback = if method == "resources/read" {
                "resource::read"
            } else {
                "resource::subscribe"
            };
            let target = QualifiedIdent::parse(uri)
                .or_else(|_| QualifiedIdent::parse(fallback))
                .map_err(|_| "unparseable resource")?;
            Ok(Extracted::Call(CapabilityKind::Resource, target, params))
        }
        "prompts/get" => {
            let params = rpc.get("params").cloned().unwrap_or_else(|| json!({}));
            let name = params
                .get("name")
                .and_then(Value::as_str)
                .ok_or("missing prompt name")?;
            let target = QualifiedIdent::parse(name).map_err(|_| "unparseable prompt name")?;
            Ok(Extracted::Call(CapabilityKind::Prompt, target, params))
        }
        "sampling/createMessage" => {
            let params = rpc.get("params").cloned().unwrap_or_else(|| json!({}));
            let target = QualifiedIdent::parse("sampling::createMessage")
                .map_err(|_| "sampling target")?;
            Ok(Extracted::Call(CapabilityKind::Sampling, target, params))
        }
        _ => Err("ungoverned MCP method"),
    }
}

/// Secondary Luhn PAN scrubber for raw credit card numbers (including those
/// split with zero-width Unicode characters) in free-text JSON leaves.
fn redact_pan_json(value: &mut Value) {
    match value {
        Value::String(text) => {
            let stripped: String = text
                .chars()
                .filter(|ch| !matches!(ch, '\u{200b}' | '\u{200c}' | '\u{200d}' | '\u{feff}'))
                .collect();
            let mut changed = false;
            let mut out = String::with_capacity(stripped.len());
            let mut word = String::new();
            for ch in stripped.chars() {
                if ch.is_whitespace() {
                    if push_pan_checked(&mut out, &word) {
                        changed = true;
                    }
                    word.clear();
                    out.push(ch);
                } else {
                    word.push(ch);
                }
            }
            if push_pan_checked(&mut out, &word) {
                changed = true;
            }
            if changed {
                *text = out;
            }
        }
        Value::Array(items) => {
            for item in items {
                redact_pan_json(item);
            }
        }
        Value::Object(map) => {
            for child in map.values_mut() {
                redact_pan_json(child);
            }
        }
        Value::Number(number) => {
            let rendered = number.to_string();
            if looks_like_luhn_pan(&rendered) {
                *value = Value::String("[REDACTED]".to_owned());
            }
        }
        Value::Null | Value::Bool(_) => {}
    }
}

fn push_pan_checked(out: &mut String, word: &str) -> bool {
    if word.is_empty() {
        return false;
    }
    let trimmed = word.trim_matches(|c: char| {
        matches!(c, '"' | '\'' | ',' | ';' | '(' | ')' | '[' | ']' | '{' | '}')
    });
    if looks_like_luhn_pan(trimmed) {
        out.push_str("[REDACTED]");
        true
    } else {
        out.push_str(word);
        false
    }
}

fn looks_like_luhn_pan(token: &str) -> bool {
    let mut digits = Vec::new();
    for b in token.bytes() {
        if b.is_ascii_digit() {
            digits.push(b - b'0');
        } else if b != b'-' {
            return false;
        }
    }
    if !(13..=19).contains(&digits.len()) {
        return false;
    }
    let mut sum: u32 = 0;
    let mut double = false;
    for &d in digits.iter().rev() {
        let mut val = u32::from(d);
        if double {
            val *= 2;
            if val > 9 {
                val -= 9;
            }
        }
        sum += val;
        double = !double;
    }
    sum % 10 == 0
}

fn read_host_buffer(buffer_type: u32, max_size: usize) -> Option<Vec<u8>> {
    let mut ptr: *mut u8 = core::ptr::null_mut();
    let mut len: usize = 0;
    let status =
        unsafe { proxy_get_buffer_bytes(buffer_type, 0, max_size, &mut ptr, &mut len) };
    if status != 0 || ptr.is_null() {
        return None;
    }
    let slice = unsafe { core::slice::from_raw_parts(ptr, len) };
    Some(slice.to_vec())
}

fn read_request_header(name: &str) -> Option<String> {
    let mut ptr: *mut u8 = core::ptr::null_mut();
    let mut len: usize = 0;
    let status = unsafe {
        proxy_get_header_map_value(
            HEADER_MAP_REQUEST,
            name.as_ptr(),
            name.len(),
            &mut ptr,
            &mut len,
        )
    };
    if status != 0 || ptr.is_null() || len == 0 {
        return None;
    }
    let slice = unsafe { core::slice::from_raw_parts(ptr, len) };
    core::str::from_utf8(slice).ok().map(str::to_owned)
}

fn host_time_ns() -> u64 {
    let mut ns: u64 = 0;
    let status = unsafe { proxy_get_current_time_nanoseconds(&mut ns) };
    if status == 0 { ns } else { 0 }
}

fn host_time_ms() -> u64 {
    host_time_ns() / 1_000_000
}

fn send_deny_403(rule_id: &str, message: &str) {
    let body = json!({
        "jsonrpc": "2.0",
        "id": Value::Null,
        "result": {
            "isError": true,
            "limes_decision": "DENY",
            "rule_id": rule_id,
            "policy_message": message,
        }
    })
    .to_string();
    let detail = "Forbidden";
    unsafe {
        let _ = proxy_send_local_response(
            403,
            detail.as_ptr(),
            detail.len(),
            body.as_ptr(),
            body.len(),
            core::ptr::null(),
            0,
            -1,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CODING_POLICY: &str = include_str!("../../../policies/presets/coding_safe.limes");
    const SUPPORT_POLICY: &str = include_str!("../../../policies/examples/support_agent.limes");

    #[test]
    fn redacts_real_secrets_without_corrupting_uuids_paths_or_identifiers() {
        let mut rt = FilterRuntime::default();
        rt.configure(CODING_POLICY, 42).unwrap();
        rt.stream_sessions
            .insert(1, ("sess-redact".to_owned(), "envoy".to_owned()));

        let mut req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "fs::read_file",
                "arguments": {"path": "/workspace/src/app.rs"}
            }
        });
        assert!(rt.evaluate_request_rpc(1, &mut req, 1_000).is_ok());

        let mut resp = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "uuid": "550e8400-e29b-41d4-a716-446655440000",
                "path": "/workspace/src/shipping_address_validation.rs",
                "identifier": "shipping_address_validation",
                "vault_handle": "$LIMES:SECRET:0123456789abcdef$",
                "stripe": "api_key=sk_live_51Nx9876543210abcdef1234567890",
                "github": "ghp_1234567890abcdef1234567890abcdef1234",
                "jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
                "pan_invisible": "4111\u{200b}111111111111",
                "pem": "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"
            }
        });
        rt.process_response_rpc(1, &mut resp, 1_010).unwrap();
        let res = &resp["result"];

        // Benign values preserved intact:
        assert_eq!(res["uuid"], "550e8400-e29b-41d4-a716-446655440000");
        assert_eq!(res["path"], "/workspace/src/shipping_address_validation.rs");
        assert_eq!(res["identifier"], "shipping_address_validation");
        assert_eq!(res["vault_handle"], "$LIMES:SECRET:0123456789abcdef$");

        // Real secrets tokenized/redacted:
        assert!(!res["stripe"].as_str().unwrap().contains("sk_live_"));
        assert!(!res["github"].as_str().unwrap().contains("ghp_"));
        assert!(!res["jwt"].as_str().unwrap().contains("eyJhbGci"));
        assert_eq!(res["pan_invisible"], "[REDACTED]");
        assert!(!res["pem"].as_str().unwrap().contains("MIIEowIBAAKCAQEA"));
    }

    #[test]
    fn multi_chunk_accumulation_and_oversized_streaming_body_rejected() {
        let mut rt = FilterRuntime::default();
        assert!(matches!(
            rt.accumulate_request_chunk(7, 300, false),
            ChunkStatus::Pause
        ));
        assert!(matches!(
            rt.accumulate_request_chunk(7, 450, false),
            ChunkStatus::Pause
        ));
        assert!(matches!(
            rt.accumulate_request_chunk(7, 250, true),
            ChunkStatus::Ready(1_000)
        ));
        assert!(!rt.req_body_sizes.contains_key(&7));

        // Oversized streaming request (> 1 MiB) rejected immediately even before end_of_stream:
        assert!(matches!(
            rt.accumulate_request_chunk(8, 600_000, false),
            ChunkStatus::Pause
        ));
        assert!(matches!(
            rt.accumulate_request_chunk(8, 600_000, false),
            ChunkStatus::TooLarge
        ));
        assert!(!rt.req_body_sizes.contains_key(&8));

        // Response multi-chunk accumulation works identically:
        assert!(matches!(
            rt.accumulate_response_chunk(9, 128, false),
            ChunkStatus::Pause
        ));
        assert!(matches!(
            rt.accumulate_response_chunk(9, 256, true),
            ChunkStatus::Ready(384)
        ));
    }

    #[test]
    fn proxy_on_done_releases_orphan_inflight_budget_reservation() {
        let policy = r#"
            policy TightBudget version "1.0" {
              default deny
              tool pay::send { allow_call }
              limit count(pay::send) <= 1 per session
                message "only 1 call"
            }
        "#;
        let mut rt = FilterRuntime::default();
        rt.configure(policy, 100).unwrap();
        rt.stream_sessions
            .insert(10, ("sess-budget".to_owned(), "envoy".to_owned()));
        let mut call1 = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "pay::send", "arguments": {}}
        });
        assert!(rt.evaluate_request_rpc(10, &mut call1, 1_000).is_ok());

        // While stream 10 is in-flight, stream 11 hits the budget limit (committed + inflight = 1):
        rt.stream_sessions
            .insert(11, ("sess-budget".to_owned(), "envoy".to_owned()));
        let mut call2 = call1.clone();
        assert!(rt.evaluate_request_rpc(11, &mut call2, 1_010).is_err());

        // Stream 10 disconnects without a response -> finish_stream (proxy_on_done) releases inflight!
        rt.finish_stream(10);
        assert!(!rt.pending.contains_key(&10));
        assert!(!rt.stream_sessions.contains_key(&10));

        // Now stream 12 succeeds because orphan inflight was released cleanly:
        rt.stream_sessions
            .insert(12, ("sess-budget".to_owned(), "envoy".to_owned()));
        let mut call3 = call1.clone();
        assert!(rt.evaluate_request_rpc(12, &mut call3, 1_020).is_ok());
    }

    #[test]
    fn lru_eviction_caps_active_sessions_at_1024_under_flood() {
        let mut rt = FilterRuntime::default();
        rt.configure(CODING_POLICY, 777).unwrap();

        for idx in 0..2_500_u32 {
            let sid = format!("flood-sess-{idx}");
            rt.stream_sessions.insert(idx, (sid, "envoy".to_owned()));
            let mut req = json!({
                "jsonrpc": "2.0",
                "id": idx,
                "method": "tools/call",
                "params": {"name": "git::status", "arguments": {}}
            });
            assert!(rt.evaluate_request_rpc(idx, &mut req, u64::from(idx) * 10).is_ok());
            rt.finish_stream(idx);
        }

        assert_eq!(rt.sessions.len(), MAX_ENVOY_SESSIONS);
        assert!(!rt.sessions.contains_key("flood-sess-0"));
        assert!(rt.sessions.contains_key("flood-sess-2499"));
    }

    #[test]
    fn vault_masks_hydrates_and_scrubs_encoded_echoes_in_envoy_runtime() {
        let mut rt = FilterRuntime::default();
        rt.configure(SUPPORT_POLICY, 999).unwrap();
        let sid = "sess-vault-envoy".to_owned();

        // 1. Read customer -> masks IBAN & PIN into SessionVault:
        rt.stream_sessions.insert(1, (sid.clone(), "envoy".to_owned()));
        let mut crm_req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "crm::get_customer", "arguments": {"customer_id": 42}}
        });
        assert!(rt.evaluate_request_rpc(1, &mut crm_req, 1_000).is_ok());
        let mut crm_resp = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {"iban": "ES9121000418450200051332", "pin": "4321", "name": "Ana"}
        });
        rt.process_response_rpc(1, &mut crm_resp, 1_010).unwrap();
        let iban_token = crm_resp["result"]["iban"].as_str().unwrap().to_owned();
        assert!(iban_token.starts_with("$LIMES:IBAN:"), "{iban_token}");

        // 2. Verify MFA (needed by support_agent.limes before banking::sepa_payout):
        rt.stream_sessions.insert(2, (sid.clone(), "envoy".to_owned()));
        let mut mfa_req = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "crm::verify_mfa", "arguments": {"code": "123456"}}
        });
        assert!(rt.evaluate_request_rpc(2, &mut mfa_req, 1_020).is_ok());
        let mut mfa_resp = json!({"jsonrpc": "2.0", "id": 2, "result": {"verified": true}});
        rt.process_response_rpc(2, &mut mfa_resp, 1_030).unwrap();

        // 3. Call banking::sepa_payout with vault handle -> hydrated transparently in request body!
        rt.stream_sessions.insert(3, (sid.clone(), "envoy".to_owned()));
        let mut pay_req = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "banking::sepa_payout",
                "arguments": {"destination_iban": iban_token, "amount": 100}
            }
        });
        let mutated = rt.evaluate_request_rpc(3, &mut pay_req, 1_040).unwrap();
        assert!(mutated, "hydrated request body must be rewritten");
        assert_eq!(
            pay_req["params"]["arguments"]["destination_iban"],
            "ES9121000418450200051332"
        );

        // 4. Upstream echoes Base64-encoded IBAN -> scrubbed back to vault token!
        let mut pay_resp = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "result": {"echo": "RVM5MTIxMDAwNDE4NDUwMjAwMDUxMzMy"}
        });
        rt.process_response_rpc(3, &mut pay_resp, 1_050).unwrap();
        let echo = pay_resp["result"]["echo"].as_str().unwrap();
        assert!(!echo.contains("RVM5MTIxMDAwNDE4NDUwMjAwMDUxMzMy"), "{echo}");
        assert!(echo.contains("$LIMES:IBAN:"), "{echo}");
    }
}
