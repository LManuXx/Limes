//! Real deployable Proxy-Wasm v0.2.1 HTTP L7 filter for Envoy and Istio
//! (`wasm32-unknown-unknown` target — M9.3).
//!
//! Enforces `.limes` policies natively inside Envoy's V8/Wasmtime sandbox with
//! zero WASI imports:
//! - `proxy_on_configure`: compiles `.limes` source into an `EfaProgram` (fail-closed on error).
//! - `proxy_on_http_request_body`: parses MCP JSON-RPC `tools/call`, evaluates
//!   `limes_efa::evaluate_before_call`, blocks denied calls with HTTP 403 local
//!   response, and records the two-phase reservation receipt.
//! - `proxy_on_http_response_body`: commits `limes_efa::evaluate_after_call`
//!   updating ambient Dual-Lattice taint, `history_bitmap`, and budgets.

use std::cell::RefCell;
use std::collections::BTreeMap;

use limes_efa::{
    EfaProgram, EfaSessionState, EmptyVaultLookup, ReservationReceipt, evaluate_after_call,
    evaluate_before_call, lower_hir_to_efa,
};
use limes_hir::compile_str_to_hir;
use limes_types::{ActionEnvelope, CapabilityKind, EnvelopePhase, QualifiedIdent};
use serde_json::{Value, json};

const ACTION_CONTINUE: u32 = 0;
const ACTION_PAUSE: u32 = 1;

const BUFFER_HTTP_REQUEST_BODY: u32 = 0;
const BUFFER_HTTP_RESPONSE_BODY: u32 = 1;
const BUFFER_PLUGIN_CONFIG: u32 = 4;

const HEADER_MAP_REQUEST: u32 = 0;
const MAX_BODY_BYTES: usize = 1_048_576;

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
}

#[derive(Default)]
struct FilterRuntime {
    program: Option<EfaProgram>,
    sessions: BTreeMap<String, EfaSessionState>,
    sequences: BTreeMap<String, u64>,
    stream_sessions: BTreeMap<u32, (String, String)>,
    pending: BTreeMap<u32, PendingCall>,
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
    let policy_source = if let Ok(obj) = serde_json::from_str::<Value>(raw_text) {
        obj.get("policy_source")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned()
    } else {
        raw_text.to_owned()
    };
    let Ok(hir) = compile_str_to_hir(&policy_source) else {
        return 0;
    };
    let Ok(program) = lower_hir_to_efa(&hir) else {
        return 0;
    };

    RUNTIME.with(|rt| {
        let mut rt = rt.borrow_mut();
        rt.program = Some(program);
        rt.sessions.clear();
        rt.sequences.clear();
        rt.stream_sessions.clear();
        rt.pending.clear();
    });
    1
}

/// Captures `mcp-session-id` and `x-limes-principal` headers on request start.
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

/// Evaluates an inbound MCP JSON-RPC HTTP request body deterministically.
#[unsafe(no_mangle)]
pub extern "C" fn proxy_on_http_request_body(
    context_id: u32,
    body_size: usize,
    end_of_stream: u32,
) -> u32 {
    if end_of_stream == 0 {
        return ACTION_PAUSE;
    }
    if body_size > MAX_BODY_BYTES {
        send_deny_403(
            "BodyTooLarge",
            "LIMES Envoy filter rejected HTTP body exceeding 1 MiB",
        );
        return ACTION_PAUSE;
    }
    if body_size == 0 {
        return ACTION_CONTINUE;
    }
    let Some(bytes) = read_host_buffer(BUFFER_HTTP_REQUEST_BODY, body_size) else {
        send_deny_403("HostBufferError", "LIMES Envoy filter failed to read request body");
        return ACTION_PAUSE;
    };
    let Ok(rpc) = serde_json::from_slice::<Value>(&bytes) else {
        send_deny_403("MalformedJsonRpc", "LIMES Envoy filter rejected invalid JSON-RPC");
        return ACTION_PAUSE;
    };
    let (kind, target, arguments) = match extract_mcp_call(&rpc) {
        Ok(Extracted::Handshake) => return ACTION_CONTINUE,
        Ok(Extracted::Call(kind, target, arguments)) => (kind, target, arguments),
        Err(reason) => {
            send_deny_403("Ungoverned", reason);
            return ACTION_PAUSE;
        }
    };

    let now_ms = host_time_ms();
    let result = RUNTIME.with(|rt| {
        let mut rt = rt.borrow_mut();
        let FilterRuntime {
            program,
            sessions,
            sequences,
            stream_sessions,
            pending,
        } = &mut *rt;
        let Some(program) = program.as_ref() else {
            return Err(("UnconfiguredFilter", "LIMES Envoy filter not configured".to_owned()));
        };
        let (session_id, principal_id) = stream_sessions
            .get(&context_id)
            .cloned()
            .unwrap_or_else(|| (format!("envoy-stream-{context_id}"), "envoy".to_owned()));

        let seq_entry = sequences.entry(session_id.clone()).or_insert(0);
        *seq_entry = seq_entry.saturating_add(1);
        let sequence_no = *seq_entry;

        let envelope = ActionEnvelope {
            session_id: session_id.clone(),
            principal_id: principal_id.clone(),
            sequence_no,
            timestamp_ms: now_ms,
            kind,
            target: target.clone(),
            phase: EnvelopePhase::BeforeCall,
            payload: arguments,
            is_error: false,
            trusted_text: String::new(),
            host_grant: false,
        };

        let state = sessions
            .entry(session_id.clone())
            .or_insert_with(|| EfaSessionState::new(program));
        let outcome = evaluate_before_call(program, state, &envelope, &EmptyVaultLookup);
        if outcome.verdict.is_permitted_inline() {
            let _ = pending.insert(
                context_id,
                PendingCall {
                    session_id,
                    principal_id,
                    sequence_no,
                    kind,
                    target,
                    receipt: outcome.receipt,
                },
            );
            Ok(())
        } else {
            let (rule, msg) = outcome.violation.map_or_else(
                || ("PolicyDenied".to_owned(), "Denied by LIMES policy".to_owned()),
                |v| (v.rule_id, v.policy_message),
            );
            Err(("PolicyDenied", format!("{rule}: {msg}")))
        }
    });

    match result {
        Ok(()) => ACTION_CONTINUE,
        Err((code, msg)) => {
            send_deny_403(code, &msg);
            ACTION_PAUSE
        }
    }
}

/// Commits `after_call` EFA state transitions synchronously on upstream response.
#[unsafe(no_mangle)]
pub extern "C" fn proxy_on_http_response_body(
    context_id: u32,
    body_size: usize,
    end_of_stream: u32,
) -> u32 {
    if end_of_stream == 0 {
        return ACTION_PAUSE;
    }
    let mut full_body = if body_size > 0 && body_size <= MAX_BODY_BYTES {
        read_host_buffer(BUFFER_HTTP_RESPONSE_BODY, body_size)
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .unwrap_or_else(|| json!({}))
    } else {
        json!({})
    };
    let is_error = full_body.get("error").is_some()
        || full_body
            .pointer("/result/isError")
            .and_then(Value::as_bool)
            .unwrap_or(false);
    let body_value = full_body.get("result").cloned().unwrap_or_else(|| full_body.clone());
    let now_ms = host_time_ms();

    RUNTIME.with(|rt| {
        let mut rt = rt.borrow_mut();
        let FilterRuntime {
            program,
            sessions,
            pending,
            ..
        } = &mut *rt;
        let Some(pending) = pending.remove(&context_id) else {
            return;
        };
        let Some(program) = program.as_ref() else {
            return;
        };
        let envelope = ActionEnvelope {
            session_id: pending.session_id.clone(),
            principal_id: pending.principal_id,
            sequence_no: pending.sequence_no,
            timestamp_ms: now_ms,
            kind: pending.kind,
            target: pending.target,
            phase: EnvelopePhase::AfterCall,
            payload: body_value,
            is_error,
            trusted_text: String::new(),
            host_grant: false,
        };
        if let Some(state) = sessions.get_mut(&pending.session_id) {
            evaluate_after_call(
                program,
                state,
                &envelope,
                &pending.receipt,
                &EmptyVaultLookup,
            );
        }
    });
    redact_json(&mut full_body);
    if body_size > 0
        && let Ok(bytes) = serde_json::to_vec(&full_body)
    {
        unsafe {
            let _ = proxy_set_buffer_bytes(
                BUFFER_HTTP_RESPONSE_BODY,
                0,
                body_size,
                bytes.as_ptr(),
                bytes.len(),
            );
        }
    }
    ACTION_CONTINUE
}

/// Cleans up per-stream tracking state when an HTTP stream terminates.
#[unsafe(no_mangle)]
pub extern "C" fn proxy_on_done(context_id: u32) -> u32 {
    RUNTIME.with(|rt| {
        let mut rt = rt.borrow_mut();
        let _ = rt.stream_sessions.remove(&context_id);
        let _ = rt.pending.remove(&context_id);
    });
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
    let method = rpc.get("method").and_then(Value::as_str).ok_or("missing method")?;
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

fn redact_json(value: &mut Value) {
    match value {
        Value::String(text) => *text = redact_text(text),
        Value::Array(items) => {
            for item in items {
                redact_json(item);
            }
        }
        Value::Object(map) => {
            for child in map.values_mut() {
                redact_json(child);
            }
        }
        Value::Number(number) => {
            let rendered = number.to_string();
            let scrubbed = redact_text(&rendered);
            if scrubbed != rendered {
                *value = Value::String(scrubbed);
            }
        }
        Value::Null | Value::Bool(_) => {}
    }
}

fn redact_text(text: &str) -> String {
    let stripped: String = text
        .chars()
        .filter(|ch| !matches!(ch, '\u{200b}' | '\u{200c}' | '\u{200d}' | '\u{feff}'))
        .collect();
    if stripped.contains("-----BEGIN ") && stripped.contains("PRIVATE KEY-----") {
        return "[REDACTED]".to_owned();
    }
    let mut out = String::new();
    let mut word = String::new();
    for ch in stripped.chars() {
        if ch.is_whitespace() {
            push_token(&mut out, &word);
            word.clear();
            out.push(ch);
        } else {
            word.push(ch);
        }
    }
    push_token(&mut out, &word);
    out
}

fn push_token(out: &mut String, word: &str) {
    if word.is_empty() {
        return;
    }
    // Strip common surrounding punctuation (quotes, commas, JSON/key=val) when inspecting.
    let trimmed = word.trim_matches(|c: char| {
        matches!(c, '"' | '\'' | ',' | ';' | '(' | ')' | '[' | ']' | '{' | '}')
    });
    if let Some((k, v)) = trimmed.split_once('=')
        && !k.is_empty()
        && looks_secret(v)
    {
        out.push_str(k);
        out.push_str("=[REDACTED]");
        return;
    }
    if looks_secret(trimmed) {
        out.push_str("[REDACTED]");
    } else {
        out.push_str(word);
    }
}

fn looks_secret(token: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "sk_live_",
        "sk_test_",
        "sk-proj-",
        "sk-ant-",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "github_pat_",
        "AKIA",
        "ASIA",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "xoxr-",
        "glpat-",
        "AIza",
    ];
    if token.len() < 13 || token.starts_with("$LIMES:") {
        return false;
    }
    if PREFIXES.iter().any(|prefix| token.starts_with(prefix)) && token.len() >= 16 {
        return true;
    }
    // JWT shape: three dot-separated segments starting with `eyJ`.
    if token.starts_with("eyJ")
        && token.len() >= 24
        && token.bytes().filter(|&b| b == b'.').count() == 2
    {
        return true;
    }
    // Credit card PANs (13..=19 digits, optionally hyphenated, passing Luhn).
    if looks_like_luhn_pan(token) {
        return true;
    }
    // Avoid false positives on filesystem paths, URLs, and standard UUIDs.
    if token.starts_with('/') || token.contains("://") || is_uuid_shape(token) {
        return false;
    }
    let bytes = token.as_bytes();
    if bytes.len() < 24
        || !bytes.iter().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=' | b'-' | b'_')
        })
    {
        return false;
    }
    let mut has_upper = false;
    let mut has_lower = false;
    let mut has_digit = false;
    let mut has_symbol = false;
    for &b in bytes {
        if b.is_ascii_uppercase() {
            has_upper = true;
        } else if b.is_ascii_lowercase() {
            has_lower = true;
        } else if b.is_ascii_digit() {
            has_digit = true;
        } else {
            has_symbol = true;
        }
    }
    let classes =
        u8::from(has_upper) + u8::from(has_lower) + u8::from(has_digit) + u8::from(has_symbol);
    if classes < 3 {
        return false;
    }
    shannon_entropy_milli_bits(bytes) >= 3_800
}

fn is_uuid_shape(token: &str) -> bool {
    let bytes = token.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (idx, &b) in bytes.iter().enumerate() {
        let is_dash = matches!(idx, 8 | 13 | 18 | 23);
        if is_dash {
            if b != b'-' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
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

fn shannon_entropy_milli_bits(data: &[u8]) -> u32 {
    const LOG2_MANTISSA: [u32; 17] = [
        0, 87, 170, 248, 322, 392, 459, 524, 585, 644, 700, 755, 807, 858, 907, 954, 1_000,
    ];
    fn log2_milli(x: u32) -> u32 {
        if x <= 1 {
            return 0;
        }
        let exp = 31 - x.leading_zeros();
        let norm = if exp >= 16 {
            x >> (exp - 16)
        } else {
            x << (16 - exp)
        };
        let frac = norm & 0xFFFF;
        let idx = usize::try_from(frac >> 12).unwrap_or(0);
        let lo = LOG2_MANTISSA.get(idx).copied().unwrap_or(0);
        let hi = LOG2_MANTISSA.get(idx + 1).copied().unwrap_or(1_000);
        let interp = lo + ((hi.saturating_sub(lo)) * (frac & 0x0FFF)) / 4_096;
        exp * 1_000 + interp
    }

    let n = u32::try_from(data.len()).unwrap_or(u32::MAX);
    if n <= 1 {
        return 0;
    }
    let mut counts = [0_u32; 256];
    for &b in data {
        if let Some(slot) = counts.get_mut(usize::from(b)) {
            *slot = slot.saturating_add(1);
        }
    }
    let log_n = u64::from(log2_milli(n));
    let mut weighted_sum: u64 = 0;
    for count in counts {
        if count > 0 {
            weighted_sum =
                weighted_sum.saturating_add(u64::from(count) * u64::from(log2_milli(count)));
        }
    }
    let avg_log_c = weighted_sum / u64::from(n);
    u32::try_from(log_n.saturating_sub(avg_log_c)).unwrap_or(0)
}

fn read_host_buffer(buffer_type: u32, max_size: usize) -> Option<Vec<u8>> {
    let mut ptr: *mut u8 = core::ptr::null_mut();
    let mut len: usize = 0;
    let status = unsafe {
        proxy_get_buffer_bytes(buffer_type, 0, max_size, &mut ptr, &mut len)
    };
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

fn host_time_ms() -> u64 {
    let mut ns: u64 = 0;
    let status = unsafe { proxy_get_current_time_nanoseconds(&mut ns) };
    if status == 0 { ns / 1_000_000 } else { 0 }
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

    #[test]
    fn redacts_real_secrets_without_corrupting_uuids_paths_or_identifiers() {
        let mut payload = json!({
            "uuid": "550e8400-e29b-41d4-a716-446655440000",
            "path": "/workspace/src/shipping_address_validation.rs",
            "identifier": "shipping_address_validation",
            "vault_handle": "$LIMES:SECRET:0123456789abcdef$",
            "stripe": "key=sk_live_51Nx9876543210abcdef1234567890",
            "github": "ghp_1234567890abcdef1234567890abcdef1234",
            "jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
            "pan_invisible": "4111\u{200b}111111111111",
            "pem": "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"
        });
        redact_json(&mut payload);

        // Benign values preserved intact:
        assert_eq!(payload["uuid"], "550e8400-e29b-41d4-a716-446655440000");
        assert_eq!(payload["path"], "/workspace/src/shipping_address_validation.rs");
        assert_eq!(payload["identifier"], "shipping_address_validation");
        assert_eq!(payload["vault_handle"], "$LIMES:SECRET:0123456789abcdef$");

        // Real secrets redacted:
        assert_eq!(payload["stripe"], "key=[REDACTED]");
        assert_eq!(payload["github"], "[REDACTED]");
        assert_eq!(payload["jwt"], "[REDACTED]");
        assert_eq!(payload["pan_invisible"], "[REDACTED]");
        assert_eq!(payload["pem"], "[REDACTED]");
    }
}
