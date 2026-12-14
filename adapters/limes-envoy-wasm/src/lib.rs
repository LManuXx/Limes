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
    let principal_id = read_request_header("x-limes-principal")
        .filter(|s| !s.is_empty() && s.len() <= 128)
        .unwrap_or_else(|| "envoy:anonymous".to_owned());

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
    let Some((kind, target, arguments)) = extract_mcp_call(&rpc) else {
        return ACTION_CONTINUE;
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
            .unwrap_or_else(|| (format!("envoy-stream-{context_id}"), "envoy:anonymous".to_owned()));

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
        return ACTION_CONTINUE;
    }
    let payload = if body_size > 0 && body_size <= MAX_BODY_BYTES {
        read_host_buffer(BUFFER_HTTP_RESPONSE_BODY, body_size)
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .unwrap_or_else(|| json!({}))
    } else {
        json!({})
    };
    let is_error = payload.get("error").is_some()
        || payload
            .pointer("/result/isError")
            .and_then(Value::as_bool)
            .unwrap_or(false);
    let body_value = payload.get("result").cloned().unwrap_or(payload);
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

fn extract_mcp_call(rpc: &Value) -> Option<(CapabilityKind, QualifiedIdent, Value)> {
    let method = rpc.get("method").and_then(Value::as_str)?;
    let params = rpc.get("params")?;
    match method {
        "tools/call" => {
            let name = params.get("name").and_then(Value::as_str)?;
            let target = QualifiedIdent::parse(name).ok()?;
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            Some((CapabilityKind::Tool, target, args))
        }
        "resources/read" | "resources/subscribe" => {
            let uri = params.get("uri").and_then(Value::as_str)?;
            let target = QualifiedIdent::parse(uri).ok()?;
            Some((CapabilityKind::Resource, target, params.clone()))
        }
        "prompts/get" => {
            let name = params.get("name").and_then(Value::as_str)?;
            let target = QualifiedIdent::parse(name).ok()?;
            Some((CapabilityKind::Prompt, target, params.clone()))
        }
        "sampling/createMessage" => {
            let target = QualifiedIdent::parse("sampling::createMessage").ok()?;
            Some((CapabilityKind::Sampling, target, params.clone()))
        }
        _ => None,
    }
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
