//! JSON-RPC 2.0 wire normalization, `GrantToken` header decoding, and
//! fail-closed `LocalHttpResponse` builders for `limes-proxy-wasm`.

use ed25519_dalek::SigningKey;
use limes_efa::ReservationReceipt;
use limes_engine::GrantToken;
use limes_types::{
    ActionEnvelope, CapabilityKind, EnvelopePhase, QualifiedIdent, StructuredViolation, Verdict,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

/// Maximum buffered HTTP request/response payload size (16 MiB).
pub const MAX_HTTP_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Proxy-Wasm header filter disposition returned by header callbacks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterHeadersStatus {
    /// Forward headers downstream/upstream immediately.
    Continue,
    /// Hold headers until body inspection completes or a local response is sent.
    StopIteration,
    /// Hold all headers and body data while buffering.
    StopAllIterationAndBuffer,
    /// Hold all headers and body data up to the watermark limit.
    StopAllIterationAndWatermark,
}

/// Proxy-Wasm data filter disposition returned by body callbacks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterDataStatus {
    /// Release the (possibly mutated) body upstream/downstream.
    Continue,
    /// Buffer incoming chunks until `end_of_stream` arrives.
    StopIterationAndBuffer,
    /// Buffer up to watermark until `end_of_stream` arrives.
    StopIterationAndWatermark,
    /// Halt forwarding without buffering further (used when sending a local response).
    StopIterationNoBuffer,
}

/// Immediate local HTTP response emitted when LIMES blocks or fails closed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalHttpResponse {
    /// HTTP status code (e.g., `403` for `DENY` / `REQUIRE_APPROVAL` / malformed input).
    pub status_code: u32,
    /// Response headers to return to the caller.
    pub headers: Vec<(String, String)>,
    /// JSON-RPC 2.0 body carrying [`StructuredViolation`].
    pub body: Vec<u8>,
}

/// Root configuration for [`crate::ProxyWasmRootContext`].
#[derive(Debug, Clone, Deserialize)]
pub struct ProxyWasmConfig {
    /// Raw `.limes` policy source code.
    pub policy_source: String,
    /// Optional 32-byte Ed25519 signing key as 64 hex characters.
    #[serde(default)]
    pub signing_key_hex: Option<String>,
    /// Optional filesystem path to an append-only WAL for `principal` / `global` budgets.
    #[serde(default)]
    pub wal_path: Option<String>,
}

/// Serializable `x-limes-grant-token` header payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantHeaderPayload {
    /// Session identifier bound to the grant.
    pub session_id: String,
    /// Envelope sequence number bound to the grant.
    pub sequence_no: u64,
    /// Hex-encoded 32-byte `BLAKE3` envelope hash.
    #[serde(alias = "envelope_hash_hex")]
    pub envelope_hash: String,
    /// Hex-encoded 64-byte Ed25519 signature.
    #[serde(alias = "signature_hex")]
    pub signature: String,
}

impl GrantHeaderPayload {
    /// Converts a [`GrantToken`] into its serializable header representation.
    #[must_use]
    pub fn from_grant(grant: &GrantToken) -> Self {
        Self {
            session_id: grant.session_id.clone(),
            sequence_no: grant.sequence_no,
            envelope_hash: encode_hex(&grant.envelope_hash),
            signature: encode_hex(&grant.signature),
        }
    }

    /// Parses and validates into a [`GrantToken`].
    ///
    /// # Errors
    /// Returns an error if hex lengths or characters are invalid.
    pub fn try_into_grant(&self) -> Result<GrantToken, String> {
        let envelope_hash: [u8; 32] = decode_hex_exact(self.envelope_hash.trim())
            .map_err(|err| format!("invalid grant envelope_hash: {err}"))?;
        let signature: [u8; 64] = decode_hex_exact(self.signature.trim())
            .map_err(|err| format!("invalid grant signature: {err}"))?;
        Ok(GrantToken {
            session_id: self.session_id.clone(),
            sequence_no: self.sequence_no,
            envelope_hash,
            signature,
        })
    }
}

/// Parsed inbound JSON-RPC capability invocation ready for engine evaluation.
#[derive(Debug, Clone)]
pub struct ParsedRpcCall {
    /// JSON-RPC request `id` (`Value::Null` if notification or absent).
    pub id: Value,
    /// LIMES capability category.
    pub kind: CapabilityKind,
    /// Qualified target identifier (`ns::tool`).
    pub target: QualifiedIdent,
    /// Extracted payload arguments/parameters.
    pub payload: Value,
    /// True if `payload` maps to `params.arguments` (vs top-level `params`).
    pub payload_in_arguments: bool,
}

/// In-flight call metadata preserved between `on_http_request_body` and
/// `on_http_response_body`.
#[derive(Debug, Clone)]
pub struct PendingCall {
    /// JSON-RPC request `id` associated with this call.
    pub id: Value,
    /// Session identifier.
    pub session_id: String,
    /// Principal identifier.
    pub principal_id: String,
    /// Monotonic sequence number used in `before_call`.
    pub sequence_no: u64,
    /// Timestamp in milliseconds.
    pub timestamp_ms: u64,
    /// Capability kind.
    pub kind: CapabilityKind,
    /// Qualified capability target.
    pub target: QualifiedIdent,
    /// Two-phase budget reservation receipt.
    pub receipt: ReservationReceipt,
}

/// Parses a single JSON-RPC 2.0 request object into [`ParsedRpcCall`].
///
/// # Errors
/// Returns a fail-closed reason if the request is not a valid JSON-RPC 2.0
/// capability call (`tools/call`, `resources/read`, `resources/subscribe`,
/// `prompts/get`, or `sampling/createMessage`).
pub fn parse_jsonrpc_call(item: &Value) -> Result<ParsedRpcCall, String> {
    let Some(obj) = item.as_object() else {
        return Err("JSON-RPC request item must be a JSON object".to_owned());
    };
    if let Some(version) = obj.get("jsonrpc").and_then(Value::as_str)
        && version != "2.0"
    {
        return Err(format!("unsupported JSON-RPC version '{version}'"));
    }
    let id = obj.get("id").cloned().unwrap_or(Value::Null);
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return Err("missing JSON-RPC 'method' string".to_owned());
    };
    let params = obj
        .get("params")
        .cloned()
        .unwrap_or_else(|| Value::Object(Map::new()));
    let Some(params_obj) = params.as_object() else {
        return Err("JSON-RPC 'params' must be a JSON object".to_owned());
    };

    match method {
        "tools/call" => {
            let Some(name) = params_obj.get("name").and_then(Value::as_str) else {
                return Err("tools/call requires string 'params.name'".to_owned());
            };
            let target = QualifiedIdent::parse(name)
                .map_err(|err| format!("invalid tools/call target '{name}': {err}"))?;
            let args = match params_obj.get("arguments") {
                None | Some(Value::Null) => Value::Object(Map::new()),
                Some(val) if val.is_object() => val.clone(),
                Some(_) => return Err("tools/call 'params.arguments' must be an object".to_owned()),
            };
            Ok(ParsedRpcCall {
                id,
                kind: CapabilityKind::Tool,
                target,
                payload: args,
                payload_in_arguments: true,
            })
        }
        "resources/read" | "resources/subscribe" => {
            let fallback = if method == "resources/read" {
                "resource::read"
            } else {
                "resource::subscribe"
            };
            let target = resolve_optional_target(params_obj, &["target", "name", "uri"], fallback)?;
            Ok(ParsedRpcCall {
                id,
                kind: CapabilityKind::Resource,
                target,
                payload: params,
                payload_in_arguments: false,
            })
        }
        "prompts/get" => {
            let Some(name) = params_obj.get("name").and_then(Value::as_str) else {
                return Err("prompts/get requires string 'params.name'".to_owned());
            };
            let target = QualifiedIdent::parse(name)
                .map_err(|err| format!("invalid prompts/get target '{name}': {err}"))?;
            let args = match params_obj.get("arguments") {
                None | Some(Value::Null) => Value::Object(Map::new()),
                Some(val) if val.is_object() => val.clone(),
                Some(_) => {
                    return Err("prompts/get 'params.arguments' must be an object".to_owned());
                }
            };
            Ok(ParsedRpcCall {
                id,
                kind: CapabilityKind::Prompt,
                target,
                payload: args,
                payload_in_arguments: true,
            })
        }
        "sampling/createMessage" => {
            let target = resolve_optional_target(params_obj, &["target", "name"], "mcp::sampling")?;
            Ok(ParsedRpcCall {
                id,
                kind: CapabilityKind::Sampling,
                target,
                payload: params,
                payload_in_arguments: false,
            })
        }
        other => Err(format!(
            "unsupported or unpermitted JSON-RPC method '{other}' (fail-closed)"
        )),
    }
}

/// Applies hydrated arguments back into the outgoing JSON-RPC request object.
pub fn rewrite_jsonrpc_request(item: &mut Value, hydrated_payload: Value, in_arguments: bool) {
    let Some(obj) = item.as_object_mut() else {
        return;
    };
    if in_arguments {
        let params_entry = obj
            .entry("params".to_owned())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(params_obj) = params_entry.as_object_mut() {
            params_obj.insert("arguments".to_owned(), hydrated_payload);
        }
    } else {
        obj.insert("params".to_owned(), hydrated_payload);
    }
}

/// Extracts the response payload and `is_error` flag from an upstream JSON-RPC
/// 2.0 response item.
///
/// # Errors
/// Returns an error if the item is neither a `result` nor `error` JSON-RPC object.
pub fn extract_jsonrpc_response_payload(item: &Value) -> Result<(Value, bool, bool), String> {
    let Some(obj) = item.as_object() else {
        return Err("JSON-RPC response item must be a JSON object".to_owned());
    };
    if let Some(err_val) = obj.get("error")
        && !err_val.is_null()
    {
        return Ok((err_val.clone(), true, true));
    }
    if let Some(res_val) = obj.get("result") {
        let is_mcp_error = res_val
            .get("isError")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        return Ok((res_val.clone(), is_mcp_error, false));
    }
    Err("JSON-RPC response missing both 'result' and 'error'".to_owned())
}

/// Writes the masked/scrubbed response payload back into the JSON-RPC response.
pub fn rewrite_jsonrpc_response(item: &mut Value, safe_payload: Value, is_rpc_error: bool) {
    let Some(obj) = item.as_object_mut() else {
        return;
    };
    if is_rpc_error {
        obj.insert("error".to_owned(), safe_payload);
    } else {
        obj.insert("result".to_owned(), safe_payload);
    }
}

/// Builds a `before_call` [`ActionEnvelope`].
#[must_use]
pub fn build_before_envelope(
    session_id: &str,
    principal_id: &str,
    sequence_no: u64,
    timestamp_ms: u64,
    parsed: &ParsedRpcCall,
) -> ActionEnvelope {
    ActionEnvelope {
        session_id: session_id.to_owned(),
        principal_id: principal_id.to_owned(),
        sequence_no,
        timestamp_ms,
        kind: parsed.kind,
        target: parsed.target.clone(),
        phase: EnvelopePhase::BeforeCall,
        payload: parsed.payload.clone(),
        is_error: false,
        trusted_text: String::new(),
        host_grant: false,
    }
}

/// Builds an `after_call` [`ActionEnvelope`] from [`PendingCall`].
#[must_use]
pub fn build_after_envelope(
    pending: &PendingCall,
    sequence_no: u64,
    payload: Value,
    is_error: bool,
) -> ActionEnvelope {
    ActionEnvelope {
        session_id: pending.session_id.clone(),
        principal_id: pending.principal_id.clone(),
        sequence_no,
        timestamp_ms: pending.timestamp_ms,
        kind: pending.kind,
        target: pending.target.clone(),
        phase: EnvelopePhase::AfterCall,
        payload,
        is_error,
        trusted_text: String::new(),
        host_grant: false,
    }
}

/// Builds an HTTP 403 [`LocalHttpResponse`] containing a JSON-RPC 2.0 error and
/// [`StructuredViolation`].
#[must_use]
pub fn build_violation_response(
    id: Value,
    violation: StructuredViolation,
    sequence_no: Option<u64>,
) -> LocalHttpResponse {
    let body_json = json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": -32003,
            "message": violation.policy_message,
            "data": violation,
        }
    });
    let body = serde_json::to_vec(&body_json)
        .unwrap_or_else(|_| br#"{"jsonrpc":"2.0","id":null,"error":{"code":-32003,"message":"LIMES fail-closed deny"}}"#.to_vec());
    let mut headers = vec![
        ("content-type".to_owned(), "application/json".to_owned()),
        ("content-length".to_owned(), body.len().to_string()),
    ];
    if let Some(seq) = sequence_no {
        headers.push(("x-limes-sequence-no".to_owned(), seq.to_string()));
    }
    LocalHttpResponse {
        status_code: 403,
        headers,
        body,
    }
}

/// Builds a fail-closed HTTP 403 [`LocalHttpResponse`] from a diagnostic reason.
#[must_use]
pub fn build_fail_closed_response(
    id: Value,
    rule_id: &str,
    message: impl Into<String>,
) -> LocalHttpResponse {
    let violation = StructuredViolation {
        limes_decision: Verdict::Deny,
        rule_id: rule_id.to_owned(),
        retryable: false,
        remediation_hint: None,
        policy_message: message.into(),
    };
    build_violation_response(id, violation, None)
}

/// Parses a 64-character hex string into an Ed25519 [`SigningKey`].
///
/// # Errors
/// Returns an error if the hex string is malformed or does not decode to 32 bytes.
pub fn parse_signing_key_hex(hex_str: &str) -> Result<SigningKey, String> {
    let bytes: [u8; 32] = decode_hex_exact(hex_str.trim())
        .map_err(|err| format!("invalid signing_key_hex: {err}"))?;
    Ok(SigningKey::from_bytes(&bytes))
}

/// Encodes a byte slice as lowercase hexadecimal.
#[must_use]
pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        let hi = usize::from(byte >> 4);
        let lo = usize::from(byte & 0x0f);
        if let (Some(&c1), Some(&c2)) = (HEX.get(hi), HEX.get(lo)) {
            out.push(char::from(c1));
            out.push(char::from(c2));
        }
    }
    out
}

/// Decodes an exact-length hexadecimal string into `[u8; N]`.
///
/// # Errors
/// Returns an error if length != `2 * N` or non-hex bytes are present.
pub fn decode_hex_exact<const N: usize>(input: &str) -> Result<[u8; N], String> {
    let raw = input.as_bytes();
    if raw.len() != N.saturating_mul(2) {
        return Err(format!("expected {} hex chars, got {}", N * 2, raw.len()));
    }
    let mut out = [0_u8; N];
    let (pairs, remainder) = raw.as_chunks::<2>();
    if !remainder.is_empty() {
        return Err("truncated hex pair".to_owned());
    }
    for (idx, &[hi_b, lo_b]) in pairs.iter().enumerate() {
        let hi = hex_nibble(hi_b)?;
        let lo = hex_nibble(lo_b)?;
        if let Some(slot) = out.get_mut(idx) {
            *slot = (hi << 4) | lo;
        }
    }
    Ok(out)
}

fn hex_nibble(byte: u8) -> Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(format!("invalid hex byte 0x{byte:02x}")),
    }
}

fn resolve_optional_target(
    params: &Map<String, Value>,
    keys: &[&str],
    fallback: &str,
) -> Result<QualifiedIdent, String> {
    for key in keys {
        if let Some(candidate) = params.get(*key).and_then(Value::as_str)
            && let Ok(ident) = QualifiedIdent::parse(candidate)
        {
            return Ok(ident);
        }
    }
    QualifiedIdent::parse(fallback)
        .map_err(|err| format!("failed to parse fallback target '{fallback}': {err}"))
}
