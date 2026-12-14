//! JSON-RPC 2.0 messages and the MCP method → capability mapping.

use limes_types::{CapabilityKind, QualifiedIdent};
use serde_json::{Map, Value};

/// One inbound JSON-RPC message after batch splitting.
#[derive(Debug, Clone, PartialEq)]
pub enum Inbound {
    /// Request that expects a response.
    Request {
        /// Original `id` (number or string).
        id: Value,
        /// Method name.
        method: String,
        /// `params` object, or `{}` when omitted.
        params: Value,
    },
    /// Notification (no `id`).
    Notification {
        /// Method name.
        method: String,
        /// `params` object, or `{}` when omitted.
        params: Value,
    },
}

/// Capability invocation extracted from an MCP method.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityCall {
    /// LIMES capability class.
    pub kind: CapabilityKind,
    /// Qualified target (`ns::tool` or `sampling::createMessage`).
    pub target: QualifiedIdent,
    /// Structured arguments.
    pub arguments: Value,
}

/// Splits a JSON-RPC value into ordered messages. An array is a batch and is
/// never reordered.
#[must_use]
pub fn split_inbound(value: &Value) -> Vec<Result<Inbound, Value>> {
    match value {
        Value::Array(items) => items.iter().map(parse_one).collect(),
        other => vec![parse_one(other)],
    }
}

fn parse_one(value: &Value) -> Result<Inbound, Value> {
    let Some(obj) = value.as_object() else {
        return Err(invalid_request(
            Value::Null,
            "JSON-RPC message must be an object",
        ));
    };
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        let id = obj.get("id").cloned().unwrap_or(Value::Null);
        return Err(invalid_request(id, "jsonrpc must be \"2.0\""));
    }
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        let id = obj.get("id").cloned().unwrap_or(Value::Null);
        return Err(invalid_request(id, "method is required"));
    };
    let params = obj
        .get("params")
        .cloned()
        .unwrap_or_else(|| Value::Object(Map::new()));
    if let Some(id) = obj.get("id") {
        if id.is_null() {
            return Err(invalid_request(Value::Null, "id must not be null"));
        }
        Ok(Inbound::Request {
            id: id.clone(),
            method: method.to_owned(),
            params,
        })
    } else {
        Ok(Inbound::Notification {
            method: method.to_owned(),
            params,
        })
    }
}

/// Maps an MCP method and params onto a LIMES capability.
///
/// Handshake methods are not capabilities. A governed method with a missing or
/// unusable name returns [`None`], which the gateway must deny.
#[must_use]
pub fn classify(method: &str, params: &Value) -> Option<CapabilityCall> {
    match method {
        "tools/call" => classify_tool(params),
        "resources/read" => classify_resource("resource::read", params),
        "resources/subscribe" => classify_resource("resource::subscribe", params),
        "prompts/get" => classify_prompt(params),
        "sampling/createMessage" => Some(CapabilityCall {
            kind: CapabilityKind::Sampling,
            target: QualifiedIdent::parse("sampling::createMessage").ok()?,
            arguments: params.clone(),
        }),
        _ => None,
    }
}

/// Methods with no tool side effect. Everything else that [`classify`] misses is denied.
#[must_use]
pub(crate) fn is_mcp_handshake(method: &str) -> bool {
    matches!(
        method,
        "initialize" | "ping" | "notifications/initialized" | "notifications/progress"
    )
}

fn classify_tool(params: &Value) -> Option<CapabilityCall> {
    let name = params.get("name").and_then(Value::as_str)?;
    let target = QualifiedIdent::parse(name).ok()?;
    let arguments = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| Value::Object(Map::new()));
    Some(CapabilityCall {
        kind: CapabilityKind::Tool,
        target,
        arguments,
    })
}

fn classify_resource(fallback: &str, params: &Value) -> Option<CapabilityCall> {
    let uri = params.get("uri").and_then(Value::as_str)?;
    let target = QualifiedIdent::parse(uri)
        .ok()
        .or_else(|| QualifiedIdent::parse(fallback).ok())?;
    Some(CapabilityCall {
        kind: CapabilityKind::Resource,
        target,
        arguments: params.clone(),
    })
}

fn classify_prompt(params: &Value) -> Option<CapabilityCall> {
    let name = params.get("name").and_then(Value::as_str)?;
    let target = QualifiedIdent::parse(name).ok()?;
    Some(CapabilityCall {
        kind: CapabilityKind::Prompt,
        target,
        arguments: params.clone(),
    })
}

/// JSON-RPC success result.
#[must_use]
pub(crate) fn success(id: &Value, result: Value) -> Value {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

/// JSON-RPC error object.
#[must_use]
pub(crate) fn invalid_request(id: Value, message: &str) -> Value {
    rpc_error(id, -32600, message, Value::Null)
}

/// Application error, including `LIMES_SCHEMA_DRIFT_VIOLATION`.
#[must_use]
pub(crate) fn rpc_error(id: Value, code: i32, message: &str, data: Value) -> Value {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message, "data": data }
    })
}

/// Rewrites `tools/call` arguments with the hydrated payload.
#[must_use]
pub(crate) fn with_arguments(request_params: &Value, arguments: &Value) -> Value {
    let mut params = request_params.clone();
    if let Value::Object(map) = &mut params {
        map.insert("arguments".to_owned(), arguments.clone());
    }
    params
}
