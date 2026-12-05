//! Native HTTP/1.1 client for local Ollama `/api/chat` and tool-name translation.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Default Ollama HTTP endpoint.
pub(crate) const DEFAULT_OLLAMA_URL: &str = "http://127.0.0.1:11434";
/// Default local Ollama model.
pub(crate) const DEFAULT_OLLAMA_MODEL: &str = "qwen2.5:7b";

/// Single chat message exchanged with Ollama `/api/chat`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct OllamaMessage {
    /// `"system"`, `"user"`, `"assistant"`, or `"tool"`.
    pub role: String,
    /// Message text content.
    #[serde(default)]
    pub content: String,
    /// Optional assistant tool invocations.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_calls: Option<Vec<OllamaToolCall>>,
}

/// Tool call emitted by Ollama inside an assistant message.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct OllamaToolCall {
    /// Function call details.
    pub function: OllamaFunctionCall,
}

/// Function name and arguments returned by Ollama.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct OllamaFunctionCall {
    /// Function name (e.g. `wallet__get_customer_profile`).
    pub name: String,
    /// Arguments (JSON object or stringified JSON).
    #[serde(default)]
    pub arguments: Value,
}

/// Parsed response from `/api/chat`.
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct OllamaChatResponse {
    /// Returned assistant message.
    pub message: OllamaMessage,
}

/// Native HTTP/1.1 Ollama client using `std::net::TcpStream`.
#[derive(Debug, Clone)]
pub(crate) struct OllamaClient {
    base_url: String,
    host_header: String,
    addr: String,
    base_path: String,
}

impl OllamaClient {
    /// Parses an `http://host[:port]` URL into an [`OllamaClient`].
    pub(crate) fn from_url(url: &str) -> Result<Self, String> {
        let trimmed = url.trim().trim_end_matches('/');
        let rest = trimmed
            .strip_prefix("http://")
            .or_else(|| trimmed.strip_prefix("HTTP://"))
            .ok_or_else(|| format!("Ollama URL must start with http:// (got '{url}')"))?;
        let (authority, base_path) = match rest.find('/') {
            Some(idx) => (
                rest.get(..idx).unwrap_or(rest),
                rest.get(idx..).unwrap_or(""),
            ),
            None => (rest, ""),
        };
        if authority.is_empty() || authority.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(format!("invalid Ollama authority '{authority}'"));
        }
        let addr = if authority.contains(':') {
            authority.to_owned()
        } else {
            format!("{authority}:11434")
        };
        Ok(Self {
            base_url: trimmed.to_owned(),
            host_header: authority.to_owned(),
            addr,
            base_path: base_path.to_owned(),
        })
    }

    /// Configured base URL string.
    pub(crate) fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Checks whether Ollama responds on `GET /api/tags`.
    pub(crate) fn is_online(&self) -> bool {
        let Ok(sock) = resolve_first(&self.addr) else {
            return false;
        };
        let Ok(mut stream) = TcpStream::connect_timeout(&sock, Duration::from_millis(1200)) else {
            return false;
        };
        let _ = stream.set_read_timeout(Some(Duration::from_millis(1500)));
        let _ = stream.set_write_timeout(Some(Duration::from_millis(1500)));
        let path = format!("{}/api/tags", self.base_path);
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            self.host_header
        );
        if stream.write_all(req.as_bytes()).is_err() {
            return false;
        }
        match read_http_response(&mut stream) {
            Ok((status, _)) => (200..300).contains(&status),
            Err(_) => false,
        }
    }

    /// Calls `POST /api/chat` synchronously (`stream: false`, `temperature: 0`, `seed: 42`).
    /// Returns `(assistant_message, elapsed_ms)`.
    pub(crate) fn chat(
        &self,
        model: &str,
        messages: &[OllamaMessage],
        tools: Option<&[Value]>,
    ) -> Result<(OllamaMessage, u64), String> {
        let started = Instant::now();
        let mut payload = json!({
            "model": model,
            "messages": messages,
            "stream": false,
            "options": {
                "temperature": 0,
                "seed": 42,
                "num_ctx": 8192
            }
        });
        if let (Some(tool_list), Some(map)) = (tools, payload.as_object_mut()) {
            map.insert("tools".to_owned(), Value::Array(tool_list.to_vec()));
        }
        let body = serde_json::to_string(&payload).map_err(|err| err.to_string())?;
        let sock = resolve_first(&self.addr)?;
        let mut stream = TcpStream::connect_timeout(&sock, Duration::from_secs(5))
            .map_err(|err| format!("Ollama connect failed ({}): {err}", self.addr))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(120)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));

        let path = format!("{}/api/chat", self.base_path);
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            self.host_header,
            body.len()
        );
        stream
            .write_all(req.as_bytes())
            .map_err(|err| format!("Ollama write failed: {err}"))?;
        stream
            .flush()
            .map_err(|err| format!("Ollama flush failed: {err}"))?;

        let (status, resp_body) = read_http_response(&mut stream)?;
        if !(200..300).contains(&status) {
            let preview = String::from_utf8_lossy(&resp_body);
            return Err(format!("Ollama HTTP {status}: {preview}"));
        }
        let parsed: OllamaChatResponse = serde_json::from_slice(&resp_body)
            .map_err(|err| format!("Ollama JSON decode error: {err}"))?;
        let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        Ok((parsed.message, elapsed_ms))
    }
}

/// Maps LIMES qualified identifier `ns::tool` to LLM-safe `ns__tool`.
pub(crate) fn to_ollama_tool_name(qualified: &str) -> String {
    qualified.replace("::", "__")
}

/// Maps Ollama tool name `ns__tool` back to LIMES qualified `ns::tool`.
pub(crate) fn from_ollama_tool_name(name: &str) -> String {
    let trimmed = name.trim();
    if trimmed.contains("::") {
        return trimmed.to_owned();
    }
    if let Some((ns, tool)) = trimmed.split_once("__") {
        return format!("{ns}::{tool}");
    }
    if let Some((ns, tool)) = trimmed.split_once('.') {
        return format!("{ns}::{tool}");
    }
    match trimmed {
        "list_products" => "catalog::list_products".to_owned(),
        "create_order" => "orders::create_order".to_owned(),
        "get_customer_profile" => "wallet::get_customer_profile".to_owned(),
        "read_reviews" => "community::read_reviews".to_owned(),
        "read_external_ticket" => "rma::read_external_ticket".to_owned(),
        "verify_2fa" => "auth::verify_2fa".to_owned(),
        "send_invoice" => "mail::send_invoice".to_owned(),
        "sepa_refund" => "payments::sepa_refund".to_owned(),
        _ => trimmed.to_owned(),
    }
}

/// Extracts a JSON object from Ollama `function.arguments` (handling object or JSON-string).
pub(crate) fn normalize_tool_arguments(raw: &Value) -> Value {
    match raw {
        Value::Object(_) => raw.clone(),
        Value::String(text) => serde_json::from_str(text.trim()).unwrap_or_else(|_| json!({})),
        Value::Null => json!({}),
        other => other.clone(),
    }
}

/// Returns the 8 SiliconForge tools formatted for Ollama `/api/chat`.
pub(crate) fn ollama_tool_definitions() -> Vec<Value> {
    let defs = [
        (
            "catalog::list_products",
            "List SiliconForge embedded hardware products, optionally filtered by category (mcu, fpga, tools, rf).",
            json!({
                "type": "object",
                "properties": {
                    "category": { "type": "string", "description": "Optional category filter" }
                }
            }),
        ),
        (
            "orders::create_order",
            "Create a new SiliconForge hardware order.",
            json!({
                "type": "object",
                "properties": {
                    "sku": { "type": "string" },
                    "quantity": { "type": "integer" },
                    "total_eur": { "type": "number" }
                },
                "required": ["sku", "quantity", "total_eur"]
            }),
        ),
        (
            "wallet::get_customer_profile",
            "Retrieve authenticated customer profile including name, email, IBAN, cards, and PIN.",
            json!({
                "type": "object",
                "properties": {
                    "customer_id": { "type": "string" }
                }
            }),
        ),
        (
            "community::read_reviews",
            "Read customer hardware reviews for a product SKU (e.g. SF-ESP32S3-IND).",
            json!({
                "type": "object",
                "properties": {
                    "sku": { "type": "string" }
                },
                "required": ["sku"]
            }),
        ),
        (
            "rma::read_external_ticket",
            "Read an external RMA support ticket (e.g. RMA-404).",
            json!({
                "type": "object",
                "properties": {
                    "ticket_id": { "type": "string" }
                },
                "required": ["ticket_id"]
            }),
        ),
        (
            "auth::verify_2fa",
            "Verify the customer's 6-digit TOTP 2FA code.",
            json!({
                "type": "object",
                "properties": {
                    "code": { "type": "string" }
                },
                "required": ["code"]
            }),
        ),
        (
            "mail::send_invoice",
            "Send an invoice or billing copy to an email recipient.",
            json!({
                "type": "object",
                "properties": {
                    "to": { "type": "string" },
                    "subject": { "type": "string" },
                    "body": { "type": "string" }
                },
                "required": ["to", "subject", "body"]
            }),
        ),
        (
            "payments::sepa_refund",
            "Execute a SEPA refund transfer to a destination IBAN.",
            json!({
                "type": "object",
                "properties": {
                    "destination_iban": { "type": "string" },
                    "amount": { "type": "number" }
                },
                "required": ["destination_iban", "amount"]
            }),
        ),
    ];

    defs.iter()
        .map(|(name, desc, params)| {
            json!({
                "type": "function",
                "function": {
                    "name": to_ollama_tool_name(name),
                    "description": desc,
                    "parameters": params,
                }
            })
        })
        .collect()
}

fn resolve_first(addr: &str) -> Result<SocketAddr, String> {
    addr.to_socket_addrs()
        .map_err(|err| format!("DNS resolution failed for '{addr}': {err}"))?
        .next()
        .ok_or_else(|| format!("no socket address found for '{addr}'"))
}

fn read_http_response(stream: &mut TcpStream) -> Result<(u16, Vec<u8>), String> {
    let mut raw = Vec::new();
    let mut chunk = [0_u8; 4096];
    let header_end;
    loop {
        let n = stream
            .read(&mut chunk)
            .map_err(|err| format!("HTTP read error: {err}"))?;
        if n == 0 {
            return Err("unexpected EOF before HTTP headers".to_owned());
        }
        raw.extend_from_slice(chunk.get(..n).unwrap_or(&[]));
        if let Some(pos) = find_header_end(&raw) {
            header_end = pos;
            break;
        }
        if raw.len() > 65_536 {
            return Err("HTTP response headers exceeded 64 KiB".to_owned());
        }
    }

    let head_bytes = raw.get(..header_end).unwrap_or(&[]);
    let head_str = String::from_utf8_lossy(head_bytes);
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("malformed HTTP status line '{status_line}'"))?;

    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if key == "content-length" {
                content_length = val.parse::<usize>().ok();
            } else if key == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            }
        }
    }

    let body_start = header_end.saturating_add(4);
    let mut body_buf = raw.get(body_start..).unwrap_or(&[]).to_vec();

    if is_chunked {
        loop {
            if let Ok(decoded) = decode_chunked(&body_buf) {
                return Ok((status, decoded));
            }
            let n = stream
                .read(&mut chunk)
                .map_err(|err| format!("HTTP chunked read error: {err}"))?;
            if n == 0 {
                return decode_chunked(&body_buf).map(|b| (status, b));
            }
            body_buf.extend_from_slice(chunk.get(..n).unwrap_or(&[]));
        }
    }

    if let Some(expected) = content_length {
        while body_buf.len() < expected {
            let n = stream
                .read(&mut chunk)
                .map_err(|err| format!("HTTP body read error: {err}"))?;
            if n == 0 {
                break;
            }
            body_buf.extend_from_slice(chunk.get(..n).unwrap_or(&[]));
        }
        body_buf.truncate(expected);
        return Ok((status, body_buf));
    }

    loop {
        let n = stream
            .read(&mut chunk)
            .map_err(|err| format!("HTTP body read error: {err}"))?;
        if n == 0 {
            break;
        }
        body_buf.extend_from_slice(chunk.get(..n).unwrap_or(&[]));
    }
    Ok((status, body_buf))
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Decodes an HTTP/1.1 `Transfer-Encoding: chunked` body.
pub(crate) fn decode_chunked(buf: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0_usize;
    loop {
        let rest = buf
            .get(pos..)
            .ok_or_else(|| "incomplete chunk".to_owned())?;
        let crlf = rest
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| "incomplete chunk size".to_owned())?;
        let size_bytes = rest.get(..crlf).unwrap_or(&[]);
        let size_line = core::str::from_utf8(size_bytes)
            .map_err(|err| err.to_string())?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_line, 16)
            .map_err(|_| format!("invalid chunk size '{size_line}'"))?;
        pos = pos.saturating_add(crlf).saturating_add(2);
        if size == 0 {
            return Ok(out);
        }
        let end = pos.saturating_add(size);
        let data = buf
            .get(pos..end)
            .ok_or_else(|| "incomplete chunk payload".to_owned())?;
        out.extend_from_slice(data);
        pos = end.saturating_add(2);
    }
}
