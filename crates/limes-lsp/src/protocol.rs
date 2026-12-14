//! Bounded LSP JSON-RPC `Content-Length` framing over any `BufRead`/`Write`.

use std::io::{BufRead, Write};

use serde_json::Value;

/// Maximum single LSP message body (`1 MiB`) to prevent OOM DoS.
pub const MAX_LSP_MESSAGE_BYTES: usize = 1_048_576;

/// Framing or I/O error on the LSP transport.
#[derive(Debug)]
pub enum ProtocolError {
    /// Underlying stream I/O failure.
    Io(std::io::Error),
    /// Malformed or oversized header/body (rejected fail-closed).
    Malformed(String),
}

impl core::fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Io(err) => write!(f, "lsp io: {err}"),
            Self::Malformed(msg) => write!(f, "lsp protocol: {msg}"),
        }
    }
}

impl std::error::Error for ProtocolError {}

/// Reads one `Content-Length`-framed JSON-RPC message. Returns `Ok(None)` on clean EOF.
///
/// # Errors
/// Returns [`ProtocolError`] on malformed headers, oversized bodies, or invalid JSON.
pub fn read_message<R: BufRead>(reader: &mut R) -> Result<Option<Value>, ProtocolError> {
    let mut content_length: Option<usize> = None;
    let mut header_count: usize = 0;

    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).map_err(ProtocolError::Io)?;
        if n == 0 {
            if header_count == 0 {
                return Ok(None);
            }
            return Err(ProtocolError::Malformed(
                "unexpected EOF inside LSP headers".to_owned(),
            ));
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        header_count = header_count.saturating_add(1);
        if header_count > 32 {
            return Err(ProtocolError::Malformed("too many LSP headers".to_owned()));
        }
        if let Some((name, val)) = trimmed.split_once(':')
            && name.trim().eq_ignore_ascii_case("content-length")
        {
            let parsed = val
                .trim()
                .parse::<usize>()
                .map_err(|_| ProtocolError::Malformed("invalid Content-Length".to_owned()))?;
            if parsed > MAX_LSP_MESSAGE_BYTES {
                return Err(ProtocolError::Malformed(format!(
                    "Content-Length {parsed} exceeds {MAX_LSP_MESSAGE_BYTES} byte limit"
                )));
            }
            content_length = Some(parsed);
        }
    }

    let len = content_length
        .ok_or_else(|| ProtocolError::Malformed("missing Content-Length header".to_owned()))?;
    let mut body = vec![0_u8; len];
    reader.read_exact(&mut body).map_err(ProtocolError::Io)?;
    let msg: Value = serde_json::from_slice(&body)
        .map_err(|err| ProtocolError::Malformed(format!("invalid JSON body: {err}")))?;
    Ok(Some(msg))
}

/// Writes one `Content-Length`-framed JSON-RPC message and flushes `writer`.
///
/// # Errors
/// Returns [`ProtocolError::Io`] on write failure.
pub fn write_message<W: Write>(writer: &mut W, payload: &Value) -> Result<(), ProtocolError> {
    let body = serde_json::to_vec(payload)
        .map_err(|err| ProtocolError::Malformed(format!("serialize error: {err}")))?;
    let header = format!("Content-Length: {}\r\n\r\n", body.len());
    writer
        .write_all(header.as_bytes())
        .map_err(ProtocolError::Io)?;
    writer.write_all(&body).map_err(ProtocolError::Io)?;
    writer.flush().map_err(ProtocolError::Io)?;
    Ok(())
}
