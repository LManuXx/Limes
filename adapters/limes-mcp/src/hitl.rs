//! Human-in-the-Loop (HITL) approval backends for `Verdict::RequireApproval` (M8.2).
//!
//! Approvers receive sanitized call metadata (never raw vault secrets) and either
//! approve (triggering a one-shot Ed25519 `GrantToken` bound to the exact
//! envelope hash) or deny fail-closed.

use std::io::{BufRead, Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::gateway::GatewayError;
use crate::http::HttpUpstream;

/// Maximum webhook HTTP response size (`64 KiB`).
const MAX_WEBHOOK_RESPONSE_BYTES: usize = 65_536;

/// Sanitized escalation request presented to a human operator or approval webhook.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApprovalRequest {
    /// Session identifier.
    pub session_id: String,
    /// Authenticated principal identifier.
    pub principal_id: String,
    /// Envelope sequence number bound into the `GrantToken`.
    pub sequence_no: u64,
    /// Capability kind (`tool`, `resource`, `prompt`, `sampling`).
    pub kind: String,
    /// Qualified capability target (`banking::sepa_payout`).
    pub target: String,
    /// Sanitized call arguments (still tokenized; raw vault secrets are never sent).
    pub arguments: Value,
    /// Ambient session confidentiality at escalation time.
    pub ambient_confidentiality: String,
    /// Ambient session integrity at escalation time.
    pub ambient_integrity: String,
    /// Policy escalation message explaining why human review is required.
    pub policy_message: String,
    /// Hex-encoded `BLAKE3(JCS(envelope))` bound into the `GrantToken`.
    pub envelope_hash_hex: String,
}

/// Outcome returned by an [`ApprovalHandler`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalDecision {
    /// Operator approved this single invocation (optionally providing an
    /// externally signed 64-byte Ed25519 grant signature).
    Approve {
        /// Optional external Ed25519 signature over the grant message. When
        /// `None`, the gateway signs the one-shot `GrantToken` with its local
        /// authority key.
        external_signature: Option<[u8; 64]>,
    },
    /// Operator denied or timed out (fail-closed).
    Deny {
        /// Human-readable denial reason.
        reason: String,
    },
}

/// Pluggable backend answering `Verdict::RequireApproval` escalations.
pub trait ApprovalHandler: Send {
    /// Prompts a human or external approval service for a fail-closed decision.
    fn request_approval(&mut self, request: &ApprovalRequest) -> ApprovalDecision;
}

/// Interactive terminal approver reading explicit confirmation (`approve` / `y`)
/// from `reader` and writing prompts to `writer`. Any other input or EOF denies.
pub struct InteractiveTtyApprover<R, W> {
    reader: R,
    writer: W,
}

impl<R: BufRead + Send, W: Write + Send> InteractiveTtyApprover<R, W> {
    /// Builds an interactive approver over any `BufRead`/`Write` pair.
    pub const fn new(reader: R, writer: W) -> Self {
        Self { reader, writer }
    }
}

impl<R: BufRead + Send, W: Write + Send> ApprovalHandler for InteractiveTtyApprover<R, W> {
    fn request_approval(&mut self, request: &ApprovalRequest) -> ApprovalDecision {
        let _ = writeln!(
            self.writer,
            "\n[LIMES HITL APPROVAL REQUIRED]\n  session: {} (principal: {})\n  target:  {} {}\n  lattice: (C: {}, I: {})\n  reason:  {}\n  args:    {}\n  hash:    {}\nType 'approve' or 'y' to grant one-shot execution (default: DENY): ",
            request.session_id,
            request.principal_id,
            request.kind,
            request.target,
            request.ambient_confidentiality,
            request.ambient_integrity,
            request.policy_message,
            request.arguments,
            request.envelope_hash_hex
        );
        let _ = self.writer.flush();

        let mut line = String::new();
        match self.reader.read_line(&mut line) {
            Ok(0) => ApprovalDecision::Deny {
                reason: "HITL input closed (EOF)".to_owned(),
            },
            Ok(_) => {
                let answer = line.trim().to_ascii_lowercase();
                if matches!(answer.as_str(), "y" | "yes" | "approve") {
                    ApprovalDecision::Approve {
                        external_signature: None,
                    }
                } else {
                    ApprovalDecision::Deny {
                        reason: "operator declined approval".to_owned(),
                    }
                }
            }
            Err(err) => ApprovalDecision::Deny {
                reason: format!("HITL I/O error: {err}"),
            },
        }
    }
}

/// HTTP webhook approver posting [`ApprovalRequest`] as JSON and expecting
/// `{"approved": true[, "grant_signature_hex": "<128-hex>"]}`.
///
/// Enforces a strict socket timeout and fails closed on network, HTTP, or JSON errors.
pub struct HttpWebhookApprover {
    endpoint: HttpUpstream,
    timeout: Duration,
}

impl HttpWebhookApprover {
    /// Parses an `http://host:port/path` webhook URL.
    ///
    /// # Errors
    /// Returns [`GatewayError::Startup`] if the URL is invalid.
    pub fn parse_url(url: &str) -> Result<Self, GatewayError> {
        let endpoint = HttpUpstream::parse_url(url)?;
        Ok(Self {
            endpoint,
            timeout: Duration::from_secs(15),
        })
    }

    /// Overrides the socket read/write timeout.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

impl ApprovalHandler for HttpWebhookApprover {
    fn request_approval(&mut self, request: &ApprovalRequest) -> ApprovalDecision {
        let Ok(body) = serde_json::to_string(request) else {
            return ApprovalDecision::Deny {
                reason: "failed to serialize approval request".to_owned(),
            };
        };
        let Ok(mut stream) = TcpStream::connect(self.endpoint.addr()) else {
            return ApprovalDecision::Deny {
                reason: "approval webhook unreachable".to_owned(),
            };
        };
        let _ = stream.set_read_timeout(Some(self.timeout));
        let _ = stream.set_write_timeout(Some(self.timeout));

        let raw_req = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            self.endpoint.path(),
            self.endpoint.addr(),
            body.len(),
            body
        );
        if stream.write_all(raw_req.as_bytes()).is_err() || stream.flush().is_err() {
            return ApprovalDecision::Deny {
                reason: "failed to write approval webhook request".to_owned(),
            };
        }

        let mut buf = Vec::new();
        let mut chunk = [0_u8; 4_096];
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if buf.len().saturating_add(n) > MAX_WEBHOOK_RESPONSE_BYTES {
                        return ApprovalDecision::Deny {
                            reason: "approval webhook response exceeded 64 KiB limit".to_owned(),
                        };
                    }
                    if let Some(slice) = chunk.get(..n) {
                        buf.extend_from_slice(slice);
                    }
                }
                Err(_) => {
                    return ApprovalDecision::Deny {
                        reason: "approval webhook timed out or failed".to_owned(),
                    };
                }
            }
        }

        let Some(sep) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
            return ApprovalDecision::Deny {
                reason: "malformed HTTP response from approval webhook".to_owned(),
            };
        };
        let head = core::str::from_utf8(buf.get(..sep).unwrap_or(&[])).unwrap_or("");
        let status = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|code| code.parse::<u16>().ok())
            .unwrap_or(0);
        if !(200..300).contains(&status) {
            return ApprovalDecision::Deny {
                reason: format!("approval webhook returned HTTP {status}"),
            };
        }
        let body_bytes = buf.get(sep + 4..).unwrap_or(&[]);
        let Ok(parsed) = serde_json::from_slice::<Value>(body_bytes) else {
            return ApprovalDecision::Deny {
                reason: "invalid JSON response from approval webhook".to_owned(),
            };
        };
        if parsed.get("approved").and_then(Value::as_bool) != Some(true) {
            let reason = parsed
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("webhook denied approval")
                .to_owned();
            return ApprovalDecision::Deny { reason };
        }
        let external_signature = match parsed.get("grant_signature_hex").and_then(Value::as_str) {
            Some(sig_hex) => match hex::decode(sig_hex) {
                Ok(bytes) if bytes.len() == 64 => {
                    let mut arr = [0_u8; 64];
                    arr.copy_from_slice(&bytes);
                    Some(arr)
                }
                _ => {
                    return ApprovalDecision::Deny {
                        reason: "malformed grant_signature_hex from approval webhook".to_owned(),
                    };
                }
            },
            None => None,
        };
        ApprovalDecision::Approve { external_signature }
    }
}
