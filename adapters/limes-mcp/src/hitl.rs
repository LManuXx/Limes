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
use sha2::{Digest, Sha256};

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

/// HTTP webhook approver posting [`ApprovalRequest`] as JSON.
///
/// A response of `{"approved": true}` is ignored unless it also carries
/// `mac`, the hex HMAC-SHA256 of `envelope_hash_hex` under the shared secret.
/// Cleartext HTTP is accepted only for a loopback host.
pub struct HttpWebhookApprover {
    endpoint: HttpUpstream,
    timeout: Duration,
    secret: String,
}

impl HttpWebhookApprover {
    /// Parses an `http://127.0.0.1|localhost|::1[:port][/path]` webhook URL.
    ///
    /// # Errors
    /// Returns [`GatewayError::Startup`] if the URL is not loopback HTTP or the secret is shorter than 16 bytes.
    pub fn parse_url(url: &str, secret: &str) -> Result<Self, GatewayError> {
        if secret.len() < 16 {
            return Err(GatewayError::Startup(
                "webhook secret must be at least 16 bytes".to_owned(),
            ));
        }
        let endpoint = HttpUpstream::parse_url(url)?;
        if !authority_is_loopback(endpoint.addr()) {
            return Err(GatewayError::Startup(
                "approval webhook must use loopback http://".to_owned(),
            ));
        }
        Ok(Self {
            endpoint,
            timeout: Duration::from_secs(15),
            secret: secret.to_owned(),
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

        let mac = webhook_mac_hex(&self.secret, body.as_bytes());
        let raw_req = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nX-Limes-Mac: {mac}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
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
        let expected = webhook_mac_hex(&self.secret, request.envelope_hash_hex.as_bytes());
        let presented = parsed.get("mac").and_then(Value::as_str).unwrap_or("");
        if !mac_eq(&expected, presented) {
            return ApprovalDecision::Deny {
                reason: "webhook approval MAC mismatch".to_owned(),
            };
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

/// Target enterprise chat platform for [`SlackTeamsWebhookApprover`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChatPlatform {
    /// Slack Block Kit interactive approval card.
    Slack,
    /// Microsoft Teams Adaptive Card approval request.
    Teams,
}

/// Interactive Slack / Microsoft Teams HITL approval webhook client (V2.3).
///
/// Delivers a structured Block Kit (Slack) or Adaptive Card (Teams) payload
/// over `https://` (`rustls` + DNS anti-SSRF) or loopback `http://`, signing
/// outbound requests with HMAC-SHA256 (`X-Limes-Signature-256`) and requiring
/// a matching HMAC-SHA256 `mac` over `envelope_hash_hex` in the JSON response
/// (strictly fail-closed to `Deny` on timeout, network error, or bad MAC).
pub struct SlackTeamsWebhookApprover {
    platform: ChatPlatform,
    endpoint_url: String,
    secret: String,
    timeout: Duration,
}

impl SlackTeamsWebhookApprover {
    /// Creates an approver for Slack or Teams with a fail-closed HMAC secret.
    ///
    /// # Errors
    /// Returns an error if `secret` is empty or `endpoint_url` is malformed.
    pub fn new(
        platform: ChatPlatform,
        endpoint_url: impl Into<String>,
        secret: impl Into<String>,
        timeout: Duration,
    ) -> Result<Self, String> {
        let endpoint_url = endpoint_url.into();
        let secret = secret.into();
        if secret.len() < 16 {
            return Err("Slack/Teams HITL webhook secret must be at least 16 bytes".to_owned());
        }
        let _ = limes_extractors::parse_canonical_url(&endpoint_url)
            .map_err(|err| format!("invalid Slack/Teams HITL URL: {err}"))?;
        Ok(Self {
            platform,
            endpoint_url,
            secret,
            timeout,
        })
    }

    /// Formats the platform-native approval card payload (never leaking raw
    /// secrets because arguments arrive already tokenized by the vault).
    #[must_use]
    pub fn format_card(&self, request: &ApprovalRequest) -> Value {
        let summary = format!(
            "LIMES Approval Required: `{}` (session `{}`, principal `{}`) — {}",
            request.target, request.session_id, request.principal_id, request.policy_message
        );
        match self.platform {
            ChatPlatform::Slack => serde_json::json!({
                "text": summary,
                "limes_approval": {
                    "envelope_hash_hex": request.envelope_hash_hex,
                    "session_id": request.session_id,
                    "principal_id": request.principal_id,
                    "target": request.target,
                    "arguments": request.arguments,
                },
                "blocks": [
                    {
                        "type": "header",
                        "text": {"type": "plain_text", "text": "LIMES Human-in-the-Loop Approval"}
                    },
                    {
                        "type": "section",
                        "text": {"type": "mrkdwn", "text": summary}
                    }
                ]
            }),
            ChatPlatform::Teams => serde_json::json!({
                "type": "message",
                "limes_approval": {
                    "envelope_hash_hex": request.envelope_hash_hex,
                    "session_id": request.session_id,
                    "principal_id": request.principal_id,
                    "target": request.target,
                    "arguments": request.arguments,
                },
                "attachments": [{
                    "contentType": "application/vnd.microsoft.card.adaptive",
                    "content": {
                        "type": "AdaptiveCard",
                        "version": "1.4",
                        "body": [
                            {"type": "TextBlock", "size": "Medium", "weight": "Bolder", "text": "LIMES Human-in-the-Loop Approval"},
                            {"type": "TextBlock", "wrap": true, "text": summary}
                        ]
                    }
                }]
            }),
        }
    }
}

impl ApprovalHandler for SlackTeamsWebhookApprover {
    fn request_approval(&mut self, request: &ApprovalRequest) -> ApprovalDecision {
        let body = self.format_card(request).to_string();
        let outbound_mac = format!("sha256={}", webhook_mac_hex(&self.secret, body.as_bytes()));
        let resp = match crate::http::post_http_json_checked(
            &self.endpoint_url,
            &body,
            &[("X-Limes-Signature-256", &outbound_mac)],
            self.timeout,
        ) {
            Ok(tuple) => tuple,
            Err(err) => {
                return ApprovalDecision::Deny {
                    reason: format!("Slack/Teams HITL transport failed closed: {err}"),
                };
            }
        };
        if !(200..300).contains(&resp.0) {
            return ApprovalDecision::Deny {
                reason: format!("Slack/Teams HITL webhook returned HTTP {}", resp.0),
            };
        }
        let Ok(parsed) = serde_json::from_slice::<Value>(&resp.2) else {
            return ApprovalDecision::Deny {
                reason: "invalid JSON response from Slack/Teams HITL webhook".to_owned(),
            };
        };
        if parsed.get("approved").and_then(Value::as_bool) != Some(true) {
            let reason = parsed
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("Slack/Teams operator denied approval")
                .to_owned();
            return ApprovalDecision::Deny { reason };
        }
        let expected = webhook_mac_hex(&self.secret, request.envelope_hash_hex.as_bytes());
        let presented = parsed.get("mac").and_then(Value::as_str).unwrap_or("");
        if !mac_eq(&expected, presented) {
            return ApprovalDecision::Deny {
                reason: "Slack/Teams HITL approval MAC mismatch".to_owned(),
            };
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
                        reason: "malformed grant_signature_hex from Slack/Teams webhook".to_owned(),
                    };
                }
            },
            None => None,
        };
        ApprovalDecision::Approve { external_signature }
    }
}

/// Hex HMAC-SHA256 of `message` under `secret`.
#[must_use]
pub fn webhook_mac_hex(secret: &str, message: &[u8]) -> String {
    hex::encode(hmac_sha256(secret.as_bytes(), message))
}

fn authority_is_loopback(addr: &str) -> bool {
    let host = if let Some(rest) = addr.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        addr.rsplit_once(':').map(|(host, _)| host).unwrap_or(addr)
    };
    matches!(host, "127.0.0.1" | "localhost" | "::1")
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut block_key = [0_u8; BLOCK];
    if key.len() > BLOCK {
        let digest = Sha256::digest(key);
        for (idx, byte) in digest.iter().enumerate() {
            if let Some(slot) = block_key.get_mut(idx) {
                *slot = *byte;
            }
        }
    } else {
        for (idx, byte) in key.iter().enumerate() {
            if let Some(slot) = block_key.get_mut(idx) {
                *slot = *byte;
            }
        }
    }
    let mut inner_pad = [0x36_u8; BLOCK];
    let mut outer_pad = [0x5c_u8; BLOCK];
    for idx in 0..BLOCK {
        let key_byte = block_key.get(idx).copied().unwrap_or(0);
        if let Some(slot) = inner_pad.get_mut(idx) {
            *slot ^= key_byte;
        }
        if let Some(slot) = outer_pad.get_mut(idx) {
            *slot ^= key_byte;
        }
    }
    let mut inner = Sha256::new();
    inner.update(inner_pad);
    inner.update(message);
    let inner = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(outer_pad);
    outer.update(inner);
    let digest = outer.finalize();
    let mut out = [0_u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn mac_eq(left: &str, right: &str) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (a, b) in left.bytes().zip(right.bytes()) {
        diff |= a ^ b;
    }
    diff == 0
}
