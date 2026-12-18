//! Pure-Rust SIEM / Observability telemetry formatters (V2.2):
//! - JSON Webhook (Datadog, Splunk HEC, Sentinel, generic SIEM) with HMAC-SHA256,
//! - ArcSight CEF over Syslog (QRadar, ArcSight, Wazuh),
//! - OpenTelemetry OTLP/HTTP JSON (`resourceLogs`).
//!
//! All formatters consume [`AuditRecord`] directly so raw vault secrets can
//! never be emitted (GDPR Invariant #10).

use serde_json::json;
use sha2::{Digest, Sha256};

use crate::chain::AuditRecord;

/// Supported SIEM wire output formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SiemFormat {
    /// Structured JSON event payload (Datadog / Splunk / generic webhook).
    JsonWebhook,
    /// Common Event Format (`CEF:0|LIMES|...`) for Syslog / ArcSight / QRadar / Wazuh.
    CefSyslog,
    /// OpenTelemetry OTLP/HTTP JSON (`resourceLogs`) for OTel Collectors & Grafana.
    OtlpJson,
}

impl SiemFormat {
    /// Parses a CLI format name (`json`, `cef`, `otlp`).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "json" | "webhook" => Some(Self::JsonWebhook),
            "cef" | "syslog" => Some(Self::CefSyslog),
            "otlp" | "otel" => Some(Self::OtlpJson),
            _ => None,
        }
    }
}

/// Formats an [`AuditRecord`] into the requested SIEM wire format.
#[must_use]
pub fn format_audit_record_siem(record: &AuditRecord, format: SiemFormat) -> String {
    match format {
        SiemFormat::JsonWebhook => format_json_webhook(record),
        SiemFormat::CefSyslog => format_cef(record),
        SiemFormat::OtlpJson => format_otlp_json(record),
    }
}

/// Computes an RFC-2104 HMAC-SHA256 hex digest using pure-Rust `sha2`.
#[must_use]
pub fn siem_hmac_hex(secret: &[u8], payload: &[u8]) -> String {
    const BLOCK: usize = 64;
    let mut key_block = [0_u8; BLOCK];
    if secret.len() > BLOCK {
        let digest = Sha256::digest(secret);
        if let Some(dst) = key_block.get_mut(..32) {
            dst.copy_from_slice(digest.as_slice());
        }
    } else if let Some(dst) = key_block.get_mut(..secret.len()) {
        dst.copy_from_slice(secret);
    }

    let mut ipad = [0x36_u8; BLOCK];
    let mut opad = [0x5c_u8; BLOCK];
    for i in 0..BLOCK {
        if let (Some(k), Some(ip), Some(op)) = (key_block.get(i), ipad.get_mut(i), opad.get_mut(i))
        {
            *ip ^= *k;
            *op ^= *k;
        }
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(payload);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    hex::encode(outer.finalize())
}

fn format_json_webhook(record: &AuditRecord) -> String {
    json!({
        "event_type": "limes.control_plane.decision",
        "schema_version": record.schema_version,
        "sequence": record.sequence,
        "timestamp_ms": record.timestamp_ms,
        "session_id": record.session_id,
        "principal_id": record.principal_id,
        "capability_kind": record.capability_kind,
        "target": record.target,
        "phase": record.phase,
        "verdict": record.verdict,
        "triggered_rules": record.triggered_rules,
        "ambient_confidentiality": record.ambient_lattice.confidentiality,
        "ambient_integrity": record.ambient_lattice.integrity,
        "policy_wasm_sha256": record.policy_wasm_sha256,
        "record_hash_blake3": record.record_hash_blake3,
        "ed25519_signature": record.ed25519_signature,
    })
    .to_string()
}

fn format_cef(record: &AuditRecord) -> String {
    let verdict = record.verdict.as_str();
    let severity: u8 = match verdict {
        "DENY" => 8,
        "REQUIRE_APPROVAL" => 6,
        "MASK" => 4,
        _ => 2,
    };
    let rules = if record.triggered_rules.is_empty() {
        "-".to_owned()
    } else {
        record.triggered_rules.join(",")
    };
    format!(
        "CEF:0|LIMES|ControlPlane|0.1.0|{}|{}|{}|rt={} suser={} cs1Label=session_id cs1={} cs2Label=rules cs2={} cs3Label=record_hash cs3={} act={}",
        cef_escape_header(verdict),
        cef_escape_header(&record.target),
        severity,
        record.timestamp_ms,
        cef_escape_ext(&record.principal_id),
        cef_escape_ext(&record.session_id),
        cef_escape_ext(&rules),
        cef_escape_ext(&record.record_hash_blake3),
        cef_escape_ext(verdict),
    )
}

fn format_otlp_json(record: &AuditRecord) -> String {
    let verdict = record.verdict.as_str();
    let (severity_num, severity_text) = match verdict {
        "DENY" => (17_u8, "ERROR"),
        "REQUIRE_APPROVAL" => (13_u8, "WARN"),
        _ => (9_u8, "INFO"),
    };
    let time_ns = u128::from(record.timestamp_ms).saturating_mul(1_000_000);
    json!({
        "resourceLogs": [{
            "resource": {
                "attributes": [
                    {"key": "service.name", "value": {"stringValue": "limes-control-plane"}},
                    {"key": "limes.policy_wasm_sha256", "value": {"stringValue": record.policy_wasm_sha256}},
                ]
            },
            "scopeLogs": [{
                "scope": {"name": "limes.audit", "version": "1.0"},
                "logRecords": [{
                    "timeUnixNano": time_ns.to_string(),
                    "severityNumber": severity_num,
                    "severityText": severity_text,
                    "body": {"stringValue": format!("{verdict} {}", record.target)},
                    "attributes": [
                        {"key": "limes.verdict", "value": {"stringValue": verdict}},
                        {"key": "limes.target", "value": {"stringValue": record.target}},
                        {"key": "limes.session_id", "value": {"stringValue": record.session_id}},
                        {"key": "limes.principal_id", "value": {"stringValue": record.principal_id}},
                        {"key": "limes.triggered_rules", "value": {"stringValue": record.triggered_rules.join(",")}},
                        {"key": "limes.record_hash", "value": {"stringValue": record.record_hash_blake3}},
                    ]
                }]
            }]
        }]
    })
    .to_string()
}

fn cef_escape_header(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '|' => out.push_str("\\|"),
            '\r' | '\n' => out.push(' '),
            other => out.push(other),
        }
    }
    out
}

fn cef_escape_ext(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '=' => out.push_str("\\="),
            '\r' | '\n' => out.push(' '),
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use ed25519_dalek::SigningKey;

    use super::*;
    use crate::chain::{AuditEvent, AuditLogger};

    #[test]
    fn formats_json_cef_and_otlp_and_computes_deterministic_hmac() {
        let mut logger = AuditLogger::new(SigningKey::from_bytes(&[7_u8; 32]), b"wasm");
        let rec = logger
            .append(
                AuditEvent {
                    timestamp_ms: 1_700_000_000_000,
                    session_id: "sess=1|bad".to_owned(),
                    principal_id: "alice".to_owned(),
                    capability_kind: "tool".to_owned(),
                    target: "fs::read".to_owned(),
                    phase: "before_call".to_owned(),
                    confidentiality: "PUBLIC".to_owned(),
                    integrity: "TRUSTED_USER".to_owned(),
                    verdict: "DENY".to_owned(),
                    triggered_rules: vec!["DenySecrets".to_owned()],
                },
                &[],
            )
            .unwrap();

        let j = format_audit_record_siem(&rec, SiemFormat::JsonWebhook);
        assert!(j.contains("\"verdict\":\"DENY\""), "{j}");
        assert!(j.contains("\"DenySecrets\""), "{j}");

        let cef = format_audit_record_siem(&rec, SiemFormat::CefSyslog);
        assert!(
            cef.starts_with("CEF:0|LIMES|ControlPlane|0.1.0|DENY|fs::read|8|"),
            "{cef}"
        );
        assert!(cef.contains("cs1=sess\\=1|bad"), "{cef}");

        let otlp = format_audit_record_siem(&rec, SiemFormat::OtlpJson);
        let parsed: serde_json::Value = serde_json::from_str(&otlp).unwrap();
        assert_eq!(
            parsed
                .pointer("/resourceLogs/0/scopeLogs/0/logRecords/0/severityText")
                .and_then(serde_json::Value::as_str),
            Some("ERROR")
        );

        let mac1 = siem_hmac_hex(b"siem-secret-key", j.as_bytes());
        let mac2 = siem_hmac_hex(b"siem-secret-key", j.as_bytes());
        assert_eq!(mac1.len(), 64);
        assert_eq!(mac1, mac2);
    }
}
