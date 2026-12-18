//! Non-blocking bounded-queue async SIEM telemetry exporter (V2.2).
//!
//! Decouples network delivery to Datadog / Splunk HEC / Sentinel / OTel
//! Collectors / Syslog-CEF endpoints from the inline `< 50 µs` control plane.
//! Queue overflow increments `dropped_count` without blocking; SIEM network
//! failures increment `error_count` without ever weakening or fail-opening
//! policy enforcement.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::thread;
use std::time::Duration;

use limes_audit::{AuditRecord, SiemFormat, format_audit_record_siem, siem_hmac_hex};

use crate::http::post_http_json_checked;

/// Bounded capacity of the non-blocking SIEM outbound ring queue.
pub const MAX_SIEM_QUEUE_DEPTH: usize = 1_024;

const SIEM_HTTP_TIMEOUT: Duration = Duration::from_secs(5);

/// Delivery metrics snapshot for [`AsyncSiemExporter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SiemStats {
    /// Records successfully delivered with HTTP 2xx.
    pub sent: u64,
    /// Records dropped due to bounded-queue backpressure.
    pub dropped: u64,
    /// Delivery attempts that failed network, TLS, SSRF, or HTTP status checks.
    pub errors: u64,
}

/// Configuration for [`AsyncSiemExporter`].
#[derive(Debug, Clone)]
pub struct SiemExporterConfig {
    /// Destination `https://` (or loopback `http://`) endpoint URL.
    pub endpoint_url: String,
    /// Wire format (`JsonWebhook`, `CefSyslog`, or `OtlpJson`).
    pub format: SiemFormat,
    /// Optional shared HMAC-SHA256 signing secret sent in `X-Limes-Signature-256`.
    pub hmac_secret: Option<String>,
    /// Optional `Authorization` header value (e.g. `Splunk <token>` or `Bearer <tok>`).
    pub authorization: Option<String>,
}

/// Non-blocking SIEM exporter handle safe to share across gateway threads.
#[derive(Clone)]
pub struct AsyncSiemExporter {
    tx: SyncSender<AuditRecord>,
    sent: Arc<AtomicU64>,
    dropped: Arc<AtomicU64>,
    errors: Arc<AtomicU64>,
}

impl AsyncSiemExporter {
    /// Spawns the background SIEM worker thread backed by a bounded queue of
    /// [`MAX_SIEM_QUEUE_DEPTH`] audit records.
    #[must_use]
    pub fn spawn(config: SiemExporterConfig) -> Self {
        let (tx, rx) = mpsc::sync_channel::<AuditRecord>(MAX_SIEM_QUEUE_DEPTH);
        let sent = Arc::new(AtomicU64::new(0));
        let dropped = Arc::new(AtomicU64::new(0));
        let errors = Arc::new(AtomicU64::new(0));

        let sent_w = Arc::clone(&sent);
        let errors_w = Arc::clone(&errors);
        let _ = thread::spawn(move || {
            for record in rx {
                let body = format_audit_record_siem(&record, config.format);
                let mut headers: Vec<(&str, String)> = Vec::new();
                if let Some(ref secret) = config.hmac_secret {
                    let sig = format!(
                        "sha256={}",
                        siem_hmac_hex(secret.as_bytes(), body.as_bytes())
                    );
                    headers.push(("X-Limes-Signature-256", sig));
                }
                if let Some(ref auth) = config.authorization {
                    headers.push(("Authorization", auth.clone()));
                }
                let header_refs: Vec<(&str, &str)> =
                    headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
                match post_http_json_checked(
                    &config.endpoint_url,
                    &body,
                    &header_refs,
                    SIEM_HTTP_TIMEOUT,
                ) {
                    Ok((status, _, _)) if (200..300).contains(&status) => {
                        let _ = sent_w.fetch_add(1, Ordering::Relaxed);
                    }
                    Ok(_) | Err(_) => {
                        let _ = errors_w.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        });

        Self {
            tx,
            sent,
            dropped,
            errors,
        }
    }

    /// Enqueues `record` without blocking. Returns `true` if queued, or `false`
    /// if the bounded queue is full (incrementing `dropped`).
    pub fn enqueue(&self, record: AuditRecord) -> bool {
        match self.tx.try_send(record) {
            Ok(()) => true,
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
                let _ = self.dropped.fetch_add(1, Ordering::Relaxed);
                false
            }
        }
    }

    /// Returns current delivery, drop, and error counts.
    #[must_use]
    pub fn stats(&self) -> SiemStats {
        SiemStats {
            sent: self.sent.load(Ordering::Relaxed),
            dropped: self.dropped.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Mutex;

    use ed25519_dalek::SigningKey;
    use limes_audit::{AuditEvent, AuditLogger};

    use super::*;

    #[test]
    fn async_siem_delivers_signed_otlp_and_never_blocks_on_unreachable_endpoint() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let captured = Arc::new(Mutex::new(String::new()));
        let captured_srv = Arc::clone(&captured);
        let srv = thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut buf = [0_u8; 8192];
                let n = s.read(&mut buf).unwrap_or(0);
                if let Ok(mut guard) = captured_srv.lock() {
                    *guard = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[])).into_owned();
                }
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            }
        });

        let exporter = AsyncSiemExporter::spawn(SiemExporterConfig {
            endpoint_url: format!("http://{addr}/v1/logs"),
            format: SiemFormat::OtlpJson,
            hmac_secret: Some("siem-shared-secret".to_owned()),
            authorization: Some("Bearer test-otel-token".to_owned()),
        });

        let mut logger = AuditLogger::new(SigningKey::from_bytes(&[5_u8; 32]), b"wasm");
        let rec = logger
            .append(
                AuditEvent {
                    timestamp_ms: 1_700_000_000_000,
                    session_id: "sess-siem".to_owned(),
                    principal_id: "alice".to_owned(),
                    capability_kind: "tool".to_owned(),
                    target: "pg::query".to_owned(),
                    phase: "before_call".to_owned(),
                    confidentiality: "PUBLIC".to_owned(),
                    integrity: "TRUSTED_USER".to_owned(),
                    verdict: "DENY".to_owned(),
                    triggered_rules: vec!["RequireReadOnlySqlAst".to_owned()],
                },
                &[],
            )
            .unwrap();

        assert!(exporter.enqueue(rec.clone()));
        let _ = srv.join();
        thread::sleep(Duration::from_millis(50));
        assert_eq!(exporter.stats().sent, 1);
        let raw_http = captured.lock().unwrap().clone();
        assert!(
            raw_http.contains("X-Limes-Signature-256: sha256="),
            "{raw_http}"
        );
        assert!(
            raw_http.contains("Authorization: Bearer test-otel-token"),
            "{raw_http}"
        );
        assert!(raw_http.contains("resourceLogs"), "{raw_http}");

        // Unreachable private IP fails closed inside SIEM worker without blocking caller:
        let bad_exporter = AsyncSiemExporter::spawn(SiemExporterConfig {
            endpoint_url: "https://169.254.169.254/siem".to_owned(),
            format: SiemFormat::JsonWebhook,
            hmac_secret: None,
            authorization: None,
        });
        assert!(bad_exporter.enqueue(rec));
        thread::sleep(Duration::from_millis(50));
        assert_eq!(bad_exporter.stats().sent, 0);
        assert!(bad_exporter.stats().errors >= 1);
    }
}
