//! Lock-free Prometheus observability metrics for production LIMES gateways (M11.3).

use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use limes_types::Verdict;

use crate::gateway::GatewayError;

/// Atomic counters exposed at `/metrics` in Prometheus text exposition format.
#[derive(Debug, Default)]
pub struct LimesMetrics {
    decisions_allow: AtomicU64,
    decisions_mask: AtomicU64,
    decisions_require_approval: AtomicU64,
    decisions_deny: AtomicU64,
    eval_count: AtomicU64,
    eval_duration_us_sum: AtomicU64,
    eval_duration_us_max: AtomicU64,
    hot_reloads_ok: AtomicU64,
    hot_reloads_failed: AtomicU64,
    slowloris_timeouts: AtomicU64,
    active_sessions: AtomicUsize,
}

impl LimesMetrics {
    /// Creates zeroed metrics.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records one completed policy decision and its inline evaluation duration in microseconds.
    pub fn record_decision(&self, verdict: Verdict, duration_us: u64, active_sessions: usize) {
        match verdict {
            Verdict::Allow => {
                let _ = self.decisions_allow.fetch_add(1, Ordering::Relaxed);
            }
            Verdict::Mask => {
                let _ = self.decisions_mask.fetch_add(1, Ordering::Relaxed);
            }
            Verdict::RequireApproval => {
                let _ = self
                    .decisions_require_approval
                    .fetch_add(1, Ordering::Relaxed);
            }
            Verdict::Deny => {
                let _ = self.decisions_deny.fetch_add(1, Ordering::Relaxed);
            }
        }
        let _ = self.eval_count.fetch_add(1, Ordering::Relaxed);
        let _ = self
            .eval_duration_us_sum
            .fetch_add(duration_us, Ordering::Relaxed);
        let _ = self
            .eval_duration_us_max
            .fetch_max(duration_us, Ordering::Relaxed);
        self.active_sessions
            .store(active_sessions, Ordering::Relaxed);
    }

    /// Records a policy hot-reload outcome.
    pub fn record_hot_reload(&self, ok: bool) {
        if ok {
            let _ = self.hot_reloads_ok.fetch_add(1, Ordering::Relaxed);
        } else {
            let _ = self.hot_reloads_failed.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Records a Slowloris / HTTP timeout termination.
    pub fn record_timeout(&self) {
        let _ = self.slowloris_timeouts.fetch_add(1, Ordering::Relaxed);
    }

    /// Renders metrics in standard Prometheus text format (`0.0.4`).
    #[must_use]
    pub fn render_prometheus(&self) -> String {
        let allow = self.decisions_allow.load(Ordering::Relaxed);
        let mask = self.decisions_mask.load(Ordering::Relaxed);
        let approval = self.decisions_require_approval.load(Ordering::Relaxed);
        let deny = self.decisions_deny.load(Ordering::Relaxed);
        let count = self.eval_count.load(Ordering::Relaxed);
        let sum_us = self.eval_duration_us_sum.load(Ordering::Relaxed);
        let max_us = self.eval_duration_us_max.load(Ordering::Relaxed);
        let reloads_ok = self.hot_reloads_ok.load(Ordering::Relaxed);
        let reloads_err = self.hot_reloads_failed.load(Ordering::Relaxed);
        let timeouts = self.slowloris_timeouts.load(Ordering::Relaxed);
        let sessions = self.active_sessions.load(Ordering::Relaxed);

        let mut out = String::with_capacity(1024);
        let _ = writeln!(
            out,
            "# HELP limes_decisions_total Total LIMES policy decisions by verdict.\n\
             # TYPE limes_decisions_total counter\n\
             limes_decisions_total{{verdict=\"ALLOW\"}} {allow}\n\
             limes_decisions_total{{verdict=\"MASK\"}} {mask}\n\
             limes_decisions_total{{verdict=\"REQUIRE_APPROVAL\"}} {approval}\n\
             limes_decisions_total{{verdict=\"DENY\"}} {deny}\n\
             # HELP limes_eval_count Total inline policy evaluations.\n\
             # TYPE limes_eval_count counter\n\
             limes_eval_count {count}\n\
             # HELP limes_eval_duration_us_sum Cumulative inline evaluation time in microseconds.\n\
             # TYPE limes_eval_duration_us_sum counter\n\
             limes_eval_duration_us_sum {sum_us}\n\
             # HELP limes_eval_duration_us_max Peak inline evaluation latency in microseconds.\n\
             # TYPE limes_eval_duration_us_max gauge\n\
             limes_eval_duration_us_max {max_us}\n\
             # HELP limes_active_sessions Current live sessions held in RAM.\n\
             # TYPE limes_active_sessions gauge\n\
             limes_active_sessions {sessions}\n\
             # HELP limes_hot_reloads_total Policy hot-reload attempts by outcome.\n\
             # TYPE limes_hot_reloads_total counter\n\
             limes_hot_reloads_total{{status=\"ok\"}} {reloads_ok}\n\
             limes_hot_reloads_total{{status=\"error\"}} {reloads_err}\n\
             # HELP limes_http_timeouts_total Slowloris or HTTP read/write timeouts dropped.\n\
             # TYPE limes_http_timeouts_total counter\n\
             limes_http_timeouts_total {timeouts}"
        );
        out
    }
}

/// Spawns a lightweight background HTTP server exposing `GET /metrics` and `GET /healthz`.
///
/// # Errors
/// Returns [`GatewayError::Startup`] if `addr` cannot be bound.
pub fn spawn_metrics_server(
    addr: &str,
    metrics: Arc<LimesMetrics>,
) -> Result<SocketAddr, GatewayError> {
    let listener = TcpListener::bind(addr).map_err(|err| GatewayError::Startup(err.to_string()))?;
    let bound = listener
        .local_addr()
        .map_err(|err| GatewayError::Startup(err.to_string()))?;

    let _ = thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            handle_metrics_conn(conn, &metrics);
        }
    });
    Ok(bound)
}

fn handle_metrics_conn(mut stream: TcpStream, metrics: &LimesMetrics) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let mut buf = [0_u8; 1024];
    let Ok(n) = stream.read(&mut buf) else {
        return;
    };
    let req = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
    let first_line = req.lines().next().unwrap_or("");
    let (status, content_type, body) = if first_line.starts_with("GET /metrics") {
        (
            "200 OK",
            "text/plain; version=0.0.4; charset=utf-8",
            metrics.render_prometheus(),
        )
    } else if first_line.starts_with("GET /healthz") {
        (
            "200 OK",
            "application/json",
            "{\"status\":\"ok\"}\n".to_owned(),
        )
    } else {
        ("404 Not Found", "text/plain", "not found\n".to_owned())
    };
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

#[cfg(test)]
#[allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]
mod tests {
    use super::*;

    #[test]
    fn metrics_server_exposes_prometheus_counters_and_healthz() {
        let metrics = Arc::new(LimesMetrics::new());
        metrics.record_decision(Verdict::Allow, 42, 3);
        metrics.record_decision(Verdict::Deny, 120, 3);
        metrics.record_hot_reload(true);
        metrics.record_timeout();

        let addr = spawn_metrics_server("127.0.0.1:0", Arc::clone(&metrics)).unwrap();

        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        assert!(resp.contains("HTTP/1.1 200 OK"));
        assert!(resp.contains("limes_decisions_total{verdict=\"ALLOW\"} 1"));
        assert!(resp.contains("limes_decisions_total{verdict=\"DENY\"} 1"));
        assert!(resp.contains("limes_eval_duration_us_max 120"));
        assert!(resp.contains("limes_active_sessions 3"));
        assert!(resp.contains("limes_hot_reloads_total{status=\"ok\"} 1"));
        assert!(resp.contains("limes_http_timeouts_total 1"));

        let mut h = TcpStream::connect(addr).unwrap();
        h.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut hresp = String::new();
        h.read_to_string(&mut hresp).unwrap();
        assert!(hresp.contains("{\"status\":\"ok\"}"));
    }
}
