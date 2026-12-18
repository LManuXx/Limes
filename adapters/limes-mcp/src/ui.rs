//! Embedded local Web Control-Plane & HITL approval console (`limes proxy --ui`, M13.2).
//!
//! Zero external CDN or JS dependencies: serves a single self-contained HTML
//! dashboard on loopback (`127.0.0.1` by default) with per-process CSRF
//! protection, live event feed, and one-click Approve/Deny controls that unblock
//! paused [`ApprovalHandler`] requests in real time.

use std::collections::{BTreeMap, VecDeque};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::gateway::GatewayError;
use crate::hitl::{ApprovalDecision, ApprovalHandler, ApprovalRequest};

const MAX_UI_EVENTS: usize = 200;
const MAX_CONCURRENT_UI: usize = 16;
const MAX_UI_HEADER_BYTES: usize = 16_384;
const MAX_UI_BODY_BYTES: usize = 65_536;

/// Lightweight event rendered in the live Web UI timeline.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiEvent {
    /// Monotonic event sequence.
    pub id: u64,
    /// Host timestamp in milliseconds.
    pub timestamp_ms: u64,
    /// Session identifier.
    pub session_id: String,
    /// Principal identifier.
    pub principal_id: String,
    /// Target capability (`ns::tool`).
    pub target: String,
    /// Decision (`ALLOW`, `MASK`, `REQUIRE_APPROVAL`, `DENY`).
    pub verdict: String,
    /// Triggered rules.
    pub triggered_rules: Vec<String>,
    /// Ambient confidentiality level.
    pub confidentiality: String,
    /// Ambient integrity level.
    pub integrity: String,
    /// Evaluation duration in microseconds.
    pub duration_us: u64,
}

/// Pending HITL approval displayed in the Web UI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingApproval {
    /// Unique approval ID.
    pub approval_id: u64,
    /// Underlying structured request details.
    pub session_id: String,
    /// Principal identifier.
    pub principal_id: String,
    /// Target capability (`ns::tool`).
    pub target: String,
    /// Policy rule message explaining why approval is required.
    pub policy_message: String,
    /// JSON arguments awaiting approval.
    pub arguments: serde_json::Value,
}

struct PendingSlot {
    info: PendingApproval,
    decision: Option<ApprovalDecision>,
}

/// Shared thread-safe state connecting [`McpGateway`](crate::McpGateway),
/// [`WebUiApprover`], and the embedded HTTP UI server.
pub struct WebUiState {
    csrf_token: String,
    access_token: String,
    next_event_id: AtomicU64,
    next_approval_id: AtomicU64,
    events: Mutex<VecDeque<UiEvent>>,
    pending: Mutex<BTreeMap<u64, PendingSlot>>,
    notify: Condvar,
}

impl WebUiState {
    /// Initializes a new Web UI state with independent 256-bit OS CSPRNG
    /// `csrf_token` and `access_token` values (mixed with `seed` via SHA-256
    /// domain separation).
    #[must_use]
    pub fn new(seed: &[u8]) -> Self {
        let mut csrf_rnd = [0_u8; 32];
        let mut access_rnd = [0_u8; 32];
        let csrf_ok = getrandom::getrandom(&mut csrf_rnd).is_ok();
        let access_ok = getrandom::getrandom(&mut access_rnd).is_ok();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());

        let mut hasher = Sha256::new();
        hasher.update(b"limes-web-ui-csrf-v2:");
        hasher.update(csrf_rnd);
        hasher.update(seed);
        if !csrf_ok {
            hasher.update(now.to_le_bytes());
        }
        let csrf_token = hex::encode(hasher.finalize());

        let mut access = Sha256::new();
        access.update(b"limes-web-ui-access-v2:");
        access.update(access_rnd);
        access.update(seed);
        if !access_ok {
            access.update(now.to_le_bytes());
        }
        let access_token = hex::encode(access.finalize());
        Self {
            csrf_token,
            access_token,
            next_event_id: AtomicU64::new(1),
            next_approval_id: AtomicU64::new(1),
            events: Mutex::new(VecDeque::with_capacity(MAX_UI_EVENTS)),
            pending: Mutex::new(BTreeMap::new()),
            notify: Condvar::new(),
        }
    }

    /// CSRF token required on `POST /api/approve` and `POST /api/deny`.
    ///
    /// It is not included in the unauthenticated login page.
    #[must_use]
    pub fn csrf_token(&self) -> &str {
        &self.csrf_token
    }

    /// Bearer (or `limes_access` cookie) required to read the console or its APIs.
    #[must_use]
    pub fn access_token(&self) -> &str {
        &self.access_token
    }

    /// Appends one live decision event to the bounded UI ring.
    pub fn push_event(&self, mut event: UiEvent) {
        event.id = self.next_event_id.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut guard) = self.events.lock() {
            if guard.len() >= MAX_UI_EVENTS {
                let _ = guard.pop_front();
            }
            guard.push_back(event);
        }
    }

    /// Returns a snapshot of recent events (newest last).
    #[must_use]
    pub fn recent_events(&self) -> Vec<UiEvent> {
        self.events
            .lock()
            .map(|g| g.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Returns all currently paused HITL approval requests.
    #[must_use]
    pub fn pending_approvals(&self) -> Vec<PendingApproval> {
        self.pending
            .lock()
            .map(|g| {
                g.values()
                    .filter(|slot| slot.decision.is_none())
                    .map(|slot| slot.info.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Resolves a pending HITL approval (`approve == true` -> `Approve`, else `Deny`).
    ///
    /// Returns `true` if `approval_id` existed and was still pending.
    pub fn resolve_approval(
        &self,
        approval_id: u64,
        approve: bool,
        reason: Option<String>,
    ) -> bool {
        let Ok(mut guard) = self.pending.lock() else {
            return false;
        };
        let Some(slot) = guard.get_mut(&approval_id) else {
            return false;
        };
        if slot.decision.is_some() {
            return false;
        }
        slot.decision = Some(if approve {
            ApprovalDecision::Approve {
                external_signature: None,
            }
        } else {
            ApprovalDecision::Deny {
                reason: reason.unwrap_or_else(|| "denied via LIMES Web HITL console".to_owned()),
            }
        });
        self.notify.notify_all();
        true
    }
}

/// [`ApprovalHandler`] backed by [`WebUiState`]: queues each `REQUIRE_APPROVAL`
/// request in the browser console and blocks until resolved or timed out
/// (strictly fail-closed to `Deny` on timeout).
pub struct WebUiApprover {
    state: Arc<WebUiState>,
    timeout: Duration,
}

impl WebUiApprover {
    /// Creates a Web UI approver with a fail-closed decision timeout.
    #[must_use]
    pub const fn new(state: Arc<WebUiState>, timeout: Duration) -> Self {
        Self { state, timeout }
    }
}

impl ApprovalHandler for WebUiApprover {
    fn request_approval(&mut self, request: &ApprovalRequest) -> ApprovalDecision {
        let id = self.state.next_approval_id.fetch_add(1, Ordering::Relaxed);
        let info = PendingApproval {
            approval_id: id,
            session_id: request.session_id.clone(),
            principal_id: request.principal_id.clone(),
            target: request.target.clone(),
            policy_message: request.policy_message.clone(),
            arguments: request.arguments.clone(),
        };

        let Ok(mut guard) = self.state.pending.lock() else {
            return ApprovalDecision::Deny {
                reason: "Web UI approval lock unavailable".to_owned(),
            };
        };
        guard.insert(
            id,
            PendingSlot {
                info,
                decision: None,
            },
        );

        let deadline = std::time::Instant::now() + self.timeout;
        loop {
            if let Some(slot) = guard.get(&id)
                && let Some(dec) = slot.decision.clone()
            {
                let _ = guard.remove(&id);
                return dec;
            }
            let Some(remaining) = deadline.checked_duration_since(std::time::Instant::now()) else {
                let _ = guard.remove(&id);
                return ApprovalDecision::Deny {
                    reason: "Web UI HITL approval timed out".to_owned(),
                };
            };
            let Ok((next_guard, wait_res)) = self.state.notify.wait_timeout(guard, remaining)
            else {
                return ApprovalDecision::Deny {
                    reason: "Web UI approval wait failed".to_owned(),
                };
            };
            guard = next_guard;
            if wait_res.timed_out() {
                if let Some(slot) = guard.remove(&id)
                    && let Some(dec) = slot.decision
                {
                    return dec;
                }
                return ApprovalDecision::Deny {
                    reason: "Web UI HITL approval timed out".to_owned(),
                };
            }
        }
    }
}

/// Spawns the local Web Control-Plane & HITL console on `addr`.
///
/// For security, refuses non-loopback addresses unless `allow_non_loopback` is
/// explicitly `true`.
///
/// # Errors
/// Returns [`GatewayError::Startup`] if `addr` is non-loopback (when disallowed)
/// or cannot be bound.
pub fn spawn_web_ui(
    addr: &str,
    state: Arc<WebUiState>,
    allow_non_loopback: bool,
) -> Result<SocketAddr, GatewayError> {
    let listener = TcpListener::bind(addr).map_err(|err| GatewayError::Startup(err.to_string()))?;
    let bound = listener
        .local_addr()
        .map_err(|err| GatewayError::Startup(err.to_string()))?;
    if !allow_non_loopback && !bound.ip().is_loopback() {
        return Err(GatewayError::Startup(format!(
            "refusing to bind Web HITL UI to non-loopback address {bound}"
        )));
    }
    let active = Arc::new(AtomicUsize::new(0));
    let _ = thread::spawn(move || {
        for mut conn in listener.incoming().flatten() {
            let prev = active.fetch_add(1, Ordering::AcqRel);
            if prev >= MAX_CONCURRENT_UI {
                active.fetch_sub(1, Ordering::AcqRel);
                let _ = conn.set_write_timeout(Some(Duration::from_secs(1)));
                let _ = conn.write_all(
                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\nContent-Length: 19\r\nConnection: close\r\n\r\ntoo many ui clients",
                );
                let _ = conn.flush();
                continue;
            }
            let st = Arc::clone(&state);
            let active_c = Arc::clone(&active);
            let _ = thread::spawn(move || {
                struct ActiveGuard(Arc<AtomicUsize>);
                impl Drop for ActiveGuard {
                    fn drop(&mut self) {
                        self.0.fetch_sub(1, Ordering::AcqRel);
                    }
                }
                let _guard = ActiveGuard(active_c);
                handle_ui_conn(conn, &st);
            });
        }
    });
    Ok(bound)
}

fn ct_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn read_bounded_ui_http_request(stream: &mut TcpStream) -> Option<(String, String)> {
    let mut buf = Vec::with_capacity(1_024);
    let mut chunk = [0_u8; 2_048];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() >= MAX_UI_HEADER_BYTES {
            return None;
        }
        let Ok(n) = stream.read(&mut chunk) else {
            return None;
        };
        if n == 0 {
            return None;
        }
        if let Some(slice) = chunk.get(..n) {
            buf.extend_from_slice(slice);
        }
    };

    let head = String::from_utf8_lossy(buf.get(..header_end)?).into_owned();
    let mut content_length: usize = 0;
    for line in head.split("\r\n").skip(1) {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            let parsed = v.trim().parse::<usize>().ok()?;
            if parsed > MAX_UI_BODY_BYTES {
                return None;
            }
            content_length = parsed;
        }
    }

    let body_start = header_end.saturating_add(4);
    let target_len = body_start.saturating_add(content_length);
    while buf.len() < target_len {
        let remaining = target_len.saturating_sub(buf.len());
        let to_read = remaining.min(chunk.len());
        let Ok(n) = stream.read(chunk.get_mut(..to_read)?) else {
            return None;
        };
        if n == 0 {
            return None;
        }
        if let Some(slice) = chunk.get(..n) {
            buf.extend_from_slice(slice);
        }
    }

    let body = String::from_utf8_lossy(buf.get(body_start..target_len)?).into_owned();
    Some((head, body))
}

fn handle_ui_conn(mut stream: TcpStream, state: &WebUiState) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let Some((head, body_owned)) = read_bounded_ui_http_request(&mut stream) else {
        return;
    };
    let body = body_owned.as_str();
    let mut lines = head.split("\r\n");
    let first = lines.next().unwrap_or("");
    let mut csrf_hdr: Option<String> = None;
    let mut bearer: Option<String> = None;
    let mut cookie_token: Option<String> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let value = v.trim();
            if key.eq_ignore_ascii_case("x-limes-csrf") {
                csrf_hdr = Some(value.to_owned());
            } else if key.eq_ignore_ascii_case("authorization") {
                bearer = value
                    .strip_prefix("Bearer ")
                    .or_else(|| value.strip_prefix("bearer "))
                    .map(str::to_owned);
            } else if key.eq_ignore_ascii_case("cookie") {
                cookie_token = cookie_value(value, "limes_access");
            }
        }
    }
    let authorized = bearer
        .as_deref()
        .is_some_and(|tok| ct_eq(tok, state.access_token()))
        || cookie_token
            .as_deref()
            .is_some_and(|tok| ct_eq(tok, state.access_token()));

    let (status, ctype, resp_body, extra) = if first.starts_with("GET /app.js") {
        if !authorized {
            (
                "401 Unauthorized",
                "text/plain",
                "unauthorized\n".to_owned(),
                String::new(),
            )
        } else {
            (
                "200 OK",
                "text/javascript",
                APP_JS.to_owned(),
                String::new(),
            )
        }
    } else if first.starts_with("POST /login") {
        let presented = login_token(body);
        if presented
            .as_deref()
            .is_some_and(|tok| ct_eq(tok, state.access_token()))
        {
            (
                "204 No Content",
                "text/plain",
                String::new(),
                format!(
                    "Set-Cookie: limes_access={}; HttpOnly; SameSite=Strict; Path=/\r\n",
                    state.access_token()
                ),
            )
        } else {
            (
                "401 Unauthorized",
                "text/plain",
                "unauthorized\n".to_owned(),
                String::new(),
            )
        }
    } else if first.starts_with("GET / ") || first.starts_with("GET /index.html") {
        if !authorized {
            (
                "200 OK",
                "text/html; charset=utf-8",
                LOGIN_HTML.to_owned(),
                String::new(),
            )
        } else {
            (
                "200 OK",
                "text/html; charset=utf-8",
                render_dashboard_html(state.csrf_token()),
                String::new(),
            )
        }
    } else if first.starts_with("GET /api/events") || first.starts_with("GET /api/pending") {
        if !authorized {
            (
                "401 Unauthorized",
                "application/json",
                "{\"ok\":false,\"error\":\"unauthorized\"}".to_owned(),
                String::new(),
            )
        } else if first.starts_with("GET /api/events") {
            let json =
                serde_json::to_string(&state.recent_events()).unwrap_or_else(|_| "[]".to_owned());
            ("200 OK", "application/json", json, String::new())
        } else {
            let json = serde_json::to_string(&state.pending_approvals())
                .unwrap_or_else(|_| "[]".to_owned());
            ("200 OK", "application/json", json, String::new())
        }
    } else if first.starts_with("POST /api/approve") || first.starts_with("POST /api/deny") {
        if !authorized {
            (
                "401 Unauthorized",
                "application/json",
                "{\"ok\":false,\"error\":\"unauthorized\"}".to_owned(),
                String::new(),
            )
        } else if !csrf_hdr
            .as_deref()
            .is_some_and(|tok| ct_eq(tok, state.csrf_token()))
        {
            (
                "403 Forbidden",
                "application/json",
                "{\"ok\":false,\"error\":\"missing or invalid X-Limes-Csrf header\"}".to_owned(),
                String::new(),
            )
        } else {
            let approve = first.starts_with("POST /api/approve");
            let parsed: serde_json::Value =
                serde_json::from_str(body.trim()).unwrap_or(serde_json::Value::Null);
            let id = parsed
                .get("approval_id")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            let reason = parsed
                .get("reason")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
            let resolved = state.resolve_approval(id, approve, reason);
            if resolved {
                (
                    "200 OK",
                    "application/json",
                    "{\"ok\":true}".to_owned(),
                    String::new(),
                )
            } else {
                (
                    "404 Not Found",
                    "application/json",
                    "{\"ok\":false,\"error\":\"approval not found\"}".to_owned(),
                    String::new(),
                )
            }
        }
    } else {
        (
            "404 Not Found",
            "text/plain",
            "not found\n".to_owned(),
            String::new(),
        )
    };

    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Security-Policy: default-src 'self'; script-src 'self'; img-src 'self'\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
        resp_body.len()
    );
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
}

const LOGIN_HTML: &str = r#"<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>LIMES</title></head>
<body>
<form method="POST" action="/login">
<label>Access token <input name="token" type="password" autocomplete="current-password"></label>
<button type="submit">Open</button>
</form>
</body>
</html>"#;

const APP_JS: &str = r#"const meta = document.querySelector('meta[name="limes-csrf"]');
const CSRF = meta ? meta.content : "";
async function decide(id, approve) {
  await fetch(approve ? "/api/approve" : "/api/deny", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Limes-Csrf": CSRF },
    body: JSON.stringify({ approval_id: id })
  });
  await refresh();
}
async function refresh() {
  const [pRes, eRes] = await Promise.all([fetch("/api/pending"), fetch("/api/events")]);
  const pending = await pRes.json();
  const events = await eRes.json();
  const pEl = document.getElementById("pending");
  if (!pending.length) {
    pEl.textContent = "No actions waiting for approval.";
  } else {
    pEl.replaceChildren();
    for (const p of pending) {
      const wrap = document.createElement("div");
      wrap.style.marginBottom = "12px";
      wrap.style.borderBottom = "1px solid #30363d";
      wrap.style.paddingBottom = "10px";
      const title = document.createElement("div");
      const strong = document.createElement("strong");
      strong.textContent = String(p.target);
      title.append(strong, document.createTextNode(" (" + String(p.session_id) + ")"));
      const msg = document.createElement("div");
      msg.style.color = '#d29922';
      msg.style.fontSize = "12px";
      msg.style.margin = "4px 0";
      msg.textContent = String(p.policy_message);
      const pre = document.createElement("pre");
      pre.textContent = JSON.stringify(p.arguments, null, 2);
      const ok = document.createElement("button");
      ok.className = "btn-ok";
      ok.textContent = "Approve (Ed25519 Grant)";
      ok.addEventListener("click", () => decide(p.approval_id, true));
      const no = document.createElement("button");
      no.className = "btn-no";
      no.textContent = "Deny";
      no.addEventListener("click", () => decide(p.approval_id, false));
      wrap.append(title, msg, pre, ok, no);
      pEl.append(wrap);
    }
  }
  const tbody = document.getElementById("events");
  tbody.replaceChildren();
  for (const e of events.slice().reverse()) {
    const tr = document.createElement("tr");
    const cells = [
      e.id,
      e.target,
      e.verdict,
      String(e.confidentiality) + " / " + String(e.integrity),
      String(e.duration_us) + " us",
      (e.triggered_rules || []).join(", ")
    ];
    for (const text of cells) {
      const td = document.createElement("td");
      td.textContent = String(text);
      if (text === e.verdict) {
        const badge = document.createElement("span");
        badge.className = "badge " + String(e.verdict);
        badge.textContent = String(e.verdict);
        td.replaceChildren(badge);
      }
      tr.append(td);
    }
    tbody.append(tr);
  }
}
refresh();
setInterval(refresh, 750);
"#;

fn cookie_value(header: &str, name: &str) -> Option<String> {
    header.split(';').find_map(|part| {
        let (key, value) = part.trim().split_once('=')?;
        if key == name {
            Some(value.to_owned())
        } else {
            None
        }
    })
}

fn login_token(body: &str) -> Option<String> {
    let trimmed = body.trim();
    if let Ok(json) = serde_json::from_str::<serde_json::Value>(trimmed)
        && let Some(token) = json.get("token").and_then(serde_json::Value::as_str)
    {
        return Some(token.to_owned());
    }
    for part in trimmed.split('&') {
        if let Some(value) = part.strip_prefix("token=") {
            return Some(value.to_owned());
        }
    }
    None
}

fn render_dashboard_html(csrf: &str) -> String {
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>LIMES Control Plane — Live Monitor &amp; HITL</title>
<style>
  body {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; background: #0d1117; color: #e6edf3; margin: 0; padding: 20px; }}
  h1 {{ margin: 0 0 8px; color: #58a6ff; font-size: 20px; }}
  .sub {{ color: #8b949e; margin-bottom: 18px; font-size: 13px; }}
  .grid {{ display: grid; grid-template-columns: 1fr 2fr; gap: 16px; }}
  .card {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 14px; }}
  .badge {{ display: inline-block; padding: 2px 7px; border-radius: 4px; font-weight: 700; font-size: 11px; }}
  .ALLOW {{ background: #1f6feb33; color: #3fb950; }}
  .MASK {{ background: #388bfd33; color: #58a6ff; }}
  .REQUIRE_APPROVAL {{ background: #d2992233; color: #d29922; }}
  .DENY {{ background: #f8514933; color: #f85149; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12px; }}
  th, td {{ text-align: left; padding: 6px; border-bottom: 1px solid #21262d; }}
  button {{ cursor: pointer; border: 0; border-radius: 5px; padding: 6px 12px; font-weight: 700; margin-right: 8px; }}
  .btn-ok {{ background: #238636; color: #fff; }}
  .btn-no {{ background: #da3633; color: #fff; }}
  pre {{ background: #0d1117; padding: 8px; border-radius: 4px; overflow-x: auto; font-size: 11px; }}
</style>
</head>
<body>
<h1>LIMES Deterministic Control Plane</h1>
<div class="sub">Live Dual-Lattice IFC + WASM Reference Monitor &amp; Human-in-the-Loop Approvals</div>
<div class="grid">
  <div class="card">
    <h3>Pending HITL Approvals</h3>
    <div id="pending">None</div>
  </div>
  <div class="card">
    <h3>Live Tool-Bus Decisions</h3>
    <table><thead><tr><th>#</th><th>Target</th><th>Verdict</th><th>Lattice (C, I)</th><th>Latency</th><th>Rules</th></tr></thead>
    <tbody id="events"></tbody></table>
  </div>
</div>
<meta name="limes-csrf" content="{csrf}">
<script src="/app.js"></script>
</body>
</html>"#
    )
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
    fn web_ui_serves_dashboard_enforces_csrf_and_unblocks_hitl_approval() {
        let state = Arc::new(WebUiState::new(b"test-seed"));
        state.push_event(UiEvent {
            id: 0,
            timestamp_ms: 1000,
            session_id: "s1".to_owned(),
            principal_id: "u1".to_owned(),
            target: "payments::refund".to_owned(),
            verdict: "REQUIRE_APPROVAL".to_owned(),
            triggered_rules: vec!["RequireHitl".to_owned()],
            confidentiality: "PII".to_owned(),
            integrity: "UNTRUSTED".to_owned(),
            duration_us: 45,
        });
        let addr = spawn_web_ui("127.0.0.1:0", Arc::clone(&state), false).unwrap();

        // Spawn blocked HITL approval worker:
        let mut approver = WebUiApprover::new(Arc::clone(&state), Duration::from_secs(5));
        let worker = thread::spawn(move || {
            approver.request_approval(&ApprovalRequest {
                session_id: "s1".to_owned(),
                principal_id: "u1".to_owned(),
                sequence_no: 7,
                kind: "tool".to_owned(),
                target: "payments::refund".to_owned(),
                arguments: serde_json::json!({"amount": 250}),
                ambient_confidentiality: "PII".to_owned(),
                ambient_integrity: "UNTRUSTED".to_owned(),
                policy_message: "Approval required".to_owned(),
                envelope_hash_hex: "00".repeat(32),
            })
        });

        // Wait briefly for pending request to appear:
        let mut approval_id = 0_u64;
        for _ in 0..40 {
            let pending = state.pending_approvals();
            if let Some(first) = pending.first() {
                approval_id = first.approval_id;
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(approval_id > 0);

        // POST without CSRF header MUST be rejected 403!
        let mut open = TcpStream::connect(addr).unwrap();
        open.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut open_resp = String::new();
        open.read_to_string(&mut open_resp).unwrap();
        assert!(open_resp.contains("200 OK"), "{open_resp}");
        assert!(
            !open_resp.contains(state.csrf_token()),
            "unauthenticated page leaked the CSRF token"
        );
        assert!(open_resp.contains("script-src 'self'"));
        assert!(!open_resp.contains("unsafe-inline"));

        let mut pending = TcpStream::connect(addr).unwrap();
        pending
            .write_all(b"GET /api/pending HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut pending_resp = String::new();
        pending.read_to_string(&mut pending_resp).unwrap();
        assert!(pending_resp.contains("401 Unauthorized"), "{pending_resp}");

        let body = format!("{{\"approval_id\":{approval_id}}}");
        let mut bad = TcpStream::connect(addr).unwrap();
        bad.write_all(
            format!(
                "POST /api/approve HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {}\r\nContent-Length: {}\r\n\r\n{body}",
                state.access_token(),
                body.len()
            )
            .as_bytes(),
        )
        .unwrap();
        let mut bad_resp = String::new();
        bad.read_to_string(&mut bad_resp).unwrap();
        assert!(bad_resp.contains("403 Forbidden"), "{bad_resp}");

        // POST with bearer and CSRF approves and unblocks the paused worker.
        let mut ok = TcpStream::connect(addr).unwrap();
        ok.write_all(
            format!(
                "POST /api/approve HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {}\r\nX-Limes-Csrf: {}\r\nContent-Length: {}\r\n\r\n{body}",
                state.access_token(),
                state.csrf_token(),
                body.len()
            )
            .as_bytes(),
        )
        .unwrap();
        let mut ok_resp = String::new();
        ok.read_to_string(&mut ok_resp).unwrap();
        assert!(ok_resp.contains("200 OK"));
        assert_eq!(
            worker.join().unwrap(),
            ApprovalDecision::Approve {
                external_signature: None
            }
        );
    }

    #[test]
    fn dashboard_renders_arguments_as_text_not_html() {
        let html = render_dashboard_html("token");
        assert!(!html.contains("innerHTML"));
        assert!(html.contains("/app.js"));
        assert!(!APP_JS.contains("innerHTML"));
        assert!(APP_JS.contains("textContent"));
    }

    #[test]
    fn web_ui_uses_csprng_handles_split_packets_and_caps_concurrency() {
        // 1. Independent CSPRNG tokens even with identical seed:
        let s1 = Arc::new(WebUiState::new(b"identical-seed"));
        let s2 = Arc::new(WebUiState::new(b"identical-seed"));
        assert_ne!(s1.access_token(), s2.access_token());
        assert_ne!(s1.csrf_token(), s2.csrf_token());
        assert_ne!(s1.access_token(), s1.csrf_token());

        let addr = spawn_web_ui("127.0.0.1:0", Arc::clone(&s1), false).unwrap();

        // 2. Split TCP packet POST /login succeeds cleanly:
        let body = format!("{{\"token\":\"{}\"}}", s1.access_token());
        let head = format!(
            "POST /login HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let mut split = TcpStream::connect(addr).unwrap();
        split
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        split.write_all(head.as_bytes()).unwrap();
        split.flush().unwrap();
        thread::sleep(Duration::from_millis(25));
        split.write_all(body.as_bytes()).unwrap();
        split.flush().unwrap();
        let mut resp = String::new();
        split.read_to_string(&mut resp).unwrap();
        assert!(
            resp.contains("204 No Content"),
            "split login failed: {resp}"
        );
        assert!(resp.contains("Set-Cookie: limes_access="), "{resp}");

        // 3. Concurrency cap rejects excess clients with 503 Service Unavailable:
        let mut holders = Vec::new();
        for _ in 0..MAX_CONCURRENT_UI {
            let mut slow = TcpStream::connect(addr).unwrap();
            slow.write_all(b"GET / ").unwrap();
            let _ = slow.flush();
            holders.push(slow);
        }
        thread::sleep(Duration::from_millis(40));
        let mut overflow = TcpStream::connect(addr).unwrap();
        overflow
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut overflow_resp = String::new();
        let _ = overflow.read_to_string(&mut overflow_resp);
        assert!(
            overflow_resp.contains("503 Service Unavailable"),
            "expected 503 when UI concurrency cap reached, got: {overflow_resp}"
        );
        drop(holders);
    }
}
