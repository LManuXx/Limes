//! Streamable HTTP/1.1 endpoint and client (`Content-Length`, `Transfer-Encoding: chunked`,
//! `Mcp-Session-Id`, and `Accept: text/event-stream` SSE negotiation).

use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::Value;

use crate::gateway::{GatewayError, McpGateway, McpUpstream};

const MAX_HTTP_BODY_BYTES: usize = 1_048_576;
const MAX_HEADER_BYTES: usize = 16_384;
const MAX_SESSION_ID_BYTES: usize = 128;

/// Default per-connection HTTP read timeout defending against Slowloris attacks (M11.1).
pub const DEFAULT_HTTP_READ_TIMEOUT: Duration = Duration::from_secs(10);
/// Default per-connection HTTP write timeout.
pub const DEFAULT_HTTP_WRITE_TIMEOUT: Duration = Duration::from_secs(15);
/// Maximum concurrent HTTP connections served before rejecting with `503 Service Unavailable`.
pub const MAX_CONCURRENT_HTTP: usize = 32;

/// Remote Streamable HTTP MCP upstream sending `POST` requests over HTTP/1.1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpUpstream {
    addr: String,
    path: String,
    tls: bool,
}

impl HttpUpstream {
    /// Parses an `http://` or `https://` URL into a Streamable HTTP upstream target.
    ///
    /// # Errors
    /// Returns [`GatewayError::Startup`] when the URL is not a valid HTTP endpoint.
    pub fn parse_url(url: &str) -> Result<Self, GatewayError> {
        let trimmed = url.trim();
        let Some(scheme_end) = trimmed.find("://") else {
            return Err(GatewayError::Startup(
                "HttpUpstream URL must start with http:// or https://".to_owned(),
            ));
        };
        let scheme = trimmed.get(..scheme_end).unwrap_or("");
        let tls = if scheme.eq_ignore_ascii_case("https") {
            true
        } else if scheme.eq_ignore_ascii_case("http") {
            false
        } else {
            return Err(GatewayError::Startup(
                "HttpUpstream only supports http:// and https:// URLs".to_owned(),
            ));
        };
        let rest = trimmed.get(scheme_end.saturating_add(3)..).unwrap_or("");
        let (authority, path) = match rest.find('/') {
            Some(idx) => (
                rest.get(..idx).unwrap_or(""),
                rest.get(idx..).unwrap_or("/"),
            ),
            None => (rest, "/"),
        };
        if authority.is_empty()
            || authority.contains('@')
            || authority.bytes().any(|b| b.is_ascii_whitespace())
        {
            return Err(GatewayError::Startup(
                "invalid authority in HttpUpstream URL".to_owned(),
            ));
        }
        let addr = normalize_authority(authority, tls)?;
        if path.bytes().any(|b| b == b'\r' || b == b'\n' || b == b' ') {
            return Err(GatewayError::Startup(
                "invalid path in HttpUpstream URL".to_owned(),
            ));
        }
        Ok(Self {
            addr,
            path: path.to_owned(),
            tls,
        })
    }

    /// Whether the upstream speaks TLS.
    #[must_use]
    pub fn uses_tls(&self) -> bool {
        self.tls
    }

    /// Socket address (`host:port`) targeted by this upstream.
    #[must_use]
    pub fn addr(&self) -> &str {
        &self.addr
    }

    /// HTTP request path (for example `/mcp`).
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }
}

impl McpUpstream for HttpUpstream {
    fn exchange(&mut self, request: &Value) -> Result<Value, GatewayError> {
        let body = serde_json::to_string(request)
            .map_err(|err| GatewayError::Upstream(err.to_string()))?;
        let dial = resolve_upstream_addr(&self.addr)?;
        let mut stream =
            TcpStream::connect(dial).map_err(|err| GatewayError::Upstream(err.to_string()))?;
        let _ = stream.set_read_timeout(Some(DEFAULT_HTTP_READ_TIMEOUT));
        let _ = stream.set_write_timeout(Some(DEFAULT_HTTP_WRITE_TIMEOUT));
        if self.tls {
            let host = host_from_hostport(&self.addr).to_owned();
            let name = rustls::pki_types::ServerName::try_from(host)
                .map_err(|_| GatewayError::Upstream("invalid TLS server name".to_owned()))?;
            let conn = rustls::ClientConnection::new(tls_client_config()?, name)
                .map_err(|err| GatewayError::Upstream(err.to_string()))?;
            let mut tls = rustls::StreamOwned::new(conn, stream);
            return self.finish_exchange(&mut tls, &body, request.get("id"));
        }
        self.finish_exchange(&mut stream, &body, request.get("id"))
    }
}

impl HttpUpstream {
    fn finish_exchange(
        &self,
        stream: &mut (impl Read + Write),
        body: &str,
        id: Option<&Value>,
    ) -> Result<Value, GatewayError> {
        let raw_req = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            self.path,
            self.addr,
            body.len(),
            body
        );
        stream
            .write_all(raw_req.as_bytes())
            .map_err(|err| GatewayError::Upstream(err.to_string()))?;
        stream
            .flush()
            .map_err(|err| GatewayError::Upstream(err.to_string()))?;

        let response = read_http_response(stream)?;
        if (300..400).contains(&response.status) {
            return Err(GatewayError::Upstream(
                "upstream redirect refused".to_owned(),
            ));
        }
        if !(200..300).contains(&response.status) {
            return Err(GatewayError::Upstream(format!(
                "upstream HTTP status {}",
                response.status
            )));
        }
        if response
            .content_type
            .as_deref()
            .is_some_and(|ct| ct.to_ascii_lowercase().starts_with("text/event-stream"))
        {
            parse_sse_json(&response.body, id)
        } else {
            serde_json::from_slice(&response.body)
                .map_err(|err| GatewayError::Upstream(err.to_string()))
        }
    }
}

/// Sends an HTTP/1.1 `POST` JSON request over `https://` (`rustls`) or loopback
/// `http://`, enforcing canonical URL parsing, DNS/IP anti-SSRF, CRLF header
/// sanitization, bounded response size, and strict redirect refusal (`3xx`).
///
/// # Errors
/// Returns [`GatewayError::Upstream`] if the URL is invalid/non-loopback HTTP,
/// resolves to a private/local IP, returns a `3xx` redirect, or fails I/O.
pub fn post_http_json_checked(
    url: &str,
    body: &str,
    extra_headers: &[(&str, &str)],
    timeout: Duration,
) -> Result<(u16, Option<String>, Vec<u8>), GatewayError> {
    let parsed = limes_extractors::parse_canonical_url(url)
        .map_err(|err| GatewayError::Upstream(err.to_string()))?;
    let tls = match parsed.scheme.as_str() {
        "https" => true,
        "http" => {
            if !matches!(
                parsed.host.as_str(),
                "127.0.0.1" | "localhost" | "[::1]" | "::1"
            ) {
                return Err(GatewayError::Upstream(
                    "plain http:// upstream is restricted to loopback; use https://".to_owned(),
                ));
            }
            false
        }
        other => {
            return Err(GatewayError::Upstream(format!(
                "unsupported upstream scheme '{other}'"
            )));
        }
    };
    let port = parsed.port.unwrap_or(if tls { 443 } else { 80 });
    let host_only = parsed
        .host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(&parsed.host);
    let addr = if host_only.contains(':') {
        format!("[{host_only}]:{port}")
    } else {
        format!("{host_only}:{port}")
    };
    let path = if parsed.path.is_empty() {
        "/"
    } else {
        parsed.path.as_str()
    };

    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\n"
    );
    for &(name, value) in extra_headers {
        if name.contains('\r')
            || name.contains('\n')
            || value.contains('\r')
            || value.contains('\n')
        {
            return Err(GatewayError::Upstream(
                "forbidden CRLF in outbound HTTP header".to_owned(),
            ));
        }
        req.push_str(name);
        req.push_str(": ");
        req.push_str(value);
        req.push_str("\r\n");
    }
    let _ = std::fmt::Write::write_fmt(
        &mut req,
        format_args!(
            "Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    );

    let dial = resolve_upstream_addr(&addr)?;
    let mut tcp = TcpStream::connect_timeout(&dial, timeout)
        .map_err(|err| GatewayError::Upstream(err.to_string()))?;
    let _ = tcp.set_read_timeout(Some(timeout));
    let _ = tcp.set_write_timeout(Some(timeout));

    let response = if tls {
        let name = rustls::pki_types::ServerName::try_from(host_only.to_owned())
            .map_err(|_| GatewayError::Upstream("invalid TLS server name".to_owned()))?;
        let conn = rustls::ClientConnection::new(tls_client_config()?, name)
            .map_err(|err| GatewayError::Upstream(err.to_string()))?;
        let mut tls_stream = rustls::StreamOwned::new(conn, tcp);
        tls_stream
            .write_all(req.as_bytes())
            .map_err(|err| GatewayError::Upstream(err.to_string()))?;
        tls_stream
            .flush()
            .map_err(|err| GatewayError::Upstream(err.to_string()))?;
        read_http_response(&mut tls_stream)?
    } else {
        tcp.write_all(req.as_bytes())
            .map_err(|err| GatewayError::Upstream(err.to_string()))?;
        tcp.flush()
            .map_err(|err| GatewayError::Upstream(err.to_string()))?;
        read_http_response(&mut tcp)?
    };

    if (300..400).contains(&response.status) {
        return Err(GatewayError::Upstream(
            "upstream redirect refused".to_owned(),
        ));
    }
    Ok((response.status, response.content_type, response.body))
}

/// Handles one already-parsed JSON body and returns the JSON response body.
///
/// # Errors
/// Returns [`GatewayError::Upstream`] when the backing server fails.
pub fn handle_http_body(
    gateway: &mut McpGateway,
    body: &Value,
    upstream: &mut dyn McpUpstream,
) -> Result<Value, GatewayError> {
    let responses = gateway.handle(body, upstream)?;
    if body.is_array() {
        Ok(Value::Array(responses))
    } else {
        Ok(responses.into_iter().next().unwrap_or(Value::Null))
    }
}

/// Parses one HTTP/1.1 request and returns a full HTTP/1.1 response.
///
/// # Errors
/// Returns [`GatewayError`] when the request is malformed, the body is not JSON,
/// or the upstream fails.
pub fn http_roundtrip(
    gateway: &mut McpGateway,
    raw_request: &str,
    upstream: &mut dyn McpUpstream,
) -> Result<String, GatewayError> {
    http_roundtrip_bytes(gateway, raw_request.as_bytes(), upstream)
}

/// Monotonic counter isolating loopback HTTP requests that omit `Mcp-Session-Id`.
static LOOPBACK_SESSION_COUNTER: AtomicU64 = AtomicU64::new(1);

fn http_roundtrip_bytes(
    gateway: &mut McpGateway,
    raw_request: &[u8],
    upstream: &mut dyn McpUpstream,
) -> Result<String, GatewayError> {
    let parsed = match parse_http_request(raw_request) {
        Ok(parsed) => parsed,
        Err(HttpParseError::Incomplete) => {
            return Err(GatewayError::Startup("incomplete HTTP request".to_owned()));
        }
        Err(HttpParseError::Malformed(msg)) => {
            return Err(GatewayError::Startup(msg));
        }
    };
    let effective_session_id: Option<String>;
    if let Some(auth) = gateway.http_auth().cloned() {
        let now_s = match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(elapsed) => elapsed.as_secs(),
            Err(_) => return Ok(format_unauthorized_response("clock unavailable")),
        };
        let Some(ref header) = parsed.authorization else {
            return Ok(format_unauthorized_response("missing Authorization header"));
        };
        match auth.verify_authorization_header(header, now_s) {
            Ok(verified) => {
                gateway.set_principal_id(verified.principal_id);
            }
            Err(err) => {
                return Ok(format_unauthorized_response(&err.0));
            }
        }
        let Some(session_id) = parsed.session_id.as_deref() else {
            return Ok(format_unauthorized_response("missing Mcp-Session-Id"));
        };
        let principal = gateway.principal_id().to_owned();
        if let Err(err) = gateway.bind_authenticated_session(session_id, &principal) {
            return Ok(format_unauthorized_response(&err));
        }
        effective_session_id = Some(session_id.to_owned());
    } else if let Some(session_id) = parsed.session_id.as_deref() {
        gateway.set_session_id(session_id);
        effective_session_id = Some(session_id.to_owned());
    } else {
        // Assign a fresh ephemeral session ID so unauthenticated loopback callers
        // that omit `Mcp-Session-Id` never inherit a prior caller's session/vault (F3).
        let fresh = format!(
            "loopback-{}",
            LOOPBACK_SESSION_COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        gateway.set_session_id(&fresh);
        effective_session_id = Some(fresh);
    }
    let value: Value = serde_json::from_slice(&parsed.body)
        .map_err(|err| GatewayError::Startup(err.to_string()))?;
    let response = handle_http_body(gateway, &value, upstream)?;
    Ok(format_http_response(
        &response.to_string(),
        effective_session_id.as_deref(),
        parsed.wants_sse,
    ))
}

struct SessionTurnstile {
    slots: Mutex<HashMap<String, Arc<Mutex<()>>>>,
}

impl SessionTurnstile {
    fn new() -> Self {
        Self {
            slots: Mutex::new(HashMap::new()),
        }
    }

    fn slot(&self, key: &str) -> Result<Arc<Mutex<()>>, GatewayError> {
        let mut slots = self
            .slots
            .lock()
            .map_err(|_| GatewayError::Upstream("session lock poisoned".to_owned()))?;
        if slots.len() >= 4_096 {
            slots.retain(|_, slot| Arc::strong_count(slot) > 1);
        }
        let key = if slots.len() >= 4_096 {
            "overflow".to_owned()
        } else {
            key.to_owned()
        };
        Ok(Arc::clone(
            slots.entry(key).or_insert_with(|| Arc::new(Mutex::new(()))),
        ))
    }
}

fn http_roundtrip_releasing(
    gateway: &Mutex<McpGateway>,
    raw_request: &[u8],
    upstream: &Mutex<Box<dyn McpUpstream + Send>>,
    sessions: &SessionTurnstile,
) -> Result<String, GatewayError> {
    let parsed = match parse_http_request(raw_request) {
        Ok(parsed) => parsed,
        Err(HttpParseError::Incomplete) => {
            return Err(GatewayError::Startup("incomplete HTTP request".to_owned()));
        }
        Err(HttpParseError::Malformed(msg)) => return Err(GatewayError::Startup(msg)),
    };
    let auth = {
        let gw = gateway
            .lock()
            .map_err(|_| GatewayError::Upstream("gateway lock poisoned".to_owned()))?;
        gw.http_auth().cloned()
    };
    let (session_id, principal_id) = if let Some(auth) = auth {
        let now_s = match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(elapsed) => elapsed.as_secs(),
            Err(_) => return Ok(format_unauthorized_response("clock unavailable")),
        };
        let Some(ref header) = parsed.authorization else {
            return Ok(format_unauthorized_response("missing Authorization header"));
        };
        let verified = match auth.verify_authorization_header(header, now_s) {
            Ok(verified) => verified,
            Err(err) => return Ok(format_unauthorized_response(&err.0)),
        };
        let Some(session_id) = parsed.session_id.clone() else {
            return Ok(format_unauthorized_response("missing Mcp-Session-Id"));
        };
        (session_id, verified.principal_id)
    } else if let Some(session_id) = parsed.session_id.clone() {
        let principal = gateway
            .lock()
            .map_err(|_| GatewayError::Upstream("gateway lock poisoned".to_owned()))?
            .principal_id()
            .to_owned();
        (session_id, principal)
    } else {
        let fresh = format!(
            "loopback-{}",
            LOOPBACK_SESSION_COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        let principal = gateway
            .lock()
            .map_err(|_| GatewayError::Upstream("gateway lock poisoned".to_owned()))?
            .principal_id()
            .to_owned();
        (fresh, principal)
    };
    let slot = sessions.slot(&session_id)?;
    let _permit = slot
        .lock()
        .map_err(|_| GatewayError::Upstream("session lock poisoned".to_owned()))?;
    {
        let mut gw = gateway
            .lock()
            .map_err(|_| GatewayError::Upstream("gateway lock poisoned".to_owned()))?;
        if gw.http_auth().is_some()
            && let Err(err) = gw.bind_authenticated_session(&session_id, &principal_id)
        {
            return Ok(format_unauthorized_response(&err));
        }
    }
    let value: Value = serde_json::from_slice(&parsed.body)
        .map_err(|err| GatewayError::Startup(err.to_string()))?;
    let responses =
        McpGateway::dispatch_releasing(gateway, upstream, &value, &session_id, &principal_id)?;
    let body = if value.is_array() {
        Value::Array(responses)
    } else {
        responses.into_iter().next().unwrap_or(Value::Null)
    };
    Ok(format_http_response(
        &body.to_string(),
        Some(&session_id),
        parsed.wants_sse,
    ))
}

/// Serves `POST /mcp` until the process is stopped. Each request uses `upstream`.
///
/// # Errors
/// Returns [`GatewayError`] when the socket cannot be bound.
pub fn serve_http(
    gateway: &mut McpGateway,
    addr: &str,
    upstream: &mut dyn McpUpstream,
) -> Result<(), GatewayError> {
    let listener =
        TcpListener::bind(addr).map_err(|err| GatewayError::Upstream(err.to_string()))?;
    serve_http_listener(gateway, &listener, upstream)
}

/// Serves `POST /mcp` on an already-bound [`TcpListener`] until stopped.
///
/// # Errors
/// Returns [`GatewayError::Upstream`] when accepting a connection fails.
pub fn serve_http_listener(
    gateway: &mut McpGateway,
    listener: &TcpListener,
    upstream: &mut dyn McpUpstream,
) -> Result<(), GatewayError> {
    for conn in listener.incoming() {
        let mut stream = conn.map_err(|err| GatewayError::Upstream(err.to_string()))?;
        if let Err(err) = serve_connection(gateway, upstream, &mut stream) {
            let body = format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{{\"code\":-32000,\"message\":{err:?}}}}}"
            );
            let resp = format_http_response(&body, None, false);
            let _ = stream.write_all(resp.as_bytes());
        }
    }
    Ok(())
}

/// Serves `POST /mcp` on an already-bound [`TcpListener`] with bounded
/// multi-threaded concurrency and strict Slowloris read/write timeouts (M11.1).
///
/// Each connection is parsed off-lock. One session stays serial. The gateway
/// lock is dropped while that session waits on the upstream, so another session
/// can be evaluated in the meantime. A single upstream stream is still locked
/// for its own exchange.
///
/// # Errors
/// Returns [`GatewayError::Upstream`] when accepting a connection fails.
pub fn serve_http_concurrent(
    gateway: Arc<Mutex<McpGateway>>,
    listener: &TcpListener,
    upstream: Arc<Mutex<Box<dyn McpUpstream + Send>>>,
    read_timeout: Duration,
) -> Result<(), GatewayError> {
    let active = Arc::new(AtomicUsize::new(0));
    let sessions = Arc::new(SessionTurnstile::new());
    for conn in listener.incoming() {
        let mut stream = conn.map_err(|err| GatewayError::Upstream(err.to_string()))?;
        let prev = active.fetch_add(1, Ordering::AcqRel);
        if prev >= MAX_CONCURRENT_HTTP {
            let _ = active.fetch_sub(1, Ordering::AcqRel);
            let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
            let _ = stream.write_all(
                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
            continue;
        }
        let gw_c = Arc::clone(&gateway);
        let up_c = Arc::clone(&upstream);
        let act_c = Arc::clone(&active);
        let sessions_c = Arc::clone(&sessions);
        let _ = thread::spawn(move || {
            let _ =
                serve_concurrent_connection(&gw_c, &up_c, &sessions_c, &mut stream, read_timeout);
            let _ = act_c.fetch_sub(1, Ordering::AcqRel);
        });
    }
    Ok(())
}

fn serve_concurrent_connection(
    gateway: &Arc<Mutex<McpGateway>>,
    upstream: &Arc<Mutex<Box<dyn McpUpstream + Send>>>,
    sessions: &SessionTurnstile,
    stream: &mut TcpStream,
    read_timeout: Duration,
) -> Result<(), GatewayError> {
    let _ = stream.set_read_timeout(Some(read_timeout));
    let _ = stream.set_write_timeout(Some(DEFAULT_HTTP_WRITE_TIMEOUT));
    let raw = match read_full_http_request(stream) {
        Ok(buf) => buf,
        Err(err) => {
            if matches!(err, GatewayError::Timeout(_))
                && let Ok(gw) = gateway.lock()
                && let Some(m) = gw.metrics()
            {
                m.record_timeout();
            }
            let body = format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{{\"code\":-32000,\"message\":{err:?}}}}}"
            );
            let resp = format_http_response(&body, None, false);
            let _ = stream.write_all(resp.as_bytes());
            return Err(err);
        }
    };

    let response = http_roundtrip_releasing(gateway, &raw, upstream, sessions);

    match response {
        Ok(resp) => {
            stream
                .write_all(resp.as_bytes())
                .map_err(|err| GatewayError::Upstream(err.to_string()))?;
            Ok(())
        }
        Err(err) => {
            let body = format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{{\"code\":-32000,\"message\":{err:?}}}}}"
            );
            let resp = format_http_response(&body, None, false);
            let _ = stream.write_all(resp.as_bytes());
            Err(err)
        }
    }
}

/// Reads one HTTP/1.1 request, including a chunked or `Content-Length` body.
///
/// Stops at 1 MiB. A socket timeout is [`GatewayError::Timeout`]; a body past
/// the limit is [`GatewayError::Startup`].
///
/// # Errors
/// Returns [`GatewayError::Timeout`] on a read timeout, [`GatewayError::Startup`]
/// when the request is incomplete, malformed, or larger than 1 MiB, and
/// [`GatewayError::Upstream`] on other I/O failures.
pub fn read_http_request(stream: &mut TcpStream) -> Result<Vec<u8>, GatewayError> {
    read_full_http_request(stream)
}

fn read_full_http_request(stream: &mut TcpStream) -> Result<Vec<u8>, GatewayError> {
    let mut buf = Vec::new();
    let mut tmp = [0_u8; 2048];
    loop {
        let n = stream.read(&mut tmp).map_err(|err| {
            if err.kind() == ErrorKind::TimedOut || err.kind() == ErrorKind::WouldBlock {
                GatewayError::Timeout(err.to_string())
            } else {
                GatewayError::Upstream(err.to_string())
            }
        })?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(tmp.get(..n).unwrap_or(&[]));
        match parse_http_request(&buf) {
            Ok(_) => return Ok(buf),
            Err(HttpParseError::Incomplete) => {
                if buf.len() > MAX_HTTP_BODY_BYTES {
                    return Err(GatewayError::Startup("HTTP request too large".to_owned()));
                }
            }
            Err(HttpParseError::Malformed(msg)) => {
                return Err(GatewayError::Startup(msg));
            }
        }
    }
    Err(GatewayError::Startup("incomplete HTTP request".to_owned()))
}

fn serve_connection(
    gateway: &mut McpGateway,
    upstream: &mut dyn McpUpstream,
    stream: &mut TcpStream,
) -> Result<(), GatewayError> {
    let _ = stream.set_read_timeout(Some(DEFAULT_HTTP_READ_TIMEOUT));
    let _ = stream.set_write_timeout(Some(DEFAULT_HTTP_WRITE_TIMEOUT));
    let buf = read_full_http_request(stream)?;
    let response = http_roundtrip_bytes(gateway, &buf, upstream)?;
    stream
        .write_all(response.as_bytes())
        .map_err(|err| GatewayError::Upstream(err.to_string()))
}

fn normalize_authority(authority: &str, tls: bool) -> Result<String, GatewayError> {
    let default_port = if tls { 443 } else { 80 };
    if authority.starts_with('[') {
        let Some(end_bracket) = authority.find(']') else {
            return Err(GatewayError::Startup(
                "unclosed IPv6 host in HttpUpstream URL".to_owned(),
            ));
        };
        let rest = authority.get(end_bracket + 1..).unwrap_or("");
        if rest.is_empty() {
            return Ok(format!("{authority}:{default_port}"));
        }
        let Some(port_str) = rest.strip_prefix(':') else {
            return Err(GatewayError::Startup(
                "invalid port separator in HttpUpstream URL".to_owned(),
            ));
        };
        validate_port(port_str)?;
        return Ok(authority.to_owned());
    }
    if let Some((host, port_str)) = authority.split_once(':') {
        if host.is_empty() || port_str.contains(':') {
            return Err(GatewayError::Startup(
                "invalid host:port in HttpUpstream URL".to_owned(),
            ));
        }
        validate_port(port_str)?;
        Ok(authority.to_owned())
    } else {
        Ok(format!("{authority}:{default_port}"))
    }
}

fn validate_port(port_str: &str) -> Result<u16, GatewayError> {
    port_str
        .parse::<u16>()
        .map_err(|_| GatewayError::Startup("invalid port in HttpUpstream URL".to_owned()))
}

enum HttpParseError {
    Incomplete,
    Malformed(String),
}

struct ParsedHttpRequest {
    session_id: Option<String>,
    authorization: Option<String>,
    wants_sse: bool,
    body: Vec<u8>,
}

fn parse_http_request(raw: &[u8]) -> Result<ParsedHttpRequest, HttpParseError> {
    let Some(split) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        if raw.len() > MAX_HEADER_BYTES {
            return Err(HttpParseError::Malformed(
                "HTTP headers exceed 16 KiB limit".to_owned(),
            ));
        }
        return Err(HttpParseError::Incomplete);
    };
    if split > MAX_HEADER_BYTES {
        return Err(HttpParseError::Malformed(
            "HTTP headers exceed 16 KiB limit".to_owned(),
        ));
    }
    let head_bytes = raw.get(..split).unwrap_or(&[]);
    let rest_bytes = raw.get(split + 4..).unwrap_or(&[]);
    let head = std::str::from_utf8(head_bytes)
        .map_err(|_| HttpParseError::Malformed("non-UTF8 HTTP headers".to_owned()))?;

    let mut lines = head.split("\r\n");
    let Some(request_line) = lines.next() else {
        return Err(HttpParseError::Malformed("empty HTTP request".to_owned()));
    };
    let mut parts = request_line.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(HttpParseError::Malformed(
            "malformed HTTP request line".to_owned(),
        ));
    };
    if method != "POST" || !target.starts_with('/') || !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
        return Err(HttpParseError::Malformed(
            "only POST /... HTTP/1.1 requests are supported".to_owned(),
        ));
    }

    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    let mut session_id: Option<String> = None;
    let mut authorization: Option<String> = None;
    let mut accept_values: Vec<String> = Vec::new();

    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name_lower = name.trim().to_ascii_lowercase();
        let val = value.trim();
        match name_lower.as_str() {
            "content-length" => {
                let len = val.parse::<usize>().map_err(|_| {
                    HttpParseError::Malformed("invalid Content-Length header".to_owned())
                })?;
                if len > MAX_HTTP_BODY_BYTES {
                    return Err(HttpParseError::Malformed(
                        "Content-Length exceeds 1 MiB limit".to_owned(),
                    ));
                }
                if let Some(prev) = content_length
                    && prev != len
                {
                    return Err(HttpParseError::Malformed(
                        "conflicting Content-Length headers rejected (anti-smuggling)".to_owned(),
                    ));
                }
                content_length = Some(len);
            }
            "transfer-encoding" => {
                if val
                    .to_ascii_lowercase()
                    .split(',')
                    .any(|token| token.trim() == "chunked")
                {
                    is_chunked = true;
                }
            }
            "mcp-session-id" => {
                if !val.is_empty() {
                    if val.len() > MAX_SESSION_ID_BYTES
                        || val.contains("..")
                        || !val.bytes().all(|b| {
                            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':')
                        })
                    {
                        return Err(HttpParseError::Malformed(
                            "invalid Mcp-Session-Id header".to_owned(),
                        ));
                    }
                    session_id = Some(val.to_owned());
                }
            }
            "authorization" => {
                if !val.is_empty() {
                    authorization = Some(val.to_owned());
                }
            }
            "accept" => {
                accept_values.push(val.to_owned());
            }
            _ => {}
        }
    }

    if is_chunked && content_length.is_some() {
        return Err(HttpParseError::Malformed(
            "both Transfer-Encoding and Content-Length present (anti-smuggling)".to_owned(),
        ));
    }

    let body = if is_chunked {
        match decode_chunked(rest_bytes) {
            Ok(Some((decoded, _))) => decoded,
            Ok(None) => return Err(HttpParseError::Incomplete),
            Err(msg) => return Err(HttpParseError::Malformed(msg)),
        }
    } else if let Some(len) = content_length {
        if rest_bytes.len() < len {
            return Err(HttpParseError::Incomplete);
        }
        rest_bytes.get(..len).unwrap_or(&[]).to_vec()
    } else {
        return Err(HttpParseError::Malformed(
            "malformed HTTP request".to_owned(),
        ));
    };

    Ok(ParsedHttpRequest {
        session_id,
        authorization,
        wants_sse: prefers_sse(&accept_values),
        body,
    })
}

fn format_unauthorized_response(reason: &str) -> String {
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": Value::Null,
        "error": {
            "code": -32001,
            "message": format!("LIMES_UNAUTHORIZED: {reason}"),
        }
    })
    .to_string();
    format!(
        "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nWWW-Authenticate: Bearer realm=\"limes\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    )
}

fn decode_chunked(data: &[u8]) -> Result<Option<(Vec<u8>, usize)>, String> {
    let mut pos: usize = 0;
    let mut out = Vec::new();
    loop {
        let remaining = data
            .get(pos..)
            .ok_or_else(|| "chunk offset out of bounds".to_owned())?;
        let Some(line_end) = remaining.windows(2).position(|w| w == b"\r\n") else {
            return Ok(None);
        };
        let size_line = std::str::from_utf8(remaining.get(..line_end).unwrap_or(&[]))
            .map_err(|_| "invalid chunk size encoding".to_owned())?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        if hex_part.is_empty() {
            return Err("empty chunk size".to_owned());
        }
        let chunk_len =
            usize::from_str_radix(hex_part, 16).map_err(|_| "invalid hex chunk size".to_owned())?;
        pos = pos.saturating_add(line_end).saturating_add(2);
        if chunk_len == 0 {
            loop {
                let rem = data.get(pos..).unwrap_or(&[]);
                let Some(trailer_end) = rem.windows(2).position(|w| w == b"\r\n") else {
                    return Ok(None);
                };
                pos = pos.saturating_add(trailer_end).saturating_add(2);
                if trailer_end == 0 {
                    return Ok(Some((out, pos)));
                }
            }
        }
        let needed = chunk_len.saturating_add(2);
        let Some(chunk_and_crlf) = data.get(pos..pos.saturating_add(needed)) else {
            return Ok(None);
        };
        let chunk_data = chunk_and_crlf.get(..chunk_len).unwrap_or(&[]);
        let crlf = chunk_and_crlf.get(chunk_len..).unwrap_or(&[]);
        if crlf != b"\r\n" {
            return Err("missing CRLF after chunk data".to_owned());
        }
        if out.len().saturating_add(chunk_data.len()) > MAX_HTTP_BODY_BYTES {
            return Err("chunked HTTP body too large".to_owned());
        }
        out.extend_from_slice(chunk_data);
        pos = pos.saturating_add(needed);
    }
}

fn prefers_sse(accept_values: &[String]) -> bool {
    let mut sse_q: Option<u16> = None;
    let mut json_q: Option<u16> = None;
    for header in accept_values {
        for item in header.split(',') {
            let mut parts = item.split(';');
            let Some(media) = parts.next() else {
                continue;
            };
            let media_lower = media.trim().to_ascii_lowercase();
            let mut q: u16 = 1000;
            for param in parts {
                let param_trim = param.trim();
                if let Some(q_str) = param_trim
                    .strip_prefix("q=")
                    .or_else(|| param_trim.strip_prefix("Q="))
                    && let Some(parsed) = parse_q_value(q_str)
                {
                    q = parsed;
                }
            }
            if media_lower == "text/event-stream" {
                sse_q = Some(sse_q.map_or(q, |prev| prev.max(q)));
            } else if media_lower == "application/json" {
                json_q = Some(json_q.map_or(q, |prev| prev.max(q)));
            }
        }
    }
    match sse_q {
        Some(sq) if sq > 0 => json_q.is_none_or(|jq| sq >= jq),
        _ => false,
    }
}

fn parse_q_value(raw: &str) -> Option<u16> {
    let trimmed = raw.trim();
    if trimmed == "1" || trimmed == "1.0" || trimmed == "1.00" || trimmed == "1.000" {
        return Some(1000);
    }
    if trimmed == "0" {
        return Some(0);
    }
    let frac = trimmed.strip_prefix("0.")?;
    if frac.is_empty() || frac.len() > 3 || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut val: u16 = 0;
    let mut scale: u16 = 100;
    for byte in frac.bytes() {
        let digit = u16::from(byte - b'0');
        val = val.saturating_add(digit.saturating_mul(scale));
        scale /= 10;
    }
    Some(val)
}

fn format_http_response(json_body: &str, session_id: Option<&str>, wants_sse: bool) -> String {
    let (content_type, body) = if wants_sse {
        (
            "text/event-stream",
            format!("event: message\ndata: {json_body}\n\n"),
        )
    } else {
        ("application/json", json_body.to_owned())
    };
    let mut out = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n",
        body.len()
    );
    if let Some(sid) = session_id {
        out.push_str("Mcp-Session-Id: ");
        out.push_str(sid);
        out.push_str("\r\n");
    }
    out.push_str("Connection: close\r\n\r\n");
    out.push_str(&body);
    out
}

struct ParsedHttpResponse {
    status: u16,
    content_type: Option<String>,
    body: Vec<u8>,
}

fn resolve_upstream_addr(hostport: &str) -> Result<SocketAddr, GatewayError> {
    let host = host_from_hostport(hostport);
    let configured_loopback =
        host == "127.0.0.1" || host == "localhost" || host == "::1" || host == "[::1]";
    let mut chosen: Option<SocketAddr> = None;
    let addrs = hostport
        .to_socket_addrs()
        .map_err(|err| GatewayError::Upstream(format!("resolve {hostport} failed: {err}")))?;
    for addr in addrs {
        if ip_is_blocked(addr.ip()) && !(configured_loopback && addr.ip().is_loopback()) {
            return Err(GatewayError::Upstream(
                "upstream resolves to a private or local address".to_owned(),
            ));
        }
        if chosen.is_none() {
            chosen = Some(addr);
        }
    }
    chosen
        .ok_or_else(|| GatewayError::Upstream(format!("resolve {hostport} returned no addresses")))
}

fn host_from_hostport(hostport: &str) -> &str {
    if let Some(rest) = hostport.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(hostport);
    }
    hostport.rsplit_once(':').map_or(hostport, |(host, _)| host)
}

fn ip_is_blocked(ip: IpAddr) -> bool {
    limes_extractors::ip_is_non_public(ip)
}

fn tls_client_config() -> Result<Arc<rustls::ClientConfig>, GatewayError> {
    static CONFIG: OnceLock<Result<Arc<rustls::ClientConfig>, String>> = OnceLock::new();
    CONFIG
        .get_or_init(build_tls_client_config)
        .clone()
        .map_err(GatewayError::Upstream)
}

fn build_tls_client_config() -> Result<Arc<rustls::ClientConfig>, String> {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let with_versions = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .or_else(|_| {
            rustls::ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
        })
        .map_err(|err| err.to_string())?;
    Ok(Arc::new(
        with_versions
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ))
}

fn read_http_response(stream: &mut impl Read) -> Result<ParsedHttpResponse, GatewayError> {
    let mut buf = Vec::new();
    let mut tmp = [0_u8; 2048];
    let mut eof = false;
    loop {
        match try_parse_http_response(&buf, eof) {
            Ok(Some(parsed)) => return Ok(parsed),
            Ok(None) => {
                if eof {
                    return Err(GatewayError::Upstream(
                        "incomplete HTTP response from upstream".to_owned(),
                    ));
                }
            }
            Err(msg) => return Err(GatewayError::Upstream(msg)),
        }
        let n = stream
            .read(&mut tmp)
            .map_err(|err| GatewayError::Upstream(err.to_string()))?;
        if n == 0 {
            eof = true;
        } else {
            buf.extend_from_slice(tmp.get(..n).unwrap_or(&[]));
            if buf.len() > MAX_HTTP_BODY_BYTES {
                return Err(GatewayError::Upstream(
                    "HTTP response from upstream exceeded size limit".to_owned(),
                ));
            }
        }
    }
}

fn try_parse_http_response(raw: &[u8], eof: bool) -> Result<Option<ParsedHttpResponse>, String> {
    let Some(split) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Ok(None);
    };
    let head_bytes = raw.get(..split).unwrap_or(&[]);
    let rest_bytes = raw.get(split + 4..).unwrap_or(&[]);
    let head =
        std::str::from_utf8(head_bytes).map_err(|_| "non-UTF8 HTTP response headers".to_owned())?;
    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| "missing HTTP status line".to_owned())?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| "invalid HTTP status line".to_owned())?;

    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    let mut content_type: Option<String> = None;

    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name_lower = name.trim().to_ascii_lowercase();
        let val = value.trim();
        match name_lower.as_str() {
            "content-length" => {
                let len = val
                    .parse::<usize>()
                    .map_err(|_| "invalid Content-Length in upstream response".to_owned())?;
                content_length = Some(len);
            }
            "transfer-encoding" => {
                if val
                    .to_ascii_lowercase()
                    .split(',')
                    .any(|token| token.trim() == "chunked")
                {
                    is_chunked = true;
                }
            }
            "content-type" => {
                content_type = Some(val.to_owned());
            }
            _ => {}
        }
    }

    let body = if is_chunked {
        match decode_chunked(rest_bytes)? {
            Some((decoded, _)) => decoded,
            None => return Ok(None),
        }
    } else if let Some(len) = content_length {
        if rest_bytes.len() < len {
            return Ok(None);
        }
        rest_bytes.get(..len).unwrap_or(&[]).to_vec()
    } else if eof {
        rest_bytes.to_vec()
    } else {
        return Ok(None);
    };

    Ok(Some(ParsedHttpResponse {
        status,
        content_type,
        body,
    }))
}

fn parse_sse_json(body: &[u8], expected_id: Option<&Value>) -> Result<Value, GatewayError> {
    let text = std::str::from_utf8(body).map_err(|err| GatewayError::Upstream(err.to_string()))?;
    let mut events: Vec<Value> = Vec::new();
    let mut data_lines: Vec<&str> = Vec::new();

    for raw_line in text.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() {
            if !data_lines.is_empty() {
                let joined = data_lines.join("\n");
                data_lines.clear();
                let value: Value = serde_json::from_str(&joined)
                    .map_err(|err| GatewayError::Upstream(err.to_string()))?;
                events.push(value);
            }
            continue;
        }
        if let Some(payload) = line.strip_prefix("data:") {
            let trimmed = payload.strip_prefix(' ').unwrap_or(payload);
            data_lines.push(trimmed);
        }
    }
    if !data_lines.is_empty() {
        let joined = data_lines.join("\n");
        let value: Value =
            serde_json::from_str(&joined).map_err(|err| GatewayError::Upstream(err.to_string()))?;
        events.push(value);
    }

    if let Some(id) = expected_id
        && let Some(matched) = events.iter().find(|ev| ev.get("id") == Some(id)).cloned()
    {
        return Ok(matched);
    }
    events
        .into_iter()
        .last()
        .ok_or_else(|| GatewayError::Upstream("empty SSE response from upstream".to_owned()))
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    missing_docs
)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::thread;
    use std::time::Duration;

    use ed25519_dalek::SigningKey;
    use limes_audit::PrincipalBudgetStore;

    use super::*;
    use crate::gateway::GatewayConfig;

    struct EchoUpstream;

    impl McpUpstream for EchoUpstream {
        fn exchange(&mut self, request: &Value) -> Result<Value, GatewayError> {
            let id = request.get("id").cloned().unwrap_or(Value::Null);
            let tool = request
                .pointer("/params/name")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            Ok(serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {"content": [{"type": "text", "text": format!("called:{tool}")}]}
            }))
        }
    }

    fn make_gateway() -> McpGateway {
        let policy = r#"
policy HttpTest {
  default deny
  tool crm::read {
    allow_call
  }
}
"#;
        McpGateway::new(GatewayConfig {
            policy_src: policy.to_owned(),
            lock: None,
            shadow: false,
            session_id: "default-http".to_owned(),
            principal_id: "u-http".to_owned(),
            signing_key: SigningKey::from_bytes(&[9_u8; 32]),
            wal: PrincipalBudgetStore::memory(),
            audit_path: None,
        })
        .unwrap()
    }

    #[test]
    fn http_upstream_refuses_a_redirect() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let _ = std::io::Write::write_all(
                &mut sock,
                b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.2/mcp\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
        });
        let mut upstream = HttpUpstream::parse_url(&format!("http://{addr}/mcp")).unwrap();
        let err = upstream
            .exchange(&serde_json::json!({"jsonrpc":"2.0","id":1,"method":"ping"}))
            .expect_err("redirect");
        assert!(err.to_string().contains("redirect refused"), "{err}");
    }

    #[test]
    fn upstream_dial_refuses_private_and_non_loopback_literals() {
        assert!(resolve_upstream_addr("127.0.0.1:9").is_ok());
        assert!(resolve_upstream_addr("[::1]:9").is_ok());
        let blocked = resolve_upstream_addr("127.0.0.2:9").expect_err("127.0.0.2");
        assert!(blocked.to_string().contains("private or local"));
        assert!(resolve_upstream_addr("10.1.2.3:9").is_err());
        assert!(resolve_upstream_addr("192.168.1.1:9").is_err());
        assert!(resolve_upstream_addr("100.64.0.1:9").is_err());
        assert!(ip_is_blocked(IpAddr::V4(Ipv4Addr::new(169, 254, 1, 1))));
        assert!(ip_is_blocked(IpAddr::V6(Ipv6Addr::new(
            0xfc00, 0, 0, 0, 0, 0, 0, 1
        ))));
    }

    #[test]
    fn http_roundtrip_handles_session_id_and_sse_negotiation() {
        let mut gw = make_gateway();
        let mut upstream = EchoUpstream;
        let json_body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"crm::read","arguments":{}}}"#;

        let sse_req = format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nMcp-Session-Id: sess-42\r\nAccept: text/event-stream\r\nContent-Length: {}\r\n\r\n{}",
            json_body.len(),
            json_body
        );
        let sse_resp = http_roundtrip(&mut gw, &sse_req, &mut upstream).unwrap();
        assert!(sse_resp.contains("Content-Type: text/event-stream\r\n"));
        assert!(sse_resp.contains("Mcp-Session-Id: sess-42\r\n"));
        assert!(sse_resp.contains("\r\n\r\nevent: message\ndata: {"));
        assert!(sse_resp.ends_with("\n\n"));
        assert_eq!(gw.session_id(), "sess-42");

        // Client prefers application/json over text/event-stream via q-value.
        let json_pref_req = format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nMcp-Session-Id: sess-99\r\nAccept: application/json, text/event-stream;q=0.5\r\nContent-Length: {}\r\n\r\n{}",
            json_body.len(),
            json_body
        );
        let json_resp = http_roundtrip(&mut gw, &json_pref_req, &mut upstream).unwrap();
        assert!(json_resp.contains("Content-Type: application/json\r\n"));
        assert!(json_resp.contains("Mcp-Session-Id: sess-99\r\n"));
        assert!(!json_resp.contains("event: message"));
        assert_eq!(gw.session_id(), "sess-99");
        assert!(gw.audit_records().len() >= 4);
    }

    #[test]
    fn http_roundtrip_decodes_transfer_encoding_chunked() {
        let mut gw = make_gateway();
        let mut upstream = EchoUpstream;
        let part1 = r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","#;
        let part2 = r#""params":{"name":"crm::read","arguments":{}}}"#;
        let chunked_body = format!(
            "{:x};ext=1\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            part1.len(),
            part1,
            part2.len(),
            part2
        );
        let req = format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nMcp-Session-Id: chunk-s1\r\n\r\n{}",
            chunked_body
        );
        let resp = http_roundtrip(&mut gw, &req, &mut upstream).unwrap();
        assert!(resp.contains("HTTP/1.1 200 OK"));
        assert!(resp.contains("Mcp-Session-Id: chunk-s1"));
        assert!(resp.contains("called:crm::read"));
    }

    #[test]
    fn http_upstream_parse_url_and_roundtrip_against_serve_http() {
        let https = HttpUpstream::parse_url("https://localhost:8080/mcp").unwrap();
        assert!(https.uses_tls());
        assert_eq!(https.addr(), "localhost:8080");
        assert!(HttpUpstream::parse_url("http://user@localhost:8080/mcp").is_err());
        let parsed = HttpUpstream::parse_url("http://127.0.0.1:9000/mcp").unwrap();
        assert_eq!(parsed.addr(), "127.0.0.1:9000");
        assert_eq!(parsed.path(), "/mcp");

        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = probe.local_addr().unwrap().to_string();
        drop(probe);

        let server_addr = addr.clone();
        thread::spawn(move || {
            let mut backend_gw = make_gateway();
            let mut backend_upstream = EchoUpstream;
            let _ = serve_http(&mut backend_gw, &server_addr, &mut backend_upstream);
        });

        let url = format!("http://{addr}/mcp");
        let mut http_upstream = HttpUpstream::parse_url(&url).unwrap();
        let mut frontend_gw = make_gateway();
        let call = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {"name": "crm::read", "arguments": {}}
        });

        let mut last_err = None;
        let mut reply = None;
        for _ in 0..40 {
            match frontend_gw.handle(&call, &mut http_upstream) {
                Ok(resp) => {
                    reply = Some(resp);
                    break;
                }
                Err(err) => {
                    last_err = Some(err);
                    thread::sleep(Duration::from_millis(10));
                }
            }
        }
        let responses = reply.unwrap_or_else(|| panic!("serve_http unreachable: {last_err:?}"));
        assert_eq!(
            responses[0]
                .pointer("/result/content/0/text")
                .and_then(Value::as_str),
            Some("called:crm::read")
        );

        // Denied tools must be blocked at frontend without calling serve_http.
        let denied = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {"name": "shell::exec", "arguments": {}}
        });
        let denied_resp = frontend_gw.handle(&denied, &mut http_upstream).unwrap();
        assert_eq!(
            denied_resp[0]
                .pointer("/result/isError")
                .and_then(Value::as_bool),
            Some(true)
        );
    }

    #[test]
    fn loopback_requests_without_session_id_are_isolated_from_prior_sessions() {
        let mut gw = make_gateway();
        let mut upstream = EchoUpstream;
        let json_body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"crm::read","arguments":{}}}"#;

        // First client sets Mcp-Session-Id: sess-a.
        let req_a = format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nMcp-Session-Id: sess-a\r\nContent-Length: {}\r\n\r\n{json_body}",
            json_body.len()
        );
        let resp_a = http_roundtrip(&mut gw, &req_a, &mut upstream).unwrap();
        assert!(resp_a.contains("Mcp-Session-Id: sess-a\r\n"), "{resp_a}");

        // Second client omits Mcp-Session-Id -> MUST NOT inherit `sess-a`!
        let req_anon_1 = format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{json_body}",
            json_body.len()
        );
        let resp_1 = http_roundtrip(&mut gw, &req_anon_1, &mut upstream).unwrap();
        let sid_1 = gw.session_id().to_owned();
        assert_ne!(sid_1, "sess-a");
        assert!(sid_1.starts_with("loopback-"), "{sid_1}");
        assert!(
            resp_1.contains(&format!("Mcp-Session-Id: {sid_1}\r\n")),
            "{resp_1}"
        );

        // Third anonymous client receives a distinct session ID too.
        let resp_2 = http_roundtrip(&mut gw, &req_anon_1, &mut upstream).unwrap();
        let sid_2 = gw.session_id().to_owned();
        assert_ne!(sid_2, sid_1);
        assert!(
            resp_2.contains(&format!("Mcp-Session-Id: {sid_2}\r\n")),
            "{resp_2}"
        );
    }

    #[test]
    fn slow_client_increments_timeout_and_oversized_body_does_not() {
        use std::io::Write;
        use std::sync::{Arc, Mutex};

        use crate::metrics::LimesMetrics;

        let mut gw = make_gateway();
        let metrics = Arc::new(LimesMetrics::new());
        gw.set_metrics(Arc::clone(&metrics));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let gw = Arc::new(Mutex::new(gw));
        let upstream = Arc::new(Mutex::new(
            Box::new(EchoUpstream) as Box<dyn McpUpstream + Send>
        ));
        thread::spawn(move || {
            let _ = serve_http_concurrent(gw, &listener, upstream, Duration::from_millis(200));
        });
        let _slow = TcpStream::connect(addr).unwrap();
        thread::sleep(Duration::from_millis(700));
        let rendered = metrics.render_prometheus();
        assert!(
            rendered.contains("limes_http_timeouts_total 1"),
            "{rendered}"
        );

        let before = metrics.render_prometheus();
        let big = TcpListener::bind("127.0.0.1:0").unwrap();
        let big_addr = big.local_addr().unwrap();
        thread::spawn(move || {
            let (mut sock, _) = big.accept().unwrap();
            let _ = sock.write_all(
                b"POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2000000\r\n\r\nhello",
            );
        });
        let mut client = TcpStream::connect(big_addr).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let err = read_http_request(&mut client).unwrap_err();
        assert!(
            matches!(err, GatewayError::Startup(_)),
            "oversized body must not be a timeout: {err}"
        );
        assert_eq!(metrics.render_prometheus(), before);
    }

    #[test]
    fn https_upstream_defaults_to_port_443_and_blocks_ipv4_mapped_ipv6_ssrf() {
        let https_up = HttpUpstream::parse_url("https://mcp.example.com/v1/mcp").unwrap();
        assert!(https_up.uses_tls());
        assert_eq!(https_up.addr(), "mcp.example.com:443");
        assert_eq!(https_up.path(), "/v1/mcp");

        let https_explicit = HttpUpstream::parse_url("https://mcp.example.com:8443/mcp").unwrap();
        assert_eq!(https_explicit.addr(), "mcp.example.com:8443");

        let https_v6 = HttpUpstream::parse_url("https://[2606:4700::1]/mcp").unwrap();
        assert_eq!(https_v6.addr(), "[2606:4700::1]:443");

        let http_up = HttpUpstream::parse_url("http://mcp.example.com/mcp").unwrap();
        assert!(!http_up.uses_tls());
        assert_eq!(http_up.addr(), "mcp.example.com:80");

        // IPv4-mapped IPv6 and NAT64 SSRF targets must be blocked fail-closed.
        for blocked in [
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.1",
            "::ffff:100.64.0.1",
            "64:ff9b::169.254.169.254",
            "64:ff9b:1::10.0.0.1",
            "::127.0.0.1",
            "0.0.0.1",
            "198.18.0.1",
            "240.0.0.1",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(
                ip_is_blocked(ip),
                "expected SSRF IP {blocked} to be blocked"
            );
        }

        // Public routable IPv4 and IPv6 addresses remain permitted.
        for allowed in ["93.184.216.34", "1.1.1.1", "2606:4700:4700::1111"] {
            let ip: IpAddr = allowed.parse().unwrap();
            assert!(!ip_is_blocked(ip), "public IP {allowed} must be allowed");
        }
    }
}
