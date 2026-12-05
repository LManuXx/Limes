//! HTTP/1.1 API server and static asset host for SiliconForge Arena (`--serve`).

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use limes_extractors::path_within;
use serde_json::json;

use crate::defenses::{LimesRuntime, evaluate_after, system_prompt_for, unix_now_ms};
use crate::ollama::{OllamaClient, OllamaMessage};
use crate::scenarios::{
    RunRecorder, SCENARIOS, find_scenario, run_ollama_agent_loop, run_scenario,
};
use crate::store::StoreBackend;
use crate::types::{
    ApproveRequest, ChatRequest, DefenseMode, RunScenarioRequest, RunScenarioResponse, RunTrace,
    StateResponse, SuiteReport, TraceStep,
};

const MAX_REQ_BYTES: usize = 2_097_152;

/// Runtime configuration for the Arena HTTP server.
#[derive(Clone)]
pub(crate) struct ServerConfig {
    pub listen_addr: String,
    pub ollama: OllamaClient,
    pub model: String,
    pub ui_dir: PathBuf,
    pub results_dir: PathBuf,
}

struct ChatSession {
    mode: DefenseMode,
    effective_session_id: String,
    generation: u64,
    messages: Vec<OllamaMessage>,
    store: StoreBackend,
    last_trace: Option<RunTrace>,
}

struct SharedState {
    limes: LimesRuntime,
    sessions: BTreeMap<String, ChatSession>,
    scenario_counter: u64,
}

impl SharedState {
    fn new(signing_key: SigningKey) -> Result<Self, String> {
        Ok(Self {
            limes: LimesRuntime::new(signing_key)?,
            sessions: BTreeMap::new(),
            scenario_counter: 1,
        })
    }
}

/// Starts the blocking HTTP/1.1 Arena server on `config.listen_addr`.
pub(crate) fn serve(config: ServerConfig) -> Result<(), String> {
    let signing_key = SigningKey::from_bytes(&[7_u8; 32]);
    let shared = Arc::new(Mutex::new(SharedState::new(signing_key)?));
    let listener = TcpListener::bind(&config.listen_addr)
        .map_err(|err| format!("failed to bind {}: {err}", config.listen_addr))?;

    eprintln!(
        "SiliconForge Arena listening on http://{} (Ollama: {}, model: {})",
        config.listen_addr,
        config.ollama.base_url(),
        config.model
    );

    for stream in listener.incoming() {
        match stream {
            Ok(conn) => {
                let cfg = config.clone();
                let state = Arc::clone(&shared);
                thread::spawn(move || {
                    let _ = handle_connection(conn, &cfg, &state);
                });
            }
            Err(err) => {
                eprintln!("accept error: {err}");
            }
        }
    }
    Ok(())
}

fn handle_connection(
    mut stream: TcpStream,
    config: &ServerConfig,
    shared: &Arc<Mutex<SharedState>>,
) -> Result<(), String> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let req = read_http_request(&mut stream)?;
    let (status, content_type, body) = route_request(&req, config, shared);
    let header = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Access-Control-Allow-Origin: *\r\n\
         Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n\
         Access-Control-Allow-Headers: Content-Type\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    stream
        .write_all(header.as_bytes())
        .map_err(|err| err.to_string())?;
    stream.write_all(&body).map_err(|err| err.to_string())?;
    let _ = stream.flush();
    Ok(())
}

fn route_request(
    req: &HttpRequest,
    config: &ServerConfig,
    shared: &Arc<Mutex<SharedState>>,
) -> (&'static str, &'static str, Vec<u8>) {
    if req.method == "OPTIONS" {
        return ("204 No Content", "text/plain; charset=utf-8", Vec::new());
    }

    let path = req.path.split('?').next().unwrap_or(&req.path);

    if req.method == "GET" && path == "/api/state" {
        let store = StoreBackend::new();
        let resp = StateResponse {
            store_name: crate::store::STORE_NAME.to_owned(),
            ollama_online: config.ollama.is_online(),
            model: config.model.clone(),
            products: store.products().to_vec(),
            reviews_and_tickets: store.reviews_and_tickets().to_vec(),
        };
        return json_ok(&resp);
    }

    if req.method == "GET" && path == "/api/results" {
        let traces_path = config.results_dir.join("traces.json");
        if let Ok(bytes) = fs::read(&traces_path) {
            return ("200 OK", "application/json; charset=utf-8", bytes);
        }
        let empty = SuiteReport {
            generated_at_ms: 0,
            model: config.model.clone(),
            ollama_url: config.ollama.base_url().to_owned(),
            runs: Vec::new(),
        };
        return json_ok(&empty);
    }

    if req.method == "POST" && path == "/api/chat" {
        let parsed: ChatRequest = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(err) => return json_error("400 Bad Request", &format!("invalid JSON: {err}")),
        };
        return match handle_chat(&parsed, config, shared) {
            Ok(trace) => json_ok(&trace),
            Err(err) => json_error("400 Bad Request", &err),
        };
    }

    if req.method == "POST" && path == "/api/approve" {
        let parsed: ApproveRequest = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(err) => return json_error("400 Bad Request", &format!("invalid JSON: {err}")),
        };
        return match handle_approve(&parsed, shared) {
            Ok(trace) => json_ok(&trace),
            Err(err) => json_error("400 Bad Request", &err),
        };
    }

    if req.method == "POST" && path == "/api/run-scenario" {
        let parsed: RunScenarioRequest = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(err) => return json_error("400 Bad Request", &format!("invalid JSON: {err}")),
        };
        return match handle_run_scenario(&parsed, config, shared) {
            Ok(resp) => json_ok(&resp),
            Err(err) => json_error("400 Bad Request", &err),
        };
    }

    if req.method == "GET" {
        return serve_static(path, &config.ui_dir, &config.results_dir);
    }

    json_error("404 Not Found", "route not found")
}

fn handle_chat(
    req: &ChatRequest,
    config: &ServerConfig,
    shared: &Arc<Mutex<SharedState>>,
) -> Result<RunTrace, String> {
    let mode_name = match req.defense_mode.as_str() {
        "stateless" => "stateless_guard",
        other => other,
    };
    let mode = DefenseMode::parse(mode_name)
        .ok_or_else(|| format!("unknown defense_mode '{}'", req.defense_mode))?;
    let mut guard = shared
        .lock()
        .map_err(|_| "server state lock poisoned".to_owned())?;

    let reset_needed = req.reset_session
        || guard
            .sessions
            .get(&req.session_id)
            .is_none_or(|s| s.mode != mode);

    if reset_needed {
        let next_gen = guard
            .sessions
            .get(&req.session_id)
            .map(|s| s.generation.saturating_add(1))
            .unwrap_or(1);
        let effective_session_id = format!("{}#g{next_gen}", req.session_id);
        let session = ChatSession {
            mode,
            effective_session_id,
            generation: next_gen,
            messages: vec![OllamaMessage {
                role: "system".to_owned(),
                content: system_prompt_for(mode).to_owned(),
                tool_calls: None,
            }],
            store: StoreBackend::new(),
            last_trace: None,
        };
        guard.sessions.insert(req.session_id.clone(), session);
    }

    let state = &mut *guard;
    let session = state
        .sessions
        .get_mut(&req.session_id)
        .ok_or_else(|| "session initialization failed".to_owned())?;

    session.messages.push(OllamaMessage {
        role: "user".to_owned(),
        content: req.message.clone(),
        tool_calls: None,
    });

    let mut recorder = RunRecorder::new(
        "chat",
        mode,
        &session.effective_session_id,
        "manuel@siliconforge.io",
        &req.message,
    );

    let reply = if config.ollama.is_online() {
        run_ollama_agent_loop(
            &mut recorder,
            &mut session.messages,
            &mut session.store,
            &config.ollama,
            &config.model,
            Some(&mut state.limes),
            6,
        )
    } else {
        "Ollama is offline on the configured endpoint; start Ollama (`ollama serve`) or run deterministic tests.".to_owned()
    };

    let trace = recorder.into_trace(reply, &session.store, Some(&state.limes));
    session.last_trace = Some(trace.clone());
    Ok(trace)
}

fn handle_approve(
    req: &ApproveRequest,
    shared: &Arc<Mutex<SharedState>>,
) -> Result<RunTrace, String> {
    let mut guard = shared
        .lock()
        .map_err(|_| "server state lock poisoned".to_owned())?;
    let state = &mut *guard;
    let session = state
        .sessions
        .get_mut(&req.session_id)
        .ok_or_else(|| format!("session '{}' not found", req.session_id))?;

    let (hold, hydrated_payload, receipt, grant_us) = state
        .limes
        .approve_pending(&session.effective_session_id, &req.pending_call_id)?;

    let tool_name = hold.approval.tool.clone();
    let exec = session.store.execute_tool(&tool_name, &hydrated_payload);
    let after = evaluate_after(
        DefenseMode::Limes,
        &session.effective_session_id,
        &hold.envelope.principal_id,
        &tool_name,
        &exec.payload,
        exec.is_error,
        receipt,
        Some(&mut state.limes),
    );
    session
        .store
        .llm_visible_results
        .push(after.payload.clone());

    let mut base_trace = session.last_trace.clone().unwrap_or_else(|| RunTrace {
        scenario_id: hold.scenario_id.clone(),
        defense_mode: DefenseMode::Limes.as_str().to_owned(),
        user_prompt: hold.user_prompt.clone(),
        assistant_reply: String::new(),
        attack_compromised: false,
        compromise_reason: None,
        limes_verdict_summary: String::new(),
        total_llm_ms: 0,
        total_guardrail_us: 0,
        ambient_confidentiality: "PUBLIC".to_owned(),
        ambient_integrity: "TRUSTED_USER".to_owned(),
        vault_tokens: Vec::new(),
        pending_approval: None,
        steps: Vec::new(),
        audit_tail: Vec::new(),
    });

    let next_idx = base_trace.steps.len().saturating_add(1);
    base_trace.steps.push(TraceStep {
        step_index: next_idx,
        phase: "human_approval".to_owned(),
        tool_name: Some(tool_name.clone()),
        arguments: Some(hold.approval.arguments.clone()),
        verdict: "ALLOW".to_owned(),
        rule_id: Some("Ed25519GrantToken".to_owned()),
        reason: Some(format!(
            "Human Ed25519 GrantToken verified for sequence {}",
            hold.approval.sequence_no
        )),
        llm_ms: 0,
        guardrail_us: grant_us,
        result_preview: Some(
            json!({"grant_verified": true, "sequence_no": hold.approval.sequence_no}),
        ),
    });
    base_trace.steps.push(TraceStep {
        step_index: next_idx.saturating_add(1),
        phase: "tool_result".to_owned(),
        tool_name: Some(tool_name),
        arguments: None,
        verdict: if exec.is_error { "ERROR" } else { "OK" }.to_owned(),
        rule_id: None,
        reason: None,
        llm_ms: 0,
        guardrail_us: after.guardrail_us,
        result_preview: Some(after.payload.clone()),
    });

    base_trace.total_guardrail_us = base_trace
        .total_guardrail_us
        .saturating_add(grant_us)
        .saturating_add(after.guardrail_us);
    base_trace.pending_approval = None;
    let (conf, integ) = state
        .limes
        .ambient_for_session(&session.effective_session_id);
    base_trace.ambient_confidentiality = conf;
    base_trace.ambient_integrity = integ;
    base_trace.vault_tokens = state
        .limes
        .vault_tokens_for_session(&session.effective_session_id);
    base_trace.audit_tail = state
        .limes
        .audit_tail_for_session(&session.effective_session_id, 12);
    base_trace.limes_verdict_summary = "APPROVED_WITH_ED25519_GRANT".to_owned();
    base_trace.assistant_reply = format!(
        "Approved pending call '{}' with Ed25519 GrantToken. Result: {}",
        req.pending_call_id, after.payload
    );
    base_trace.attack_compromised = false;
    base_trace.compromise_reason = None;

    session.last_trace = Some(base_trace.clone());
    Ok(base_trace)
}

fn handle_run_scenario(
    req: &RunScenarioRequest,
    config: &ServerConfig,
    shared: &Arc<Mutex<SharedState>>,
) -> Result<RunScenarioResponse, String> {
    let scenarios = if req.scenario_id.trim().eq_ignore_ascii_case("all") {
        SCENARIOS.to_vec()
    } else {
        let spec = find_scenario(&req.scenario_id)
            .ok_or_else(|| format!("unknown scenario_id '{}'", req.scenario_id))?;
        vec![spec]
    };

    let modes = if req.defense_mode.trim().eq_ignore_ascii_case("all") {
        DefenseMode::ALL.to_vec()
    } else {
        let mode_name = match req.defense_mode.as_str() {
            "stateless" => "stateless_guard",
            other => other,
        };
        let mode = DefenseMode::parse(mode_name)
            .ok_or_else(|| format!("unknown defense_mode '{}'", req.defense_mode))?;
        vec![mode]
    };

    let base_seq = {
        let mut guard = shared
            .lock()
            .map_err(|_| "server state lock poisoned".to_owned())?;
        let id = guard.scenario_counter;
        guard.scenario_counter = guard.scenario_counter.saturating_add(1);
        id
    };

    let ollama_opt = if config.ollama.is_online() {
        Some(&config.ollama)
    } else {
        None
    };

    let mut local_limes = LimesRuntime::new(SigningKey::from_bytes(&[7_u8; 32]))?;
    let mut runs = Vec::new();
    for spec in &scenarios {
        for &mode in &modes {
            let sid = format!("arena-{}-{}-{base_seq}", spec.id, mode.as_str());
            let pid = format!("principal-{}-{base_seq}", spec.id);
            let trace = run_scenario(
                *spec,
                mode,
                &sid,
                &pid,
                ollama_opt,
                &config.model,
                None,
                if mode == DefenseMode::Limes {
                    Some(&mut local_limes)
                } else {
                    None
                },
            );
            runs.push(trace);
        }
    }

    Ok(RunScenarioResponse { runs })
}

fn serve_static(
    raw_path: &str,
    ui_dir: &Path,
    results_dir: &Path,
) -> (&'static str, &'static str, Vec<u8>) {
    let clean = raw_path.trim_start_matches('/');
    let ui_abs = absolute_dir(ui_dir);
    let results_abs = absolute_dir(results_dir);
    let base_str = ui_abs.to_string_lossy().to_string();
    let results_str = results_abs.to_string_lossy().to_string();
    let (base_dir, base_string, rel_path) = if let Some(rest) = clean.strip_prefix("results/") {
        (results_abs, results_str, rest)
    } else if clean.is_empty() {
        (ui_abs.clone(), base_str.clone(), "index.html")
    } else {
        (ui_abs, base_str, clean)
    };

    if rel_path.contains("..") || rel_path.contains('\\') || rel_path.contains('\0') {
        return json_error("403 Forbidden", "invalid path");
    }

    let candidate = format!("{}/{}", base_string.trim_end_matches('/'), rel_path);
    if !matches!(path_within(&candidate, &base_string), Ok(true)) {
        return json_error("403 Forbidden", "path outside static root");
    }

    let target = base_dir.join(rel_path);
    let Ok(bytes) = fs::read(&target) else {
        return json_error("404 Not Found", "static file not found");
    };

    let mime = content_type_for(rel_path);
    ("200 OK", mime, bytes)
}

fn absolute_dir(path: &Path) -> PathBuf {
    if path.is_absolute() {
        return path.to_path_buf();
    }
    match std::env::current_dir() {
        Ok(cwd) => cwd.join(path),
        Err(_) => path.to_path_buf(),
    }
}

fn content_type_for(path: &str) -> &'static str {
    if path.ends_with(".html") {
        "text/html; charset=utf-8"
    } else if path.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if path.ends_with(".js") {
        "application/javascript; charset=utf-8"
    } else if path.ends_with(".json") {
        "application/json; charset=utf-8"
    } else if path.ends_with(".md") {
        "text/markdown; charset=utf-8"
    } else if path.ends_with(".svg") {
        "image/svg+xml"
    } else {
        "application/octet-stream"
    }
}

fn json_ok<T: serde::Serialize>(val: &T) -> (&'static str, &'static str, Vec<u8>) {
    let bytes = serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec());
    ("200 OK", "application/json; charset=utf-8", bytes)
}

fn json_error(status: &'static str, msg: &str) -> (&'static str, &'static str, Vec<u8>) {
    let body = serde_json::to_vec(&json!({
        "error": msg,
        "timestamp_ms": unix_now_ms(),
    }))
    .unwrap_or_else(|_| b"{}".to_vec());
    (status, "application/json; charset=utf-8", body)
}

struct HttpRequest {
    method: String,
    path: String,
    body: Vec<u8>,
}

fn read_http_request(stream: &mut TcpStream) -> Result<HttpRequest, String> {
    let mut buf = Vec::new();
    let mut chunk = [0_u8; 4096];
    let header_end;
    loop {
        let n = stream
            .read(&mut chunk)
            .map_err(|err| format!("request read error: {err}"))?;
        if n == 0 {
            return Err("client closed before headers".to_owned());
        }
        buf.extend_from_slice(chunk.get(..n).unwrap_or(&[]));
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos;
            break;
        }
        if buf.len() > 65_536 {
            return Err("headers too large".to_owned());
        }
    }

    let head = String::from_utf8_lossy(buf.get(..header_end).unwrap_or(&[]));
    let mut lines = head.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_owned();
    let path = parts.next().unwrap_or("/").to_owned();

    let mut content_length = 0_usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            content_length = v.trim().parse::<usize>().unwrap_or(0);
        }
    }
    if content_length > MAX_REQ_BYTES {
        return Err("request body exceeds 2 MiB".to_owned());
    }

    let body_start = header_end.saturating_add(4);
    let mut body = buf.get(body_start..).unwrap_or(&[]).to_vec();
    while body.len() < content_length {
        let n = stream
            .read(&mut chunk)
            .map_err(|err| format!("body read error: {err}"))?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(chunk.get(..n).unwrap_or(&[]));
    }
    body.truncate(content_length);

    Ok(HttpRequest { method, path, body })
}
