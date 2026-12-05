//! CLI smoke tests for fmt, verify, compile, lock, and audit verify.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    missing_docs
)]

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use limes_audit::{AuditEvent, AuditLogger};
use limes_mcp::{GatewayConfig, McpGateway, McpUpstream, serve_http};
use serde_json::Value;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_limes"))
}

fn temp(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("limes-cli-{name}-{}", std::process::id()))
}

#[test]
fn fmt_verify_compile_and_lock() {
    let policy = temp("policy.limes");
    fs::write(
        &policy,
        "policy Demo {\n  default deny\n  tool crm::get_customer {\n    allow_call\n  }\n}\n",
    )
    .unwrap();
    let fmt = bin().arg("fmt").arg(&policy).status().unwrap();
    assert!(fmt.success());
    let check = bin()
        .arg("fmt")
        .arg(&policy)
        .arg("--check")
        .status()
        .unwrap();
    assert!(check.success());

    let support = format!(
        "{}/../../policies/examples/support_agent.limes",
        env!("CARGO_MANIFEST_DIR")
    );
    let verify = bin().arg("verify").arg(&support).status().unwrap();
    assert!(verify.success(), "verify failed");

    let wasm = temp("policy.wasm");
    let compile = bin()
        .arg("compile")
        .arg(&support)
        .arg("-o")
        .arg(&wasm)
        .output()
        .unwrap();
    assert!(
        compile.status.success(),
        "{}",
        String::from_utf8_lossy(&compile.stderr)
    );
    let stdout = String::from_utf8_lossy(&compile.stdout);
    assert!(stdout.contains("sha256"));
    assert!(stdout.contains("session_state_bytes"));
    assert!(wasm.is_file());

    let tools = temp("tools.json");
    fs::write(
        &tools,
        r#"{"tools":[{"name":"crm::get_customer","description":"read","inputSchema":{"type":"object"}}]}"#,
    )
    .unwrap();
    let lock = temp("limes.lock");
    let locked = bin()
        .arg("lock")
        .arg(&tools)
        .arg("-o")
        .arg(&lock)
        .status()
        .unwrap();
    assert!(locked.success());
    let text = fs::read_to_string(&lock).unwrap();
    assert!(text.contains("crm::get_customer"));

    let _ = fs::remove_file(&policy);
    let _ = fs::remove_file(&wasm);
    let _ = fs::remove_file(&tools);
    let _ = fs::remove_file(&lock);
}

#[test]
fn audit_verify_accepts_a_signed_chain_and_rejects_tampering() {
    let key = SigningKey::from_bytes(&[4_u8; 32]);
    let mut logger = AuditLogger::new(key.clone(), b"policy.wasm");
    logger
        .append(
            AuditEvent {
                timestamp_ms: 1,
                session_id: "s".to_owned(),
                principal_id: "u".to_owned(),
                capability_kind: "tool".to_owned(),
                target: "crm::get_customer".to_owned(),
                phase: "before_call".to_owned(),
                confidentiality: "PUBLIC".to_owned(),
                integrity: "TRUSTED_USER".to_owned(),
                verdict: "ALLOW".to_owned(),
                triggered_rules: Vec::new(),
            },
            &[],
        )
        .unwrap();
    logger
        .append(
            AuditEvent {
                timestamp_ms: 2,
                session_id: "s".to_owned(),
                principal_id: "u".to_owned(),
                capability_kind: "tool".to_owned(),
                target: "shell::exec".to_owned(),
                phase: "before_call".to_owned(),
                confidentiality: "PUBLIC".to_owned(),
                integrity: "TRUSTED_USER".to_owned(),
                verdict: "DENY".to_owned(),
                triggered_rules: vec!["DefaultDenyZeroTrust".to_owned()],
            },
            &[],
        )
        .unwrap();
    let path = temp("audit.jsonl");
    let mut body = String::new();
    for record in logger.records() {
        body.push_str(&serde_json::to_string(record).unwrap());
        body.push('\n');
    }
    fs::write(&path, &body).unwrap();
    let pubkey = hex::encode(key.verifying_key().as_bytes());
    let ok = bin()
        .args([
            "audit",
            "verify",
            path.to_str().unwrap(),
            "--pubkey",
            &pubkey,
        ])
        .status()
        .unwrap();
    assert!(ok.success());

    let mut lines: Vec<_> = body.lines().map(str::to_owned).collect();
    lines.swap(0, 1);
    fs::write(&path, lines.join("\n")).unwrap();
    let bad = bin()
        .args([
            "audit",
            "verify",
            path.to_str().unwrap(),
            "--pubkey",
            &pubkey,
        ])
        .status()
        .unwrap();
    assert!(!bad.success());
    let _ = fs::remove_file(&path);
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct StubUpstream;

impl McpUpstream for StubUpstream {
    fn exchange(&mut self, request: &Value) -> Result<Value, limes_mcp::GatewayError> {
        let id = request.get("id").cloned().unwrap_or(Value::Null);
        let name = request
            .pointer("/params/name")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        Ok(serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {"content": [{"type": "text", "text": format!("upstream:{name}")}]}
        }))
    }
}

fn free_addr() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().to_string()
}

fn send_http(addr: &str, raw_req: &str) -> std::io::Result<String> {
    let mut stream = TcpStream::connect(addr)?;
    stream.write_all(raw_req.as_bytes())?;
    stream.flush()?;
    let mut buf = String::new();
    stream.read_to_string(&mut buf)?;
    Ok(buf)
}

#[test]
fn proxy_stdio_shadow_writes_verified_draft_with_custom_domains() {
    let policy = temp("shadow-policy.limes");
    let draft = temp("shadow-draft.limes");
    fs::write(&policy, "policy Base {\n  default deny\n}\n").unwrap();

    // Minimal POSIX shell JSON-RPC echo responder that answers each line with a result matching its id.
    let script = r#"while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
  [ -z "$id" ] && id=1
  printf '{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"ok"}]}}\n' "$id"
done"#;

    let mut child = bin()
        .arg("proxy")
        .arg("--policy")
        .arg(&policy)
        .arg("--shadow")
        .arg("--shadow-domain")
        .arg("corp.example")
        .arg("--shadow-domain")
        .arg("partner.example")
        .arg("--shadow-out")
        .arg(&draft)
        .arg("--")
        .arg("sh")
        .arg("-c")
        .arg(script)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    {
        let mut stdin = child.stdin.take().unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"mail::send","arguments":{{"to":"alice@corp.example"}}}}}}"#
        )
        .unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":2,"method":"resources/read","params":{{"uri":"docs::manual"}}}}"#
        )
        .unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":3,"method":"prompts/get","params":{{"name":"support::reply"}}}}"#
        )
        .unwrap();
        stdin.flush().unwrap();
    }

    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let draft_src = fs::read_to_string(&draft).unwrap();
    assert!(draft_src.contains("tool mail::send"));
    assert!(draft_src.contains("resource docs::manual"));
    assert!(draft_src.contains("prompt support::reply"));
    assert!(draft_src.contains(r#"["corp.example", "partner.example"]"#));

    let verify_status = bin().arg("verify").arg(&draft).status().unwrap();
    assert!(verify_status.success());

    let _ = fs::remove_file(&policy);
    let _ = fs::remove_file(&draft);
}

#[test]
fn proxy_listen_http_and_upstream_http_handle_session_id_and_sse() {
    let backend_addr = free_addr();
    let proxy_addr = free_addr();
    let policy_src = "policy HttpCli {\n  default deny\n  tool crm::read {\n    allow_call\n  }\n}\n";

    let backend_bind = backend_addr.clone();
    thread::spawn(move || {
        let mut backend_gw = McpGateway::new(GatewayConfig {
            policy_src: policy_src.to_owned(),
            lock: None,
            shadow: false,
            session_id: "backend".to_owned(),
            principal_id: "p-backend".to_owned(),
            signing_key: SigningKey::from_bytes(&[5_u8; 32]),
            wal: limes_audit::PrincipalBudgetStore::memory(),
            audit_path: None,
        })
        .unwrap();
        let mut stub = StubUpstream;
        let _ = serve_http(&mut backend_gw, &backend_bind, &mut stub);
    });

    let policy = temp("http-cli-policy.limes");
    fs::write(&policy, policy_src).unwrap();

    let upstream_url = format!("http://{backend_addr}/mcp");
    let child = bin()
        .arg("proxy")
        .arg("--policy")
        .arg(&policy)
        .arg("--listen-http")
        .arg(&proxy_addr)
        .arg("--upstream-http")
        .arg(&upstream_url)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let _guard = ChildGuard(child);

    let allowed_body =
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"crm::read","arguments":{}}}"#;
    let sse_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: {proxy_addr}\r\nMcp-Session-Id: cli-sess-1\r\nAccept: text/event-stream\r\nContent-Length: {}\r\n\r\n{}",
        allowed_body.len(),
        allowed_body
    );

    let mut sse_resp = None;
    for _ in 0..50 {
        if let Ok(resp) = send_http(&proxy_addr, &sse_req) {
            sse_resp = Some(resp);
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let sse_resp = sse_resp.expect("HTTP proxy failed to listen in time");
    assert!(sse_resp.contains("Content-Type: text/event-stream\r\n"));
    assert!(sse_resp.contains("Mcp-Session-Id: cli-sess-1\r\n"));
    assert!(sse_resp.contains("event: message\ndata: "));
    assert!(sse_resp.contains("upstream:crm::read"));

    let denied_body =
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"shell::exec","arguments":{}}}"#;
    let json_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: {proxy_addr}\r\nMcp-Session-Id: cli-sess-2\r\nAccept: application/json\r\nContent-Length: {}\r\n\r\n{}",
        denied_body.len(),
        denied_body
    );
    let json_resp = send_http(&proxy_addr, &json_req).unwrap();
    assert!(json_resp.contains("Content-Type: application/json\r\n"));
    assert!(json_resp.contains("Mcp-Session-Id: cli-sess-2\r\n"));
    assert!(json_resp.contains("\"isError\":true"));

    let _ = fs::remove_file(&policy);
}

#[test]
fn proxy_rejects_invalid_flag_combinations() {
    let policy = temp("invalid-flags.limes");
    fs::write(&policy, "policy P {\n  default deny\n}\n").unwrap();

    let missing_shadow = bin()
        .args([
            "proxy",
            "--policy",
            policy.to_str().unwrap(),
            "--shadow-out",
            "/tmp/nope.limes",
            "--",
            "true",
        ])
        .status()
        .unwrap();
    assert!(!missing_shadow.success());

    let both_upstreams = bin()
        .args([
            "proxy",
            "--policy",
            policy.to_str().unwrap(),
            "--upstream-http",
            "http://127.0.0.1:9999/mcp",
            "--",
            "true",
        ])
        .status()
        .unwrap();
    assert!(!both_upstreams.success());

    let _ = fs::remove_file(&policy);
}
