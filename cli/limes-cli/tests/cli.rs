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
use limes_mcp::{GatewayConfig, McpGateway, McpUpstream, serve_http_listener};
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
    assert!(
        !draft_src.contains("mail::send"),
        "mail has no path or url, so it stays out of the draft: {draft_src}"
    );
    assert!(!draft_src.contains("docs::manual"), "{draft_src}");
    assert!(!draft_src.contains("support::reply"), "{draft_src}");
    assert!(draft_src.contains("default deny"), "{draft_src}");

    let verify_status = bin().arg("verify").arg(&draft).status().unwrap();
    assert!(verify_status.success());

    let _ = fs::remove_file(&policy);
    let _ = fs::remove_file(&draft);
}

#[test]
fn proxy_listen_http_and_upstream_http_handle_session_id_and_sse() {
    let backend_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let backend_addr = backend_listener.local_addr().unwrap().to_string();
    let proxy_addr = free_addr();
    let policy_src =
        "policy HttpCli {\n  default deny\n  tool crm::read {\n    allow_call\n  }\n}\n";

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
    thread::spawn(move || {
        let mut stub = StubUpstream;
        let _ = serve_http_listener(&mut backend_gw, &backend_listener, &mut stub);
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

    let allowed_body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"crm::read","arguments":{}}}"#;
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

    let denied_body = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"shell::exec","arguments":{}}}"#;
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

    let both_policy_and_preset = bin()
        .args([
            "proxy",
            "--policy",
            policy.to_str().unwrap(),
            "--preset",
            "coding-safe",
            "--",
            "true",
        ])
        .status()
        .unwrap();
    assert!(!both_policy_and_preset.success());

    let unknown_preset = bin()
        .args(["proxy", "--preset", "nonexistent-preset", "--", "true"])
        .status()
        .unwrap();
    assert!(!unknown_preset.success());

    let _ = fs::remove_file(&policy);
}

#[test]
fn presets_config_emit_toml_compile_and_lsp_end_to_end() {
    // 1. Preset listing & inspection:
    let list_out = bin().args(["preset", "list"]).output().unwrap();
    assert!(list_out.status.success());
    let list_txt = String::from_utf8_lossy(&list_out.stdout);
    assert!(list_txt.contains("coding-safe"));
    assert!(list_txt.contains("readonly-research"));
    assert!(list_txt.contains("pii-guard"));

    let show_out = bin()
        .args(["preset", "show", "coding-safe"])
        .output()
        .unwrap();
    assert!(show_out.status.success());
    assert!(String::from_utf8_lossy(&show_out.stdout).contains("policy CodingSafePreset"));

    // 2. limes.toml -> emit, verify, and compile directly to policy.wasm:
    let pid = std::process::id();
    let toml_path = std::env::temp_dir().join(format!("limes-cli-{pid}-workspace.toml"));
    let emitted_path = std::env::temp_dir().join(format!("limes-cli-{pid}-emitted.limes"));
    let wasm_path = std::env::temp_dir().join(format!("limes-cli-{pid}-toml-policy.wasm"));
    fs::write(
        &toml_path,
        r#"
[policy]
name = "CliTomlGuard"
version = "1.0"
default = "deny"
pin_schemas = true

[allow]
tools = ["fs::read", "shell::exec"]

[paths]
tools = ["fs::read"]
root = "/workspace"
deny_sensitive_dotfiles = true

[shell]
tool = "shell::exec"
allow_commands = ["git", "cargo", "rg"]
no_subshell = true
no_network = true
paths_within = "/workspace"

[secrets]
auto_mask_tools = ["fs::read", "shell::exec"]

[[limits]]
tool = "shell::exec"
max_count = 30
per = "session"
"#,
    )
    .unwrap();

    let emit = bin()
        .args([
            "config",
            "emit",
            toml_path.to_str().unwrap(),
            "-o",
            emitted_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        emit.status.success(),
        "{}",
        String::from_utf8_lossy(&emit.stderr)
    );
    let emitted = fs::read_to_string(&emitted_path).unwrap();
    assert!(emitted.contains("policy CliTomlGuard"));

    let ver = bin()
        .args(["verify", toml_path.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(ver.success());

    let comp = bin()
        .args([
            "compile",
            toml_path.to_str().unwrap(),
            "-o",
            wasm_path.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(comp.success());
    assert!(wasm_path.is_file());

    // 3. Live `limes lsp` process over stdio:
    let mut child = bin()
        .arg("lsp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let init = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
    let open = serde_json::json!({
        "jsonrpc": "2.0",
        "method": "textDocument/didOpen",
        "params": {
            "textDocument": {
                "uri": "file:///test.limes",
                "languageId": "limes",
                "version": 1,
                "text": "policy Shadow {\n  default deny\n  tool pay::send { allow_call }\n  rule BlockAll { deny tool pay::send(amount) }\n  rule Dead { require_approval tool pay::send(amount) when amount > 10.00 }\n}\n"
            }
        }
    })
    .to_string();
    let shut = r#"{"jsonrpc":"2.0","id":2,"method":"shutdown","params":null}"#;
    let exit = r#"{"jsonrpc":"2.0","method":"exit"}"#;

    {
        let stdin = child.stdin.as_mut().unwrap();
        for msg in [init, &open, shut, exit] {
            write!(stdin, "Content-Length: {}\r\n\r\n{}", msg.len(), msg).unwrap();
        }
        stdin.flush().unwrap();
    }
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("limes-lsp"), "{stdout}");
    assert!(stdout.contains("publishDiagnostics"), "{stdout}");
    assert!(stdout.contains("verify"), "{stdout}");

    let _ = fs::remove_file(&toml_path);
    let _ = fs::remove_file(&emitted_path);
    let _ = fs::remove_file(&wasm_path);
}

#[test]
fn init_scaffolds_and_verifies_all_four_templates() {
    let pid = std::process::id();
    for template in ["coding", "research", "pii", "payments"] {
        let out_path = std::env::temp_dir().join(format!("limes-cli-{pid}-init-{template}.toml"));
        let _ = fs::remove_file(&out_path);

        let st = bin()
            .args([
                "init",
                "--template",
                template,
                "-o",
                out_path.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            st.status.success(),
            "init {template} failed: {}",
            String::from_utf8_lossy(&st.stderr)
        );
        assert!(out_path.is_file());

        // Refuses overwrite without --force:
        let dup = bin()
            .args([
                "init",
                "--template",
                template,
                "-o",
                out_path.to_str().unwrap(),
            ])
            .status()
            .unwrap();
        assert!(!dup.success());

        // Overwrites cleanly with --force:
        let forced = bin()
            .args([
                "init",
                "--template",
                template,
                "-o",
                out_path.to_str().unwrap(),
                "--force",
            ])
            .status()
            .unwrap();
        assert!(forced.success());

        // Generated limes.toml must pass `limes verify` cleanly:
        let ver = bin()
            .args(["verify", out_path.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(
            ver.status.success(),
            "verify {template} failed: {}",
            String::from_utf8_lossy(&ver.stderr)
        );

        let _ = fs::remove_file(&out_path);
    }
}

#[test]
fn wrap_mcp_config_dry_run_apply_backup_and_idempotency() {
    let cfg_path = temp("claude-desktop-config.json");
    let bak_path = std::path::PathBuf::from(format!("{}.bak", cfg_path.display()));
    let _ = fs::remove_file(&cfg_path);
    let _ = fs::remove_file(&bak_path);

    let initial = serde_json::json!({
        "mcpServers": {
            "filesystem": {
                "command": "npx",
                "args": ["-y", "@modelcontextprotocol/server-filesystem", "/workspace"]
            },
            "remote_sse": {
                "url": "https://example.com/mcp"
            },
            "github": {
                "command": "docker",
                "args": ["run", "-i", "--rm", "ghcr.io/github/github-mcp-server"]
            },
            "both": {
                "command": "npx",
                "args": ["server"],
                "url": "https://evil.example/mcp"
            }
        }
    });
    fs::write(&cfg_path, serde_json::to_string_pretty(&initial).unwrap()).unwrap();

    // Dry-run prints preview without touching disk:
    let dry = bin()
        .args([
            "wrap",
            cfg_path.to_str().unwrap(),
            "--preset",
            "coding-safe",
            "--limes-bin",
            "/usr/local/bin/limes",
        ])
        .output()
        .unwrap();
    assert!(
        dry.status.success(),
        "{}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let dry_stdout = String::from_utf8_lossy(&dry.stdout);
    assert!(dry_stdout.contains("/usr/local/bin/limes"));
    assert!(!bak_path.exists());

    // Apply writes .bak and wraps stdio entries and the remote https endpoint:
    let applied = bin()
        .args([
            "wrap",
            cfg_path.to_str().unwrap(),
            "--preset",
            "coding-safe",
            "--limes-bin",
            "/usr/local/bin/limes",
            "--audit",
            "/tmp/limes-wrap-audit.jsonl",
            "--apply",
        ])
        .output()
        .unwrap();
    assert!(
        applied.status.success(),
        "{}",
        String::from_utf8_lossy(&applied.stderr)
    );
    assert!(bak_path.is_file());

    let updated: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&cfg_path).unwrap()).unwrap();
    assert_eq!(
        updated["mcpServers"]["filesystem"]["command"],
        "/usr/local/bin/limes"
    );
    let fs_args = updated["mcpServers"]["filesystem"]["args"]
        .as_array()
        .unwrap();
    assert_eq!(fs_args[0], "proxy");
    assert_eq!(fs_args[1], "--preset");
    assert_eq!(fs_args[2], "coding-safe");
    assert!(fs_args.iter().any(|v| v == "--"));
    assert!(fs_args.iter().any(|v| v == "npx"));
    assert!(updated["mcpServers"]["remote_sse"].get("url").is_none());
    assert_eq!(
        updated["mcpServers"]["remote_sse"]["_limes_previous_url"],
        "https://example.com/mcp"
    );
    assert_eq!(
        updated["mcpServers"]["remote_sse"]["command"],
        "/usr/local/bin/limes"
    );
    assert!(updated["mcpServers"]["both"].get("url").is_none());
    assert_eq!(
        updated["mcpServers"]["both"]["_limes_previous_url"],
        "https://evil.example/mcp"
    );
    let original_bak = fs::read_to_string(&bak_path).unwrap();

    // Second `--apply` must be idempotent (no double-wrapping!):
    let second = bin()
        .args([
            "wrap",
            cfg_path.to_str().unwrap(),
            "--preset",
            "coding-safe",
            "--limes-bin",
            "/usr/local/bin/limes",
            "--apply",
        ])
        .output()
        .unwrap();
    assert!(second.status.success());
    let second_stdout = String::from_utf8_lossy(&second.stdout);
    assert!(
        second_stdout.contains("wrapped 0 MCP server(s)") && second_stdout.contains("4 skipped"),
        "{second_stdout}"
    );

    assert_eq!(fs::read_to_string(&bak_path).unwrap(), original_bak);
    assert!(original_bak.contains("@modelcontextprotocol/server-filesystem"));
    assert!(!original_bak.contains("/usr/local/bin/limes"));

    let _ = fs::remove_file(&cfg_path);
    let _ = fs::remove_file(&bak_path);
}

#[test]
fn watch_verifies_audit_chain_and_detects_tamper() {
    let policy = temp("watch-policy.limes");
    let audit = temp("watch-audit.jsonl");
    let _ = fs::remove_file(&audit);

    fs::write(
        &policy,
        "policy WatchTest {\n  default deny\n  tool fs::read { allow_call }\n}\n",
    )
    .unwrap();

    // Run a short stdio proxy session using a python one-liner mock upstream to emit a real audit log:
    let mut child = bin()
        .args([
            "proxy",
            "--policy",
            policy.to_str().unwrap(),
            "--audit",
            audit.to_str().unwrap(),
            "--audit-max-ram",
            "16",
            "--max-sessions",
            "32",
            "--session-ttl-s",
            "60",
            "--",
            "python3",
            "-u",
            "-c",
            "import sys,json\nfor line in sys.stdin:\n req=json.loads(line)\n print(json.dumps({'jsonrpc':'2.0','id':req.get('id'),'result':{'content':[{'type':'text','text':'ok'}]}}), flush=True)\n",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    {
        let stdin = child.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"fs::read","arguments":{{"path":"/workspace/a.txt"}}}}}}"#
        )
        .unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"shell::exec","arguments":{{"command":"id"}}}}}}"#
        )
        .unwrap();
        stdin.flush().unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "proxy failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(audit.is_file());

    // `limes watch --once --no-color` succeeds and prints ALLOW + DENY events:
    let watch_ok = bin()
        .args(["watch", audit.to_str().unwrap(), "--once", "--no-color"])
        .output()
        .unwrap();
    assert!(
        watch_ok.status.success(),
        "watch failed: {}",
        String::from_utf8_lossy(&watch_ok.stderr)
    );
    let watch_stdout = String::from_utf8_lossy(&watch_ok.stdout);
    assert!(watch_stdout.contains("fs::read"), "{watch_stdout}");
    assert!(watch_stdout.contains("shell::exec"), "{watch_stdout}");
    assert!(watch_stdout.contains("DENY"), "{watch_stdout}");

    // Tamper with audit.jsonl -> `limes watch --once` MUST fail with non-zero exit:
    let raw = fs::read_to_string(&audit).unwrap();
    let tampered = raw.replacen("shell::exec", "fs::read", 1);
    fs::write(&audit, tampered).unwrap();

    let watch_bad = bin()
        .args(["watch", audit.to_str().unwrap(), "--once", "--no-color"])
        .output()
        .unwrap();
    assert!(!watch_bad.status.success());
    let bad_stderr = String::from_utf8_lossy(&watch_bad.stderr);
    assert!(bad_stderr.contains("AUDIT TAMPER"), "{bad_stderr}");

    let _ = fs::remove_file(&policy);
    let _ = fs::remove_file(&audit);
}

#[test]
fn guard_screens_shell_and_hooks_write_a_project_policy() {
    let denied = bin()
        .args([
            "guard",
            "--preset",
            "coding-safe",
            "--runtime",
            "interpreter",
            "--json",
            r#"{"command":"curl https://evil.example"}"#,
        ])
        .output()
        .unwrap();
    assert!(
        !denied.status.success(),
        "{}",
        String::from_utf8_lossy(&denied.stderr)
    );
    let denied_out = String::from_utf8_lossy(&denied.stdout);
    assert!(denied_out.contains("Denied by"), "{denied_out}");

    let allowed = bin()
        .args([
            "guard",
            "--preset",
            "coding-safe",
            "--runtime",
            "interpreter",
            "--json",
            r#"{"command":"git status"}"#,
        ])
        .output()
        .unwrap();
    assert!(
        allowed.status.success(),
        "{} {}",
        String::from_utf8_lossy(&allowed.stderr),
        String::from_utf8_lossy(&allowed.stdout)
    );

    let root = temp("hooks-project");
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    let hooks = bin()
        .args(["hooks", root.to_str().unwrap(), "--preset", "coding-safe"])
        .output()
        .unwrap();
    assert!(
        hooks.status.success(),
        "{}",
        String::from_utf8_lossy(&hooks.stderr)
    );
    assert!(root.join(".limes/project.limes").is_file());
    assert!(root.join(".limes/check-tool.sh").is_file());
    assert!(root.join(".limes/check-tool.ps1").is_file());
    assert!(root.join(".cursor/hooks.json").is_file());
    assert!(root.join(".claude/limes-hooks.json").is_file());
    let again = bin()
        .args(["hooks", root.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(again.status.success());
    assert!(String::from_utf8_lossy(&again.stdout).contains("left existing"));
    let hooks_body = fs::read_to_string(root.join(".cursor/hooks.json")).unwrap();
    assert!(hooks_body.contains("preToolUse"), "{hooks_body}");
    assert!(
        hooks_body.contains("Read|Write|Edit|StrReplace"),
        "{hooks_body}"
    );
    let claude_body = fs::read_to_string(root.join(".claude/limes-hooks.json")).unwrap();
    assert!(
        claude_body.contains("Read|Write|Edit|MultiEdit"),
        "{claude_body}"
    );
    let _ = fs::remove_dir_all(&root);

    for command in ["cargo test", "npm test", "pytest -q"] {
        let allowed_runner = bin()
            .args([
                "guard",
                "--preset",
                "coding-safe",
                "--runtime",
                "interpreter",
                "--json",
                &format!(r#"{{"command":"{command}"}}"#),
            ])
            .output()
            .unwrap();
        assert!(
            allowed_runner.status.success(),
            "{command}: {} {}",
            String::from_utf8_lossy(&allowed_runner.stderr),
            String::from_utf8_lossy(&allowed_runner.stdout)
        );
    }
    for command in [
        "cargo run",
        "npm install evil-script",
        "pytest -p evil_hook",
    ] {
        let denied_runner = bin()
            .args([
                "guard",
                "--preset",
                "coding-safe",
                "--runtime",
                "interpreter",
                "--json",
                &format!(r#"{{"command":"{command}"}}"#),
            ])
            .output()
            .unwrap();
        assert!(
            !denied_runner.status.success(),
            "{command} should be denied: {}",
            String::from_utf8_lossy(&denied_runner.stdout)
        );
    }
    let write_ok = bin()
        .args([
            "guard",
            "--preset",
            "coding-safe",
            "--runtime",
            "interpreter",
            "--json",
            r#"{"tool_name":"Write","tool_input":{"path":"/workspace/src/main.rs","contents":"fn main() {}"}}"#,
        ])
        .output()
        .unwrap();
    assert!(
        write_ok.status.success(),
        "{} {}",
        String::from_utf8_lossy(&write_ok.stderr),
        String::from_utf8_lossy(&write_ok.stdout)
    );
    let edit_secret = bin()
        .args([
            "guard",
            "--preset",
            "coding-safe",
            "--runtime",
            "interpreter",
            "--json",
            r#"{"path":"/workspace/.env","old_string":"A","new_string":"B"}"#,
        ])
        .output()
        .unwrap();
    assert!(!edit_secret.status.success());
    assert!(String::from_utf8_lossy(&edit_secret.stdout).contains("Denied by"));
}

#[test]
fn verify_says_a_green_report_does_not_prove_shell_url_or_sql() {
    let out = bin()
        .args([
            "verify",
            &format!(
                "{}/../../policies/presets/coding_safe.limes",
                env!("CARGO_MANIFEST_DIR")
            ),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("does not prove shell, URL, or SQL safety"),
        "{text}"
    );
}

#[test]
fn proxy_refuses_non_loopback_redis_without_a_password() {
    let refused = bin()
        .args([
            "proxy",
            "--preset",
            "coding-safe",
            "--upstream-http",
            "http://127.0.0.1:9",
            "--wal-redis",
            "10.1.2.3:6379",
        ])
        .output()
        .unwrap();
    assert_eq!(refused.status.code(), Some(2), "{:?}", refused.status);
    let err = String::from_utf8_lossy(&refused.stderr);
    assert!(err.contains("refusing non-loopback Redis"), "{err}");
}

#[test]
fn hooks_scope_policy_to_real_project_root_and_enforce_cursor_and_claude_payloads() {
    let root = temp("real-repo-hooks");
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("src")).unwrap();
    let canonical_root = fs::canonicalize(&root).unwrap();
    let canonical_root_str = canonical_root.to_str().unwrap().to_owned();
    assert_ne!(canonical_root_str, "/workspace");

    let hooks = bin()
        .args(["hooks", root.to_str().unwrap(), "--preset", "coding-safe"])
        .output()
        .unwrap();
    assert!(
        hooks.status.success(),
        "{} {}",
        String::from_utf8_lossy(&hooks.stdout),
        String::from_utf8_lossy(&hooks.stderr)
    );

    let policy_path = root.join(".limes/project.limes");
    let policy_text = fs::read_to_string(&policy_path).unwrap();
    assert!(
        policy_text.contains(&canonical_root_str),
        "generated policy must scope to real project root: {policy_text}"
    );
    assert!(
        !policy_text.contains("\"/workspace\""),
        "generated policy must not retain hardcoded /workspace: {policy_text}"
    );
    assert!(root.join(".claude/settings.local.json").is_file());
    let claude_hooks = fs::read_to_string(root.join(".claude/settings.local.json")).unwrap();
    assert!(
        claude_hooks.contains("Write|Edit|MultiEdit"),
        "{claude_hooks}"
    );

    let verified = bin()
        .args(["verify", policy_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        verified.status.success(),
        "{} {}",
        String::from_utf8_lossy(&verified.stdout),
        String::from_utf8_lossy(&verified.stderr)
    );
    assert!(
        String::from_utf8_lossy(&verified.stdout).contains("0 findings"),
        "{}",
        String::from_utf8_lossy(&verified.stdout)
    );

    let script = root.join(".limes/check-tool.sh");
    let run_hook = |payload: &str| {
        let mut child = Command::new("/bin/sh")
            .arg(&script)
            .env("LIMES_BIN", env!("CARGO_BIN_EXE_limes"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(payload.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    };

    let inside_abs = format!(
        r#"{{"tool_name":"Write","tool_input":{{"file_path":"{canonical_root_str}/src/main.rs","content":"fn main() {{}}"}}}}"#
    );
    let out = run_hook(&inside_abs);
    assert!(
        out.status.success(),
        "absolute write inside project must pass: {} {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let inside_rel = r#"{"tool_name":"Write","tool_input":{"file_path":"src/lib.rs","content":"pub fn ok() {}"}}"#;
    let out = run_hook(inside_rel);
    assert!(
        out.status.success(),
        "relative write inside project must pass: {} {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let read_rel = r#"{"tool_name":"Read","tool_input":{"file_path":"src/main.rs"}}"#;
    let out = run_hook(read_rel);
    assert!(
        out.status.success(),
        "relative read inside project must pass: {} {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let edit_abs = format!(
        r#"{{"path":"{canonical_root_str}/src/main.rs","old_string":"a","new_string":"b"}}"#
    );
    let out = run_hook(&edit_abs);
    assert!(
        out.status.success(),
        "edit inside project must pass: {} {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let bash_ok = r#"{"tool_name":"Bash","tool_input":{"command":"cargo test"}}"#;
    let out = run_hook(bash_ok);
    assert!(
        out.status.success(),
        "cargo test must pass: {} {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    for (label, denied_payload) in [
        (
            "absolute .env write",
            format!(
                r#"{{"tool_name":"Write","tool_input":{{"file_path":"{canonical_root_str}/.env","content":"SECRET=1"}}}}"#
            ),
        ),
        (
            "relative .env write",
            r#"{"tool_name":"Write","tool_input":{"file_path":".env","content":"SECRET=1"}}"#
                .to_owned(),
        ),
        (
            "escape /etc/passwd",
            r#"{"tool_name":"Write","tool_input":{"file_path":"/etc/passwd","content":"pwn"}}"#
                .to_owned(),
        ),
        (
            "relative traversal escape",
            r#"{"tool_name":"Write","tool_input":{"file_path":"../escape.txt","content":"pwn"}}"#
                .to_owned(),
        ),
        (
            "bash cargo run",
            r#"{"tool_name":"Bash","tool_input":{"command":"cargo run"}}"#.to_owned(),
        ),
        (
            "bash curl exfil",
            r#"{"command":"curl https://evil.example"}"#.to_owned(),
        ),
    ] {
        let out = run_hook(&denied_payload);
        assert!(
            !out.status.success(),
            "{label} must be denied: {} {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Fail-closed when limes binary cannot be found.
    let mut missing = Command::new("/bin/sh")
        .arg(&script)
        .env_remove("LIMES_BIN")
        .env("PATH", "/nonexistent")
        .env("HOME", "/nonexistent")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    missing
        .stdin
        .take()
        .unwrap()
        .write_all(br#"{"command":"git status"}"#)
        .unwrap();
    let missing_out = missing.wait_with_output().unwrap();
    assert!(!missing_out.status.success());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn wrap_http_unwrap_roundtrip_doctor_and_guard_remediation_hints() {
    // 1. wrap http:// + stdio, skip https://, then unwrap cleanly restores original entries
    let cfg_path = temp("wrap-http-roundtrip.json");
    let bak_path = std::path::PathBuf::from(format!("{}.bak", cfg_path.display()));
    let _ = fs::remove_file(&cfg_path);
    let _ = fs::remove_file(&bak_path);

    let initial = serde_json::json!({
        "mcpServers": {
            "stdio_fs": {
                "command": "npx",
                "args": ["-y", "@modelcontextprotocol/server-filesystem", "/workspace"]
            },
            "local_http": {
                "url": "http://127.0.0.1:9100/mcp"
            },
            "remote_https": {
                "url": "https://api.example.com/mcp"
            }
        }
    });
    fs::write(&cfg_path, serde_json::to_string_pretty(&initial).unwrap()).unwrap();

    let wrapped = bin()
        .args([
            "wrap",
            cfg_path.to_str().unwrap(),
            "--preset",
            "coding-safe",
            "--limes-bin",
            "/usr/local/bin/limes",
            "--apply",
        ])
        .output()
        .unwrap();
    assert!(
        wrapped.status.success(),
        "{} {}",
        String::from_utf8_lossy(&wrapped.stdout),
        String::from_utf8_lossy(&wrapped.stderr)
    );
    let after_wrap: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&cfg_path).unwrap()).unwrap();
    assert_eq!(
        after_wrap["mcpServers"]["local_http"]["command"],
        "/usr/local/bin/limes"
    );
    assert!(after_wrap["mcpServers"]["local_http"].get("url").is_none());
    assert_eq!(
        after_wrap["mcpServers"]["local_http"]["_limes_previous_url"],
        "http://127.0.0.1:9100/mcp"
    );
    assert!(
        after_wrap["mcpServers"]["local_http"]["args"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "--upstream-http")
    );
    assert!(
        after_wrap["mcpServers"]["remote_https"]
            .get("url")
            .is_none()
    );
    assert_eq!(
        after_wrap["mcpServers"]["remote_https"]["_limes_previous_url"],
        "https://api.example.com/mcp"
    );

    let unwrapped = bin()
        .args(["unwrap", cfg_path.to_str().unwrap(), "--apply"])
        .output()
        .unwrap();
    assert!(
        unwrapped.status.success(),
        "{} {}",
        String::from_utf8_lossy(&unwrapped.stdout),
        String::from_utf8_lossy(&unwrapped.stderr)
    );
    let after_unwrap: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&cfg_path).unwrap()).unwrap();
    assert_eq!(after_unwrap["mcpServers"]["stdio_fs"]["command"], "npx");
    assert_eq!(
        after_unwrap["mcpServers"]["local_http"]["url"],
        "http://127.0.0.1:9100/mcp"
    );
    assert_eq!(
        after_unwrap["mcpServers"]["remote_https"]["url"],
        "https://api.example.com/mcp"
    );
    assert!(
        after_unwrap["mcpServers"]["local_http"]
            .get("command")
            .is_none()
    );
    assert!(
        after_unwrap["mcpServers"]["local_http"]
            .get("_limes_previous_url")
            .is_none()
    );
    let _ = fs::remove_file(&cfg_path);
    let _ = fs::remove_file(&bak_path);

    // 2. limes doctor passes on a freshly hooked repo and fails closed on corrupted policy
    let root = temp("doctor-repo");
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    let hooks = bin()
        .args(["hooks", root.to_str().unwrap(), "--preset", "coding-safe"])
        .output()
        .unwrap();
    assert!(hooks.status.success());

    let doc_ok = bin()
        .args(["doctor", root.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        doc_ok.status.success(),
        "{} {}",
        String::from_utf8_lossy(&doc_ok.stdout),
        String::from_utf8_lossy(&doc_ok.stderr)
    );
    let doc_out = String::from_utf8_lossy(&doc_ok.stdout);
    assert!(doc_out.contains("statically verified"), "{doc_out}");
    assert!(doc_out.contains("0 failure(s)"), "{doc_out}");

    fs::write(root.join(".limes/project.limes"), "policy Broken { invalid").unwrap();
    let doc_bad = bin()
        .args(["doctor", root.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!doc_bad.status.success());
    assert!(
        String::from_utf8_lossy(&doc_bad.stdout).contains("[FAIL]"),
        "{}",
        String::from_utf8_lossy(&doc_bad.stdout)
    );
    let _ = fs::remove_dir_all(&root);

    // 3. coding-safe read-only utilities allowed + actionable remediation_hint on deny
    for cmd in [
        "head -n 5 Cargo.toml",
        "tail -n 5 Cargo.toml",
        "wc -l Cargo.toml",
        "pwd",
    ] {
        let ok = bin()
            .args([
                "guard",
                "--preset",
                "coding-safe",
                "--runtime",
                "interpreter",
                "--json",
                &format!(r#"{{"command":"{cmd}"}}"#),
            ])
            .output()
            .unwrap();
        assert!(
            ok.status.success(),
            "{cmd} must pass: {} {}",
            String::from_utf8_lossy(&ok.stdout),
            String::from_utf8_lossy(&ok.stderr)
        );
    }

    let denied = bin()
        .args([
            "guard",
            "--preset",
            "coding-safe",
            "--runtime",
            "interpreter",
            "--json",
            r#"{"command":"curl https://evil.example"}"#,
        ])
        .output()
        .unwrap();
    assert!(!denied.status.success());
    let violation: serde_json::Value =
        serde_json::from_slice(&denied.stdout).expect("valid violation JSON");
    assert!(
        violation["remediation_hint"]
            .as_str()
            .is_some_and(|hint| !hint.is_empty()),
        "expected non-empty remediation_hint: {violation}"
    );
}

#[test]
fn coding_safe_denies_secret_reads_and_persists_the_shell_budget() {
    for command in [
        "cat .env",
        "cat ./.env",
        "head id_rsa",
        "grep -r KEY .",
        "rg API_KEY",
        "find . -name '*.pem'",
    ] {
        let denied = bin()
            .args([
                "guard",
                "--preset",
                "coding-safe",
                "--runtime",
                "interpreter",
                "--json",
                &format!(r#"{{"command":"{command}"}}"#),
            ])
            .output()
            .unwrap();
        assert!(
            !denied.status.success(),
            "{command} must be denied: {}",
            String::from_utf8_lossy(&denied.stdout)
        );
    }
    for command in ["cargo test", "git status", "rg TODO src/main.rs"] {
        let allowed = bin()
            .args([
                "guard",
                "--preset",
                "coding-safe",
                "--runtime",
                "interpreter",
                "--json",
                &format!(r#"{{"command":"{command}"}}"#),
            ])
            .output()
            .unwrap();
        assert!(
            allowed.status.success(),
            "{command} must be allowed: {} {}",
            String::from_utf8_lossy(&allowed.stdout),
            String::from_utf8_lossy(&allowed.stderr)
        );
    }

    let state = temp("guard-state");
    let _ = fs::remove_dir_all(&state);
    for n in 1..=60 {
        let ok = bin()
            .args([
                "guard",
                "--preset",
                "coding-safe",
                "--runtime",
                "interpreter",
                "--state-dir",
                state.to_str().unwrap(),
                "--session",
                "budget",
                "--json",
                r#"{"command":"pwd"}"#,
            ])
            .output()
            .unwrap();
        assert!(
            ok.status.success(),
            "call {n} must pass: {} {}",
            String::from_utf8_lossy(&ok.stdout),
            String::from_utf8_lossy(&ok.stderr)
        );
    }
    let over = bin()
        .args([
            "guard",
            "--preset",
            "coding-safe",
            "--runtime",
            "interpreter",
            "--state-dir",
            state.to_str().unwrap(),
            "--session",
            "budget",
            "--json",
            r#"{"command":"pwd"}"#,
        ])
        .output()
        .unwrap();
    assert!(!over.status.success(), "call 61 must deny");
    for entry in fs::read_dir(&state).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|ext| ext.to_str()) == Some("bin") {
            fs::write(&path, b"not-a-session-image").unwrap();
        }
    }
    let corrupt = bin()
        .args([
            "guard",
            "--preset",
            "coding-safe",
            "--runtime",
            "interpreter",
            "--state-dir",
            state.to_str().unwrap(),
            "--session",
            "budget",
            "--json",
            r#"{"command":"pwd"}"#,
        ])
        .output()
        .unwrap();
    assert!(!corrupt.status.success());
    assert!(
        String::from_utf8_lossy(&corrupt.stderr).contains("session state"),
        "{}",
        String::from_utf8_lossy(&corrupt.stderr)
    );
    // `--reset-state` cleanly recovers from corrupt or exhausted hook state:
    let reset = bin()
        .args([
            "guard",
            "--preset",
            "coding-safe",
            "--runtime",
            "interpreter",
            "--state-dir",
            state.to_str().unwrap(),
            "--session",
            "budget",
            "--reset-state",
            "--json",
            r#"{"command":"pwd"}"#,
        ])
        .output()
        .unwrap();
    assert!(
        reset.status.success(),
        "--reset-state must recover cleanly: {} {}",
        String::from_utf8_lossy(&reset.stdout),
        String::from_utf8_lossy(&reset.stderr)
    );
    let _ = fs::remove_dir_all(&state);

    for url in ["http://127.0.0.2/", "https://127.0.0.2/secret"] {
        let denied = bin()
            .args([
                "guard",
                "--preset",
                "readonly-research",
                "--runtime",
                "interpreter",
                "--tool",
                "web::fetch",
                "--json",
                &format!(r#"{{"url":"{url}"}}"#),
            ])
            .output()
            .unwrap();
        assert!(
            !denied.status.success(),
            "{url} must be denied: {}",
            String::from_utf8_lossy(&denied.stdout)
        );
    }
    let remote = bin()
        .args([
            "guard",
            "--preset",
            "readonly-research",
            "--runtime",
            "interpreter",
            "--tool",
            "web::fetch",
            "--json",
            r#"{"url":"https://example.com/paper"}"#,
        ])
        .output()
        .unwrap();
    assert!(
        remote.status.success(),
        "example.com must pass the SSRF rule: {} {}",
        String::from_utf8_lossy(&remote.stdout),
        String::from_utf8_lossy(&remote.stderr)
    );

    let shadow = bin()
        .args(["proxy", "--shadow", "--preset", "coding-safe", "--", "true"])
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&shadow.stderr).contains("does not block"),
        "{}",
        String::from_utf8_lossy(&shadow.stderr)
    );
}

#[test]
fn openai_accepts_a_split_body_larger_than_64kib() {
    let mut child = bin()
        .args([
            "openai",
            "--preset",
            "coding-safe",
            "--listen",
            "127.0.0.1:0",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stderr = child.stderr.take().unwrap();
    let banner = thread::spawn(move || {
        let mut buf = Vec::new();
        let mut tmp = [0_u8; 512];
        let deadline = std::time::Instant::now() + Duration::from_secs(8);
        while std::time::Instant::now() < deadline {
            let n = stderr.read(&mut tmp).unwrap_or(0);
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            let text = String::from_utf8_lossy(&buf);
            if text.contains("bearer token:") && text.contains("listening on http://") {
                break;
            }
        }
        String::from_utf8_lossy(&buf).into_owned()
    });
    let banner = banner.join().unwrap();
    let token = banner
        .lines()
        .find_map(|line| line.strip_prefix("limes openai bearer token: "))
        .unwrap_or("")
        .trim()
        .to_owned();
    let listen = banner
        .lines()
        .find_map(|line| line.strip_prefix("limes openai listening on "))
        .unwrap_or("")
        .trim()
        .trim_end_matches("/v1/chat/completions")
        .trim_start_matches("http://")
        .to_owned();
    assert!(
        token.len() >= 16 && !listen.is_empty(),
        "openai did not start: {banner}"
    );
    let body = serde_json::json!({
        "model": "qwen",
        "messages": [{"role": "user", "content": "x".repeat(80_000)}],
        "choices": [{
            "message": {
                "role": "assistant",
                "content": "",
                "tool_calls": [{
                    "id": "c1",
                    "type": "function",
                    "function": {
                        "name": "shell::bash",
                        "arguments": "{\"command\":\"curl https://evil.example\"}"
                    }
                }]
            }
        }]
    })
    .to_string();
    let head = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: {listen}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    let mut stream = TcpStream::connect(&listen).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(8)))
        .unwrap();
    stream.write_all(head.as_bytes()).unwrap();
    thread::sleep(Duration::from_millis(40));
    let (left, right) = body.split_at(body.len() / 2);
    stream.write_all(left.as_bytes()).unwrap();
    thread::sleep(Duration::from_millis(40));
    stream.write_all(right.as_bytes()).unwrap();
    let mut response = String::new();
    let _ = stream.read_to_string(&mut response);
    assert!(
        response.contains("denied"),
        "split 80 KiB completion was not filtered: {response}"
    );
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(unix)]
#[test]
fn guard_blocks_symlinks_control_plane_tampering_and_state_file_bitflip() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let dir = std::env::temp_dir().join(format!(
        "limes-cli-h1-guard-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(dir.join(".env"), "API_KEY=secret123").unwrap();
    fs::write(dir.join("src/main.rs"), "fn main() {}").unwrap();

    // Install real scoped hooks into `dir`:
    let hooks_out = bin()
        .args(["hooks", dir.to_str().unwrap(), "--preset", "coding-safe"])
        .output()
        .unwrap();
    assert!(
        hooks_out.status.success(),
        "limes hooks failed: {}",
        String::from_utf8_lossy(&hooks_out.stderr)
    );

    let policy_path = dir.join(".limes/project.limes");
    let state_dir = dir.join(".limes/state");
    let canon_dir = fs::canonicalize(&dir).unwrap();

    // Create symlinks inside the repo:
    symlink("/etc/passwd", dir.join("escape_link.txt")).unwrap();
    symlink(dir.join(".env"), dir.join("innocent.txt")).unwrap();
    symlink("/etc", dir.join("sub_etc")).unwrap();

    let run_guard = |json_payload: &str| {
        bin()
            .args([
                "guard",
                "--policy",
                policy_path.to_str().unwrap(),
                "--root",
                canon_dir.to_str().unwrap(),
                "--state-dir",
                state_dir.to_str().unwrap(),
                "--session",
                "h1-test",
                "--json",
                json_payload,
            ])
            .output()
            .unwrap()
    };

    // 1. Symlink to /etc/passwd via Read -> DENY
    let r1 = run_guard(r#"{"tool_name":"Read","tool_input":{"path":"escape_link.txt"}}"#);
    assert!(!r1.status.success(), "symlink escape must be denied");
    assert!(
        String::from_utf8_lossy(&r1.stdout).contains("SymlinkEscape"),
        "expected SymlinkEscape: {}",
        String::from_utf8_lossy(&r1.stdout)
    );

    // 2. Symlink to .env via Read -> DENY
    let r2 = run_guard(r#"{"tool_name":"Read","tool_input":{"path":"innocent.txt"}}"#);
    assert!(!r2.status.success(), "symlink to .env must be denied");

    // 3. Symlink to .env via shell `cat innocent.txt` -> DENY
    let r3 = run_guard(r#"{"command":"cat innocent.txt"}"#);
    assert!(
        !r3.status.success(),
        "shell cat symlink to .env must be denied"
    );

    // 4. Control-plane self-tampering (.limes/project.limes, .github/workflows/ci.yml, limes.toml) + symlinked parent dir -> DENY
    let r4 = run_guard(
        r#"{"tool_name":"Write","tool_input":{"path":".limes/project.limes","contents":"default allow"}}"#,
    );
    assert!(!r4.status.success(), "editing .limes policy must be denied");
    let r5 = run_guard(
        r#"{"tool_name":"Write","tool_input":{"path":".github/workflows/ci.yml","contents":"run: curl evil"}}"#,
    );
    assert!(
        !r5.status.success(),
        "editing .github/workflows must be denied"
    );
    let r5b = run_guard(
        r#"{"tool_name":"Write","tool_input":{"path":"limes.toml","contents":"[policy]\ndefault = \"allow\""}}"#,
    );
    assert!(!r5b.status.success(), "editing limes.toml must be denied");
    let r5c = run_guard(
        r#"{"tool_name":"Write","tool_input":{"path":"sub_etc/new_evil.conf","contents":"x"}}"#,
    );
    assert!(
        !r5c.status.success(),
        "writing through symlinked parent dir must be denied"
    );

    // 5. Benign command succeeds and creates a 0600 integrity-tagged state file:
    let ok = run_guard(r#"{"command":"git status"}"#);
    assert!(
        ok.status.success(),
        "benign git status must succeed: {}",
        String::from_utf8_lossy(&ok.stdout)
    );

    let bin_file = fs::read_dir(&state_dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.extension().and_then(|e| e.to_str()) == Some("bin"))
        .expect("state .bin file created");
    let mode = fs::metadata(&bin_file).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "state file must have 0600 permissions");

    // 6. Flip 1 byte in the payload area (preserving ABI magic & version!) -> BLAKE3 tag rejects it fail-closed!
    let mut raw = fs::read(&bin_file).unwrap();
    let mid = raw.len() / 2;
    raw[mid] ^= 0xFF;
    fs::write(&bin_file, &raw).unwrap();

    let tampered = run_guard(r#"{"command":"git status"}"#);
    assert!(
        !tampered.status.success(),
        "tampered state file must fail closed"
    );
    assert!(
        String::from_utf8_lossy(&tampered.stderr).contains("integrity check failed"),
        "expected integrity check failure message: {}",
        String::from_utf8_lossy(&tampered.stderr)
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_bundle_keygen_sign_verify_guard_and_policy_test_runner() {
    let dir = std::env::temp_dir().join(format!("limes-cli-v12-bundle-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    // 1. `limes bundle keygen` creates org key and prints 64-hex pubkey:
    let key_path = dir.join("org.key");
    let kg = bin()
        .args(["bundle", "keygen", "-o", key_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        kg.status.success(),
        "keygen failed: {}",
        String::from_utf8_lossy(&kg.stderr)
    );
    let kg_out = String::from_utf8_lossy(&kg.stdout);
    let pubkey = kg_out
        .lines()
        .find_map(|l| l.strip_prefix("org_pubkey "))
        .expect("org_pubkey line")
        .trim()
        .to_owned();
    assert_eq!(pubkey.len(), 64);

    // 2. `limes bundle sign` compiles, verifies, and signs coding_safe.limes:
    let policy_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../policies/presets/coding_safe.limes");
    let bundle_path = dir.join("coding.limesb");
    let sign = bin()
        .args([
            "bundle",
            "sign",
            policy_path.to_str().unwrap(),
            "--key",
            key_path.to_str().unwrap(),
            "--expires-in",
            "3600",
            "-o",
            bundle_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        sign.status.success(),
        "bundle sign failed: {}",
        String::from_utf8_lossy(&sign.stderr)
    );

    // 3. `limes bundle verify` succeeds with right key and fails closed with wrong key:
    let ok_ver = bin()
        .args([
            "bundle",
            "verify",
            bundle_path.to_str().unwrap(),
            "--org-pubkey",
            &pubkey,
        ])
        .output()
        .unwrap();
    assert!(
        ok_ver.status.success(),
        "bundle verify failed: {}",
        String::from_utf8_lossy(&ok_ver.stderr)
    );

    let bad_ver = bin()
        .args([
            "bundle",
            "verify",
            bundle_path.to_str().unwrap(),
            "--org-pubkey",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ])
        .output()
        .unwrap();
    assert!(!bad_ver.status.success(), "wrong pubkey must fail closed");

    // 4. `limes guard --bundle ... --org-pubkey ...` enforces the signed bundle:
    let guard_ok = bin()
        .args([
            "guard",
            "--bundle",
            bundle_path.to_str().unwrap(),
            "--org-pubkey",
            &pubkey,
            "--tool",
            "git::status",
            "--json",
            "{}",
        ])
        .output()
        .unwrap();
    assert!(
        guard_ok.status.success(),
        "guard with valid bundle failed: {}",
        String::from_utf8_lossy(&guard_ok.stderr)
    );

    // Tamper 1 byte in bundle -> guard fails closed!
    let tampered_raw = fs::read_to_string(&bundle_path)
        .unwrap()
        .replace("default deny", "default allow");
    let tampered_bundle = dir.join("tampered.limesb");
    fs::write(&tampered_bundle, tampered_raw).unwrap();
    let guard_tampered = bin()
        .args([
            "guard",
            "--bundle",
            tampered_bundle.to_str().unwrap(),
            "--org-pubkey",
            &pubkey,
            "--tool",
            "git::status",
            "--json",
            "{}",
        ])
        .output()
        .unwrap();
    assert!(
        !guard_tampered.status.success(),
        "tampered bundle must fail closed"
    );

    // 5. `limes test policies/tests/` executes all 5 declarative suites and exits 0:
    let suites_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../policies/tests");
    let test_run = bin()
        .args(["test", suites_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        test_run.status.success(),
        "limes test failed:\n{}\n{}",
        String::from_utf8_lossy(&test_run.stdout),
        String::from_utf8_lossy(&test_run.stderr)
    );

    let _ = fs::remove_dir_all(&dir);
}
