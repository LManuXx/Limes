//! Monolithic `limes` command-line entrypoint.

mod onboarding;
mod presets;
mod watch_cmd;

use std::fs;
use std::io::{self, BufRead, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use limes_audit::{AuditRecord, PrincipalBudgetStore, RedisBudgetBackend, verify_audit_log};
use limes_codegen_wasm::compile_to_wasm;
use limes_config::compile_toml_to_limes;
use limes_efa::lower_hir_to_efa;
use limes_ffi::SdkEngineRegistry;
use limes_hir::compile_str_to_hir;
use limes_lsp::LspServer;
use limes_mcp::{
    DEFAULT_HTTP_READ_TIMEOUT, GatewayConfig, GatewayTopology, HttpUpstream, HttpWebhookApprover,
    InteractiveTtyApprover, JwtEdDsaAuthenticator, LimesMetrics, McpGateway, McpUpstream,
    PolicyWatcher, SchemaLock, StdioUpstream, WebUiApprover, WebUiState, run_stdio_with_upstream,
    serve_http_concurrent, spawn_metrics_server, spawn_web_ui,
};
use limes_syntax::{format_policy, parse_policy};
use limes_verify::verify_efa_program;
use sha2::{Digest, Sha256};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("--version") | Some("-V") => {
            println!("limes {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some("init") => onboarding::cmd_init(args.get(1..).unwrap_or(&[])),
        Some("wrap") => onboarding::cmd_wrap(args.get(1..).unwrap_or(&[])),
        Some("watch") => watch_cmd::cmd_watch(args.get(1..).unwrap_or(&[])),
        Some("fmt") => cmd_fmt(args.get(1..).unwrap_or(&[])),
        Some("verify") => cmd_verify(args.get(1..).unwrap_or(&[])),
        Some("compile") => cmd_compile(args.get(1..).unwrap_or(&[])),
        Some("lock") => cmd_lock(args.get(1..).unwrap_or(&[])),
        Some("proxy") => cmd_proxy(args.get(1..).unwrap_or(&[])),
        Some("audit") => cmd_audit(args.get(1..).unwrap_or(&[])),
        Some("preset") => cmd_preset(args.get(1..).unwrap_or(&[])),
        Some("config") => cmd_config(args.get(1..).unwrap_or(&[])),
        Some("lsp") => cmd_lsp(),
        Some("bridge") => cmd_bridge(),
        _ => {
            eprintln!(
                "limes {v} — deterministic boundaries for agents\n\
                 usage:\n  \
                 limes init [--template coding|research|pii|payments] [-o limes.toml] [--force]\n  \
                 limes wrap <mcp.json> [--preset coding-safe | --policy <path>] [--apply]\n  \
                 limes watch <audit.jsonl> [--pubkey <hex>] [--once] [--no-color]\n  \
                 limes fmt <policy.limes> [--check]\n  \
                 limes verify <policy.limes|limes.toml>\n  \
                 limes compile <policy.limes|limes.toml> -o <policy.wasm>\n  \
                 limes lock <tools.json> -o <limes.lock>\n  \
                 limes preset list | show <name>\n  \
                 limes config emit <limes.toml> [-o <policy.limes>]\n  \
                 limes lsp\n  \
                 limes bridge\n  \
                 limes proxy (--policy <policy.limes|limes.toml> | --preset <name>) [--lock limes.lock] [--audit audit.jsonl] [--audit-max-ram <n>] [--wal <budget.wal> | --wal-redis <host:port>] [--max-sessions <n>] [--session-ttl-s <secs>] [--watch-policy] [--metrics-addr <host:port>] [--ui <127.0.0.1:port>] [--shadow] [--shadow-domain <dom>] [--shadow-out <draft.limes>] [--shadow-lock <limes.lock>] [--hitl tty | --hitl-webhook <url>] [--auth-jwt-pubkey <hex> [--auth-jwt-issuer <iss>]] [--listen-http <host:port>] [--gateway-config <gateway.toml> | --upstream-http <url> | -- <mcp-server...>]\n  \
                 limes audit verify <audit.jsonl> --pubkey <hex>",
                v = env!("CARGO_PKG_VERSION")
            );
            ExitCode::from(2)
        }
    }
}

fn cmd_fmt(args: &[String]) -> ExitCode {
    let check = args.iter().any(|a| a == "--check");
    let Some(path) = args.iter().find(|a| !a.starts_with('-')) else {
        eprintln!("limes fmt: missing policy path");
        return ExitCode::from(2);
    };
    let source = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) => {
            eprintln!("limes fmt: {err}");
            return ExitCode::from(1);
        }
    };
    let ast = match parse_policy(&source) {
        Ok(ast) => ast,
        Err(err) => {
            eprintln!("limes fmt: {err}");
            return ExitCode::from(1);
        }
    };
    let formatted = format_policy(&ast);
    if check {
        if formatted == source {
            return ExitCode::SUCCESS;
        }
        eprintln!("limes fmt: {path} is not canonical");
        return ExitCode::from(1);
    }
    if let Err(err) = fs::write(path, formatted) {
        eprintln!("limes fmt: {err}");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

fn cmd_verify(args: &[String]) -> ExitCode {
    let Some(path) = args.first() else {
        eprintln!("limes verify: missing policy path");
        return ExitCode::from(2);
    };
    match load_and_verify(path) {
        Ok(report) => {
            if report.is_clean_of_errors() {
                println!(
                    "verified {} ({} reachable states, {} findings)",
                    path,
                    report.reachable_states_count,
                    report.findings.len()
                );
                for finding in &report.findings {
                    print!("{finding}");
                }
                ExitCode::SUCCESS
            } else {
                for finding in &report.findings {
                    print!("{finding}");
                }
                ExitCode::from(1)
            }
        }
        Err(err) => {
            eprintln!("limes verify: {err}");
            ExitCode::from(1)
        }
    }
}

fn cmd_compile(args: &[String]) -> ExitCode {
    let Some(path) = args.iter().find(|a| !a.starts_with('-') && *a != "-o") else {
        eprintln!("limes compile: missing policy path");
        return ExitCode::from(2);
    };
    let out = match flag_value(args, "-o").or_else(|| flag_value(args, "--output")) {
        Some(path) => path,
        None => {
            eprintln!("limes compile: missing -o <policy.wasm>");
            return ExitCode::from(2);
        }
    };
    let source = match read_policy_source(path) {
        Ok(text) => text,
        Err(err) => {
            eprintln!("limes compile: {err}");
            return ExitCode::from(1);
        }
    };
    let hir = match compile_str_to_hir(&source) {
        Ok(hir) => hir,
        Err(err) => {
            eprintln!("limes compile: {err}");
            return ExitCode::from(1);
        }
    };
    let program = match lower_hir_to_efa(&hir) {
        Ok(program) => program,
        Err(err) => {
            eprintln!("limes compile: {err}");
            return ExitCode::from(1);
        }
    };
    let report = verify_efa_program(&program, &[]);
    if !report.is_clean_of_errors() {
        for finding in &report.findings {
            print!("{finding}");
        }
        return ExitCode::from(1);
    }
    let wasm = match compile_to_wasm(&program) {
        Ok(bytes) => bytes,
        Err(err) => {
            eprintln!("limes compile: {err}");
            return ExitCode::from(1);
        }
    };
    if let Err(err) = fs::write(&out, &wasm) {
        eprintln!("limes compile: {err}");
        return ExitCode::from(1);
    }
    let digest = hex::encode(Sha256::digest(&wasm));
    println!(
        "wrote {out}\nsha256 {digest}\nsession_state_bytes {}",
        program.layout.total_bytes
    );
    ExitCode::SUCCESS
}

fn cmd_lock(args: &[String]) -> ExitCode {
    let out = match flag_value(args, "-o") {
        Some(path) => path,
        None => {
            eprintln!("limes lock: missing -o <limes.lock>");
            return ExitCode::from(2);
        }
    };
    let Some(input) = args
        .iter()
        .find(|a| !a.starts_with('-') && *a != "-o" && *a != &out)
    else {
        eprintln!("limes lock: missing tools list json");
        return ExitCode::from(2);
    };
    let text = match fs::read_to_string(input) {
        Ok(text) => text,
        Err(err) => {
            eprintln!("limes lock: {err}");
            return ExitCode::from(1);
        }
    };
    let value = match serde_json::from_str(&text) {
        Ok(value) => value,
        Err(err) => {
            eprintln!("limes lock: {err}");
            return ExitCode::from(1);
        }
    };
    let lock = SchemaLock::from_tools_document(&value);
    if let Err(err) = lock.save(Path::new(&out)) {
        eprintln!("limes lock: {err}");
        return ExitCode::from(1);
    }
    println!("wrote {out} ({} tools)", lock.tools.len());
    ExitCode::SUCCESS
}

fn cmd_proxy(args: &[String]) -> ExitCode {
    let (proxy_args, command, saw_separator) = match args.iter().position(|a| a == "--") {
        Some(idx) => (
            args.get(..idx).unwrap_or(&[]),
            args.get(idx.saturating_add(1)..).unwrap_or(&[]).to_vec(),
            true,
        ),
        None => (args, Vec::new(), false),
    };
    let policy = flag_value(proxy_args, "--policy");
    let preset = flag_value(proxy_args, "--preset");
    let source = match (policy.as_deref(), preset.as_deref()) {
        (Some(_), Some(_)) => {
            eprintln!("limes proxy: specify either --policy or --preset, not both");
            return ExitCode::from(2);
        }
        (None, None) => {
            eprintln!("limes proxy: missing --policy <path> or --preset <name>");
            return ExitCode::from(2);
        }
        (Some(path), None) => match read_policy_source(path) {
            Ok(text) => text,
            Err(err) => {
                eprintln!("limes proxy: {err}");
                return ExitCode::from(1);
            }
        },
        (None, Some(name)) => match presets::find_preset(name) {
            Some(spec) => spec.source.to_owned(),
            None => {
                eprintln!(
                    "limes proxy: unknown preset '{name}' (run `limes preset list` to see available presets)"
                );
                return ExitCode::from(2);
            }
        },
    };
    let listen_http = flag_value(proxy_args, "--listen-http");
    let upstream_http = flag_value(proxy_args, "--upstream-http");
    let gateway_cfg_path = flag_value(proxy_args, "--gateway-config");
    let hitl_mode = flag_value(proxy_args, "--hitl");
    let hitl_webhook = flag_value(proxy_args, "--hitl-webhook");
    let auth_jwt_pubkey = flag_value(proxy_args, "--auth-jwt-pubkey");
    let auth_jwt_issuer = flag_value(proxy_args, "--auth-jwt-issuer");

    if hitl_mode.is_some() && hitl_webhook.is_some() {
        eprintln!("limes proxy: specify either --hitl or --hitl-webhook, not both");
        return ExitCode::from(2);
    }
    if saw_separator && command.is_empty() {
        eprintln!("limes proxy: empty MCP server command");
        return ExitCode::from(2);
    }
    let upstream_sources = usize::from(upstream_http.is_some())
        + usize::from(!command.is_empty())
        + usize::from(gateway_cfg_path.is_some());
    if upstream_sources > 1 {
        eprintln!(
            "limes proxy: specify only one of --gateway-config, --upstream-http, or -- <mcp-server...>"
        );
        return ExitCode::from(2);
    }
    if upstream_sources == 0 {
        eprintln!(
            "limes proxy: missing -- <mcp-server...>, --upstream-http <url>, or --gateway-config <path>"
        );
        return ExitCode::from(2);
    }
    let shadow = proxy_args.iter().any(|a| a == "--shadow");
    let shadow_out = flag_value(proxy_args, "--shadow-out");
    let shadow_lock = flag_value(proxy_args, "--shadow-lock");
    if (shadow_out.is_some() || shadow_lock.is_some()) && !shadow {
        eprintln!("limes proxy: --shadow-out and --shadow-lock require --shadow");
        return ExitCode::from(2);
    }
    let shadow_domains = flag_values(proxy_args, "--shadow-domain");
    let lock = if let Some(path) = flag_value(proxy_args, "--lock") {
        match SchemaLock::load(Path::new(&path)) {
            Ok(lock) => Some(lock),
            Err(err) => {
                eprintln!("limes proxy: {err}");
                return ExitCode::from(1);
            }
        }
    } else {
        None
    };
    let mut key_bytes = [0_u8; 32];
    if getrandom::getrandom(&mut key_bytes).is_err() {
        eprintln!("limes proxy: entropy unavailable");
        return ExitCode::from(1);
    }
    let signing_key = SigningKey::from_bytes(&key_bytes);
    eprintln!(
        "audit pubkey {}",
        hex::encode(signing_key.verifying_key().as_bytes())
    );
    let wal_path = flag_value(proxy_args, "--wal");
    let wal_redis = flag_value(proxy_args, "--wal-redis");
    if wal_path.is_some() && wal_redis.is_some() {
        eprintln!("limes proxy: specify either --wal or --wal-redis, not both");
        return ExitCode::from(2);
    }
    let wal = if let Some(ref p) = wal_path {
        match PrincipalBudgetStore::open(p) {
            Ok(store) => store,
            Err(err) => {
                eprintln!("limes proxy: {err}");
                return ExitCode::from(1);
            }
        }
    } else if let Some(ref addr) = wal_redis {
        let backend = RedisBudgetBackend::new(addr, "limes_budget", Duration::from_secs(3));
        PrincipalBudgetStore::with_backend(Box::new(backend))
    } else {
        PrincipalBudgetStore::memory()
    };
    let session_id = if listen_http.is_some() {
        "http".to_owned()
    } else {
        "stdio".to_owned()
    };
    let audit_path_flag = flag_value(proxy_args, "--audit");
    let audit_max_ram = match flag_value(proxy_args, "--audit-max-ram") {
        Some(raw) => match raw.parse::<usize>() {
            Ok(n) => Some(n.max(1)),
            Err(_) => {
                eprintln!("limes proxy: invalid --audit-max-ram '{raw}'");
                return ExitCode::from(2);
            }
        },
        None => None,
    };
    let mut gateway = match McpGateway::new(GatewayConfig {
        policy_src: source,
        lock,
        shadow,
        session_id,
        principal_id: "local".to_owned(),
        signing_key,
        wal,
        audit_path: audit_path_flag.as_ref().map(std::path::PathBuf::from),
    }) {
        Ok(gateway) => gateway,
        Err(err) => {
            eprintln!("limes proxy: {err}");
            return ExitCode::from(1);
        }
    };
    if let (Some(ap), Some(cap)) = (audit_path_flag.as_deref(), audit_max_ram)
        && let Err(err) = gateway.enable_streaming_audit(ap, Some(cap))
    {
        eprintln!("limes proxy: {err}");
        return ExitCode::from(1);
    }
    if let (max_s, ttl_s) = (
        flag_value(proxy_args, "--max-sessions"),
        flag_value(proxy_args, "--session-ttl-s"),
    ) && (max_s.is_some() || ttl_s.is_some())
    {
        let max_sessions = match max_s {
            Some(raw) => match raw.parse::<usize>() {
                Ok(n) if n > 0 => n,
                _ => {
                    eprintln!("limes proxy: invalid --max-sessions");
                    return ExitCode::from(2);
                }
            },
            None => 4_096,
        };
        let ttl_ms = match ttl_s {
            Some(raw) => match raw.parse::<u64>() {
                Ok(secs) => secs.saturating_mul(1_000),
                Err(_) => {
                    eprintln!("limes proxy: invalid --session-ttl-s");
                    return ExitCode::from(2);
                }
            },
            None => 3_600_000,
        };
        gateway.set_session_limits(max_sessions, ttl_ms);
    }
    if let Some(ref metrics_addr) = flag_value(proxy_args, "--metrics-addr") {
        let metrics = Arc::new(LimesMetrics::new());
        match spawn_metrics_server(metrics_addr, Arc::clone(&metrics)) {
            Ok(bound) => {
                eprintln!("limes metrics listening on http://{bound}/metrics");
                gateway.set_metrics(metrics);
            }
            Err(err) => {
                eprintln!("limes proxy: {err}");
                return ExitCode::from(1);
            }
        }
    }
    if let Some(ref ui_addr) = flag_value(proxy_args, "--ui") {
        let ui_state = Arc::new(WebUiState::new(&key_bytes));
        match spawn_web_ui(ui_addr, Arc::clone(&ui_state), false) {
            Ok(bound) => {
                eprintln!("limes web control plane listening on http://{bound}/");
                gateway.set_ui_state(Arc::clone(&ui_state));
                if hitl_mode.is_none() && hitl_webhook.is_none() {
                    gateway.set_approval_handler(Box::new(WebUiApprover::new(
                        ui_state,
                        Duration::from_secs(120),
                    )));
                }
            }
            Err(err) => {
                eprintln!("limes proxy: {err}");
                return ExitCode::from(1);
            }
        }
    }
    let watch_policy = proxy_args.iter().any(|a| a == "--watch-policy");
    if watch_policy && policy.is_none() {
        eprintln!("limes proxy: --watch-policy requires --policy <path>");
        return ExitCode::from(2);
    }
    if !shadow_domains.is_empty() {
        gateway.set_shadow_domains(shadow_domains);
    }
    if let Some(ref mode) = hitl_mode {
        if mode != "tty" {
            eprintln!("limes proxy: unsupported --hitl mode '{mode}' (expected 'tty')");
            return ExitCode::from(2);
        }
        let tty = match fs::File::open("/dev/tty") {
            Ok(file) => io::BufReader::new(file),
            Err(err) => {
                eprintln!("limes proxy: cannot open /dev/tty for HITL approval: {err}");
                return ExitCode::from(1);
            }
        };
        gateway.set_approval_handler(Box::new(InteractiveTtyApprover::new(tty, io::stderr())));
    } else if let Some(ref url) = hitl_webhook {
        match HttpWebhookApprover::parse_url(url) {
            Ok(approver) => gateway.set_approval_handler(Box::new(approver)),
            Err(err) => {
                eprintln!("limes proxy: {err}");
                return ExitCode::from(2);
            }
        }
    }
    if let Some(ref pubkey_hex) = auth_jwt_pubkey {
        let Ok(bytes) = hex::decode(pubkey_hex.trim()) else {
            eprintln!("limes proxy: --auth-jwt-pubkey must be 64 hex characters");
            return ExitCode::from(2);
        };
        let Ok(arr): Result<[u8; 32], _> = bytes.try_into() else {
            eprintln!("limes proxy: --auth-jwt-pubkey must be 32 bytes hex");
            return ExitCode::from(2);
        };
        let Ok(vk) = ed25519_dalek::VerifyingKey::from_bytes(&arr) else {
            eprintln!("limes proxy: invalid Ed25519 verifying key in --auth-jwt-pubkey");
            return ExitCode::from(2);
        };
        let mut auth = JwtEdDsaAuthenticator::new(vk);
        if let Some(ref iss) = auth_jwt_issuer {
            auth = auth.with_issuer(iss.clone());
        }
        gateway.set_http_auth(auth);
    }
    let mut upstream: Box<dyn McpUpstream + Send> = if let Some(cfg_path) = gateway_cfg_path {
        let raw_cfg = match fs::read_to_string(&cfg_path) {
            Ok(text) => text,
            Err(err) => {
                eprintln!("limes proxy: {err}");
                return ExitCode::from(1);
            }
        };
        let topology = match GatewayTopology::parse_toml(&raw_cfg) {
            Ok(t) => t,
            Err(err) => {
                eprintln!("limes proxy: {err}");
                return ExitCode::from(1);
            }
        };
        match topology.build_router() {
            Ok(router) => Box::new(router),
            Err(err) => {
                eprintln!("limes proxy: {err}");
                return ExitCode::from(1);
            }
        }
    } else if let Some(url) = upstream_http {
        match HttpUpstream::parse_url(&url) {
            Ok(client) => Box::new(client),
            Err(err) => {
                eprintln!("limes proxy: {err}");
                return ExitCode::from(1);
            }
        }
    } else {
        match StdioUpstream::spawn(&command) {
            Ok(child) => Box::new(child),
            Err(err) => {
                eprintln!("limes proxy: {err}");
                return ExitCode::from(1);
            }
        }
    };
    let run_result = if let Some(addr) = listen_http {
        match TcpListener::bind(&addr) {
            Ok(listener) => {
                let gw_arc = Arc::new(Mutex::new(gateway));
                let up_arc = Arc::new(Mutex::new(upstream));
                if watch_policy
                    && let Some(ref p) = policy
                    && let Ok(mut watcher) = PolicyWatcher::new(p)
                {
                    let gw_watch = Arc::clone(&gw_arc);
                    let _ = thread::spawn(move || {
                        loop {
                            thread::sleep(Duration::from_millis(500));
                            if let Ok(mut guard) = gw_watch.lock() {
                                match watcher.poll_reload(&mut guard) {
                                    Ok(true) => eprintln!("limes proxy: policy hot-reloaded"),
                                    Ok(false) => {}
                                    Err(err) => eprintln!(
                                        "limes proxy: hot-reload failed (kept previous policy): {err}"
                                    ),
                                }
                            }
                        }
                    });
                }
                return match serve_http_concurrent(
                    gw_arc,
                    &listener,
                    up_arc,
                    DEFAULT_HTTP_READ_TIMEOUT,
                ) {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(err) => {
                        eprintln!("limes proxy: {err}");
                        ExitCode::from(1)
                    }
                };
            }
            Err(err) => {
                eprintln!("limes proxy: {err}");
                return ExitCode::from(1);
            }
        }
    } else {
        run_stdio_with_upstream(&mut gateway, upstream.as_mut())
    };
    if let Err(err) = run_result {
        eprintln!("limes proxy: {err}");
        return ExitCode::from(1);
    }
    if shadow && let Some(out_path) = shadow_out {
        let draft = match gateway.shadow_draft() {
            Ok(draft) => draft,
            Err(err) => {
                eprintln!("limes proxy: {err}");
                return ExitCode::from(1);
            }
        };
        if let Err(err) = fs::write(&out_path, draft) {
            eprintln!("limes proxy: {err}");
            return ExitCode::from(1);
        }
    }
    if shadow && let Some(lock_path) = shadow_lock {
        let lock = gateway.shadow_lock();
        if let Err(err) = lock.save(Path::new(&lock_path)) {
            eprintln!("limes proxy: {err}");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

fn cmd_preset(args: &[String]) -> ExitCode {
    match args.first().map(String::as_str) {
        Some("list") => {
            for p in presets::PRESETS {
                println!("{:<20} {}", p.name, p.summary);
            }
            ExitCode::SUCCESS
        }
        Some("show") => {
            let Some(name) = args.get(1) else {
                eprintln!("limes preset show: missing preset name");
                return ExitCode::from(2);
            };
            let Some(spec) = presets::find_preset(name) else {
                eprintln!("limes preset show: unknown preset '{name}'");
                return ExitCode::from(2);
            };
            print!("{}", spec.source);
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("usage: limes preset list | show <name>");
            ExitCode::from(2)
        }
    }
}

fn cmd_config(args: &[String]) -> ExitCode {
    if args.first().map(String::as_str) != Some("emit") {
        eprintln!("usage: limes config emit <limes.toml> [-o <policy.limes>]");
        return ExitCode::from(2);
    }
    let out = flag_value(args, "-o").or_else(|| flag_value(args, "--output"));
    let Some(input) = args
        .iter()
        .skip(1)
        .find(|a| !a.starts_with('-') && out.as_deref() != Some(a.as_str()))
    else {
        eprintln!("limes config emit: missing limes.toml path");
        return ExitCode::from(2);
    };
    let raw = match fs::read_to_string(input) {
        Ok(text) => text,
        Err(err) => {
            eprintln!("limes config emit: {err}");
            return ExitCode::from(1);
        }
    };
    let limes = match compile_toml_to_limes(&raw) {
        Ok(src) => src,
        Err(err) => {
            eprintln!("limes config emit: {err}");
            return ExitCode::from(1);
        }
    };
    if let Some(out_path) = out {
        if let Err(err) = fs::write(&out_path, &limes) {
            eprintln!("limes config emit: {err}");
            return ExitCode::from(1);
        }
        println!("wrote {out_path}");
    } else {
        print!("{limes}");
    }
    ExitCode::SUCCESS
}

fn cmd_lsp() -> ExitCode {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();
    let mut server = LspServer::new();
    match server.run(&mut reader, &mut writer) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("limes lsp: {err}");
            ExitCode::from(1)
        }
    }
}

/// Persistent newline-delimited JSON-RPC bridge for Node/TypeScript and other
/// out-of-process SDK clients (`limes bridge` — M9.2).
fn cmd_bridge() -> ExitCode {
    const MAX_LINE_BYTES: usize = 1_048_576;
    let registry = SdkEngineRegistry::new();
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();
    let mut line = String::new();

    loop {
        line.clear();
        let n = match reader.read_line(&mut line) {
            Ok(n) => n,
            Err(err) => {
                eprintln!("limes bridge: read error: {err}");
                return ExitCode::from(1);
            }
        };
        if n == 0 {
            return ExitCode::SUCCESS;
        }
        if line.len() > MAX_LINE_BYTES {
            let err = serde_json::json!({
                "ok": false,
                "verdict": "DENY",
                "error": "bridge request exceeds 1 MiB limit",
            });
            if writeln!(writer, "{err}").is_err() || writer.flush().is_err() {
                return ExitCode::from(1);
            }
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let response_json = match serde_json::from_str::<serde_json::Value>(trimmed) {
            Ok(req) => dispatch_bridge_request(&registry, &req),
            Err(err) => serde_json::json!({
                "ok": false,
                "verdict": "DENY",
                "error": format!("invalid bridge request JSON: {err}"),
            })
            .to_string(),
        };
        if writeln!(writer, "{response_json}").is_err() || writer.flush().is_err() {
            return ExitCode::from(1);
        }
    }
}

fn dispatch_bridge_request(registry: &SdkEngineRegistry, req: &serde_json::Value) -> String {
    let op = req
        .get("op")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let handle = req
        .get("handle")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let payload_str = req
        .get("payload")
        .map(serde_json::Value::to_string)
        .unwrap_or_else(|| "{}".to_owned());

    match op {
        "create_engine" => registry.create_engine(&payload_str),
        "evaluate_call" => registry.evaluate_call(handle, &payload_str),
        "evaluate_call_with_grant" => registry.evaluate_call_with_grant(handle, &payload_str),
        "evaluate_response" => registry.evaluate_response(handle, &payload_str),
        "endorse_session" => registry.endorse_session(handle, &payload_str),
        "fork_session" => registry.fork_session(handle, &payload_str),
        "export_audit_records" => registry.export_audit_records(handle),
        "destroy_engine" => serde_json::json!({
            "ok": registry.destroy_engine(handle),
        })
        .to_string(),
        other => serde_json::json!({
            "ok": false,
            "verdict": "DENY",
            "error": format!("unknown bridge op '{other}'"),
        })
        .to_string(),
    }
}

fn cmd_audit(args: &[String]) -> ExitCode {
    if args.first().map(String::as_str) != Some("verify") {
        eprintln!("limes audit verify <audit.jsonl> --pubkey <hex>");
        return ExitCode::from(2);
    }
    let Some(path) = args.get(1).filter(|p| !p.starts_with('-')) else {
        eprintln!("limes audit verify: missing log path");
        return ExitCode::from(2);
    };
    let Some(pubkey) = flag_value(args, "--pubkey") else {
        eprintln!("limes audit verify: missing --pubkey");
        return ExitCode::from(2);
    };
    let bytes = match hex::decode(pubkey) {
        Ok(bytes) if bytes.len() == 32 => {
            let mut arr = [0_u8; 32];
            arr.copy_from_slice(&bytes);
            arr
        }
        _ => {
            eprintln!("limes audit verify: pubkey must be 32 bytes hex");
            return ExitCode::from(2);
        }
    };
    let key = match ed25519_dalek::VerifyingKey::from_bytes(&bytes) {
        Ok(key) => key,
        Err(err) => {
            eprintln!("limes audit verify: {err}");
            return ExitCode::from(1);
        }
    };
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) => {
            eprintln!("limes audit verify: {err}");
            return ExitCode::from(1);
        }
    };
    let mut records = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<AuditRecord>(line) {
            Ok(record) => records.push(record),
            Err(err) => {
                eprintln!("limes audit verify: line {}: {err}", idx + 1);
                return ExitCode::from(1);
            }
        }
    }
    match verify_audit_log(&records, &key) {
        Ok(()) => {
            println!("audit chain ok ({} records)", records.len());
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("limes audit verify: {err}");
            ExitCode::from(1)
        }
    }
}

fn read_policy_source(path: &str) -> Result<String, String> {
    let raw = fs::read_to_string(path).map_err(|err| err.to_string())?;
    if Path::new(path)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("toml"))
    {
        compile_toml_to_limes(&raw).map_err(|err| err.to_string())
    } else {
        Ok(raw)
    }
}

fn load_and_verify(path: &str) -> Result<limes_verify::VerificationReport, String> {
    let source = read_policy_source(path)?;
    let hir = compile_str_to_hir(&source).map_err(|err| err.to_string())?;
    let program = lower_hir_to_efa(&hir).map_err(|err| err.to_string())?;
    Ok(verify_efa_program(&program, &[]))
}

fn flag_value(args: &[String], flag: &str) -> Option<String> {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == flag {
            return iter.next().cloned();
        }
        if let Some(rest) = arg.strip_prefix(flag)
            && let Some(value) = rest.strip_prefix('=')
        {
            return Some(value.to_owned());
        }
    }
    None
}

fn flag_values(args: &[String], flag: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let raw = if arg == flag {
            iter.next().cloned()
        } else if let Some(rest) = arg.strip_prefix(flag)
            && let Some(value) = rest.strip_prefix('=')
        {
            Some(value.to_owned())
        } else {
            None
        };
        if let Some(val) = raw {
            for part in val.split(',') {
                let trimmed = part.trim();
                if !trimmed.is_empty() {
                    out.push(trimmed.to_owned());
                }
            }
        }
    }
    out
}
