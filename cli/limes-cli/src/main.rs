//! Monolithic `limes` command-line entrypoint.

use std::fs;
use std::path::Path;
use std::process::ExitCode;

use ed25519_dalek::SigningKey;
use limes_audit::{AuditRecord, PrincipalBudgetStore, verify_audit_log};
use limes_codegen_wasm::compile_to_wasm;
use limes_efa::lower_hir_to_efa;
use limes_hir::compile_str_to_hir;
use limes_mcp::{
    GatewayConfig, HttpUpstream, McpGateway, McpUpstream, SchemaLock, StdioUpstream,
    run_stdio_with_upstream, serve_http,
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
        Some("fmt") => cmd_fmt(args.get(1..).unwrap_or(&[])),
        Some("verify") => cmd_verify(args.get(1..).unwrap_or(&[])),
        Some("compile") => cmd_compile(args.get(1..).unwrap_or(&[])),
        Some("lock") => cmd_lock(args.get(1..).unwrap_or(&[])),
        Some("proxy") => cmd_proxy(args.get(1..).unwrap_or(&[])),
        Some("audit") => cmd_audit(args.get(1..).unwrap_or(&[])),
        _ => {
            eprintln!(
                "limes {v} — deterministic boundaries for agents\n\
                 usage:\n  \
                 limes fmt <policy.limes> [--check]\n  \
                 limes verify <policy.limes>\n  \
                 limes compile <policy.limes> -o <policy.wasm>\n  \
                 limes lock <tools.json> -o <limes.lock>\n  \
                 limes proxy --policy <policy.limes> [--lock limes.lock] [--audit audit.jsonl] [--shadow] [--shadow-domain <dom>] [--shadow-out <draft.limes>] [--listen-http <host:port>] [--upstream-http <url> | -- <mcp-server...>]\n  \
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
    let source = match fs::read_to_string(path) {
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
    let policy = match flag_value(proxy_args, "--policy") {
        Some(path) => path,
        None => {
            eprintln!("limes proxy: missing --policy");
            return ExitCode::from(2);
        }
    };
    let listen_http = flag_value(proxy_args, "--listen-http");
    let upstream_http = flag_value(proxy_args, "--upstream-http");
    if saw_separator && command.is_empty() {
        eprintln!("limes proxy: empty MCP server command");
        return ExitCode::from(2);
    }
    if upstream_http.is_some() && !command.is_empty() {
        eprintln!("limes proxy: specify either --upstream-http or -- <mcp-server...>, not both");
        return ExitCode::from(2);
    }
    if upstream_http.is_none() && command.is_empty() {
        eprintln!("limes proxy: missing -- <mcp-server...> or --upstream-http <url>");
        return ExitCode::from(2);
    }
    let shadow = proxy_args.iter().any(|a| a == "--shadow");
    let shadow_out = flag_value(proxy_args, "--shadow-out");
    if shadow_out.is_some() && !shadow {
        eprintln!("limes proxy: --shadow-out requires --shadow");
        return ExitCode::from(2);
    }
    let shadow_domains = flag_values(proxy_args, "--shadow-domain");
    let source = match fs::read_to_string(&policy) {
        Ok(text) => text,
        Err(err) => {
            eprintln!("limes proxy: {err}");
            return ExitCode::from(1);
        }
    };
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
    println!(
        "audit pubkey {}",
        hex::encode(signing_key.verifying_key().as_bytes())
    );
    let wal = PrincipalBudgetStore::memory();
    let session_id = if listen_http.is_some() {
        "http".to_owned()
    } else {
        "stdio".to_owned()
    };
    let mut gateway = match McpGateway::new(GatewayConfig {
        policy_src: source,
        lock,
        shadow,
        session_id,
        principal_id: "local".to_owned(),
        signing_key,
        wal,
        audit_path: flag_value(proxy_args, "--audit").map(std::path::PathBuf::from),
    }) {
        Ok(gateway) => gateway,
        Err(err) => {
            eprintln!("limes proxy: {err}");
            return ExitCode::from(1);
        }
    };
    if !shadow_domains.is_empty() {
        gateway.set_shadow_domains(shadow_domains);
    }
    let mut upstream: Box<dyn McpUpstream> = if let Some(url) = upstream_http {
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
        serve_http(&mut gateway, &addr, upstream.as_mut())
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
    ExitCode::SUCCESS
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

fn load_and_verify(path: &str) -> Result<limes_verify::VerificationReport, String> {
    let source = fs::read_to_string(path).map_err(|err| err.to_string())?;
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
