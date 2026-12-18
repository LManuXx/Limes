//! Zero-friction onboarding & diagnostics subcommands: `limes init`, `limes wrap`,
//! `limes unwrap`, `limes hooks`, and `limes doctor`.
//!
//! - `limes init [--template coding|research|pii|payments] [-o limes.toml]`
//!   generates a statically verified starter `limes.toml`.
//! - `limes wrap <mcp.json> [--preset coding-safe] [--policy <path>] [--apply]`
//!   idempotently wraps Claude Desktop / Claude Code / Cursor `mcpServers` entries
//!   (`stdio` commands and local `http://` URLs) behind `limes proxy`, creating a
//!   `.bak` backup before overwriting.
//! - `limes unwrap <mcp.json> [--apply]`
//!   cleanly reverses `limes wrap` for both stdio and HTTP-bridged entries.
//! - `limes doctor [project-dir]`
//!   verifies local installation, C-ABI availability, project policy verification,
//!   hook script permissions, and Cursor/Claude Code hook wiring.

use std::fs;
use std::path::Path;
use std::process::ExitCode;

use limes_config::compile_toml_to_limes;
use limes_efa::lower_hir_to_efa;
use limes_hir::compile_str_to_hir;
use limes_verify::verify_efa_program;
use serde_json::{Value, json};

use crate::presets;

const TEMPLATE_CODING: &str = r#"# LIMES starter policy for autonomous coding agents (Claude Code / Cursor)
[policy]
name = "CodingAgentGuard"
version = "1.0"
default = "deny"
pin_schemas = true

[allow]
tools = ["fs::read", "fs::write", "git::status", "git::diff", "shell::exec"]

[paths]
tools = ["fs::read", "fs::write"]
root = "/workspace"
deny_sensitive_dotfiles = true

[shell]
tool = "shell::exec"
allow_commands = ["git", "cargo", "rg", "cat", "ls", "pytest", "npm"]
no_subshell = true
no_network = true
no_secret_exposure = true
paths_within = "/workspace"

[secrets]
auto_mask_tools = ["fs::read", "shell::exec"]

[[limits]]
tool = "shell::exec"
max_count = 60
per = "session"
message = "LIMES: shell execution rate limit reached."
"#;

const TEMPLATE_RESEARCH: &str = r#"# LIMES starter policy for read-only web & documentation research agents
[policy]
name = "ReadOnlyResearchGuard"
version = "1.0"
default = "deny"
pin_schemas = true

[allow]
tools = ["web::fetch", "docs::search"]

[web]
tool = "web::fetch"
require_https = true
allowed_hosts = ["docs.rs", "developer.mozilla.org", "arxiv.org"]
taint_untrusted = true

[[limits]]
tool = "web::fetch"
max_count = 30
per = "session"
message = "LIMES: web fetch session limit reached."
"#;

const TEMPLATE_PII: &str = r#"# LIMES starter policy for CRM / support agents handling PII
[policy]
name = "PiiSupportGuard"
version = "1.0"
default = "deny"
pin_schemas = true

[allow]
tools = ["crm::get_customer", "mail::send"]

[mail]
tool = "mail::send"
allowed_domains = ["example.com"]
require_internal_when_pii = true

[secrets]
auto_mask_tools = ["crm::get_customer"]
pii_taint_tools = ["crm::get_customer"]
mask_fields = { "crm::get_customer" = ["iban", "cards[*].pan", "ssn"] }

[[limits]]
tool = "crm::get_customer"
max_count = 20
per = "1h"
scope = "principal"
message = "LIMES: hourly CRM lookup limit exceeded."
"#;

const TEMPLATE_PAYMENTS: &str = r#"# LIMES starter policy for payment / refund agents with principal budgets
[policy]
name = "PaymentsGuard"
version = "1.0"
default = "deny"
pin_schemas = true

[allow]
tools = ["crm::get_customer", "payments::refund", "mail::send"]

[mail]
tool = "mail::send"
allowed_domains = ["example.com"]
require_internal_when_pii = true

[secrets]
auto_mask_tools = ["crm::get_customer"]
pii_taint_tools = ["crm::get_customer"]
mask_fields = { "crm::get_customer" = ["iban", "cards[*].pan"] }

[[limits]]
tool = "payments::refund"
sum_field = "amount"
max_sum = "500.00"
per = "1h"
scope = "principal"
message = "LIMES: hourly principal refund ceiling (500.00) exceeded."
"#;

pub(crate) fn cmd_init(args: &[String]) -> ExitCode {
    let template_name = flag_value(args, "--template").unwrap_or_else(|| "coding".to_owned());
    let out_path = flag_value(args, "-o").unwrap_or_else(|| "limes.toml".to_owned());
    let force = args.iter().any(|a| a == "--force");

    let content = match template_name.as_str() {
        "coding" => TEMPLATE_CODING,
        "research" => TEMPLATE_RESEARCH,
        "pii" => TEMPLATE_PII,
        "payments" => TEMPLATE_PAYMENTS,
        other => {
            eprintln!(
                "limes init: unknown template '{other}' (expected coding, research, pii, or payments)"
            );
            return ExitCode::from(2);
        }
    };

    if Path::new(&out_path).exists() && !force {
        eprintln!("limes init: '{out_path}' already exists (pass --force to overwrite)");
        return ExitCode::from(1);
    }

    if let Err(err) = compile_toml_to_limes(content) {
        eprintln!("limes init: internal template failed verification: {err}");
        return ExitCode::from(1);
    }

    if let Err(err) = fs::write(&out_path, content) {
        eprintln!("limes init: {err}");
        return ExitCode::from(1);
    }
    println!("wrote verified starter config {out_path} (template: {template_name})");
    println!("next: limes verify {out_path}");
    ExitCode::SUCCESS
}

pub(crate) fn cmd_wrap(args: &[String]) -> ExitCode {
    let Some(config_path) = positional_arg(args) else {
        eprintln!(
            "usage: limes wrap <mcp.json> [--preset coding-safe | --policy <path>] [--limes-bin <path>] [--audit <path>] [--apply]"
        );
        return ExitCode::from(2);
    };
    let preset = flag_value(args, "--preset");
    let policy = flag_value(args, "--policy");
    if preset.is_some() && policy.is_some() {
        eprintln!("limes wrap: specify either --preset or --policy, not both");
        return ExitCode::from(2);
    }
    let chosen_preset = if policy.is_none() {
        let name = preset.unwrap_or_else(|| "coding-safe".to_owned());
        if presets::find_preset(&name).is_none() {
            eprintln!(
                "limes wrap: unknown preset '{name}' (run `limes preset list` to see available presets)"
            );
            return ExitCode::from(2);
        }
        Some(name)
    } else {
        None
    };

    let limes_bin = flag_value(args, "--limes-bin").unwrap_or_else(|| "limes".to_owned());
    let audit_path = flag_value(args, "--audit");
    let apply = args.iter().any(|a| a == "--apply");

    let raw = match fs::read_to_string(config_path) {
        Ok(text) => text,
        Err(err) => {
            eprintln!("limes wrap: {err}");
            return ExitCode::from(1);
        }
    };
    let mut doc: Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(err) => {
            eprintln!("limes wrap: invalid JSON in '{config_path}': {err}");
            return ExitCode::from(1);
        }
    };

    let servers = if let Some(s) = doc.get_mut("mcpServers").and_then(Value::as_object_mut) {
        s
    } else if let Some(s) = doc.get_mut("servers").and_then(Value::as_object_mut) {
        s
    } else {
        eprintln!("limes wrap: '{config_path}' has no top-level 'mcpServers' or 'servers' object");
        return ExitCode::from(1);
    };

    let mut wrapped_count = 0_usize;
    let mut skipped_count = 0_usize;

    for (server_name, entry) in servers.iter_mut() {
        let Some(obj) = entry.as_object_mut() else {
            continue;
        };
        let Some(cmd) = obj
            .get("command")
            .and_then(Value::as_str)
            .map(str::to_owned)
        else {
            if let Some(url) = obj.get("url").and_then(Value::as_str).map(str::to_owned) {
                let lower = url.trim().to_ascii_lowercase();
                if lower.starts_with("http://") || lower.starts_with("https://") {
                    let mut new_args: Vec<Value> = vec![json!("proxy")];
                    if let Some(ref p) = chosen_preset {
                        new_args.push(json!("--preset"));
                        new_args.push(json!(p));
                    } else if let Some(ref p) = policy {
                        new_args.push(json!("--policy"));
                        new_args.push(json!(p));
                    }
                    if let Some(ref audit) = audit_path {
                        new_args.push(json!("--audit"));
                        new_args.push(json!(audit));
                    }
                    new_args.push(json!("--upstream-http"));
                    new_args.push(json!(url));
                    let _ = obj.remove("url");
                    let _ = obj.insert("_limes_previous_url".to_owned(), json!(url));
                    let _ = obj.insert("command".to_owned(), json!(limes_bin));
                    let _ = obj.insert("args".to_owned(), Value::Array(new_args));
                    wrapped_count = wrapped_count.saturating_add(1);
                    println!(
                        "wrap remote server '{server_name}' -> {limes_bin} proxy --upstream-http"
                    );
                    continue;
                }
                println!(
                    "skip server '{server_name}' (remote '{url}' is not an http(s) MCP endpoint)"
                );
            }
            skipped_count = skipped_count.saturating_add(1);
            continue;
        };
        if let Some(url) = obj.remove("url") {
            let _ = obj.insert("_limes_previous_url".to_owned(), url);
        }
        let orig_args: Vec<String> = obj
            .get("args")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();

        // Idempotency: skip entries already wrapped by `limes proxy`.
        let is_already_limes = (cmd == limes_bin
            || Path::new(&cmd)
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n == "limes" || n == "limes.exe"))
            && orig_args.first().map(String::as_str) == Some("proxy");
        if is_already_limes {
            skipped_count = skipped_count.saturating_add(1);
            continue;
        }

        let mut new_args: Vec<Value> = vec![json!("proxy")];
        if let Some(ref p) = chosen_preset {
            new_args.push(json!("--preset"));
            new_args.push(json!(p));
        } else if let Some(ref p) = policy {
            new_args.push(json!("--policy"));
            new_args.push(json!(p));
        }
        if let Some(ref audit) = audit_path {
            new_args.push(json!("--audit"));
            new_args.push(json!(audit));
        }
        new_args.push(json!("--"));
        new_args.push(json!(cmd));
        for a in orig_args {
            new_args.push(json!(a));
        }

        obj.insert("command".to_owned(), json!(limes_bin));
        obj.insert("args".to_owned(), Value::Array(new_args));
        wrapped_count = wrapped_count.saturating_add(1);
        println!("wrap server '{server_name}' -> {limes_bin} proxy");
    }

    let rendered = match serde_json::to_string_pretty(&doc) {
        Ok(mut text) => {
            text.push('\n');
            text
        }
        Err(err) => {
            eprintln!("limes wrap: failed to serialize JSON: {err}");
            return ExitCode::from(1);
        }
    };

    if !apply {
        println!(
            "dry-run complete ({wrapped_count} wrapped, {skipped_count} skipped). Re-run with --apply to write '{config_path}'."
        );
        print!("{rendered}");
        return ExitCode::SUCCESS;
    }

    let backup_path = format!("{config_path}.bak");
    if Path::new(&backup_path).exists() {
        println!("backup '{backup_path}' already exists and was left unchanged");
    } else if let Err(err) = fs::write(&backup_path, &raw) {
        eprintln!("limes wrap: failed to write backup '{backup_path}': {err}");
        return ExitCode::from(1);
    }
    if let Err(err) = fs::write(config_path, &rendered) {
        eprintln!("limes wrap: failed to write '{config_path}': {err}");
        return ExitCode::from(1);
    }
    println!(
        "wrapped {wrapped_count} MCP server(s) in '{config_path}' ({skipped_count} skipped, backup saved at '{backup_path}')"
    );
    ExitCode::SUCCESS
}

pub(crate) fn cmd_unwrap(args: &[String]) -> ExitCode {
    let Some(config_path) = positional_arg(args) else {
        eprintln!("usage: limes unwrap <mcp.json> [--apply]");
        return ExitCode::from(2);
    };
    let apply = args.iter().any(|a| a == "--apply");
    let raw = match fs::read_to_string(config_path) {
        Ok(text) => text,
        Err(err) => {
            eprintln!("limes unwrap: {err}");
            return ExitCode::from(1);
        }
    };
    let mut doc: Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(err) => {
            eprintln!("limes unwrap: invalid JSON in '{config_path}': {err}");
            return ExitCode::from(1);
        }
    };
    let servers = if let Some(s) = doc.get_mut("mcpServers").and_then(Value::as_object_mut) {
        s
    } else if let Some(s) = doc.get_mut("servers").and_then(Value::as_object_mut) {
        s
    } else {
        eprintln!(
            "limes unwrap: '{config_path}' has no top-level 'mcpServers' or 'servers' object"
        );
        return ExitCode::from(1);
    };

    let mut unwrapped_count = 0_usize;
    let mut skipped_count = 0_usize;
    for (server_name, entry) in servers.iter_mut() {
        let Some(obj) = entry.as_object_mut() else {
            continue;
        };
        let Some(cmd) = obj.get("command").and_then(Value::as_str) else {
            skipped_count = skipped_count.saturating_add(1);
            continue;
        };
        let orig_args: Vec<String> = obj
            .get("args")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let is_limes = Path::new(cmd)
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == "limes" || n == "limes.exe")
            && orig_args.first().map(String::as_str) == Some("proxy");
        if !is_limes {
            skipped_count = skipped_count.saturating_add(1);
            continue;
        }
        if let Some(sep_idx) = orig_args.iter().position(|a| a == "--")
            && let Some(inner_cmd) = orig_args.get(sep_idx.saturating_add(1)).cloned()
        {
            let inner_args: Vec<Value> = orig_args
                .get(sep_idx.saturating_add(2)..)
                .unwrap_or(&[])
                .iter()
                .map(|a| json!(a))
                .collect();
            let _ = obj.insert("command".to_owned(), json!(inner_cmd));
            let _ = obj.insert("args".to_owned(), Value::Array(inner_args));
            if let Some(prev_url) = obj.remove("_limes_previous_url") {
                let _ = obj.insert("url".to_owned(), prev_url);
            }
            unwrapped_count = unwrapped_count.saturating_add(1);
            println!("unwrap server '{server_name}' -> {inner_cmd}");
            continue;
        }
        if let Some(prev_url) = obj.remove("_limes_previous_url") {
            let _ = obj.remove("command");
            let _ = obj.remove("args");
            let _ = obj.insert("url".to_owned(), prev_url);
            unwrapped_count = unwrapped_count.saturating_add(1);
            println!("unwrap http server '{server_name}' -> restored url");
            continue;
        }
        skipped_count = skipped_count.saturating_add(1);
    }

    let rendered = match serde_json::to_string_pretty(&doc) {
        Ok(mut text) => {
            text.push('\n');
            text
        }
        Err(err) => {
            eprintln!("limes unwrap: failed to serialize JSON: {err}");
            return ExitCode::from(1);
        }
    };
    if !apply {
        println!(
            "dry-run complete ({unwrapped_count} unwrapped, {skipped_count} skipped). Re-run with --apply to write '{config_path}'."
        );
        print!("{rendered}");
        return ExitCode::SUCCESS;
    }
    if let Err(err) = fs::write(config_path, &rendered) {
        eprintln!("limes unwrap: failed to write '{config_path}': {err}");
        return ExitCode::from(1);
    }
    println!(
        "unwrapped {unwrapped_count} MCP server(s) in '{config_path}' ({skipped_count} skipped)"
    );
    ExitCode::SUCCESS
}

pub(crate) fn cmd_doctor(args: &[String]) -> ExitCode {
    let root_arg = positional_arg(args).unwrap_or(".");
    let root = Path::new(root_arg);
    let mut fails = 0_usize;
    let mut warns = 0_usize;

    println!("[OK]   limes CLI v{}", env!("CARGO_PKG_VERSION"));

    if let Some(cabi) = locate_cabi_library() {
        println!("[OK]   liblimes_cabi found at {}", cabi.display());
    } else {
        warns = warns.saturating_add(1);
        println!(
            "[WARN] liblimes_cabi not found (only needed for Python SDK; build with `cargo build --release -p limes-cabi`)"
        );
    }

    let policy_path = root.join(".limes/project.limes");
    if policy_path.is_file() {
        match fs::read_to_string(&policy_path)
            .map_err(|err| err.to_string())
            .and_then(|src| verify_generated_policy(&src))
        {
            Ok(()) => println!(
                "[OK]   {} statically verified (0 errors)",
                policy_path.display()
            ),
            Err(err) => {
                fails = fails.saturating_add(1);
                println!(
                    "[FAIL] {} failed verification: {err}",
                    policy_path.display()
                );
            }
        }
    } else {
        warns = warns.saturating_add(1);
        println!(
            "[WARN] {} not found (run `limes hooks {} --preset coding-safe` to initialize project hooks)",
            policy_path.display(),
            root.display()
        );
    }

    let script_path = root.join(".limes/check-tool.sh");
    if script_path.is_file() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let executable = fs::metadata(&script_path)
                .map(|m| m.permissions().mode() & 0o111 != 0)
                .unwrap_or(false);
            if executable {
                println!("[OK]   {} exists and is executable", script_path.display());
            } else {
                fails = fails.saturating_add(1);
                println!(
                    "[FAIL] {} is not executable (run `chmod +x {}`)",
                    script_path.display(),
                    script_path.display()
                );
            }
        }
        #[cfg(not(unix))]
        println!("[OK]   {} exists", script_path.display());
    } else if policy_path.is_file() {
        fails = fails.saturating_add(1);
        println!(
            "[FAIL] {} missing while project.limes exists",
            script_path.display()
        );
    }

    for (label, rel_path) in [
        ("Cursor hooks", ".cursor/hooks.json"),
        ("Claude Code hooks", ".claude/settings.local.json"),
    ] {
        let path = root.join(rel_path);
        if !path.is_file() {
            warns = warns.saturating_add(1);
            println!("[WARN] {label}: {} not present", path.display());
            continue;
        }
        match fs::read_to_string(&path)
            .map_err(|err| err.to_string())
            .and_then(|raw| serde_json::from_str::<Value>(&raw).map_err(|err| err.to_string()))
        {
            Ok(val)
                if val.to_string().contains("check-tool.sh")
                    || val.to_string().contains("check-tool.ps1") =>
            {
                println!(
                    "[OK]   {label}: {} wired to .limes/check-tool hook",
                    path.display()
                );
                if !val.to_string().contains("Read") {
                    warns = warns.saturating_add(1);
                    println!(
                        "[WARN] {label}: matcher does not include Read, so secret-file reads are not checked"
                    );
                }
            }
            Ok(_) => {
                warns = warns.saturating_add(1);
                println!(
                    "[WARN] {label}: {} is valid JSON but does not reference .limes/check-tool.sh",
                    path.display()
                );
            }
            Err(err) => {
                fails = fails.saturating_add(1);
                println!("[FAIL] {label}: {} invalid JSON: {err}", path.display());
            }
        }
    }

    println!("doctor summary: {fails} failure(s), {warns} warning(s)");
    if fails == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn locate_cabi_library() -> Option<std::path::PathBuf> {
    if let Ok(explicit) = std::env::var("LIMES_CABI_LIB") {
        let p = std::path::PathBuf::from(explicit);
        if p.is_file() {
            return Some(p);
        }
    }
    let lib_name = if cfg!(target_os = "macos") {
        "liblimes_cabi.dylib"
    } else if cfg!(target_os = "windows") {
        "limes_cabi.dll"
    } else {
        "liblimes_cabi.so"
    };
    let mut candidates = Vec::new();
    if let Ok(home) = std::env::var("HOME") {
        candidates.push(Path::new(&home).join(".limes/lib").join(lib_name));
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        candidates.push(dir.join(lib_name));
        if let Some(parent) = dir.parent() {
            candidates.push(parent.join("lib").join(lib_name));
        }
    }
    candidates.push(Path::new("target/release").join(lib_name));
    candidates.push(Path::new("target/debug").join(lib_name));
    candidates.into_iter().find(|p| p.is_file())
}

pub(crate) fn cmd_hooks(args: &[String]) -> ExitCode {
    let Some(root) = positional_arg(args) else {
        eprintln!("usage: limes hooks <project-dir> [--preset coding-safe]");
        return ExitCode::from(2);
    };
    let preset_name = flag_value(args, "--preset").unwrap_or_else(|| "coding-safe".to_owned());
    let Some(preset) = presets::find_preset(&preset_name) else {
        eprintln!("limes hooks: unknown preset '{preset_name}'");
        return ExitCode::from(2);
    };
    let root = Path::new(&root);
    let limes_dir = root.join(".limes");
    if let Err(err) = fs::create_dir_all(&limes_dir) {
        eprintln!("limes hooks: {err}");
        return ExitCode::from(1);
    }
    let canonical_root = match fs::canonicalize(root) {
        Ok(path) => path,
        Err(err) => {
            eprintln!("limes hooks: failed to canonicalize project directory: {err}");
            return ExitCode::from(1);
        }
    };
    let Some(canonical_root_str) = canonical_root.to_str() else {
        eprintln!("limes hooks: project directory path must be valid UTF-8");
        return ExitCode::from(1);
    };
    let normalized_root = normalize_root_for_preset(canonical_root_str);
    let policy_source = scope_preset_to_root(preset.source, &normalized_root);
    if let Err(err) = verify_generated_policy(&policy_source) {
        eprintln!("limes hooks: generated policy failed verification: {err}");
        return ExitCode::from(1);
    }
    let policy_path = limes_dir.join("project.limes");
    if let Err(err) = fs::write(&policy_path, &policy_source) {
        eprintln!("limes hooks: {err}");
        return ExitCode::from(1);
    }
    let script = r#"#!/bin/sh
set -eu
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
LIMES_CMD="${LIMES_BIN:-}"
if [ -z "$LIMES_CMD" ]; then
  if command -v limes >/dev/null 2>&1; then
    LIMES_CMD="$(command -v limes)"
  elif [ -x "$HOME/.limes/bin/limes" ]; then
    LIMES_CMD="$HOME/.limes/bin/limes"
  elif [ -x "/usr/local/bin/limes" ]; then
    LIMES_CMD="/usr/local/bin/limes"
  else
    echo '{"error":"limes binary not found (install limes or set LIMES_BIN)"}'
    exit 1
  fi
fi
exec "$LIMES_CMD" guard --policy "$SCRIPT_DIR/project.limes" --root "$PROJECT_ROOT" --state-dir "$SCRIPT_DIR/state" --stdin
"#;
    let script_path = limes_dir.join("check-tool.sh");
    if let Err(err) = fs::write(&script_path, script) {
        eprintln!("limes hooks: {err}");
        return ExitCode::from(1);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)) {
            eprintln!("limes hooks: {err}");
            return ExitCode::from(1);
        }
    }
    let ps_script = r#"$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ProjectRoot = Split-Path -Parent $ScriptDir
$LimesCmd = $env:LIMES_BIN
if (-not $LimesCmd) {
    $found = Get-Command limes -ErrorAction SilentlyContinue
    if ($found) {
        $LimesCmd = $found.Source
    } elseif (Test-Path (Join-Path $HOME ".limes\bin\limes.exe")) {
        $LimesCmd = Join-Path $HOME ".limes\bin\limes.exe"
    } else {
        Write-Output '{"error":"limes binary not found (install limes or set LIMES_BIN)"}'
        exit 1
    }
}
$inputText = [Console]::In.ReadToEnd()
$inputText | & $LimesCmd guard --policy (Join-Path $ScriptDir "project.limes") --root $ProjectRoot --state-dir (Join-Path $ScriptDir "state") --stdin
exit $LASTEXITCODE
"#;
    let ps_script_path = limes_dir.join("check-tool.ps1");
    if let Err(err) = fs::write(&ps_script_path, ps_script) {
        eprintln!("limes hooks: {err}");
        return ExitCode::from(1);
    }
    let hook_cmd = if cfg!(windows) {
        "powershell -NoProfile -ExecutionPolicy Bypass -File .limes/check-tool.ps1"
    } else {
        ".limes/check-tool.sh"
    };
    let cursor_dir = root.join(".cursor");
    if let Err(err) = fs::create_dir_all(&cursor_dir) {
        eprintln!("limes hooks: {err}");
        return ExitCode::from(1);
    }
    let hooks_path = cursor_dir.join("hooks.json");
    if hooks_path.exists() {
        println!("left existing {} unchanged", hooks_path.display());
    } else {
        let hooks = format!(
            "{{\n  \"version\": 1,\n  \"hooks\": {{\n    \"beforeShellExecution\": [\n      {{ \"command\": \"{hook_cmd}\", \"failClosed\": true }}\n    ],\n    \"preToolUse\": [\n      {{ \"command\": \"{hook_cmd}\", \"matcher\": \"Read|Write|Edit|StrReplace\", \"failClosed\": true }}\n    ]\n  }}\n}}\n"
        );
        if let Err(err) = fs::write(&hooks_path, hooks) {
            eprintln!("limes hooks: {err}");
            return ExitCode::from(1);
        }
    }
    let claude_dir = root.join(".claude");
    if let Err(err) = fs::create_dir_all(&claude_dir) {
        eprintln!("limes hooks: {err}");
        return ExitCode::from(1);
    }
    let claude_snippet = format!(
        "{{\n  \"hooks\": {{\n    \"PreToolUse\": [\n      {{\n        \"matcher\": \"Bash\",\n        \"hooks\": [{{ \"type\": \"command\", \"command\": \"{hook_cmd}\" }}]\n      }},\n      {{\n        \"matcher\": \"Read|Write|Edit|MultiEdit\",\n        \"hooks\": [{{ \"type\": \"command\", \"command\": \"{hook_cmd}\" }}]\n      }}\n    ]\n  }}\n}}\n"
    );
    let claude_path = claude_dir.join("limes-hooks.json");
    if claude_path.exists() {
        println!("left existing {} unchanged", claude_path.display());
    } else if let Err(err) = fs::write(&claude_path, &claude_snippet) {
        eprintln!("limes hooks: {err}");
        return ExitCode::from(1);
    }
    let claude_local_path = claude_dir.join("settings.local.json");
    if claude_local_path.exists() {
        println!("left existing {} unchanged", claude_local_path.display());
    } else if let Err(err) = fs::write(&claude_local_path, &claude_snippet) {
        eprintln!("limes hooks: {err}");
        return ExitCode::from(1);
    }
    println!(
        "wrote {} (scoped to {}), {} and {}",
        policy_path.display(),
        normalized_root,
        script_path.display(),
        ps_script_path.display()
    );
    println!(
        "native shell calls: limes guard --policy {} --root {} --state-dir {} --stdin",
        policy_path.display(),
        normalized_root,
        limes_dir.join("state").display()
    );
    ExitCode::SUCCESS
}

fn normalize_root_for_preset(raw: &str) -> String {
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(raw);
    let slash = stripped.replace('\\', "/");
    if slash.starts_with('/') {
        slash
    } else {
        format!("/{slash}")
    }
}

fn scope_preset_to_root(source: &str, canonical_root: &str) -> String {
    let escaped = escape_limes_string(canonical_root);
    let quoted_root = format!("\"{escaped}\"");
    source
        .replace("\"/workspace\"", &quoted_root)
        .replace("escapes /workspace.", &format!("escapes {escaped}."))
        .replace("outside /workspace.", &format!("outside {escaped}."))
}

fn escape_limes_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            other => out.push(other),
        }
    }
    out
}

fn verify_generated_policy(source: &str) -> Result<(), String> {
    let hir = compile_str_to_hir(source).map_err(|err| err.to_string())?;
    let program = lower_hir_to_efa(&hir).map_err(|err| err.to_string())?;
    let report = verify_efa_program(&program, &[]);
    if report.is_clean_of_errors() {
        Ok(())
    } else {
        Err(format!("{} verification error(s)", report.findings.len()))
    }
}

fn flag_value(args: &[String], flag: &str) -> Option<String> {
    let pos = args.iter().position(|a| a == flag)?;
    args.get(pos.saturating_add(1)).cloned()
}

fn positional_arg(args: &[String]) -> Option<&str> {
    let mut skip_next = false;
    for arg in args {
        if skip_next {
            skip_next = false;
            continue;
        }
        if matches!(
            arg.as_str(),
            "--preset" | "--policy" | "--limes-bin" | "--audit"
        ) {
            skip_next = true;
            continue;
        }
        if arg.starts_with('-') {
            continue;
        }
        return Some(arg.as_str());
    }
    None
}
