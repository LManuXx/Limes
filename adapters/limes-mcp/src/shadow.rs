//! Shadow mode ("Learn & Lock" — M7.2): observe calls without blocking, infer
//! least-privilege path/URL/secret/rate boundaries safely, and emit a `.limes`
//! draft that is refused unless `verify_efa_program` is strictly clean.

use std::collections::BTreeMap;

use limes_efa::lower_hir_to_efa;
use limes_extractors::{canonical_lexical_path, parse_canonical_url};
use limes_hir::compile_str_to_hir;
use limes_types::{CapabilityKind, QualifiedIdent};
use limes_vault::detect_secret_spans;
use limes_verify::verify_efa_program;
use serde_json::Value;

use crate::GatewayError;

/// Sensitive system roots that shadow mode will never endorse as a sandbox root.
const FORBIDDEN_SANDBOX_ROOTS: &[&str] = &[
    "/", "/etc", "/root", "/proc", "/sys", "/dev", "/var", "/usr", "/bin", "/sbin", "/boot",
    "/lib", "/lib64", "/opt", "/home",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Observation {
    pub kind: CapabilityKind,
    pub target: String,
    pub observed_path: Option<String>,
    pub observed_url_host: Option<String>,
    pub saw_url_arg: bool,
    pub saw_secret_in_response: bool,
    /// Stable id so a response can be attached after another session observed a call.
    pub seq: u64,
}

impl Observation {
    /// Extracts safe, non-secret structural metadata from a call's arguments.
    pub(crate) fn from_call(kind: CapabilityKind, target: String, arguments: &Value) -> Self {
        let observed_path = arguments
            .get("path")
            .and_then(Value::as_str)
            .and_then(|raw| canonical_lexical_path(raw).ok());

        let url_str = arguments.get("url").and_then(Value::as_str);
        let saw_url_arg = url_str.is_some();
        let observed_url_host = url_str
            .and_then(|raw| parse_canonical_url(raw).ok())
            .filter(|parsed| parsed.scheme == "https" && !is_ssrf_host(&parsed.host))
            .map(|parsed| parsed.host);

        Self {
            kind,
            target,
            observed_path,
            observed_url_host,
            saw_url_arg,
            saw_secret_in_response: false,
            seq: 0,
        }
    }

    /// Scans a response payload for free-text secrets without retaining raw values.
    pub(crate) fn note_response(&mut self, payload: &Value) {
        if payload_contains_detected_secret(payload) {
            self.saw_secret_in_response = true;
        }
    }
}

#[derive(Default)]
struct ToolProfile {
    call_count: u64,
    paths: Vec<String>,
    saw_url: bool,
    https_hosts: Vec<String>,
    saw_secret_response: bool,
}

/// Renders a `.limes` draft from observed capabilities and verifies it.
///
/// # Security Properties
/// - Never authorizes `sampling::createMessage`.
/// - Never retains raw secret values (Invariant #10); only emits `mask secrets_auto`.
/// - Never learns external email domains from untrusted traffic; only uses
///   explicitly configured `allowed_mail_domains`.
/// - Never widens a path sandbox to `/` or sensitive OS roots (`/etc`, `/root`,
///   `~/.ssh`, etc.).
/// - Refuses to return any draft that fails `verify_efa_program`.
///
/// # Errors
/// Returns [`GatewayError`] when the draft does not parse or static verification
/// reports any finding. Verification is never skipped.
pub(crate) fn render_shadow_draft(
    observed: &[Observation],
    allowed_mail_domains: &[String],
) -> Result<String, GatewayError> {
    let mut tool_order: Vec<String> = Vec::new();
    let mut tool_profiles: BTreeMap<String, ToolProfile> = BTreeMap::new();
    let mut saw_mail = false;

    for obs in observed {
        if obs.target == "sampling::createMessage" {
            continue;
        }
        // Fail-closed against identifier injection into emitted `.limes` text.
        if QualifiedIdent::parse(&obs.target).is_err() {
            continue;
        }
        match obs.kind {
            CapabilityKind::Sampling => {}
            CapabilityKind::Tool => {
                if obs.target == "mail::send" {
                    saw_mail = true;
                }
                push_unique(&mut tool_order, &obs.target);
                let profile = tool_profiles.entry(obs.target.clone()).or_default();
                profile.call_count = profile.call_count.saturating_add(1);
                if let Some(ref p) = obs.observed_path {
                    push_unique(&mut profile.paths, p);
                }
                if obs.saw_url_arg {
                    profile.saw_url = true;
                }
                if let Some(ref host) = obs.observed_url_host {
                    push_unique(&mut profile.https_hosts, host);
                }
                if obs.saw_secret_in_response {
                    profile.saw_secret_response = true;
                }
            }
            CapabilityKind::Resource | CapabilityKind::Prompt => {}
        }
    }

    let mut src = String::from(
        "policy ShadowDraft version \"0.0.0-shadow\" {\n  default deny\n  pin_schemas true\n",
    );

    let mut emitted_tools = Vec::new();
    for tool in &tool_order {
        let Some(profile) = tool_profiles.get(tool) else {
            continue;
        };
        // A bare allow_call is not a policy. Only tools whose observed argument
        // is exactly `path` or `url` are drafted, and only together with the
        // sandbox or host rule below. Everything else stays out, so default
        // deny still blocks it.
        let has_path_rule = infer_safe_sandbox_root(&profile.paths).is_some();
        if !has_path_rule && !profile.saw_url {
            continue;
        }
        emitted_tools.push(tool.clone());
        src.push_str("  tool ");
        src.push_str(tool);
        src.push_str(" {\n    allow_call\n");
        if profile.saw_secret_response {
            src.push_str(
                "    on_result {\n      mask secrets_auto as vault_token(SECRET)\n    }\n",
            );
        }
        src.push_str("  }\n");
    }

    if saw_mail && emitted_tools.iter().any(|tool| tool == "mail::send") {
        let domains = format_string_list(allowed_mail_domains, "miempresa.com");
        src.push_str(
            "  rule MetaNoExternalPii {\n    \
             deny tool mail::send(to)\n      \
             when not (email_domains(to) in [",
        );
        src.push_str(&domains);
        src.push_str(
            "])\n      \
             message \"LIMES shadow meta-policy: external mail is forbidden.\"\n  }\n",
        );
    }

    for (idx, tool) in emitted_tools.iter().enumerate() {
        let Some(profile) = tool_profiles.get(tool) else {
            continue;
        };
        let suffix = sanitize_rule_suffix(tool, idx);

        if let Some(root) = infer_safe_sandbox_root(&profile.paths) {
            let quoted_root =
                serde_json::to_string(&root).unwrap_or_else(|_| "\"/workspace\"".to_owned());
            src.push_str("  rule ShadowPathSandbox_");
            src.push_str(&suffix);
            src.push_str(" {\n    deny tool ");
            src.push_str(tool);
            src.push_str("(path)\n      when not path_within(path, ");
            src.push_str(&quoted_root);
            src.push_str(
                ")\n      message \"LIMES shadow sandbox: path escapes observed root.\"\n  }\n",
            );
        }

        if profile.saw_url {
            src.push_str("  rule ShadowRequireHttps_");
            src.push_str(&suffix);
            src.push_str(" {\n    deny tool ");
            src.push_str(tool);
            src.push_str("(url)\n      when url_scheme(url) != \"https\"\n      message \"LIMES shadow policy: only https URLs are permitted.\"\n  }\n");

            if !profile.https_hosts.is_empty() {
                let host_list = format_string_list(&profile.https_hosts, "example.com");
                src.push_str("  rule ShadowAllowedHosts_");
                src.push_str(&suffix);
                src.push_str(" {\n    deny tool ");
                src.push_str(tool);
                src.push_str("(url)\n      when not (url_host(url) in [");
                src.push_str(&host_list);
                src.push_str("])\n      message \"LIMES shadow policy: host not in observed allowlist.\"\n  }\n");
            }
        }
    }

    for tool in &emitted_tools {
        if let Some(profile) = tool_profiles.get(tool) {
            let ceiling = core::cmp::max(profile.call_count.saturating_mul(2), 10);
            src.push_str("  limit count(");
            src.push_str(tool);
            src.push_str(") <= ");
            src.push_str(&ceiling.to_string());
            src.push_str(" per session\n    message \"LIMES shadow rate limit reached.\"\n");
        }
    }

    src.push_str("}\n");
    let hir = compile_str_to_hir(&src).map_err(|err| GatewayError::Shadow(err.to_string()))?;
    let program = lower_hir_to_efa(&hir).map_err(|err| GatewayError::Shadow(err.to_string()))?;
    let report = verify_efa_program(&program, &[]);
    if !report.is_strictly_clean() {
        let mut text = String::from("shadow draft failed static verification:\n");
        for finding in &report.findings {
            text.push_str(&finding.to_string());
        }
        return Err(GatewayError::Shadow(text));
    }
    Ok(src)
}

fn infer_safe_sandbox_root(paths: &[String]) -> Option<String> {
    // Filter out poisoned sensitive/system/root paths instead of letting a single
    // adversarial observation strip the sandbox rule from legitimate paths!
    let mut dirs: Vec<Vec<&str>> = Vec::with_capacity(paths.len());
    for path in paths {
        if is_sensitive_path(path) {
            continue;
        }
        let parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        if parts.is_empty() {
            continue;
        }
        if let Some(first) = parts.first().copied()
            && matches!(first, "etc" | "root" | "proc" | "sys" | "dev" | "boot")
        {
            continue;
        }
        // Drop the filename component when there are at least 2 components,
        // keeping the parent directory; if 1 component (e.g. `/workspace`), keep it.
        let dir_parts = if parts.len() >= 2 {
            parts.get(..parts.len() - 1).unwrap_or(&[]).to_vec()
        } else {
            parts
        };
        if !dir_parts.is_empty() {
            dirs.push(dir_parts);
        }
    }
    if dirs.is_empty() {
        return None;
    }

    let first = dirs.first()?;
    let mut common_len = first.len();
    for other in dirs.iter().skip(1) {
        let mut matched = 0;
        for (a, b) in first.iter().zip(other.iter()) {
            if a == b {
                matched += 1;
            } else {
                break;
            }
        }
        common_len = core::cmp::min(common_len, matched);
    }

    if common_len == 0 {
        return None;
    }
    let prefix_parts = first.get(..common_len)?;
    let candidate = format!("/{}", prefix_parts.join("/"));
    if FORBIDDEN_SANDBOX_ROOTS.contains(&candidate.as_str()) {
        return None;
    }
    // Also refuse `/home/<user>` directly so a project sandbox never exposes `~/.ssh`.
    if prefix_parts.len() == 2 && prefix_parts.first() == Some(&"home") {
        return None;
    }
    Some(candidate)
}

fn is_sensitive_path(path: &str) -> bool {
    path.contains("/.ssh")
        || path.contains("/.aws")
        || path.contains("/.gnupg")
        || path.ends_with("/.env")
        || path.starts_with("/etc/")
        || path == "/etc"
        || path.starts_with("/root/")
        || path == "/root"
}

fn is_ssrf_host(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    let trimmed = lower.trim_start_matches('[').trim_end_matches(']');
    trimmed == "localhost"
        || trimmed.ends_with(".localhost")
        || trimmed.ends_with(".local")
        || trimmed.ends_with(".internal")
        || trimmed == "::1"
        || trimmed == "0.0.0.0"
        || trimmed.starts_with("127.")
        || trimmed.starts_with("10.")
        || trimmed.starts_with("169.254.")
        || trimmed.starts_with("192.168.")
        || is_rfc1918_172(trimmed)
        || (trimmed.contains(':')
            && (trimmed.starts_with("fc")
                || trimmed.starts_with("fd")
                || trimmed.starts_with("fe80:")))
}

fn is_rfc1918_172(host: &str) -> bool {
    let Some(rest) = host.strip_prefix("172.") else {
        return false;
    };
    let Some((octet_str, _)) = rest.split_once('.') else {
        return false;
    };
    matches!(octet_str.parse::<u8>(), Ok(16..=31))
}

fn payload_contains_detected_secret(value: &Value) -> bool {
    match value {
        Value::String(text) => !detect_secret_spans(text).is_empty(),
        Value::Array(items) => items.iter().any(payload_contains_detected_secret),
        Value::Object(map) => map.values().any(payload_contains_detected_secret),
        Value::Null | Value::Bool(_) | Value::Number(_) => false,
    }
}

fn sanitize_rule_suffix(target: &str, idx: usize) -> String {
    let mut out = String::new();
    for ch in target.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        format!("T{idx}")
    } else {
        format!("{out}_{idx}")
    }
}

fn push_unique(items: &mut Vec<String>, target: &str) {
    if !items.iter().any(|existing| existing == target) {
        items.push(target.to_owned());
    }
}

fn format_string_list(values: &[String], fallback: &str) -> String {
    let mut clean: Vec<String> = Vec::new();
    for item in values {
        let trimmed = item.trim();
        if !trimmed.is_empty() && !clean.iter().any(|existing| existing == trimmed) {
            clean.push(trimmed.to_owned());
        }
    }
    if clean.is_empty() {
        clean.push(fallback.to_owned());
    }
    let quoted: Vec<String> = clean
        .iter()
        .map(|s| serde_json::to_string(s).unwrap_or_else(|_| format!("\"{fallback}\"")))
        .collect();
    quoted.join(", ")
}
