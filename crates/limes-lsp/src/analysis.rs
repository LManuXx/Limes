//! Real-time diagnostics, formatting, completion, and hover for `.limes` policies.

use limes_efa::lower_hir_to_efa;
use limes_hir::{HirError, HirPolicy, compile_str_to_hir};
use limes_syntax::{Span, format_policy, parse_policy};
use limes_verify::{FindingKind, FindingSeverity, verify_efa_program};
use serde_json::{Value, json};

/// 0-based UTF-16 LSP position.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LspPosition {
    /// 0-based line index.
    pub line: u32,
    /// 0-based UTF-16 code unit offset.
    pub character: u32,
}

/// 0-based LSP diagnostic range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LspRange {
    /// Inclusive start.
    pub start: LspPosition,
    /// Exclusive end.
    pub end: LspPosition,
}

/// Structured LSP diagnostic produced from syntax, HIR, or formal verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LspDiagnostic {
    /// Highlighted range.
    pub range: LspRange,
    /// LSP severity (`1` = Error, `2` = Warning).
    pub severity: u8,
    /// Human-readable message.
    pub message: String,
    /// Diagnostic code (`syntax`, `hir`, `verify`).
    pub code: &'static str,
}

impl LspDiagnostic {
    /// Serializes this diagnostic to an LSP `Diagnostic` JSON object.
    #[must_use]
    pub fn to_json(&self) -> Value {
        json!({
            "range": {
                "start": { "line": self.range.start.line, "character": self.range.start.character },
                "end": { "line": self.range.end.line, "character": self.range.end.character },
            },
            "severity": self.severity,
            "code": self.code,
            "source": "limes",
            "message": self.message,
        })
    }
}

/// Runs syntax parsing, HIR semantic checking, EFA lowering, and formal
/// verification (`verify_efa_program`) on `source`, returning LSP diagnostics.
#[must_use]
pub fn analyze_document(source: &str) -> Vec<LspDiagnostic> {
    if let Err(err) = parse_policy(source) {
        return vec![LspDiagnostic {
            range: span_to_range(source, err.span),
            severity: 1,
            message: err.message,
            code: "syntax",
        }];
    }

    let hir = match compile_str_to_hir(source) {
        Ok(hir) => hir,
        Err(err) => {
            let span = hir_error_span(&err);
            return vec![LspDiagnostic {
                range: span_to_range(source, span),
                severity: 1,
                message: err.to_string(),
                code: "hir",
            }];
        }
    };

    let program = match lower_hir_to_efa(&hir) {
        Ok(program) => program,
        Err(err) => {
            return vec![LspDiagnostic {
                range: span_to_range(source, Span::new(0, 1)),
                severity: 1,
                message: err.to_string(),
                code: "efa",
            }];
        }
    };

    let report = verify_efa_program(&program, &[]);
    let mut diagnostics = Vec::with_capacity(report.findings.len());
    for finding in &report.findings {
        let span = find_finding_span(&hir, &finding.kind);
        let severity = match finding.severity {
            FindingSeverity::Error => 1,
            FindingSeverity::Warning => 2,
        };
        diagnostics.push(LspDiagnostic {
            range: span_to_range(source, span),
            severity,
            message: finding.to_string().trim().to_owned(),
            code: "verify",
        });
    }
    diagnostics
}

/// Formats a `.limes` document canonically if it parses without errors.
#[must_use]
pub fn format_document(source: &str) -> Option<String> {
    let ast = parse_policy(source).ok()?;
    Some(format_policy(&ast))
}

/// Returns the full-document LSP range covering `source`.
#[must_use]
pub fn full_document_range(source: &str) -> LspRange {
    let start = LspPosition {
        line: 0,
        character: 0,
    };
    let end = byte_offset_to_position(source, source.len());
    LspRange { start, end }
}

/// Returns completion items for `.limes` keywords, lattice levels, and built-in extractors.
#[must_use]
pub fn completion_items() -> Vec<Value> {
    let keywords: &[(&str, u32, &str)] = &[
        ("policy", 14, "Declare a LIMES policy block"),
        (
            "default deny",
            14,
            "Zero-Trust default posture (recommended)",
        ),
        (
            "pin_schemas true",
            14,
            "Enforce limes.lock MCP schema pinning",
        ),
        ("tool", 14, "Declare an MCP tool capability handler"),
        ("resource", 14, "Declare an MCP resource capability handler"),
        ("prompt", 14, "Declare an MCP prompt capability handler"),
        ("allow_call", 14, "Authorize capability invocation"),
        (
            "clearance",
            14,
            "Declare required sink confidentiality/integrity clearance",
        ),
        (
            "hydrate fields",
            14,
            "Authorize exact-scalar vault detokenization",
        ),
        ("on_result", 14, "Post-call effects on successful response"),
        ("on_error", 14, "Post-call effects on upstream error"),
        (
            "taint",
            14,
            "Update ambient session confidentiality, integrity, or compartments",
        ),
        (
            "mask fields",
            14,
            "Mask structured JSON fields into symbolic vault tokens",
        ),
        (
            "mask pattern",
            14,
            "Mask linear-regex matches into symbolic vault tokens",
        ),
        (
            "mask secrets_auto as vault_token(SECRET)",
            14,
            "Auto-detect credentials and high-entropy secrets",
        ),
        (
            "commit_history when",
            14,
            "Conditionally activate called_before history bit",
        ),
        (
            "rule",
            14,
            "Declare a conditional allow/require_approval/deny rule",
        ),
        (
            "require_approval",
            14,
            "Escalate call to Human-in-the-Loop GrantToken approval",
        ),
        ("limit count", 14, "Two-phase invocation counter limit"),
        (
            "limit sum",
            14,
            "Two-phase non-negative fixed-point cumulative budget",
        ),
        (
            "session.confidentiality",
            6,
            "Ambient confidentiality level (PUBLIC..SECRET)",
        ),
        (
            "session.integrity",
            6,
            "Ambient integrity level (UNTRUSTED..SYSTEM)",
        ),
        (
            "session.has_compartment",
            3,
            "Test whether an ambient compartment bit is active",
        ),
        (
            "called_before",
            3,
            "Check committed historical prerequisite tool",
        ),
        (
            "has_vault_label",
            3,
            "Check whether a field holds a vaulted secret at or above level",
        ),
        (
            "email_domains",
            3,
            "Canonical RFC-5322 + IDNA Punycode email domain extractor",
        ),
        (
            "url_host",
            3,
            "Canonical RFC-3986 URL host extractor (rejects userinfo spoofing)",
        ),
        ("url_scheme", 3, "Canonical RFC-3986 URL scheme extractor"),
        (
            "canonical_path",
            3,
            "Deterministic POSIX lexical path canonicalizer",
        ),
        (
            "path_within",
            3,
            "Check POSIX lexical path containment inside sandbox root",
        ),
        (
            "shell_commands",
            3,
            "POSIX shell executable allowlist extractor (paired with `in [...]`)",
        ),
        (
            "shell_no_subshell",
            3,
            "Reject command substitutions, backticks, eval, and subshells",
        ),
        (
            "shell_no_network",
            3,
            "Reject network utilities (curl, wget, nc, /dev/tcp) in shell command",
        ),
        (
            "shell_paths_within",
            3,
            "Check all shell path arguments stay strictly inside sandbox root",
        ),
        (
            "shell_no_secret_exposure",
            3,
            "Reject secret filenames and rg/grep/find without an explicit file",
        ),
        (
            "in_trusted_text",
            3,
            "True when the argument is a bounded token of the host user text",
        ),
        (
            "arg_present",
            3,
            "True when the tool argument is one scalar; missing is false",
        ),
        (
            "path_is_secret",
            3,
            "Canonical case-insensitive secret/key path classifier (.env, .ssh, .aws, *.pem, ...)",
        ),
        (
            "path_is_control_plane",
            3,
            "True when path targets .limes/, .cursor/, .claude/, .git/hooks/, or .github/workflows/",
        ),
        (
            "sql_is_readonly",
            3,
            "Pure-Rust SQL lexer/AST read-only query verifier defeating CTE/locking/catalog bypasses",
        ),
        (
            "url_is_public_host",
            3,
            "Canonical anti-SSRF host/CIDR verifier blocking loopback, RFC-1918, CGNAT, ULA, NAT64, and metadata",
        ),
        (
            "windows_path_within",
            3,
            "Canonical Windows drive-path containment check blocking UNC shares, Win32 device prefixes, ADS, and reserved DOS names",
        ),
        (
            "powershell_safe",
            3,
            "Pure-Rust PowerShell & cmd.exe AST verifier blocking -EncodedCommand, backticks, iex, network cmdlets, and secret/registry access",
        ),
        (
            "matches",
            3,
            "ReDoS-immune Thompson NFA/DFA regular expression match",
        ),
        ("PUBLIC", 21, "Confidentiality level 0 (lowest)"),
        (
            "INTERNAL",
            21,
            "Confidentiality level 1 / Integrity level 2",
        ),
        ("CONFIDENTIAL", 21, "Confidentiality level 2"),
        (
            "PII",
            21,
            "Confidentiality level 3 (regulated personal data)",
        ),
        (
            "SECRET",
            21,
            "Confidentiality level 4 (credentials, IBANs, PANs)",
        ),
        (
            "UNTRUSTED",
            21,
            "Integrity level 0 (external unverified content)",
        ),
        ("EXTERNAL_VERIFIED", 21, "Integrity level 1"),
        (
            "TRUSTED_USER",
            21,
            "Integrity level 3 (authenticated human principal)",
        ),
        ("SYSTEM", 21, "Integrity level 4 (highest)"),
    ];

    keywords
        .iter()
        .map(|(label, kind, detail)| {
            json!({
                "label": label,
                "kind": kind,
                "detail": detail,
            })
        })
        .collect()
}

/// Returns Markdown hover documentation for the symbol under `(line, character)`.
#[must_use]
pub fn hover_at(source: &str, line: u32, character: u32) -> Option<String> {
    let word = extract_word_at(source, line, character)?;
    let doc = match word.as_str() {
        "default" => {
            "**`default deny | allow`** — Fallback posture when no `allow_call` matches. Omitting `default` enforces `default deny` (Zero-Trust)."
        }
        "pin_schemas" => {
            "**`pin_schemas true | false`** — Enables cryptographic `limes.lock` (`SHA-256(JCS)`) verification of MCP `tools/list` schemas against rug-pulls."
        }
        "clearance" => {
            "**`clearance confidentiality = C, integrity = I[, compartments = [...]]`** — Minimum integrity and maximum confidentiality permitted to invoke this sink."
        }
        "hydrate" => {
            "**`hydrate fields [\"field\"]`** — Authorizes exact-scalar detokenization of `$LIMES:...$` vault handles on allowed calls (requires explicit `clearance`)."
        }
        "taint" => {
            "**`taint confidentiality = C, integrity = I, compartment = \"name\"`** — Updates ambient session label synchronously in `after_call`."
        }
        "mask" => {
            "**`mask fields [...] | pattern \"...\" | secrets_auto as vault_token(LEVEL)`** — Moves secrets into the Zero-Information Proxy Vault before reaching the LLM."
        }
        "secrets_auto" => {
            "**`secrets_auto`** — Deterministic integer-only free-text secret scanner (known prefixes `sk-`, `ghp_`, `AKIA`, PEM, JWT, high entropy)."
        }
        "commit_history" => {
            "**`commit_history [when <expr>]`** — Commits the `called_before` history bit only on non-error results when the guard holds."
        }
        "called_before" => {
            "**`called_before(ns::tool)`** — Queries the session `history_bitmap` for a previously committed prerequisite call."
        }
        "has_compartment" => {
            "**`session.has_compartment(\"name\")`** — Tests whether compartment bit `\"name\"` is active in the session's 32-bit `CompartmentMask`."
        }
        "email_domains" => {
            "**`email_domains(expr) in [\"corp.com\"]`** — RFC-5322 multi-recipient + IDNA Punycode domain extractor (fail-closed)."
        }
        "url_host" => {
            "**`url_host(expr)`** — Canonical RFC-3986 host extractor rejecting `userinfo@host` spoofing."
        }
        "url_scheme" => {
            "**`url_scheme(expr)`** — Lowercase canonical RFC-3986 URL scheme extractor."
        }
        "path_within" => {
            "**`path_within(path, \"/root\")`** — Pure lexical POSIX path containment check defeating `../` and sibling prefix confusion."
        }
        "shell_commands" => {
            "**`shell_commands(cmd) in [\"git\", \"cargo\"]`** — Deterministic POSIX shell AST allowlist rejecting subshells, `eval`, and obfuscation."
        }
        "shell_no_subshell" => {
            "**`shell_no_subshell(cmd)`** — Returns `true` iff no `$(...)`, backticks, `eval`, or inline interpreter execution is present."
        }
        "shell_no_network" => {
            "**`shell_no_network(cmd)`** — Returns `true` iff no known network/exfiltration command (`curl`, `wget`, `nc`, `/dev/tcp`) is invoked."
        }
        "shell_paths_within" => {
            "**`shell_paths_within(cmd, \"/workspace\")`** — Ensures all path-like arguments and redirections in `cmd` stay inside `/workspace`."
        }
        "shell_no_secret_exposure" => {
            "**`shell_no_secret_exposure(cmd)`** — Returns `true` iff `cmd` does not name a secret file (`.env`, keys, `*.pem`). `rg` / `grep` / `find` must name an explicit non-secret file, except `rg` and `grep` filtering a single `|` (not `||`, `;`, or `grep -r`)."
        }
        "in_trusted_text" => {
            "**`in_trusted_text(value)`** — True when `value` is at least 8 bytes and appears as its own token in the host-supplied user text. A missing field is false."
        }
        "arg_present" => {
            "**`arg_present(field)`** — True when `field` is one scalar argument. A missing field is false, not an error."
        }
        "path_is_secret" => {
            "**`path_is_secret(path)`** — Canonical case-insensitive secret/key file classifier shared across `fs::*`, `github::*`, and `shell::*` (`.env*`, `.ssh/`, `.aws/credentials`, `.npmrc`, `*.pem`, `*.key`, `*.p12`, etc.)."
        }
        "path_is_control_plane" => {
            "**`path_is_control_plane(path)`** — Returns `true` iff `path` targets LIMES/agent control-plane files (`.limes/`, `.cursor/`, `.claude/`, `.git/hooks/`, `.github/workflows/`)."
        }
        "sql_is_readonly" => {
            "**`sql_is_readonly(sql)`** — Pure-Rust PostgreSQL/ANSI SQL tokenizer and read-only structural verifier blocking stacked statements, DDL/DML, mutating CTEs, `FOR UPDATE`, `INTO`, privileged functions, and system catalogs."
        }
        "url_is_public_host" => {
            "**`url_is_public_host(url)`** — Canonical anti-SSRF host/CIDR verifier blocking loopback, RFC-1918 private, link-local/metadata, CGNAT, IPv6 ULA/NAT64/mapped-IPv4, `*.localhost`, `*.internal`, and single-label intranet hosts."
        }
        "windows_path_within" => {
            "**`windows_path_within(path, \"C:\\\\workspace\")`** — Pure-Rust Windows path containment check rejecting UNC shares (`\\\\server\\share`), Win32 device prefixes (`\\\\?\\`), Alternate Data Streams (`:stream`), reserved DOS names (`CON`, `NUL`, `COM1`), and trailing dots/spaces."
        }
        "powershell_safe" => {
            "**`powershell_safe(cmd)`** — Pure-Rust PowerShell & `cmd.exe` command analyzer blocking `-EncodedCommand`/`-enc`, backtick/caret obfuscation, `iex`/`Invoke-Expression`, subexpressions `$(...)`, network cmdlets (`iwr`, `irm`, `curl`, `certutil`), `$env:`, registry hives, and secret/control-plane paths."
        }
        "PUBLIC" | "INTERNAL" | "CONFIDENTIAL" | "PII" | "SECRET" => {
            "Confidentiality lattice coordinate (`PUBLIC < INTERNAL < CONFIDENTIAL < PII < SECRET`)."
        }
        "UNTRUSTED" | "EXTERNAL_VERIFIED" | "TRUSTED_USER" | "SYSTEM" => {
            "Integrity lattice coordinate (`UNTRUSTED < EXTERNAL_VERIFIED < INTERNAL < TRUSTED_USER < SYSTEM`)."
        }
        _ => return None,
    };
    Some(doc.to_owned())
}

fn hir_error_span(err: &HirError) -> Span {
    match err {
        HirError::Syntax { error, .. } => error.span,
        HirError::ImportLoad { span, .. }
        | HirError::CircularImport { span, .. }
        | HirError::DuplicateDeclaration { span, .. }
        | HirError::MixedNamespaceQualification { span, .. }
        | HirError::HydrationWithoutClearance { span, .. }
        | HirError::TypeMismatch { span, .. } => *span,
    }
}

fn find_finding_span(hir: &HirPolicy, kind: &FindingKind) -> Span {
    match kind {
        FindingKind::UnreachableRule { rule_name }
        | FindingKind::ShadowedRule { rule_name, .. } => hir
            .rules
            .iter()
            .find(|r| r.name == *rule_name)
            .map_or(Span::new(0, 1), |r| r.span),
        FindingKind::VacuousCapability { capability }
        | FindingKind::MultiStepLeak {
            sink: capability, ..
        } => hir
            .capabilities
            .iter()
            .find(|c| c.target.to_string() == *capability)
            .map_or(Span::new(0, 1), |c| c.span),
    }
}

fn span_to_range(source: &str, span: Span) -> LspRange {
    let start = byte_offset_to_position(source, span.start);
    let end_byte = core::cmp::max(span.end, span.start.saturating_add(1));
    let end = byte_offset_to_position(source, core::cmp::min(end_byte, source.len()));
    LspRange { start, end }
}

fn byte_offset_to_position(source: &str, byte_offset: usize) -> LspPosition {
    let clamped = core::cmp::min(byte_offset, source.len());
    let mut safe_idx = clamped;
    while safe_idx > 0 && !source.is_char_boundary(safe_idx) {
        safe_idx -= 1;
    }
    let prefix = source.get(..safe_idx).unwrap_or("");
    let line = u32::try_from(prefix.bytes().filter(|&b| b == b'\n').count()).unwrap_or(u32::MAX);
    let line_start = prefix.rfind('\n').map_or(0, |idx| idx + 1);
    let col_slice = prefix.get(line_start..).unwrap_or("");
    let character = u32::try_from(col_slice.encode_utf16().count()).unwrap_or(u32::MAX);
    LspPosition { line, character }
}

fn extract_word_at(source: &str, target_line: u32, target_char: u32) -> Option<String> {
    let line_text = source.lines().nth(usize::try_from(target_line).ok()?)?;
    // Map UTF-16 offset to byte offset on this line.
    let mut utf16_col: u32 = 0;
    let mut byte_idx = line_text.len();
    for (idx, ch) in line_text.char_indices() {
        let next = utf16_col.saturating_add(u32::try_from(ch.len_utf16()).unwrap_or(1));
        if target_char < next {
            byte_idx = idx;
            break;
        }
        utf16_col = next;
    }
    let bytes = line_text.as_bytes();
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut start = core::cmp::min(byte_idx, bytes.len());
    if start == bytes.len() && start > 0 {
        start -= 1;
    }
    if !bytes.get(start).copied().is_some_and(is_word) {
        return None;
    }
    while start > 0 && bytes.get(start - 1).copied().is_some_and(is_word) {
        start -= 1;
    }
    let mut end = start;
    while bytes.get(end).copied().is_some_and(is_word) {
        end += 1;
    }
    line_text.get(start..end).map(str::to_owned)
}
