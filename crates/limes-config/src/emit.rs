//! Validated lowering and deterministic `.limes` code generation from `limes.toml`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use limes_efa::lower_hir_to_efa;
use limes_extractors::{canonical_lexical_path, canonicalize_domain};
use limes_hir::compile_str_to_hir;
use limes_syntax::{format_policy, parse_policy};
use limes_types::{BudgetDelta, FieldPath, FixedI64, QualifiedIdent};
use limes_verify::verify_efa_program;

use crate::ConfigError;
use crate::parser::{TomlDoc, TomlValue, parse_toml};

const KNOWN_TABLES: &[&str] = &[
    "policy", "allow", "paths", "shell", "mail", "secrets", "web",
];
const KNOWN_ARRAY_TABLES: &[&str] = &["limits"];

/// Translates a `limes.toml` configuration into a canonical, statically verified
/// `.limes` policy source string.
///
/// # Security Properties (Fail-Closed)
/// - Unknown sections or keys are rejected (preventing silent security typos).
/// - Defaults to `default deny` and `pin_schemas true`.
/// - Validates every identifier, POSIX path, email domain, field path, and
///   non-negative budget ceiling before emitting `.limes`.
/// - Compiles and runs `verify_efa_program` on the generated `.limes`, refusing
///   any configuration that produces static verification errors.
///
/// # Errors
/// Returns [`ConfigError`] on syntax, schema, validation, or verification failure.
pub fn compile_toml_to_limes(source: &str) -> Result<String, ConfigError> {
    let doc = parse_toml(source)?;
    validate_known_sections(&doc)?;

    let (name, version, default_posture, pin_schemas) = parse_policy_section(&doc)?;

    let mut tools: Vec<String> = Vec::new();
    let mut resources: Vec<String> = Vec::new();
    let mut prompts: Vec<String> = Vec::new();
    if let Some(allow) = doc.tables.get("allow") {
        check_allowed_keys("allow", allow, &["tools", "resources", "prompts"])?;
        if let Some(list) = get_str_list(allow, "tools")? {
            for item in list {
                validate_qualified(&item, "allow.tools")?;
                push_unique(&mut tools, item);
            }
        }
        if let Some(list) = get_str_list(allow, "resources")? {
            for item in list {
                validate_qualified(&item, "allow.resources")?;
                push_unique(&mut resources, item);
            }
        }
        if let Some(list) = get_str_list(allow, "prompts")? {
            for item in list {
                validate_qualified(&item, "allow.prompts")?;
                push_unique(&mut prompts, item);
            }
        }
    }

    // Parse [secrets]
    let mut auto_mask_tools: BTreeSet<String> = BTreeSet::new();
    let mut mask_fields_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut pii_taint_tools: BTreeSet<String> = BTreeSet::new();
    if let Some(secrets) = doc.tables.get("secrets") {
        check_allowed_keys(
            "secrets",
            secrets,
            &["auto_mask_tools", "mask_fields", "pii_taint_tools"],
        )?;
        if let Some(list) = get_str_list(secrets, "auto_mask_tools")? {
            for t in list {
                validate_qualified(&t, "secrets.auto_mask_tools")?;
                push_unique(&mut tools, t.clone());
                let _ = auto_mask_tools.insert(t);
            }
        }
        if let Some(list) = get_str_list(secrets, "pii_taint_tools")? {
            for t in list {
                validate_qualified(&t, "secrets.pii_taint_tools")?;
                push_unique(&mut tools, t.clone());
                let _ = pii_taint_tools.insert(t);
            }
        }
        if let Some((val, line)) = secrets.get("mask_fields") {
            let TomlValue::StrListMap(map) = val else {
                return Err(ConfigError::Validation {
                    field: "secrets.mask_fields".to_owned(),
                    message: format!(
                        "line {line}: expected inline map {{ \"ns::tool\" = [\"field\"] }}"
                    ),
                });
            };
            for (tool_name, fields) in map {
                validate_qualified(tool_name, "secrets.mask_fields")?;
                if fields.is_empty() {
                    return Err(ConfigError::Validation {
                        field: "secrets.mask_fields".to_owned(),
                        message: format!("field list for '{tool_name}' must not be empty"),
                    });
                }
                for f in fields {
                    FieldPath::parse(f).map_err(|err| ConfigError::Validation {
                        field: "secrets.mask_fields".to_owned(),
                        message: format!("invalid field path '{f}': {err}"),
                    })?;
                }
                push_unique(&mut tools, tool_name.clone());
                let _ = mask_fields_map.insert(tool_name.clone(), fields.clone());
            }
        }
    }

    // Parse [paths]
    let path_cfg = parse_paths_section(&doc, &mut tools)?;
    // Parse [shell]
    let shell_cfg = parse_shell_section(&doc, &mut tools)?;
    // Parse [mail]
    let mail_cfg = parse_mail_section(&doc, &mut tools)?;
    // Parse [web]
    let web_cfg = parse_web_section(&doc, &mut tools)?;
    // Parse [[limits]]
    let limits = parse_limits(&doc, &mut tools)?;

    let mut out = String::new();
    let _ = write!(out, "policy {name}");
    if let Some(ref ver) = version {
        let _ = write!(out, " version \"{}\"", escape_limes(ver));
    }
    out.push_str(" {\n");
    let _ = writeln!(out, "  default {default_posture}");
    let _ = writeln!(out, "  pin_schemas {pin_schemas}\n");

    for tool in &tools {
        let _ = writeln!(out, "  tool {tool} {{");
        out.push_str("    allow_call\n");
        if mail_cfg
            .as_ref()
            .is_some_and(|m| m.tool == *tool && m.require_internal_when_pii)
        {
            out.push_str("    clearance confidentiality = PII, integrity = UNTRUSTED\n");
        }
        let has_pii_taint = pii_taint_tools.contains(tool);
        let has_web_taint = web_cfg
            .as_ref()
            .is_some_and(|w| w.tool == *tool && w.taint_untrusted);
        let has_auto = auto_mask_tools.contains(tool);
        let fields = mask_fields_map.get(tool);
        if has_pii_taint || has_web_taint || has_auto || fields.is_some() {
            out.push_str("    on_result {\n");
            if has_pii_taint {
                out.push_str("      taint confidentiality = PII, integrity = INTERNAL\n");
            }
            if has_web_taint {
                out.push_str("      taint integrity = UNTRUSTED, compartment = \"web\"\n");
            }
            if let Some(field_list) = fields {
                let quoted = join_quoted(field_list);
                let _ = writeln!(out, "      mask fields [{quoted}] as vault_token(SECRET)");
            }
            if has_auto {
                out.push_str("      mask secrets_auto as vault_token(SECRET)\n");
            }
            out.push_str("    }\n");
        }
        out.push_str("  }\n\n");
    }

    for res in &resources {
        let _ = writeln!(out, "  resource {res} {{\n    allow_call\n  }}\n");
    }
    for prompt in &prompts {
        let _ = writeln!(out, "  prompt {prompt} {{\n    allow_call\n  }}\n");
    }

    // Emit path rules
    if let Some(cfg) = path_cfg {
        for (idx, tool) in cfg.tools.iter().enumerate() {
            let suffix = sanitize_ident(tool, idx);
            let _ = writeln!(
                out,
                "  rule PathSandbox_{suffix} {{\n    deny tool {tool}(path)\n      when not path_within(path, \"{}\")\n      message \"LIMES: path escapes configured root.\"\n  }}\n",
                escape_limes(&cfg.root)
            );
            if cfg.deny_sensitive_dotfiles {
                let _ = writeln!(
                    out,
                    "  rule DenySensitiveFiles_{suffix} {{\n    deny tool {tool}(path)\n      when path_is_secret(path) or path_is_control_plane(path)\n      message \"LIMES: access to secret/key or control-plane files is forbidden.\"\n  }}\n"
                );
            }
        }
    }

    // Emit shell rules
    if let Some(cfg) = shell_cfg {
        if !cfg.allow_commands.is_empty() {
            let cmds = join_quoted(&cfg.allow_commands);
            let _ = writeln!(
                out,
                "  rule ShellAllowedCommands {{\n    deny tool {}(cmd)\n      when not (shell_commands(cmd) in [{cmds}])\n      message \"LIMES: shell executable is not in allowlist.\"\n  }}\n",
                cfg.tool
            );
        }
        if cfg.no_subshell && cfg.no_network {
            let _ = writeln!(
                out,
                "  rule ShellNoSubshellOrNetwork {{\n    deny tool {}(cmd)\n      when not shell_no_subshell(cmd) or not shell_no_network(cmd)\n      message \"LIMES: subshells, obfuscation, and network tools are forbidden.\"\n  }}\n",
                cfg.tool
            );
        } else if cfg.no_subshell {
            let _ = writeln!(
                out,
                "  rule ShellNoSubshell {{\n    deny tool {}(cmd)\n      when not shell_no_subshell(cmd)\n      message \"LIMES: subshells and obfuscation are forbidden.\"\n  }}\n",
                cfg.tool
            );
        } else if cfg.no_network {
            let _ = writeln!(
                out,
                "  rule ShellNoNetwork {{\n    deny tool {}(cmd)\n      when not shell_no_network(cmd)\n      message \"LIMES: network commands are forbidden.\"\n  }}\n",
                cfg.tool
            );
        }
        if let Some(ref root) = cfg.paths_within {
            let _ = writeln!(
                out,
                "  rule ShellWorkspaceSandbox {{\n    deny tool {}(cmd)\n      when not shell_paths_within(cmd, \"{}\")\n      message \"LIMES: shell command references a path outside sandbox.\"\n  }}\n",
                cfg.tool,
                escape_limes(root)
            );
        }
        if cfg.no_secret_exposure {
            let _ = writeln!(
                out,
                "  rule ShellDenySecrets {{\n    deny tool {}(cmd)\n      when not shell_no_secret_exposure(cmd)\n      message \"LIMES: shell command would read a secret file or run an unbounded search.\"\n  }}\n",
                cfg.tool
            );
        }
    }

    // Emit mail rules
    if let Some(cfg) = mail_cfg {
        let domains = join_quoted(&cfg.allowed_domains);
        let guard = if cfg.require_internal_when_pii && !pii_taint_tools.is_empty() {
            format!("session.confidentiality >= PII and not (email_domains(to) in [{domains}])")
        } else {
            format!("not (email_domains(to) in [{domains}])")
        };
        let _ = writeln!(
            out,
            "  rule MailAllowedDomains {{\n    deny tool {}(to)\n      when {guard}\n      message \"LIMES: external mail domain is forbidden.\"\n  }}\n",
            cfg.tool
        );
    }

    // Emit web rules
    if let Some(cfg) = web_cfg {
        if cfg.require_https {
            let _ = writeln!(
                out,
                "  rule WebRequireHttps {{\n    deny tool {}(url)\n      when url_scheme(url) != \"https\"\n      message \"LIMES: only https URLs are permitted.\"\n  }}\n",
                cfg.tool
            );
        }
        if !cfg.allowed_hosts.is_empty() {
            let hosts = join_quoted(&cfg.allowed_hosts);
            let _ = writeln!(
                out,
                "  rule WebAllowedHosts {{\n    deny tool {}(url)\n      when not (url_host(url) in [{hosts}])\n      message \"LIMES: URL host is not in allowlist.\"\n  }}\n",
                cfg.tool
            );
        } else {
            let _ = writeln!(
                out,
                "  rule WebPublicHostOnly {{\n    deny tool {}(url)\n      when not url_is_public_host(url)\n      message \"LIMES: private, loopback, and cloud metadata SSRF hosts are forbidden.\"\n  }}\n",
                cfg.tool
            );
        }
    }

    // Emit limits
    for lim in limits {
        let scope_clause = match lim.scope.as_str() {
            "principal" => " scope principal",
            "global" => " scope global",
            _ => "",
        };
        match lim.kind {
            LimitKind::Count(max_count) => {
                let _ = writeln!(
                    out,
                    "  limit count({}) <= {max_count} per {}{scope_clause}",
                    lim.tool, lim.per
                );
            }
            LimitKind::Sum { field, max_sum } => {
                let _ = writeln!(
                    out,
                    "  limit sum({}.{field}) <= {max_sum} per {}{scope_clause}",
                    lim.tool, lim.per
                );
            }
        }
        if let Some(msg) = lim.message {
            let _ = writeln!(out, "    message \"{}\"", escape_limes(&msg));
        }
        out.push('\n');
    }

    out.push_str("}\n");

    // Canonicalize & statically verify the generated `.limes` before returning.
    let ast = parse_policy(&out).map_err(|err| ConfigError::Verification(err.to_string()))?;
    let formatted = format_policy(&ast);
    let hir =
        compile_str_to_hir(&formatted).map_err(|err| ConfigError::Verification(err.to_string()))?;
    let program =
        lower_hir_to_efa(&hir).map_err(|err| ConfigError::Verification(err.to_string()))?;
    let report = verify_efa_program(&program, &[]);
    if !report.is_clean_of_errors() {
        let mut msg = String::from("generated policy failed static verification:\n");
        for finding in &report.findings {
            msg.push_str(&finding.to_string());
        }
        return Err(ConfigError::Verification(msg));
    }

    Ok(formatted)
}

struct PathCfg {
    tools: Vec<String>,
    root: String,
    deny_sensitive_dotfiles: bool,
}

struct ShellCfg {
    tool: String,
    allow_commands: Vec<String>,
    no_subshell: bool,
    no_network: bool,
    no_secret_exposure: bool,
    paths_within: Option<String>,
}

struct MailCfg {
    tool: String,
    allowed_domains: Vec<String>,
    require_internal_when_pii: bool,
}

struct WebCfg {
    tool: String,
    require_https: bool,
    allowed_hosts: Vec<String>,
    taint_untrusted: bool,
}

enum LimitKind {
    Count(u64),
    Sum { field: String, max_sum: FixedI64 },
}

struct LimitCfg {
    tool: String,
    kind: LimitKind,
    per: String,
    scope: String,
    message: Option<String>,
}

fn validate_known_sections(doc: &TomlDoc) -> Result<(), ConfigError> {
    for name in doc.tables.keys() {
        if !KNOWN_TABLES.contains(&name.as_str()) {
            return Err(ConfigError::UnknownSection(name.clone()));
        }
    }
    for name in doc.array_tables.keys() {
        if !KNOWN_ARRAY_TABLES.contains(&name.as_str()) {
            return Err(ConfigError::UnknownSection(name.clone()));
        }
    }
    Ok(())
}

fn parse_policy_section(
    doc: &TomlDoc,
) -> Result<(String, Option<String>, &'static str, bool), ConfigError> {
    let Some(policy) = doc.tables.get("policy") else {
        return Ok((
            "LimesPolicy".to_owned(),
            Some("1.0".to_owned()),
            "deny",
            true,
        ));
    };
    check_allowed_keys(
        "policy",
        policy,
        &["name", "version", "default", "pin_schemas"],
    )?;
    let name = get_str(policy, "name")?.unwrap_or_else(|| "LimesPolicy".to_owned());
    if name.is_empty()
        || !name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(ConfigError::Validation {
            field: "policy.name".to_owned(),
            message: format!("invalid policy identifier '{name}'"),
        });
    }
    let version = get_str(policy, "version")?;
    let posture = match get_str(policy, "default")?.as_deref() {
        None | Some("deny") => "deny",
        Some("allow") => "allow",
        Some(other) => {
            return Err(ConfigError::Validation {
                field: "policy.default".to_owned(),
                message: format!("expected 'deny' or 'allow', got '{other}'"),
            });
        }
    };
    let pin_schemas = get_bool(policy, "pin_schemas")?.unwrap_or(true);
    Ok((name, version, posture, pin_schemas))
}

fn parse_paths_section(
    doc: &TomlDoc,
    tools: &mut Vec<String>,
) -> Result<Option<PathCfg>, ConfigError> {
    let Some(sec) = doc.tables.get("paths") else {
        return Ok(None);
    };
    check_allowed_keys("paths", sec, &["tools", "root", "deny_sensitive_dotfiles"])?;
    let path_tools = get_str_list(sec, "tools")?.ok_or_else(|| ConfigError::Validation {
        field: "paths.tools".to_owned(),
        message: "missing required 'tools' list in [paths]".to_owned(),
    })?;
    if path_tools.is_empty() {
        return Err(ConfigError::Validation {
            field: "paths.tools".to_owned(),
            message: "'paths.tools' must not be empty".to_owned(),
        });
    }
    for t in &path_tools {
        validate_qualified(t, "paths.tools")?;
        push_unique(tools, t.clone());
    }
    let raw_root = get_str(sec, "root")?.ok_or_else(|| ConfigError::Validation {
        field: "paths.root".to_owned(),
        message: "missing required 'root' in [paths]".to_owned(),
    })?;
    let root = canonical_lexical_path(&raw_root).map_err(|err| ConfigError::Validation {
        field: "paths.root".to_owned(),
        message: err.to_string(),
    })?;
    if root == "/" {
        return Err(ConfigError::Validation {
            field: "paths.root".to_owned(),
            message: "sandbox root cannot be '/'".to_owned(),
        });
    }
    let deny_sensitive_dotfiles = get_bool(sec, "deny_sensitive_dotfiles")?.unwrap_or(true);
    Ok(Some(PathCfg {
        tools: path_tools,
        root,
        deny_sensitive_dotfiles,
    }))
}

fn parse_shell_section(
    doc: &TomlDoc,
    tools: &mut Vec<String>,
) -> Result<Option<ShellCfg>, ConfigError> {
    let Some(sec) = doc.tables.get("shell") else {
        return Ok(None);
    };
    check_allowed_keys(
        "shell",
        sec,
        &[
            "tool",
            "allow_commands",
            "no_subshell",
            "no_network",
            "no_secret_exposure",
            "paths_within",
        ],
    )?;
    let tool = get_str(sec, "tool")?.unwrap_or_else(|| "shell::exec".to_owned());
    validate_qualified(&tool, "shell.tool")?;
    push_unique(tools, tool.clone());
    let allow_commands = get_str_list(sec, "allow_commands")?.unwrap_or_default();
    for c in &allow_commands {
        if c.trim().is_empty() {
            return Err(ConfigError::Validation {
                field: "shell.allow_commands".to_owned(),
                message: "command name must not be empty".to_owned(),
            });
        }
    }
    let no_subshell = get_bool(sec, "no_subshell")?.unwrap_or(true);
    let no_network = get_bool(sec, "no_network")?.unwrap_or(true);
    let no_secret_exposure = get_bool(sec, "no_secret_exposure")?.unwrap_or(true);
    let paths_within = match get_str(sec, "paths_within")? {
        Some(raw) => {
            let canon = canonical_lexical_path(&raw).map_err(|err| ConfigError::Validation {
                field: "shell.paths_within".to_owned(),
                message: err.to_string(),
            })?;
            if canon == "/" {
                return Err(ConfigError::Validation {
                    field: "shell.paths_within".to_owned(),
                    message: "shell sandbox root cannot be '/'".to_owned(),
                });
            }
            Some(canon)
        }
        None => None,
    };
    Ok(Some(ShellCfg {
        tool,
        allow_commands,
        no_subshell,
        no_network,
        no_secret_exposure,
        paths_within,
    }))
}

fn parse_mail_section(
    doc: &TomlDoc,
    tools: &mut Vec<String>,
) -> Result<Option<MailCfg>, ConfigError> {
    let Some(sec) = doc.tables.get("mail") else {
        return Ok(None);
    };
    check_allowed_keys(
        "mail",
        sec,
        &["tool", "allowed_domains", "require_internal_when_pii"],
    )?;
    let tool = get_str(sec, "tool")?.unwrap_or_else(|| "mail::send".to_owned());
    validate_qualified(&tool, "mail.tool")?;
    push_unique(tools, tool.clone());
    let raw_domains =
        get_str_list(sec, "allowed_domains")?.ok_or_else(|| ConfigError::Validation {
            field: "mail.allowed_domains".to_owned(),
            message: "missing required 'allowed_domains' in [mail]".to_owned(),
        })?;
    if raw_domains.is_empty() {
        return Err(ConfigError::Validation {
            field: "mail.allowed_domains".to_owned(),
            message: "'allowed_domains' must contain at least one domain".to_owned(),
        });
    }
    let mut allowed_domains = Vec::with_capacity(raw_domains.len());
    for dom in raw_domains {
        let canon = canonicalize_domain(&dom).map_err(|err| ConfigError::Validation {
            field: "mail.allowed_domains".to_owned(),
            message: format!("invalid domain '{dom}': {err}"),
        })?;
        allowed_domains.push(canon);
    }
    let require_internal_when_pii = get_bool(sec, "require_internal_when_pii")?.unwrap_or(false);
    Ok(Some(MailCfg {
        tool,
        allowed_domains,
        require_internal_when_pii,
    }))
}

fn parse_web_section(
    doc: &TomlDoc,
    tools: &mut Vec<String>,
) -> Result<Option<WebCfg>, ConfigError> {
    let Some(sec) = doc.tables.get("web") else {
        return Ok(None);
    };
    check_allowed_keys(
        "web",
        sec,
        &["tool", "require_https", "allowed_hosts", "taint_untrusted"],
    )?;
    let tool = get_str(sec, "tool")?.unwrap_or_else(|| "web::fetch".to_owned());
    validate_qualified(&tool, "web.tool")?;
    push_unique(tools, tool.clone());
    let require_https = get_bool(sec, "require_https")?.unwrap_or(true);
    let allowed_hosts = get_str_list(sec, "allowed_hosts")?.unwrap_or_default();
    let taint_untrusted = get_bool(sec, "taint_untrusted")?.unwrap_or(true);
    Ok(Some(WebCfg {
        tool,
        require_https,
        allowed_hosts,
        taint_untrusted,
    }))
}

fn parse_limits(doc: &TomlDoc, tools: &mut Vec<String>) -> Result<Vec<LimitCfg>, ConfigError> {
    let Some(entries) = doc.array_tables.get("limits") else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        check_allowed_keys(
            "limits",
            entry,
            &[
                "tool",
                "max_count",
                "sum_field",
                "max_sum",
                "per",
                "scope",
                "message",
            ],
        )?;
        let tool = get_str(entry, "tool")?.ok_or_else(|| ConfigError::Validation {
            field: "limits.tool".to_owned(),
            message: "missing required 'tool' in [[limits]]".to_owned(),
        })?;
        validate_qualified(&tool, "limits.tool")?;
        push_unique(tools, tool.clone());

        let max_count = get_int(entry, "max_count")?;
        let sum_field = get_str(entry, "sum_field")?;
        let max_sum = get_str(entry, "max_sum")?;

        let kind = match (max_count, sum_field, max_sum) {
            (Some(c), None, None) => LimitKind::Count(c),
            (None, Some(field), Some(raw_sum)) => {
                FieldPath::parse(&field).map_err(|err| ConfigError::Validation {
                    field: "limits.sum_field".to_owned(),
                    message: err.to_string(),
                })?;
                let fx =
                    FixedI64::parse_decimal(&raw_sum).map_err(|err| ConfigError::Validation {
                        field: "limits.max_sum".to_owned(),
                        message: err.to_string(),
                    })?;
                let _ = BudgetDelta::try_new(fx).map_err(|_| ConfigError::Validation {
                    field: "limits.max_sum".to_owned(),
                    message: format!("max_sum '{raw_sum}' must be non-negative"),
                })?;
                LimitKind::Sum { field, max_sum: fx }
            }
            _ => {
                return Err(ConfigError::Validation {
                    field: "limits".to_owned(),
                    message: "specify either 'max_count' OR both 'sum_field' and 'max_sum'"
                        .to_owned(),
                });
            }
        };

        let per = get_str(entry, "per")?.unwrap_or_else(|| "session".to_owned());
        validate_window(&per)?;
        let scope = get_str(entry, "scope")?.unwrap_or_else(|| "session".to_owned());
        if !matches!(scope.as_str(), "session" | "principal" | "global") {
            return Err(ConfigError::Validation {
                field: "limits.scope".to_owned(),
                message: format!("expected 'session', 'principal', or 'global', got '{scope}'"),
            });
        }
        let message = get_str(entry, "message")?;
        out.push(LimitCfg {
            tool,
            kind,
            per,
            scope,
            message,
        });
    }
    Ok(out)
}

fn validate_window(per: &str) -> Result<(), ConfigError> {
    if per == "session" {
        return Ok(());
    }
    let Some(unit) = per.chars().last() else {
        return Err(ConfigError::Validation {
            field: "limits.per".to_owned(),
            message: "empty window".to_owned(),
        });
    };
    let digits = per.get(..per.len().saturating_sub(1)).unwrap_or("");
    if matches!(unit, 's' | 'm' | 'h' | 'd')
        && !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
        && digits.parse::<u64>().is_ok_and(|n| n > 0)
    {
        return Ok(());
    }
    Err(ConfigError::Validation {
        field: "limits.per".to_owned(),
        message: format!(
            "expected 'session' or duration like '30s', '15m', '1h', '7d'; got '{per}'"
        ),
    })
}

fn validate_qualified(ident: &str, field: &str) -> Result<(), ConfigError> {
    let parsed = QualifiedIdent::parse(ident).map_err(|err| ConfigError::Validation {
        field: field.to_owned(),
        message: format!("invalid identifier '{ident}': {err}"),
    })?;
    if parsed.to_string() == "sampling::createMessage" {
        return Err(ConfigError::Validation {
            field: field.to_owned(),
            message: "sampling::createMessage cannot be enabled via limes.toml shorthand"
                .to_owned(),
        });
    }
    Ok(())
}

fn check_allowed_keys(
    section: &str,
    map: &BTreeMap<String, (TomlValue, usize)>,
    allowed: &[&str],
) -> Result<(), ConfigError> {
    for (k, (_, line)) in map {
        if !allowed.contains(&k.as_str()) {
            return Err(ConfigError::UnknownKey {
                section: section.to_owned(),
                key: k.clone(),
                line: *line,
            });
        }
    }
    Ok(())
}

fn get_str(
    map: &BTreeMap<String, (TomlValue, usize)>,
    key: &str,
) -> Result<Option<String>, ConfigError> {
    match map.get(key) {
        None => Ok(None),
        Some((TomlValue::Str(s), _)) => Ok(Some(s.clone())),
        Some((_, line)) => Err(ConfigError::Validation {
            field: key.to_owned(),
            message: format!("line {line}: expected string"),
        }),
    }
}

fn get_bool(
    map: &BTreeMap<String, (TomlValue, usize)>,
    key: &str,
) -> Result<Option<bool>, ConfigError> {
    match map.get(key) {
        None => Ok(None),
        Some((TomlValue::Bool(b), _)) => Ok(Some(*b)),
        Some((_, line)) => Err(ConfigError::Validation {
            field: key.to_owned(),
            message: format!("line {line}: expected boolean"),
        }),
    }
}

fn get_int(
    map: &BTreeMap<String, (TomlValue, usize)>,
    key: &str,
) -> Result<Option<u64>, ConfigError> {
    match map.get(key) {
        None => Ok(None),
        Some((TomlValue::Int(n), _)) => Ok(Some(*n)),
        Some((_, line)) => Err(ConfigError::Validation {
            field: key.to_owned(),
            message: format!("line {line}: expected non-negative integer"),
        }),
    }
}

fn get_str_list(
    map: &BTreeMap<String, (TomlValue, usize)>,
    key: &str,
) -> Result<Option<Vec<String>>, ConfigError> {
    match map.get(key) {
        None => Ok(None),
        Some((TomlValue::StrList(list), _)) => Ok(Some(list.clone())),
        Some((_, line)) => Err(ConfigError::Validation {
            field: key.to_owned(),
            message: format!("line {line}: expected array of strings"),
        }),
    }
}

fn push_unique(items: &mut Vec<String>, candidate: String) {
    if !items.iter().any(|existing| existing == &candidate) {
        items.push(candidate);
    }
}

fn sanitize_ident(raw: &str, idx: usize) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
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

fn escape_limes(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

fn join_quoted(items: &[String]) -> String {
    items
        .iter()
        .map(|s| format!("\"{}\"", escape_limes(s)))
        .collect::<Vec<_>>()
        .join(", ")
}
