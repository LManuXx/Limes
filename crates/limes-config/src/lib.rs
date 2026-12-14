//! Fail-closed translator from human-friendly `limes.toml` files into
//! canonical, formally verified `.limes` policies (M7.3).

mod emit;
mod parser;

pub use emit::compile_toml_to_limes;

/// Error returned while parsing, validating, or verifying a `limes.toml` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    /// Lexical or syntactic error in the TOML input.
    Parse {
        /// 1-based line number.
        line: usize,
        /// Human-readable reason.
        message: String,
    },
    /// Unknown `[section]` rejected fail-closed.
    UnknownSection(String),
    /// Unknown key inside a section rejected fail-closed (prevents security typos).
    UnknownKey {
        /// Section name.
        section: String,
        /// Unrecognized key name.
        key: String,
        /// 1-based line number.
        line: usize,
    },
    /// Semantic validation error on a configuration field.
    Validation {
        /// Dotted field name (`section.key`).
        field: String,
        /// Human-readable reason.
        message: String,
    },
    /// Generated `.limes` failed compilation or `verify_efa_program`.
    Verification(String),
}

impl core::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Parse { line, message } => {
                write!(f, "limes.toml parse error at line {line}: {message}")
            }
            Self::UnknownSection(sec) => write!(f, "limes.toml unknown section '[{sec}]'"),
            Self::UnknownKey { section, key, line } => {
                write!(
                    f,
                    "limes.toml unknown key '{key}' in '[{section}]' at line {line}"
                )
            }
            Self::Validation { field, message } => {
                write!(f, "limes.toml invalid '{field}': {message}")
            }
            Self::Verification(msg) => write!(f, "limes.toml verification failed: {msg}"),
        }
    }
}

impl std::error::Error for ConfigError {}

#[cfg(test)]
#[allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]
mod tests {
    use super::*;

    #[test]
    fn compiles_full_limes_toml_to_verified_policy() {
        let toml = r#"
[policy]
name = "DevWorkspace"
version = "1.0"
default = "deny"
pin_schemas = true

[allow]
tools = ["fs::read", "fs::write", "shell::exec", "crm::get_customer", "mail::send"]
resources = ["docs::readme"]

[paths]
tools = ["fs::read", "fs::write"]
root = "/workspace"
deny_sensitive_dotfiles = true

[shell]
tool = "shell::exec"
allow_commands = ["git", "cargo", "rg"]
no_subshell = true
no_network = true
paths_within = "/workspace"

[mail]
tool = "mail::send"
allowed_domains = ["miempresa.com"]
require_internal_when_pii = true

[secrets]
auto_mask_tools = ["fs::read", "shell::exec"]
pii_taint_tools = ["crm::get_customer"]
mask_fields = { "crm::get_customer" = ["iban", "cards[*].pan"] }

[[limits]]
tool = "shell::exec"
max_count = 40
per = "session"
message = "Shell limit exceeded."
"#;
        let limes = compile_toml_to_limes(toml).unwrap();
        assert!(limes.contains("policy DevWorkspace"));
        assert!(limes.contains("default deny"));
        assert!(limes.contains("mask secrets_auto as vault_token(SECRET)"));
        assert!(limes.contains("shell_commands(cmd) in [\"git\", \"cargo\", \"rg\"]"));
        assert!(limes.contains("path_within(path, \"/workspace\")"));
    }

    #[test]
    fn rejects_unknown_keys_and_security_typos_fail_closed() {
        // Typo `alowed_domains` must never be silently ignored:
        let bad_typo = r#"
[mail]
tool = "mail::send"
alowed_domains = ["miempresa.com"]
"#;
        assert!(matches!(
            compile_toml_to_limes(bad_typo),
            Err(ConfigError::UnknownKey { .. })
        ));

        // Root `/` sandbox is refused:
        let root_escape = r#"
[paths]
tools = ["fs::read"]
root = "/"
"#;
        assert!(matches!(
            compile_toml_to_limes(root_escape),
            Err(ConfigError::Validation { .. })
        ));

        // Injection attempt in policy name or tool identifier is refused:
        let injection = r#"
[policy]
name = "Good { default allow }"
"#;
        assert!(matches!(
            compile_toml_to_limes(injection),
            Err(ConfigError::Validation { .. })
        ));

        // Negative sum limit is refused:
        let neg_sum = r#"
[[limits]]
tool = "banking::pay"
sum_field = "amount"
max_sum = "-100.00"
per = "1h"
scope = "principal"
"#;
        assert!(matches!(
            compile_toml_to_limes(neg_sum),
            Err(ConfigError::Validation { .. })
        ));
    }
}
