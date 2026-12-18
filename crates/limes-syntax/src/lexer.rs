//! Zero-panic single-pass lexical scanner for `.limes` v1.0.

use core::fmt;

use limes_types::{ConfidentialityLevel, FixedI64, IntegrityLevel};

use crate::ast::{BuiltinFn, Span};

/// Time unit suffix in sliding-window duration literals (`10s`, `5m`, `1h`, `7d`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DurationUnit {
    /// Seconds (`s`).
    Seconds,
    /// Minutes (`m`).
    Minutes,
    /// Hours (`h`).
    Hours,
    /// Days (`d`).
    Days,
}

impl DurationUnit {
    /// Multiplier converting the unit count into milliseconds, using checked `u64`.
    #[must_use]
    pub const fn to_millis(self, count: u64) -> Option<u64> {
        let factor = match self {
            Self::Seconds => 1_000_u64,
            Self::Minutes => 60_000_u64,
            Self::Hours => 3_600_000_u64,
            Self::Days => 86_400_000_u64,
        };
        count.checked_mul(factor)
    }
}

/// Lexical token category with value payload where applicable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenKind {
    // --- Keywords ---
    /// `policy`
    KwPolicy,
    /// `version`
    KwVersion,
    /// `default`
    KwDefault,
    /// `allow`
    KwAllow,
    /// `deny`
    KwDeny,
    /// `require_approval`
    KwRequireApproval,
    /// `pin_schemas`
    KwPinSchemas,
    /// `import`
    KwImport,
    /// `tool`
    KwTool,
    /// `resource`
    KwResource,
    /// `prompt`
    KwPrompt,
    /// `sampling`
    KwSampling,
    /// `allow_call`
    KwAllowCall,
    /// `clearance`
    KwClearance,
    /// `hydrate`
    KwHydrate,
    /// `fields`
    KwFields,
    /// `pattern`
    KwPattern,
    /// `secrets_auto`
    KwSecretsAuto,
    /// `compartment`
    KwCompartment,
    /// `compartments`
    KwCompartments,
    /// `has_compartment`
    KwHasCompartment,
    /// `on_result`
    KwOnResult,
    /// `on_error`
    KwOnError,
    /// `taint`
    KwTaint,
    /// `commit_history`
    KwCommitHistory,
    /// `mask`
    KwMask,
    /// `as`
    KwAs,
    /// `vault_token`
    KwVaultToken,
    /// `confidentiality`
    KwConfidentiality,
    /// `integrity`
    KwIntegrity,
    /// `rule`
    KwRule,
    /// `when`
    KwWhen,
    /// `message`
    KwMessage,
    /// `limit`
    KwLimit,
    /// `count`
    KwCount,
    /// `sum`
    KwSum,
    /// `per`
    KwPer,
    /// `scope`
    KwScope,
    /// `session`
    KwSession,
    /// `principal`
    KwPrincipal,
    /// `global`
    KwGlobal,
    /// `and`
    KwAnd,
    /// `or`
    KwOr,
    /// `not`
    KwNot,
    /// `in`
    KwIn,
    /// `called_before`
    KwCalledBefore,
    /// `has_vault_label`
    KwHasVaultLabel,

    // --- Typed Intrinsics & Constants ---
    /// Built-in semantic extractor function name.
    Builtin(BuiltinFn),
    /// Confidentiality constant (`PUBLIC`..`SECRET`).
    ConfConst(ConfidentialityLevel),
    /// Integrity constant (`UNTRUSTED`..`SYSTEM`).
    IntegConst(IntegrityLevel),
    /// Boolean literal (`true` / `false`).
    Bool(bool),
    /// Fixed-point $10^{-4}$ numeric literal (`100`, `100.00`, `-5.25`).
    Number(FixedI64),
    /// Sliding-window duration literal (`30s`, `15m`, `1h`, `7d`).
    Duration {
        /// Raw integer count.
        count: u64,
        /// Duration unit (`s`, `m`, `h`, `d`).
        unit: DurationUnit,
    },
    /// Unescaped string literal.
    Str(String),
    /// Identifier (`[A-Za-z_][A-Za-z0-9_-]*`).
    Ident(String),

    // --- Punctuation & Operators ---
    /// `{`
    LBrace,
    /// `}`
    RBrace,
    /// `(`
    LParen,
    /// `)`
    RParen,
    /// `[`
    LBracket,
    /// `]`
    RBracket,
    /// `[*]`
    BracketStar,
    /// `,`
    Comma,
    /// `.`
    Dot,
    /// `;`
    Semi,
    /// `::`
    ColonColon,
    /// `*`
    Star,
    /// `=`
    Assign,
    /// `==`
    EqEq,
    /// `!=`
    NotEq,
    /// `<`
    Lt,
    /// `<=`
    Le,
    /// `>`
    Gt,
    /// `>=`
    Ge,
    /// End of input stream.
    Eof,
}

/// Token paired with its byte [`Span`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    /// Lexical category and value.
    pub kind: TokenKind,
    /// Byte span in source.
    pub span: Span,
}

/// Structured lexical or syntactic error with line/column source snippet rendering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyntaxError {
    /// Diagnostic explanation.
    pub message: String,
    /// Offending byte span.
    pub span: Span,
    /// 1-based line number.
    pub line: usize,
    /// 1-based UTF-8 character column.
    pub column: usize,
    /// Formatted visual snippet with caret underline.
    pub snippet: String,
}

impl SyntaxError {
    /// Builds a [`SyntaxError`] with 1-based line/column coordinates and caret underline.
    #[must_use]
    pub fn from_source(source: &str, span: Span, message: impl Into<String>) -> Self {
        let clamped_start = core::cmp::min(span.start, source.len());
        let prefix = source.get(..clamped_start).unwrap_or("");
        let line = prefix.bytes().filter(|&b| b == b'\n').count() + 1;
        let line_start = prefix.rfind('\n').map_or(0, |idx| idx + 1);
        let col_slice = source.get(line_start..clamped_start).unwrap_or("");
        let column = col_slice.chars().count() + 1;

        let rest_from_line = source.get(line_start..).unwrap_or("");
        let line_text = rest_from_line
            .split('\n')
            .next()
            .unwrap_or("")
            .trim_end_matches('\r');

        let caret_len = core::cmp::max(1, span.end.saturating_sub(span.start));
        let pad = " ".repeat(column.saturating_sub(1));
        let carets = "^".repeat(core::cmp::min(caret_len, 40));
        let snippet = format!(
            "  --> line {line}:{column}\n   |\n{line:>3} | {line_text}\n   | {pad}{carets}"
        );

        Self {
            message: message.into(),
            span,
            line,
            column,
            snippet,
        }
    }
}

impl fmt::Display for SyntaxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "syntax error: {}", self.message)?;
        f.write_str(&self.snippet)
    }
}

impl std::error::Error for SyntaxError {}

/// Tokenizes a `.limes` source string into a vector of [`Token`]s ending with [`TokenKind::Eof`].
///
/// # Errors
/// Returns [`SyntaxError`] on invalid characters, malformed numbers/durations,
/// unterminated strings, or unterminated block comments.
pub fn tokenize(source: &str) -> Result<Vec<Token>, SyntaxError> {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut pos: usize = 0;
    let mut tokens = Vec::new();

    while pos < len {
        let b = byte_at(bytes, pos);

        // Skip ASCII whitespace
        if b.is_ascii_whitespace() {
            pos += 1;
            continue;
        }

        // Line comments `// ...`
        if b == b'/' && byte_at_opt(bytes, pos + 1) == Some(b'/') {
            pos += 2;
            while pos < len && byte_at(bytes, pos) != b'\n' {
                pos += 1;
            }
            continue;
        }

        // Block comments `/* ... */`
        if b == b'/' && byte_at_opt(bytes, pos + 1) == Some(b'*') {
            let start = pos;
            pos += 2;
            let mut closed = false;
            while pos + 1 < len {
                if byte_at(bytes, pos) == b'*' && byte_at(bytes, pos + 1) == b'/' {
                    pos += 2;
                    closed = true;
                    break;
                }
                pos += 1;
            }
            if !closed {
                return Err(SyntaxError::from_source(
                    source,
                    Span::new(start, len),
                    "unterminated block comment '/*'",
                ));
            }
            continue;
        }

        let start = pos;

        // Multi-char punctuation & operators
        if b == b'['
            && byte_at_opt(bytes, pos + 1) == Some(b'*')
            && byte_at_opt(bytes, pos + 2) == Some(b']')
        {
            pos += 3;
            tokens.push(Token {
                kind: TokenKind::BracketStar,
                span: Span::new(start, pos),
            });
            continue;
        }
        if b == b':' && byte_at_opt(bytes, pos + 1) == Some(b':') {
            pos += 2;
            tokens.push(Token {
                kind: TokenKind::ColonColon,
                span: Span::new(start, pos),
            });
            continue;
        }
        if b == b'=' && byte_at_opt(bytes, pos + 1) == Some(b'=') {
            pos += 2;
            tokens.push(Token {
                kind: TokenKind::EqEq,
                span: Span::new(start, pos),
            });
            continue;
        }
        if b == b'!' && byte_at_opt(bytes, pos + 1) == Some(b'=') {
            pos += 2;
            tokens.push(Token {
                kind: TokenKind::NotEq,
                span: Span::new(start, pos),
            });
            continue;
        }
        if b == b'<' && byte_at_opt(bytes, pos + 1) == Some(b'=') {
            pos += 2;
            tokens.push(Token {
                kind: TokenKind::Le,
                span: Span::new(start, pos),
            });
            continue;
        }
        if b == b'>' && byte_at_opt(bytes, pos + 1) == Some(b'=') {
            pos += 2;
            tokens.push(Token {
                kind: TokenKind::Ge,
                span: Span::new(start, pos),
            });
            continue;
        }

        // Single-char punctuation
        let single = match b {
            b'{' => Some(TokenKind::LBrace),
            b'}' => Some(TokenKind::RBrace),
            b'(' => Some(TokenKind::LParen),
            b')' => Some(TokenKind::RParen),
            b'[' => Some(TokenKind::LBracket),
            b']' => Some(TokenKind::RBracket),
            b',' => Some(TokenKind::Comma),
            b'.' => Some(TokenKind::Dot),
            b';' => Some(TokenKind::Semi),
            b'*' => Some(TokenKind::Star),
            b'=' => Some(TokenKind::Assign),
            b'<' => Some(TokenKind::Lt),
            b'>' => Some(TokenKind::Gt),
            _ => None,
        };
        if let Some(kind) = single {
            pos += 1;
            tokens.push(Token {
                kind,
                span: Span::new(start, pos),
            });
            continue;
        }

        // String literal `"..."`
        if b == b'"' {
            pos += 1;
            let mut decoded = String::new();
            let mut terminated = false;
            while pos < len {
                let rest = source.get(pos..).unwrap_or("");
                let Some(ch) = rest.chars().next() else {
                    break;
                };
                pos += ch.len_utf8();
                match ch {
                    '"' => {
                        terminated = true;
                        break;
                    }
                    '\n' | '\r' => {
                        return Err(SyntaxError::from_source(
                            source,
                            Span::new(start, pos),
                            "unterminated string literal across newline",
                        ));
                    }
                    '\\' => {
                        let esc_rest = source.get(pos..).unwrap_or("");
                        let Some(esc) = esc_rest.chars().next() else {
                            return Err(SyntaxError::from_source(
                                source,
                                Span::new(start, pos),
                                "unterminated escape sequence in string literal",
                            ));
                        };
                        pos += esc.len_utf8();
                        match esc {
                            '"' => decoded.push('"'),
                            '\\' => decoded.push('\\'),
                            'n' => decoded.push('\n'),
                            'r' => decoded.push('\r'),
                            't' => decoded.push('\t'),
                            other => {
                                return Err(SyntaxError::from_source(
                                    source,
                                    Span::new(start, pos),
                                    format!("unsupported string escape '\\{other}'"),
                                ));
                            }
                        }
                    }
                    normal => decoded.push(normal),
                }
            }
            if !terminated {
                return Err(SyntaxError::from_source(
                    source,
                    Span::new(start, len),
                    "unterminated string literal",
                ));
            }
            tokens.push(Token {
                kind: TokenKind::Str(decoded),
                span: Span::new(start, pos),
            });
            continue;
        }

        // Numeric literal or duration literal (`100`, `-50.25`, `1h`, `30s`)
        if b.is_ascii_digit()
            || (b == b'-' && byte_at_opt(bytes, pos + 1).is_some_and(|n| n.is_ascii_digit()))
        {
            let is_neg = b == b'-';
            if is_neg {
                pos += 1;
            }
            while pos < len && byte_at(bytes, pos).is_ascii_digit() {
                pos += 1;
            }

            let mut has_dot = false;
            if byte_at_opt(bytes, pos) == Some(b'.')
                && byte_at_opt(bytes, pos + 1).is_some_and(|n| n.is_ascii_digit())
            {
                has_dot = true;
                pos += 1;
                while pos < len && byte_at(bytes, pos).is_ascii_digit() {
                    pos += 1;
                }
            }

            // Check duration suffix (`s`, `m`, `h`, `d`) on unsigned integers
            if !is_neg
                && !has_dot
                && let Some(unit_byte) = byte_at_opt(bytes, pos)
                && matches!(unit_byte, b's' | b'm' | b'h' | b'd')
                && !byte_at_opt(bytes, pos + 1).is_some_and(is_ident_continue)
            {
                let num_slice = source.get(start..pos).unwrap_or("0");
                pos += 1;
                let span = Span::new(start, pos);
                let count = num_slice.parse::<u64>().map_err(|_| {
                    SyntaxError::from_source(source, span, "duration integer overflow")
                })?;
                if count == 0 {
                    return Err(SyntaxError::from_source(
                        source,
                        span,
                        "sliding window duration must be greater than zero",
                    ));
                }
                let unit = match unit_byte {
                    b's' => DurationUnit::Seconds,
                    b'm' => DurationUnit::Minutes,
                    b'h' => DurationUnit::Hours,
                    _ => DurationUnit::Days,
                };
                if unit.to_millis(count).is_none() {
                    return Err(SyntaxError::from_source(
                        source,
                        span,
                        "sliding window duration overflows u64 milliseconds",
                    ));
                }
                tokens.push(Token {
                    kind: TokenKind::Duration { count, unit },
                    span,
                });
                continue;
            }

            let span = Span::new(start, pos);
            let raw_num = source.get(start..pos).unwrap_or("");
            let fixed = FixedI64::parse_decimal(raw_num)
                .map_err(|err| SyntaxError::from_source(source, span, err.to_string()))?;
            tokens.push(Token {
                kind: TokenKind::Number(fixed),
                span,
            });
            continue;
        }

        // Identifiers & Keywords (`[A-Za-z_][A-Za-z0-9_-]*`)
        if b.is_ascii_alphabetic() || b == b'_' {
            pos += 1;
            while pos < len && is_ident_continue(byte_at(bytes, pos)) {
                pos += 1;
            }
            let span = Span::new(start, pos);
            let word = source.get(start..pos).unwrap_or("");
            let kind = classify_word(word);
            tokens.push(Token { kind, span });
            continue;
        }

        // Unrecognized byte
        let bad_char = source
            .get(pos..)
            .and_then(|s| s.chars().next())
            .unwrap_or('?');
        let end = pos + bad_char.len_utf8();
        return Err(SyntaxError::from_source(
            source,
            Span::new(pos, end),
            format!("unexpected character '{bad_char}'"),
        ));
    }

    tokens.push(Token {
        kind: TokenKind::Eof,
        span: Span::new(len, len),
    });
    Ok(tokens)
}

const fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn byte_at(bytes: &[u8], idx: usize) -> u8 {
    bytes.get(idx).copied().unwrap_or(0)
}

fn byte_at_opt(bytes: &[u8], idx: usize) -> Option<u8> {
    bytes.get(idx).copied()
}

fn classify_word(word: &str) -> TokenKind {
    match word {
        "policy" => TokenKind::KwPolicy,
        "version" => TokenKind::KwVersion,
        "default" => TokenKind::KwDefault,
        "allow" => TokenKind::KwAllow,
        "deny" => TokenKind::KwDeny,
        "require_approval" => TokenKind::KwRequireApproval,
        "pin_schemas" => TokenKind::KwPinSchemas,
        "import" => TokenKind::KwImport,
        "tool" => TokenKind::KwTool,
        "resource" => TokenKind::KwResource,
        "prompt" => TokenKind::KwPrompt,
        "sampling" => TokenKind::KwSampling,
        "allow_call" => TokenKind::KwAllowCall,
        "clearance" => TokenKind::KwClearance,
        "hydrate" => TokenKind::KwHydrate,
        "fields" => TokenKind::KwFields,
        "pattern" => TokenKind::KwPattern,
        "secrets_auto" => TokenKind::KwSecretsAuto,
        "compartment" => TokenKind::KwCompartment,
        "compartments" => TokenKind::KwCompartments,
        "has_compartment" => TokenKind::KwHasCompartment,
        "on_result" => TokenKind::KwOnResult,
        "on_error" => TokenKind::KwOnError,
        "taint" => TokenKind::KwTaint,
        "commit_history" => TokenKind::KwCommitHistory,
        "mask" => TokenKind::KwMask,
        "as" => TokenKind::KwAs,
        "vault_token" => TokenKind::KwVaultToken,
        "confidentiality" => TokenKind::KwConfidentiality,
        "integrity" => TokenKind::KwIntegrity,
        "rule" => TokenKind::KwRule,
        "when" => TokenKind::KwWhen,
        "message" => TokenKind::KwMessage,
        "limit" => TokenKind::KwLimit,
        "count" => TokenKind::KwCount,
        "sum" => TokenKind::KwSum,
        "per" => TokenKind::KwPer,
        "scope" => TokenKind::KwScope,
        "session" => TokenKind::KwSession,
        "principal" => TokenKind::KwPrincipal,
        "global" => TokenKind::KwGlobal,
        "and" => TokenKind::KwAnd,
        "or" => TokenKind::KwOr,
        "not" => TokenKind::KwNot,
        "in" => TokenKind::KwIn,
        "called_before" => TokenKind::KwCalledBefore,
        "has_vault_label" => TokenKind::KwHasVaultLabel,
        "true" => TokenKind::Bool(true),
        "false" => TokenKind::Bool(false),
        "PUBLIC" => TokenKind::ConfConst(ConfidentialityLevel::Public),
        "INTERNAL" => TokenKind::Ident("INTERNAL".to_owned()), // Disambiguated in parser (`Conf` vs `Integ` both have `INTERNAL`!)
        "CONFIDENTIAL" => TokenKind::ConfConst(ConfidentialityLevel::Confidential),
        "PII" => TokenKind::ConfConst(ConfidentialityLevel::Pii),
        "SECRET" => TokenKind::ConfConst(ConfidentialityLevel::Secret),
        "UNTRUSTED" => TokenKind::IntegConst(IntegrityLevel::Untrusted),
        "EXTERNAL_VERIFIED" => TokenKind::IntegConst(IntegrityLevel::ExternalVerified),
        "TRUSTED_USER" => TokenKind::IntegConst(IntegrityLevel::TrustedUser),
        "SYSTEM" => TokenKind::IntegConst(IntegrityLevel::System),
        "email_domains" => TokenKind::Builtin(BuiltinFn::EmailDomains),
        "url_host" => TokenKind::Builtin(BuiltinFn::UrlHost),
        "url_scheme" => TokenKind::Builtin(BuiltinFn::UrlScheme),
        "canonical_path" => TokenKind::Builtin(BuiltinFn::CanonicalPath),
        "path_within" => TokenKind::Builtin(BuiltinFn::PathWithin),
        "starts_with" => TokenKind::Builtin(BuiltinFn::StartsWith),
        "ends_with" => TokenKind::Builtin(BuiltinFn::EndsWith),
        "matches" => TokenKind::Builtin(BuiltinFn::Matches),
        "len" => TokenKind::Builtin(BuiltinFn::Len),
        "shell_commands" => TokenKind::Builtin(BuiltinFn::ShellCommands),
        "shell_no_subshell" => TokenKind::Builtin(BuiltinFn::ShellNoSubshell),
        "shell_no_network" => TokenKind::Builtin(BuiltinFn::ShellNoNetwork),
        "shell_paths_within" => TokenKind::Builtin(BuiltinFn::ShellPathsWithin),
        "shell_no_secret_exposure" => TokenKind::Builtin(BuiltinFn::ShellNoSecretExposure),
        "in_trusted_text" => TokenKind::Builtin(BuiltinFn::InTrustedText),
        "arg_present" => TokenKind::Builtin(BuiltinFn::ArgPresent),
        "path_is_secret" => TokenKind::Builtin(BuiltinFn::PathIsSecret),
        "path_is_control_plane" => TokenKind::Builtin(BuiltinFn::PathIsControlPlane),
        "sql_is_readonly" => TokenKind::Builtin(BuiltinFn::SqlIsReadOnly),
        "url_is_public_host" => TokenKind::Builtin(BuiltinFn::UrlIsPublicHost),
        "windows_path_within" => TokenKind::Builtin(BuiltinFn::WindowsPathWithin),
        "powershell_safe" => TokenKind::Builtin(BuiltinFn::PowershellSafe),
        other => TokenKind::Ident(other.to_owned()),
    }
}
