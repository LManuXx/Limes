//! Strongly-typed Abstract Syntax Tree (AST) and source span definitions for `.limes` v1.0.

use limes_types::{
    BudgetScope, CapabilityKind, ConfidentialityLevel, DefaultPosture, FieldPath, FixedI64,
    IntegrityLevel, QualifiedIdent, WindowSpec,
};

/// Byte-offset range `[start, end)` within a `.limes` source buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Span {
    /// Inclusive start byte index.
    pub start: usize,
    /// Exclusive end byte index.
    pub end: usize,
}

impl Span {
    /// Creates a new [`Span`].
    #[must_use]
    pub const fn new(start: usize, end: usize) -> Self {
        Self { start, end }
    }

    /// Merges two spans into their bounding span.
    #[must_use]
    pub fn merge(self, other: Self) -> Self {
        Self {
            start: core::cmp::min(self.start, other.start),
            end: core::cmp::max(self.end, other.end),
        }
    }
}

/// Root AST node representing a parsed `.limes` policy file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyFile {
    /// Policy identifier (`policy SupportAgentGuard`).
    pub name: String,
    /// Optional semantic version string (`version "1.0"`).
    pub version: Option<String>,
    /// Policy-level header directives (`default`, `pin_schemas`, `import`).
    pub headers: Vec<HeaderStmt>,
    /// Capability, rule, and limit declarations.
    pub declarations: Vec<DeclStmt>,
    /// Full source span.
    pub span: Span,
}

/// Top-level header directive inside a `policy` block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeaderStmt {
    /// `default deny` or `default allow`.
    DefaultPosture {
        /// Configured fallback posture.
        posture: DefaultPosture,
        /// Source span.
        span: Span,
    },
    /// `pin_schemas true | false`.
    PinSchemas {
        /// Whether MCP `limes.lock` JCS schema pinning is enforced.
        enabled: bool,
        /// Source span.
        span: Span,
    },
    /// `import "path/to/module.limes"`.
    Import {
        /// Relative module path string.
        path: String,
        /// Source span.
        span: Span,
    },
}

/// Top-level policy body declaration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeclStmt {
    /// Capability specification (`tool`, `resource`, `prompt`, `sampling`).
    Capability(CapabilityDecl),
    /// Named conditional verdict rule (`rule Name { ... }`).
    Rule(RuleDecl),
    /// Stateful rate/count or cumulative `sum` limit (`limit ...`).
    Limit(LimitDecl),
}

/// Declaration governing a capability (`tool crm::get_customer { ... }`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityDecl {
    /// Capability category.
    pub kind: CapabilityKind,
    /// Server-qualified or local target identifier.
    pub target: QualifiedIdent,
    /// Inner capability clauses.
    pub clauses: Vec<CapabilityClause>,
    /// Source span.
    pub span: Span,
}

/// Clause inside a [`CapabilityDecl`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CapabilityClause {
    /// `allow_call` or `allow_call when <expr>`.
    AllowCall {
        /// Optional guard condition.
        condition: Option<Expr>,
        /// Source span.
        span: Span,
    },
    /// `clearance confidentiality = ..., integrity = ...`.
    Clearance {
        /// Required sink clearance specification.
        spec: LatticeSpec,
        /// Source span.
        span: Span,
    },
    /// `hydrate fields ["destination_iban", ...]`.
    HydrateFields {
        /// Exact scalar argument field names eligible for vault detokenization.
        fields: Vec<String>,
        /// Source span.
        span: Span,
    },
    /// `on_result { ... }` effects executed on non-error responses.
    OnResult {
        /// Ordered post-execution effects.
        effects: Vec<EffectStmt>,
        /// Source span.
        span: Span,
    },
    /// `on_error { ... }` effects executed on upstream error responses.
    OnError {
        /// Ordered error-handling effects.
        effects: Vec<EffectStmt>,
        /// Source span.
        span: Span,
    },
}

/// Effect statement inside `on_result` or `on_error`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EffectStmt {
    /// `taint confidentiality = ..., integrity = ...`.
    Taint {
        /// Ambient context lattice update.
        spec: LatticeSpec,
        /// Source span.
        span: Span,
    },
    /// `commit_history` or `commit_history when <expr>`.
    CommitHistory {
        /// Optional result predicate gating `called_before` bit activation.
        condition: Option<Expr>,
        /// Source span.
        span: Span,
    },
    /// `mask fields [...] as vault_token(SECRET)` or `mask pattern "..." as vault_token(...)`.
    Mask {
        /// Field path list or regex selector.
        selector: MaskSelector,
        /// Confidentiality label bound to the generated symbolic vault token.
        vault_level: ConfidentialityLevel,
        /// Source span.
        span: Span,
    },
}

/// Selector specifying which output values are masked into the Proxy Vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MaskSelector {
    /// Structured JSON paths (`fields ["iban", "cards[*].pan"]`).
    Fields(Vec<FieldPath>),
    /// Linear regular expression pattern (`pattern "ES[0-9]{22}"`).
    Pattern(String),
    /// Deterministic free-text secret scanner (`secrets_auto`: known prefixes, PEM, JWT, high entropy).
    SecretsAuto,
}

/// Partial or full specification of Confidentiality, Integrity, and Compartment coordinates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LatticeSpec {
    /// Optional confidentiality coordinate.
    pub confidentiality: Option<ConfidentialityLevel>,
    /// Optional integrity coordinate.
    pub integrity: Option<IntegrityLevel>,
    /// Optional departmental/source compartment names (`compartment = "web_docs"`).
    pub compartments: Vec<String>,
    /// Source span.
    pub span: Span,
}

/// Verdict declared by a `rule` statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RuleVerdict {
    /// `allow`
    Allow,
    /// `require_approval`
    RequireApproval,
    /// `deny`
    Deny,
}

/// Conditional policy rule (`rule BlockExternalPii { deny tool mail::send(...) when ... }`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleDecl {
    /// Unique rule identifier.
    pub name: String,
    /// Triggered verdict if matched.
    pub verdict: RuleVerdict,
    /// Optional explicit capability kind (`None` defaults to `CapabilityKind::Tool`).
    pub kind: Option<CapabilityKind>,
    /// Target capability pattern (`ns::tool` or `ns::*`).
    pub target: QualifiedIdent,
    /// Optional positional parameter names declared for readability/binding.
    pub params: Vec<String>,
    /// Optional boolean guard (`None` means unconditional match on `target`).
    pub condition: Option<Expr>,
    /// Optional human/LLM violation message.
    pub message: Option<String>,
    /// Source span.
    pub span: Span,
}

/// Stateful budget or rate limit declaration (`limit count(...) <= N per ...`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LimitDecl {
    /// Tracked metric (`count` vs. `sum`).
    pub metric: LimitMetric,
    /// Upper ceiling in fixed-point $10^{-4}$ units.
    pub ceiling: FixedI64,
    /// Session or sliding temporal window.
    pub window: WindowSpec,
    /// Isolation scope (`session`, `principal`, `global`).
    pub scope: BudgetScope,
    /// Optional filter guard condition.
    pub condition: Option<Expr>,
    /// Optional violation message.
    pub message: Option<String>,
    /// Source span.
    pub span: Span,
}

/// Metric accumulated by a [`LimitDecl`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LimitMetric {
    /// Invocation count (`count(crm::get_customer)`).
    Count(QualifiedIdent),
    /// Fixed-point field sum (`sum(banking::sepa_payout.amount)`).
    Sum {
        /// Target capability.
        target: QualifiedIdent,
        /// Numeric JSON field path (supports `[*]`).
        field: FieldPath,
    },
}

/// Loop-free guard expression node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expr {
    /// Logical binary connective (`and`, `or`).
    Logical {
        /// Left-hand boolean subexpression.
        left: Box<Self>,
        /// Connective operator.
        op: LogicalOp,
        /// Right-hand boolean subexpression.
        right: Box<Self>,
        /// Source span.
        span: Span,
    },
    /// Logical negation (`not <expr>`).
    Not {
        /// Negated boolean subexpression.
        inner: Box<Self>,
        /// Source span.
        span: Span,
    },
    /// Relational comparison (`a == b`, `a >= b`, etc.).
    Compare {
        /// Left operand.
        left: Box<Self>,
        /// Relational operator.
        op: CompOp,
        /// Right operand.
        right: Box<Self>,
        /// Source span.
        span: Span,
    },
    /// Finite set inclusion (`operand in [lit1, lit2, ...]`).
    InList {
        /// Tested expression (scalar or `email_domains(...)` set).
        operand: Box<Self>,
        /// Allowed literal set.
        list: Vec<Literal>,
        /// Source span.
        span: Span,
    },
    /// Ambient session confidentiality (`session.confidentiality`).
    SessionConfidentiality(Span),
    /// Ambient session integrity (`session.integrity`).
    SessionIntegrity(Span),
    /// Ambient session compartment membership (`session.has_compartment("web_docs")`).
    SessionHasCompartment {
        /// Compartment name.
        name: String,
        /// Source span.
        span: Span,
    },
    /// Temporal prerequisite check (`called_before(ns::tool)`).
    CalledBefore {
        /// Required prior capability.
        target: QualifiedIdent,
        /// Source span.
        span: Span,
    },
    /// Symbolic vault label inspection (`has_vault_label(field, SECRET)`).
    HasVaultLabel {
        /// Argument field path.
        field: FieldPath,
        /// Tested confidentiality level.
        level: ConfidentialityLevel,
        /// Source span.
        span: Span,
    },
    /// Built-in semantic extractor or string predicate call.
    BuiltinCall {
        /// Intrinsic function identifier.
        func: BuiltinFn,
        /// Positional argument expressions.
        args: Vec<Self>,
        /// Source span.
        span: Span,
    },
    /// Payload JSON field reference (`to`, `user.email`, `items[*].price`).
    Field(FieldPath, Span),
    /// Constant scalar literal.
    Lit(Literal, Span),
}

impl Expr {
    /// Returns the source [`Span`] of this expression.
    #[must_use]
    pub const fn span(&self) -> Span {
        match self {
            Self::Logical { span, .. }
            | Self::Not { span, .. }
            | Self::Compare { span, .. }
            | Self::InList { span, .. }
            | Self::SessionConfidentiality(span)
            | Self::SessionIntegrity(span)
            | Self::SessionHasCompartment { span, .. }
            | Self::CalledBefore { span, .. }
            | Self::HasVaultLabel { span, .. }
            | Self::BuiltinCall { span, .. }
            | Self::Field(_, span)
            | Self::Lit(_, span) => *span,
        }
    }
}

/// Boolean logical operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LogicalOp {
    /// Conjunction (`and`).
    And,
    /// Disjunction (`or`).
    Or,
}

/// Relational comparison operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CompOp {
    /// `==`
    Eq,
    /// `!=`
    Ne,
    /// `<`
    Lt,
    /// `<=`
    Le,
    /// `>`
    Gt,
    /// `>=`
    Ge,
}

/// Built-in canonical extractor or total helper function in `.limes` v1.0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BuiltinFn {
    /// `email_domains(str)` -> `DomainSet`
    EmailDomains,
    /// `url_host(str)` -> `String`
    UrlHost,
    /// `url_scheme(str)` -> `String`
    UrlScheme,
    /// `canonical_path(str)` -> `String`
    CanonicalPath,
    /// `path_within(path, root)` -> `Bool`
    PathWithin,
    /// `starts_with(str, prefix)` -> `Bool`
    StartsWith,
    /// `ends_with(str, suffix)` -> `Bool`
    EndsWith,
    /// `matches(str, linear_regex)` -> `Bool`
    Matches,
    /// `len(str_or_array)` -> `FixedNum`
    Len,
    /// `shell_commands(cmd)` -> `CommandSet` (paired with `in [...]`)
    ShellCommands,
    /// `shell_no_subshell(cmd)` -> `Bool`
    ShellNoSubshell,
    /// `shell_no_network(cmd)` -> `Bool`
    ShellNoNetwork,
    /// `shell_paths_within(cmd, root)` -> `Bool`
    ShellPathsWithin,
    /// `shell_no_secret_exposure(cmd)` -> `Bool`
    ShellNoSecretExposure,
    /// `in_trusted_text(value)` -> `Bool`. True when the value is a bounded token
    /// of the host-supplied user text on the envelope.
    InTrustedText,
    /// `arg_present(field)` -> `Bool`. True when the tool argument is a single scalar.
    /// A missing field is false, not an evaluation error.
    ArgPresent,
    /// `path_is_secret(path)` -> `Bool`. Canonical case-insensitive secret/key path check.
    PathIsSecret,
    /// `path_is_control_plane(path)` -> `Bool`. True when `path` targets `.limes/`, `.cursor/`, `.claude/`, `.git/hooks/`, or `.github/workflows/`.
    PathIsControlPlane,
    /// `sql_is_readonly(sql)` -> `Bool`. Pure-Rust SQL lexer/AST read-only query verifier.
    SqlIsReadOnly,
    /// `url_is_public_host(url)` -> `Bool`. Canonical anti-SSRF host/CIDR verifier.
    UrlIsPublicHost,
    /// `windows_path_within(path, root)` -> `Bool`. Canonical Windows drive-path sandbox check defeating UNC/ADS/reserved DOS names.
    WindowsPathWithin,
    /// `powershell_safe(cmd)` -> `Bool`. Pure-Rust PowerShell & `cmd.exe` command analyzer.
    PowershellSafe,
}

impl BuiltinFn {
    /// Canonical `.limes` function name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EmailDomains => "email_domains",
            Self::UrlHost => "url_host",
            Self::UrlScheme => "url_scheme",
            Self::CanonicalPath => "canonical_path",
            Self::PathWithin => "path_within",
            Self::StartsWith => "starts_with",
            Self::EndsWith => "ends_with",
            Self::Matches => "matches",
            Self::Len => "len",
            Self::ShellCommands => "shell_commands",
            Self::ShellNoSubshell => "shell_no_subshell",
            Self::ShellNoNetwork => "shell_no_network",
            Self::ShellPathsWithin => "shell_paths_within",
            Self::ShellNoSecretExposure => "shell_no_secret_exposure",
            Self::InTrustedText => "in_trusted_text",
            Self::ArgPresent => "arg_present",
            Self::PathIsSecret => "path_is_secret",
            Self::PathIsControlPlane => "path_is_control_plane",
            Self::SqlIsReadOnly => "sql_is_readonly",
            Self::UrlIsPublicHost => "url_is_public_host",
            Self::WindowsPathWithin => "windows_path_within",
            Self::PowershellSafe => "powershell_safe",
        }
    }
}

/// Constant literal value in `.limes` expressions.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Literal {
    /// UTF-8 string literal.
    Str(String),
    /// Fixed-point $10^{-4}$ number literal.
    Number(FixedI64),
    /// Boolean literal (`true` / `false`).
    Bool(bool),
    /// Confidentiality lattice constant (`PUBLIC`..`SECRET`).
    Conf(ConfidentialityLevel),
    /// Integrity lattice constant (`UNTRUSTED`..`SYSTEM`).
    Integ(IntegrityLevel),
}
