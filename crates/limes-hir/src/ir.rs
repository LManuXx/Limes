//! Validated High-level Intermediate Representation (HIR) data structures.

use limes_extractors::LinearRegex;
use limes_syntax::{CompOp, LogicalOp, Span};
use limes_types::{
    BudgetDelta, BudgetScope, CapabilityKind, CompartmentMask, ConfidentialityLevel,
    DefaultPosture, FieldPath, FixedI64, IntegrityLevel, QualifiedIdent, SecurityLabel, Verdict,
    WindowSpec,
};

/// Fully resolved, typechecked, and canonicalized `.limes` policy ready for
/// lowering to an Extended Finite Automaton (`limes-efa`).
#[derive(Debug, Clone)]
pub struct HirPolicy {
    /// Policy name.
    pub name: String,
    /// Optional policy version string.
    pub version: Option<String>,
    /// Effective fallback posture (`DefaultPosture::Deny` if omitted).
    pub default_posture: DefaultPosture,
    /// Whether `limes.lock` MCP schema pinning is active (`true` by default).
    pub pin_schemas: bool,
    /// Ordered compartment names mapped deterministically to bit indices `0..32`.
    pub compartment_names: Vec<String>,
    /// Consolidated capability specifications.
    pub capabilities: Vec<HirCapability>,
    /// Typechecked conditional verdict rules.
    pub rules: Vec<HirRule>,
    /// Validated non-negative budget and rate limits.
    pub limits: Vec<HirLimit>,
}

/// Consolidated semantic specification of a capability (`tool`, `resource`, `prompt`, `sampling`).
#[derive(Debug, Clone)]
pub struct HirCapability {
    /// Capability category.
    pub kind: CapabilityKind,
    /// Qualified target pattern (`ns::tool` or `ns::*`).
    pub target: QualifiedIdent,
    /// Authorization clauses (`empty` means not explicitly `allow_call`-ed here;
    /// `Some(None)` inside the vec means unconditional `allow_call`).
    pub allow_conditions: Vec<Option<HirExpr>>,
    /// Explicit sink clearance ($\ell^{\text{req}} = (c^{\max}, i^{\min})$) if declared.
    pub explicit_clearance: Option<SecurityLabel>,
    /// Exact scalar JSON argument fields eligible for symbolic vault hydration.
    pub hydrated_fields: Vec<String>,
    /// Effects applied on successful upstream response (`!is_error`).
    pub on_result: HirEffects,
    /// Effects applied on upstream error response (`is_error`).
    pub on_error: HirEffects,
    /// Declaration span.
    pub span: Span,
}

/// Validated post-invocation effect bundle (`on_result` or `on_error`).
#[derive(Debug, Clone, Default)]
pub struct HirEffects {
    /// Optional ambient confidentiality taint applied to open context.
    pub taint_conf: Option<ConfidentialityLevel>,
    /// Optional ambient integrity taint applied to open context.
    pub taint_integ: Option<IntegrityLevel>,
    /// Compartment bitmask unioned into the ambient context label.
    pub taint_compartments: CompartmentMask,
    /// Whether this phase commits `called_before` history (`None` = default on `on_result`,
    /// `Some(Some(pred))` = gated by result predicate).
    pub commit_history_guard: Option<Option<HirExpr>>,
    /// Structured or regex vault masking rules.
    pub masks: Vec<HirMaskRule>,
}

/// Compiled Proxy Vault masking rule.
#[derive(Debug, Clone)]
pub struct HirMaskRule {
    /// Field path list or compiled linear regex.
    pub selector: HirMaskSelector,
    /// Confidentiality label bound to generated `$LIMES:...$` tokens.
    pub vault_level: ConfidentialityLevel,
}

/// Validated vault mask selector.
#[derive(Debug, Clone)]
pub enum HirMaskSelector {
    /// JSON field paths (`iban`, `cards[*].pan`).
    Fields(Vec<FieldPath>),
    /// Pre-compiled Thompson NFA/DFA regular expression.
    Pattern(LinearRegex),
    /// Deterministic free-text secret detector (known prefixes, PEM, JWT, high entropy).
    SecretsAuto,
}

/// Typechecked conditional verdict rule.
#[derive(Debug, Clone)]
pub struct HirRule {
    /// Unique rule identifier.
    pub name: String,
    /// Verdict (`Allow`, `RequireApproval`, `Deny`).
    pub verdict: Verdict,
    /// Governed capability kind.
    pub kind: CapabilityKind,
    /// Target capability pattern (`ns::tool` or `ns::*`).
    pub target: QualifiedIdent,
    /// Optional declared parameter names.
    pub params: Vec<String>,
    /// Optional boolean guard (`None` = unconditional).
    pub condition: Option<HirExpr>,
    /// Violation or approval message.
    pub message: Option<String>,
    /// Source span.
    pub span: Span,
}

/// Validated stateful rate or cumulative budget limit.
#[derive(Debug, Clone)]
pub struct HirLimit {
    /// Metric (`count` vs. `sum`).
    pub metric: HirLimitMetric,
    /// Guaranteed non-negative budget ceiling ($\ge 0$).
    pub ceiling: BudgetDelta,
    /// Session or sliding millisecond window.
    pub window: WindowSpec,
    /// Isolation scope (`Session`, `Principal`, `Global`).
    pub scope: BudgetScope,
    /// Optional boolean filter condition.
    pub condition: Option<HirExpr>,
    /// Optional diagnostic message.
    pub message: Option<String>,
    /// Source span.
    pub span: Span,
}

/// Validated limit metric.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HirLimitMetric {
    /// Invocation counter (`count(ns::tool)`).
    Count(QualifiedIdent),
    /// Non-negative fixed-point field accumulator (`sum(ns::tool.field)`).
    Sum {
        /// Target capability.
        target: QualifiedIdent,
        /// Extracted numeric field path (supports `[*]`).
        field: FieldPath,
    },
}

/// Typechecked, canonicalized guard expression in HIR.
#[derive(Debug, Clone)]
pub enum HirExpr {
    /// Boolean constant.
    BoolLit(bool),
    /// Logical conjunction or disjunction.
    Logical {
        /// Left boolean operand.
        left: Box<Self>,
        /// `and` / `or`.
        op: LogicalOp,
        /// Right boolean operand.
        right: Box<Self>,
    },
    /// Logical negation.
    Not(Box<Self>),
    /// Comparison on ambient confidentiality (`session.confidentiality <op> LEVEL`).
    CompareSessionConf {
        /// Relational operator.
        op: CompOp,
        /// Constant confidentiality level.
        level: ConfidentialityLevel,
    },
    /// Comparison on ambient integrity (`session.integrity <op> LEVEL`).
    CompareSessionInteg {
        /// Relational operator.
        op: CompOp,
        /// Constant integrity level.
        level: IntegrityLevel,
    },
    /// Ambient confidentiality membership (`session.confidentiality in [...]`).
    SessionConfIn(Vec<ConfidentialityLevel>),
    /// Ambient integrity membership (`session.integrity in [...]`).
    SessionIntegIn(Vec<IntegrityLevel>),
    /// Ambient compartment bit test (`session.has_compartment("web_docs")`).
    SessionHasCompartment(u32),
    /// Temporal prerequisite check (`called_before(ns::tool)`).
    CalledBefore(QualifiedIdent),
    /// Symbolic vault label check (`has_vault_label(path, LEVEL)`).
    HasVaultLabel {
        /// Argument field path.
        field: FieldPath,
        /// Required/tested vault confidentiality level.
        level: ConfidentialityLevel,
    },
    /// Canonical RFC-5322 universal domain check (`email_domains(expr) in [canonical_domains]`).
    EmailDomainsIn {
        /// String scalar operand yielding the email header.
        header: HirScalar,
        /// Pre-canonicalized lowercase ASCII / Punycode domain allowlist.
        allowed_domains: Vec<String>,
    },
    /// POSIX canonical sandbox containment (`path_within(path_expr, root_expr)`).
    PathWithin {
        /// Candidate path scalar.
        candidate: HirScalar,
        /// Sandbox root scalar.
        sandbox_root: HirScalar,
    },
    /// Prefix string test (`starts_with(haystack, prefix)`).
    StartsWith {
        /// Target string scalar.
        haystack: HirScalar,
        /// Prefix string scalar.
        prefix: HirScalar,
    },
    /// Suffix string test (`ends_with(haystack, suffix)`).
    EndsWith {
        /// Target string scalar.
        haystack: HirScalar,
        /// Suffix string scalar.
        suffix: HirScalar,
    },
    /// Pre-compiled Thompson NFA/DFA regular expression match (`matches(haystack, regex)`).
    Matches {
        /// Target string scalar.
        haystack: HirScalar,
        /// Compiled linear-time automaton.
        regex: LinearRegex,
    },
    /// Typed scalar relational comparison (`a == b`, `amount > 100.00`, etc.).
    CompareScalar {
        /// Left scalar value.
        left: HirScalar,
        /// Comparison operator.
        op: CompOp,
        /// Right scalar value.
        right: HirScalar,
    },
    /// Scalar finite-set membership (`scalar in [lit1, lit2, ...]`).
    ScalarIn {
        /// Tested scalar operand.
        operand: HirScalar,
        /// Candidate scalar constants.
        candidates: Vec<HirConst>,
    },
    /// POSIX shell command allowlist (`shell_commands(cmd) in ["git", "cargo"]`).
    ShellCommandsIn {
        /// String scalar yielding the shell command.
        command: HirScalar,
        /// Allowed executable basenames.
        allowed_commands: Vec<String>,
    },
    /// POSIX shell subshell/obfuscation prohibition (`shell_no_subshell(cmd)`).
    ShellNoSubshell(HirScalar),
    /// POSIX shell network utility prohibition (`shell_no_network(cmd)`).
    ShellNoNetwork(HirScalar),
    /// POSIX shell path sandbox containment (`shell_paths_within(cmd, "/workspace")`).
    ShellPathsWithin {
        /// String scalar yielding the shell command.
        command: HirScalar,
        /// Sandbox root scalar.
        sandbox_root: HirScalar,
    },
    /// POSIX shell secret-file and unbounded-search prohibition
    /// (`shell_no_secret_exposure(cmd)`).
    ShellNoSecretExposure(HirScalar),
    /// Bounded token of the host-supplied user text (`in_trusted_text(value)`).
    /// A missing field is false.
    InTrustedText(HirScalar),
    /// Single scalar tool argument is present (`arg_present(field)`).
    /// A missing field is false.
    ArgPresent(HirScalar),
    /// Canonical secret/key path classifier (`path_is_secret(path)`).
    PathIsSecret(HirScalar),
    /// Control-plane config/hook/workflow path classifier (`path_is_control_plane(path)`).
    PathIsControlPlane(HirScalar),
    /// Pure-Rust SQL read-only AST verifier (`sql_is_readonly(sql)`).
    SqlIsReadOnly(HirScalar),
    /// Canonical anti-SSRF public host/CIDR verifier (`url_is_public_host(url)`).
    UrlIsPublicHost(HirScalar),
    /// Canonical Windows drive-path sandbox containment (`windows_path_within(path, root)`).
    WindowsPathWithin {
        /// Candidate Windows path scalar.
        candidate: HirScalar,
        /// Windows sandbox root scalar (e.g. `"C:\\workspace"`).
        sandbox_root: HirScalar,
    },
    /// Pure-Rust PowerShell & `cmd.exe` command safety verifier (`powershell_safe(cmd)`).
    PowershellSafe(HirScalar),
}

/// Typed scalar value producer inside HIR guards.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HirScalar {
    /// Constant literal.
    Const(HirConst),
    /// Dynamic JSON payload field (`to`, `amount`, `items[*].id`).
    Field(FieldPath),
    /// Canonical RFC-3986 URL host (`url_host(inner)`).
    UrlHost(Box<Self>),
    /// Canonical RFC-3986 URL scheme (`url_scheme(inner)`).
    UrlScheme(Box<Self>),
    /// Canonical POSIX lexical path (`canonical_path(inner)`).
    CanonicalPath(Box<Self>),
    /// String byte/char length or JSON array length as `FixedI64` (`len(inner)`).
    Len(Box<Self>),
}

/// Constant scalar value in HIR.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum HirConst {
    /// UTF-8 string constant.
    Str(String),
    /// Exact $10^{-4}$ fixed-point constant.
    Number(FixedI64),
    /// Boolean constant.
    Bool(bool),
}
