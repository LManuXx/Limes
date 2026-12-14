//! Deterministic canonical formatter (`limes fmt`) for [`PolicyFile`] ASTs.

use core::fmt::Write as _;

use limes_types::{BudgetScope, DefaultPosture, WindowSpec};

use crate::ast::{
    CapabilityClause, CompOp, DeclStmt, EffectStmt, Expr, HeaderStmt, LatticeSpec, LimitMetric,
    Literal, LogicalOp, MaskSelector, PolicyFile, RuleVerdict,
};

/// Formats a [`PolicyFile`] into canonical 2-space indented `.limes` source text.
///
/// Satisfies idempotence: re-parsing the formatted output yields an equivalent AST.
#[must_use]
pub fn format_policy(policy: &PolicyFile) -> String {
    let mut out = String::new();
    let _ = write!(out, "policy {}", policy.name);
    if let Some(ver) = &policy.version {
        let _ = write!(out, " version \"{}\"", escape_str(ver));
    }
    out.push_str(" {\n");

    for header in &policy.headers {
        match header {
            HeaderStmt::DefaultPosture { posture, .. } => {
                let kw = match posture {
                    DefaultPosture::Deny => "deny",
                    DefaultPosture::Allow => "allow",
                };
                let _ = writeln!(out, "  default {kw}");
            }
            HeaderStmt::PinSchemas { enabled, .. } => {
                let _ = writeln!(out, "  pin_schemas {enabled}");
            }
            HeaderStmt::Import { path, .. } => {
                let _ = writeln!(out, "  import \"{}\"", escape_str(path));
            }
        }
    }

    if !policy.headers.is_empty() && !policy.declarations.is_empty() {
        out.push('\n');
    }

    for (idx, decl) in policy.declarations.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        match decl {
            DeclStmt::Capability(cap) => {
                let _ = writeln!(out, "  {} {} {{", cap.kind, cap.target);
                for clause in &cap.clauses {
                    fmt_capability_clause(&mut out, clause);
                }
                out.push_str("  }\n");
            }
            DeclStmt::Rule(rule) => {
                let _ = writeln!(out, "  rule {} {{", rule.name);
                let verdict_kw = match rule.verdict {
                    RuleVerdict::Allow => "allow",
                    RuleVerdict::RequireApproval => "require_approval",
                    RuleVerdict::Deny => "deny",
                };
                let _ = write!(out, "    {verdict_kw}");
                if let Some(k) = rule.kind {
                    let _ = write!(out, " {k}");
                }
                let _ = write!(out, " {}", rule.target);
                if !rule.params.is_empty() {
                    let _ = write!(out, "({})", rule.params.join(", "));
                }
                out.push('\n');
                if let Some(cond) = &rule.condition {
                    out.push_str("      when ");
                    fmt_expr(&mut out, cond);
                    out.push('\n');
                }
                if let Some(msg) = &rule.message {
                    let _ = writeln!(out, "      message \"{}\"", escape_str(msg));
                }
                out.push_str("  }\n");
            }
            DeclStmt::Limit(lim) => {
                out.push_str("  limit ");
                match &lim.metric {
                    LimitMetric::Count(target) => {
                        let _ = write!(out, "count({target})");
                    }
                    LimitMetric::Sum { target, field } => {
                        let _ = write!(out, "sum({target}.{field})");
                    }
                }
                let _ = write!(out, " <= {} per ", lim.ceiling);
                match lim.window {
                    WindowSpec::Session => out.push_str("session"),
                    WindowSpec::SlidingMs(ms) => fmt_duration_ms(&mut out, ms),
                }
                let default_scope = match lim.window {
                    WindowSpec::Session => BudgetScope::Session,
                    WindowSpec::SlidingMs(_) => BudgetScope::Principal,
                };
                if lim.scope != default_scope {
                    let sc = match lim.scope {
                        BudgetScope::Session => "session",
                        BudgetScope::Principal => "principal",
                        BudgetScope::Global => "global",
                    };
                    let _ = write!(out, " scope {sc}");
                }
                if let Some(cond) = &lim.condition {
                    out.push_str("\n    when ");
                    fmt_expr(&mut out, cond);
                }
                if let Some(msg) = &lim.message {
                    let _ = write!(out, "\n    message \"{}\"", escape_str(msg));
                }
                out.push('\n');
            }
        }
    }

    out.push_str("}\n");
    out
}

fn fmt_capability_clause(out: &mut String, clause: &CapabilityClause) {
    match clause {
        CapabilityClause::AllowCall { condition, .. } => {
            out.push_str("    allow_call");
            if let Some(cond) = condition {
                out.push_str(" when ");
                fmt_expr(out, cond);
            }
            out.push('\n');
        }
        CapabilityClause::Clearance { spec, .. } => {
            out.push_str("    clearance ");
            fmt_lattice_spec(out, spec);
            out.push('\n');
        }
        CapabilityClause::HydrateFields { fields, .. } => {
            out.push_str("    hydrate fields [");
            for (i, f) in fields.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                let _ = write!(out, "\"{}\"", escape_str(f));
            }
            out.push_str("]\n");
        }
        CapabilityClause::OnResult { effects, .. } => {
            out.push_str("    on_result {\n");
            for eff in effects {
                fmt_effect(out, eff);
            }
            out.push_str("    }\n");
        }
        CapabilityClause::OnError { effects, .. } => {
            out.push_str("    on_error {\n");
            for eff in effects {
                fmt_effect(out, eff);
            }
            out.push_str("    }\n");
        }
    }
}

fn fmt_effect(out: &mut String, eff: &EffectStmt) {
    match eff {
        EffectStmt::Taint { spec, .. } => {
            out.push_str("      taint ");
            fmt_lattice_spec(out, spec);
            out.push('\n');
        }
        EffectStmt::CommitHistory { condition, .. } => {
            out.push_str("      commit_history");
            if let Some(cond) = condition {
                out.push_str(" when ");
                fmt_expr(out, cond);
            }
            out.push('\n');
        }
        EffectStmt::Mask {
            selector,
            vault_level,
            ..
        } => {
            out.push_str("      mask ");
            match selector {
                MaskSelector::Fields(paths) => {
                    out.push_str("fields [");
                    for (i, p) in paths.iter().enumerate() {
                        if i > 0 {
                            out.push_str(", ");
                        }
                        let _ = write!(out, "\"{p}\"");
                    }
                    out.push(']');
                }
                MaskSelector::Pattern(pat) => {
                    let _ = write!(out, "pattern \"{}\"", escape_str(pat));
                }
                MaskSelector::SecretsAuto => {
                    out.push_str("secrets_auto");
                }
            }
            let _ = writeln!(out, " as vault_token({vault_level})");
        }
    }
}

fn fmt_lattice_spec(out: &mut String, spec: &LatticeSpec) {
    let mut need_comma = false;
    if let Some(c) = spec.confidentiality {
        let _ = write!(out, "confidentiality = {c}");
        need_comma = true;
    }
    if let Some(i) = spec.integrity {
        if need_comma {
            out.push_str(", ");
        }
        let _ = write!(out, "integrity = {i}");
        need_comma = true;
    }
    if !spec.compartments.is_empty() {
        if need_comma {
            out.push_str(", ");
        }
        out.push_str("compartments = [");
        for (idx, name) in spec.compartments.iter().enumerate() {
            if idx > 0 {
                out.push_str(", ");
            }
            let _ = write!(out, "\"{}\"", escape_str(name));
        }
        out.push(']');
    }
}

fn fmt_expr(out: &mut String, expr: &Expr) {
    match expr {
        Expr::Logical {
            left, op, right, ..
        } => {
            out.push('(');
            fmt_expr(out, left);
            match op {
                LogicalOp::And => out.push_str(" and "),
                LogicalOp::Or => out.push_str(" or "),
            }
            fmt_expr(out, right);
            out.push(')');
        }
        Expr::Not { inner, .. } => {
            out.push_str("not (");
            fmt_expr(out, inner);
            out.push(')');
        }
        Expr::Compare {
            left, op, right, ..
        } => {
            fmt_expr(out, left);
            let sym = match op {
                CompOp::Eq => " == ",
                CompOp::Ne => " != ",
                CompOp::Lt => " < ",
                CompOp::Le => " <= ",
                CompOp::Gt => " > ",
                CompOp::Ge => " >= ",
            };
            out.push_str(sym);
            fmt_expr(out, right);
        }
        Expr::InList { operand, list, .. } => {
            fmt_expr(out, operand);
            out.push_str(" in [");
            for (i, lit) in list.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                fmt_literal(out, lit);
            }
            out.push(']');
        }
        Expr::SessionConfidentiality(_) => out.push_str("session.confidentiality"),
        Expr::SessionIntegrity(_) => out.push_str("session.integrity"),
        Expr::SessionHasCompartment { name, .. } => {
            let _ = write!(out, "session.has_compartment(\"{}\")", escape_str(name));
        }
        Expr::CalledBefore { target, .. } => {
            let _ = write!(out, "called_before({target})");
        }
        Expr::HasVaultLabel { field, level, .. } => {
            let _ = write!(out, "has_vault_label({field}, {level})");
        }
        Expr::BuiltinCall { func, args, .. } => {
            let _ = write!(out, "{}(", func.as_str());
            for (i, arg) in args.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                fmt_expr(out, arg);
            }
            out.push(')');
        }
        Expr::Field(path, _) => {
            let _ = write!(out, "{path}");
        }
        Expr::Lit(lit, _) => fmt_literal(out, lit),
    }
}

fn fmt_literal(out: &mut String, lit: &Literal) {
    match lit {
        Literal::Str(s) => {
            let _ = write!(out, "\"{}\"", escape_str(s));
        }
        Literal::Number(n) => {
            let _ = write!(out, "{n}");
        }
        Literal::Bool(b) => {
            let _ = write!(out, "{b}");
        }
        Literal::Conf(c) => {
            let _ = write!(out, "{c}");
        }
        Literal::Integ(i) => {
            let _ = write!(out, "{i}");
        }
    }
}

fn fmt_duration_ms(out: &mut String, ms: u64) {
    if ms.is_multiple_of(86_400_000) {
        let _ = write!(out, "{}d", ms / 86_400_000);
    } else if ms.is_multiple_of(3_600_000) {
        let _ = write!(out, "{}h", ms / 3_600_000);
    } else if ms.is_multiple_of(60_000) {
        let _ = write!(out, "{}m", ms / 60_000);
    } else {
        let _ = write!(out, "{}s", core::cmp::max(1, ms / 1_000));
    }
}

fn escape_str(s: &str) -> String {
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
