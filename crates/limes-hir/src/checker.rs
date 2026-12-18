//! Static semantic analyzer, import resolver, namespace validator, and
//! expression typechecker lowering [`PolicyFile`] ASTs into [`HirPolicy`].

use core::fmt;
use std::collections::{HashMap, HashSet};

use limes_extractors::{LinearRegex, canonical_lexical_path, canonicalize_domain};
use limes_syntax::{
    BuiltinFn, CapabilityClause, CapabilityDecl, CompOp, DeclStmt, EffectStmt, Expr, HeaderStmt,
    LimitDecl, LimitMetric, Literal, MaskSelector, PolicyFile, RuleDecl, RuleVerdict, Span,
    SyntaxError, parse_policy,
};
use limes_types::{
    BudgetDelta, CapabilityKind, CompartmentMask, ConfidentialityLevel, DefaultPosture,
    IntegrityLevel, SecurityLabel, Verdict,
};

use crate::ir::{
    HirCapability, HirConst, HirEffects, HirExpr, HirLimit, HirLimitMetric, HirMaskRule,
    HirMaskSelector, HirPolicy, HirRule, HirScalar,
};
use crate::loader::{ModuleLoader, NoImportsLoader};

/// Compile-time semantic or type error detected during HIR lowering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HirError {
    /// Underlying lexical or grammatical error in root or imported module.
    Syntax {
        /// Module name (`"<root>"` or import path).
        module: String,
        /// Syntax error detail.
        error: SyntaxError,
    },
    /// Import loader failure.
    ImportLoad {
        /// Requested import path.
        path: String,
        /// Underlying loader message.
        reason: String,
        /// Source span of the `import` directive.
        span: Span,
    },
    /// Acyclic DAG violation (`A -> B -> A`).
    CircularImport {
        /// Cycle chain description.
        chain: Vec<String>,
        /// Source span.
        span: Span,
    },
    /// Duplicate `default` or `pin_schemas` directive with conflicting values,
    /// or duplicate `rule` identifier.
    DuplicateDeclaration {
        /// Description of the duplicate construct.
        message: String,
        /// Source span.
        span: Span,
    },
    /// Mixing qualified (`ns::tool`) and unqualified (`tool`) identifiers in a
    /// multi-server policy (violating Invariant #9 anti-shadowing rules).
    MixedNamespaceQualification {
        /// Offending unqualified identifier.
        ident: String,
        /// Source span.
        span: Span,
    },
    /// `hydrate fields` used on a capability lacking an explicit `clearance` clause.
    HydrationWithoutClearance {
        /// Capability identifier.
        capability: String,
        /// Source span.
        span: Span,
    },
    /// Type mismatch or invalid literal in a guard, regex, domain list, or budget limit.
    TypeMismatch {
        /// Detailed explanation of the static error.
        message: String,
        /// Source span.
        span: Span,
    },
}

impl fmt::Display for HirError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax { module, error } => write!(f, "in module '{module}': {error}"),
            Self::ImportLoad { path, reason, .. } => {
                write!(f, "failed to load import '{path}': {reason}")
            }
            Self::CircularImport { chain, .. } => {
                write!(f, "circular policy import detected: {}", chain.join(" -> "))
            }
            Self::DuplicateDeclaration { message, .. } => {
                write!(f, "duplicate declaration: {message}")
            }
            Self::MixedNamespaceQualification { ident, .. } => write!(
                f,
                "unqualified capability '{ident}' cannot be mixed with namespace-qualified ('ns::tool') declarations"
            ),
            Self::HydrationWithoutClearance { capability, .. } => write!(
                f,
                "capability '{capability}' declares 'hydrate fields' without an explicit 'clearance' clause"
            ),
            Self::TypeMismatch { message, .. } => write!(f, "type/semantic error: {message}"),
        }
    }
}

impl std::error::Error for HirError {}

/// Compiles and typechecks a single standalone `.limes` source string into [`HirPolicy`]
/// (with external `import` directives disabled).
///
/// # Errors
/// Returns [`HirError`] on syntax, namespace, or static type errors.
pub fn compile_str_to_hir(source: &str) -> Result<HirPolicy, HirError> {
    compile_to_hir_with_loader(source, &NoImportsLoader)
}

/// Compiles and typechecks a `.limes` source string into [`HirPolicy`], resolving
/// transitive `import` directives via `loader`.
///
/// # Errors
/// Returns [`HirError`] on syntax, import cycle, namespace, or static type errors.
pub fn compile_to_hir_with_loader(
    root_source: &str,
    loader: &dyn ModuleLoader,
) -> Result<HirPolicy, HirError> {
    let root_ast = parse_policy(root_source).map_err(|error| HirError::Syntax {
        module: "<root>".to_owned(),
        error,
    })?;
    lower_ast_with_loader(&root_ast, loader)
}

/// Lowers an already-parsed root [`PolicyFile`] AST into [`HirPolicy`].
///
/// # Errors
/// Returns [`HirError`] on import cycles, duplicate rules, namespace mixing,
/// invalid regex/domain constants, negative limits, or expression type errors.
pub fn lower_ast_with_loader(
    root_ast: &PolicyFile,
    loader: &dyn ModuleLoader,
) -> Result<HirPolicy, HirError> {
    let mut all_decls: Vec<DeclStmt> = Vec::new();
    let mut visiting = vec!["<root>".to_owned()];
    let mut visited = HashSet::new();

    collect_imported_declarations(
        &root_ast.headers,
        loader,
        &mut visiting,
        &mut visited,
        &mut all_decls,
    )?;
    all_decls.extend(root_ast.declarations.iter().cloned());

    // 1. Evaluate root headers (Zero-Trust default = Deny, pin_schemas default = true)
    let mut default_posture: Option<DefaultPosture> = None;
    let mut pin_schemas: Option<bool> = None;

    for header in &root_ast.headers {
        match header {
            HeaderStmt::DefaultPosture { posture, span } => {
                if let Some(prev) = default_posture
                    && prev != *posture
                {
                    return Err(HirError::DuplicateDeclaration {
                        message: "conflicting 'default' posture directives in policy header"
                            .to_owned(),
                        span: *span,
                    });
                }
                default_posture = Some(*posture);
            }
            HeaderStmt::PinSchemas { enabled, span } => {
                if let Some(prev) = pin_schemas
                    && prev != *enabled
                {
                    return Err(HirError::DuplicateDeclaration {
                        message: "conflicting 'pin_schemas' directives in policy header".to_owned(),
                        span: *span,
                    });
                }
                pin_schemas = Some(*enabled);
            }
            HeaderStmt::Import { .. } => {}
        }
    }

    // 2. Enforce uniform namespace qualification (Invariant #9)
    enforce_namespace_consistency(&all_decls)?;

    // 3. Lower capabilities, rules, and limits
    let mut cap_index: HashMap<(CapabilityKind, limes_types::QualifiedIdent), usize> =
        HashMap::new();
    let mut capabilities: Vec<HirCapability> = Vec::new();
    let mut rule_names: HashSet<String> = HashSet::new();
    let mut rules: Vec<HirRule> = Vec::new();
    let mut limits: Vec<HirLimit> = Vec::new();
    let mut compartments: Vec<String> = Vec::new();

    for decl in &all_decls {
        match decl {
            DeclStmt::Capability(cap_decl) => {
                lower_capability_into(
                    cap_decl,
                    &mut cap_index,
                    &mut capabilities,
                    &mut compartments,
                )?;
            }
            DeclStmt::Rule(rule_decl) => {
                if !rule_names.insert(rule_decl.name.clone()) {
                    return Err(HirError::DuplicateDeclaration {
                        message: format!("rule '{}' is defined more than once", rule_decl.name),
                        span: rule_decl.span,
                    });
                }
                rules.push(lower_rule(rule_decl, &mut compartments)?);
            }
            DeclStmt::Limit(limit_decl) => {
                limits.push(lower_limit(limit_decl, &mut compartments)?);
            }
        }
    }

    // 4. Verify `hydrate fields` always pairs with an explicit `clearance`
    for cap in &capabilities {
        if !cap.hydrated_fields.is_empty() && cap.explicit_clearance.is_none() {
            return Err(HirError::HydrationWithoutClearance {
                capability: cap.target.to_string(),
                span: cap.span,
            });
        }
    }

    Ok(HirPolicy {
        name: root_ast.name.clone(),
        version: root_ast.version.clone(),
        default_posture: default_posture.unwrap_or(DefaultPosture::Deny),
        pin_schemas: pin_schemas.unwrap_or(true),
        compartment_names: compartments,
        capabilities,
        rules,
        limits,
    })
}

fn intern_compartment(registry: &mut Vec<String>, name: &str, span: Span) -> Result<u32, HirError> {
    if name.trim().is_empty() {
        return Err(HirError::TypeMismatch {
            message: "compartment name must not be empty".to_owned(),
            span,
        });
    }
    if let Some(pos) = registry.iter().position(|existing| existing == name) {
        return Ok(1_u32 << pos);
    }
    if registry.len() >= 32 {
        return Err(HirError::TypeMismatch {
            message: "policy exceeds maximum of 32 distinct compartments".to_owned(),
            span,
        });
    }
    let bit = registry.len();
    registry.push(name.to_owned());
    Ok(1_u32 << bit)
}

fn intern_compartment_list(
    registry: &mut Vec<String>,
    names: &[String],
    span: Span,
) -> Result<CompartmentMask, HirError> {
    let mut mask = 0_u32;
    for name in names {
        mask |= intern_compartment(registry, name, span)?;
    }
    Ok(CompartmentMask(mask))
}

fn collect_imported_declarations(
    headers: &[HeaderStmt],
    loader: &dyn ModuleLoader,
    visiting: &mut Vec<String>,
    visited: &mut HashSet<String>,
    out_decls: &mut Vec<DeclStmt>,
) -> Result<(), HirError> {
    for header in headers {
        if let HeaderStmt::Import { path, span } = header {
            if visiting.iter().any(|p| p == path) {
                let mut chain = visiting.clone();
                chain.push(path.clone());
                return Err(HirError::CircularImport { chain, span: *span });
            }
            if visited.contains(path) {
                continue;
            }

            let imported_src = loader
                .load_module(path)
                .map_err(|reason| HirError::ImportLoad {
                    path: path.clone(),
                    reason,
                    span: *span,
                })?;

            let imported_ast = parse_policy(&imported_src).map_err(|error| HirError::Syntax {
                module: path.clone(),
                error,
            })?;

            visiting.push(path.clone());
            collect_imported_declarations(
                &imported_ast.headers,
                loader,
                visiting,
                visited,
                out_decls,
            )?;
            let _ = visiting.pop();
            let _ = visited.insert(path.clone());

            out_decls.extend(imported_ast.declarations);
        }
    }
    Ok(())
}

fn enforce_namespace_consistency(decls: &[DeclStmt]) -> Result<(), HirError> {
    let mut uses_qualified = false;
    let mut first_unqualified: Option<(String, Span)> = None;

    for decl in decls {
        match decl {
            DeclStmt::Capability(c) => {
                record_qual(
                    &c.target,
                    c.span,
                    &mut uses_qualified,
                    &mut first_unqualified,
                );
            }
            DeclStmt::Rule(r) => {
                record_qual(
                    &r.target,
                    r.span,
                    &mut uses_qualified,
                    &mut first_unqualified,
                );
            }
            DeclStmt::Limit(l) => match &l.metric {
                LimitMetric::Count(t) | LimitMetric::Sum { target: t, .. } => {
                    record_qual(t, l.span, &mut uses_qualified, &mut first_unqualified);
                }
            },
        }
    }

    if uses_qualified && let Some((ident, span)) = first_unqualified {
        return Err(HirError::MixedNamespaceQualification { ident, span });
    }
    Ok(())
}

fn record_qual(
    ident: &limes_types::QualifiedIdent,
    span: Span,
    uses_qualified: &mut bool,
    first_unqualified: &mut Option<(String, Span)>,
) {
    if ident.namespace.is_some() {
        *uses_qualified = true;
    } else if first_unqualified.is_none() {
        *first_unqualified = Some((ident.to_string(), span));
    }
}

fn lower_capability_into(
    decl: &CapabilityDecl,
    cap_index: &mut HashMap<(CapabilityKind, limes_types::QualifiedIdent), usize>,
    capabilities: &mut Vec<HirCapability>,
    compartments: &mut Vec<String>,
) -> Result<(), HirError> {
    let key = (decl.kind, decl.target.clone());
    let idx = if let Some(&existing) = cap_index.get(&key) {
        existing
    } else {
        let new_idx = capabilities.len();
        capabilities.push(HirCapability {
            kind: decl.kind,
            target: decl.target.clone(),
            allow_conditions: Vec::new(),
            explicit_clearance: None,
            hydrated_fields: Vec::new(),
            on_result: HirEffects::default(),
            on_error: HirEffects::default(),
            span: decl.span,
        });
        let _ = cap_index.insert(key, new_idx);
        new_idx
    };

    let mut allow_conditions = Vec::new();
    let mut new_clearance: Option<(SecurityLabel, Span)> = None;
    let mut hydrated = Vec::new();
    let mut on_res_effects = Vec::new();
    let mut on_err_effects = Vec::new();

    for clause in &decl.clauses {
        match clause {
            CapabilityClause::AllowCall { condition, .. } => {
                let lowered = match condition {
                    Some(expr) => Some(lower_bool_expr(expr, compartments)?),
                    None => None,
                };
                allow_conditions.push(lowered);
            }
            CapabilityClause::Clearance { spec, span } => {
                if new_clearance.is_some() {
                    return Err(HirError::DuplicateDeclaration {
                        message: format!("duplicate 'clearance' clause on '{}'", decl.target),
                        span: *span,
                    });
                }
                let conf = spec.confidentiality.unwrap_or(ConfidentialityLevel::Public);
                let integ = spec.integrity.unwrap_or(IntegrityLevel::TrustedUser);
                let comp = if spec.compartments.is_empty() {
                    CompartmentMask(u32::MAX)
                } else {
                    intern_compartment_list(compartments, &spec.compartments, *span)?
                };
                new_clearance = Some((
                    SecurityLabel {
                        confidentiality: conf,
                        integrity: integ,
                        compartments: comp,
                    },
                    *span,
                ));
            }
            CapabilityClause::HydrateFields { fields, .. } => {
                for f in fields {
                    if !hydrated.contains(f) {
                        hydrated.push(f.clone());
                    }
                }
            }
            CapabilityClause::OnResult { effects, .. } => {
                on_res_effects.extend(effects.iter().cloned());
            }
            CapabilityClause::OnError { effects, .. } => {
                on_err_effects.extend(effects.iter().cloned());
            }
        }
    }

    let Some(target_cap) = capabilities.get_mut(idx) else {
        return Ok(());
    };

    target_cap.allow_conditions.extend(allow_conditions);
    if let Some((cl, sp)) = new_clearance {
        if target_cap.explicit_clearance.is_some() {
            return Err(HirError::DuplicateDeclaration {
                message: format!("conflicting 'clearance' definitions on '{}'", decl.target),
                span: sp,
            });
        }
        target_cap.explicit_clearance = Some(cl);
    }
    for f in hydrated {
        if !target_cap.hydrated_fields.contains(&f) {
            target_cap.hydrated_fields.push(f);
        }
    }

    apply_effects_into(
        &on_res_effects,
        &mut target_cap.on_result,
        false,
        compartments,
    )?;
    apply_effects_into(
        &on_err_effects,
        &mut target_cap.on_error,
        true,
        compartments,
    )?;

    Ok(())
}

fn apply_effects_into(
    stmts: &[EffectStmt],
    dest: &mut HirEffects,
    is_on_error: bool,
    compartments: &mut Vec<String>,
) -> Result<(), HirError> {
    for stmt in stmts {
        match stmt {
            EffectStmt::Taint { spec, span } => {
                if let Some(c) = spec.confidentiality {
                    dest.taint_conf = Some(dest.taint_conf.map_or(c, |prev| prev.join(c)));
                }
                if let Some(i) = spec.integrity {
                    dest.taint_integ = Some(dest.taint_integ.map_or(i, |prev| prev.contaminate(i)));
                }
                if !spec.compartments.is_empty() {
                    let mask = intern_compartment_list(compartments, &spec.compartments, *span)?;
                    dest.taint_compartments = dest.taint_compartments.union(mask);
                }
            }
            EffectStmt::CommitHistory { condition, span } => {
                if is_on_error {
                    return Err(HirError::TypeMismatch {
                        message: "'commit_history' is forbidden inside 'on_error' (Invariant #9: failed calls cannot satisfy prerequisites)".to_owned(),
                        span: *span,
                    });
                }
                let guard = match condition {
                    Some(expr) => Some(lower_bool_expr(expr, compartments)?),
                    None => None,
                };
                dest.commit_history_guard = Some(guard);
            }
            EffectStmt::Mask {
                selector,
                vault_level,
                span,
            } => {
                let hir_sel = match selector {
                    MaskSelector::Fields(paths) => HirMaskSelector::Fields(paths.clone()),
                    MaskSelector::Pattern(pat) => {
                        let compiled =
                            LinearRegex::compile(pat).map_err(|e| HirError::TypeMismatch {
                                message: e.to_string(),
                                span: *span,
                            })?;
                        HirMaskSelector::Pattern(compiled)
                    }
                    MaskSelector::SecretsAuto => HirMaskSelector::SecretsAuto,
                };
                dest.masks.push(HirMaskRule {
                    selector: hir_sel,
                    vault_level: *vault_level,
                });
            }
        }
    }
    Ok(())
}

fn lower_rule(rule: &RuleDecl, compartments: &mut Vec<String>) -> Result<HirRule, HirError> {
    let verdict = match rule.verdict {
        RuleVerdict::Allow => Verdict::Allow,
        RuleVerdict::RequireApproval => Verdict::RequireApproval,
        RuleVerdict::Deny => Verdict::Deny,
    };
    let condition = match &rule.condition {
        Some(expr) => Some(lower_bool_expr(expr, compartments)?),
        None => None,
    };
    Ok(HirRule {
        name: rule.name.clone(),
        verdict,
        kind: rule.kind.unwrap_or(CapabilityKind::Tool),
        target: rule.target.clone(),
        params: rule.params.clone(),
        condition,
        message: rule.message.clone(),
        span: rule.span,
    })
}

fn lower_limit(limit: &LimitDecl, compartments: &mut Vec<String>) -> Result<HirLimit, HirError> {
    let ceiling = BudgetDelta::try_new(limit.ceiling).map_err(|_| HirError::TypeMismatch {
        message: format!(
            "limit ceiling '{}' must be non-negative (>= 0)",
            limit.ceiling
        ),
        span: limit.span,
    })?;

    let metric = match &limit.metric {
        LimitMetric::Count(target) => HirLimitMetric::Count(target.clone()),
        LimitMetric::Sum { target, field } => HirLimitMetric::Sum {
            target: target.clone(),
            field: field.clone(),
        },
    };

    let condition = match &limit.condition {
        Some(expr) => Some(lower_bool_expr(expr, compartments)?),
        None => None,
    };

    Ok(HirLimit {
        metric,
        ceiling,
        window: limit.window,
        scope: limit.scope,
        condition,
        message: limit.message.clone(),
        span: limit.span,
    })
}

// --- Static Expression Typechecker ---

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScalarSort {
    Dynamic,
    Str,
    Num,
    Bool,
}

fn lower_bool_expr(expr: &Expr, compartments: &mut Vec<String>) -> Result<HirExpr, HirError> {
    match expr {
        Expr::Lit(Literal::Bool(b), _) => Ok(HirExpr::BoolLit(*b)),
        Expr::Logical {
            left, op, right, ..
        } => Ok(HirExpr::Logical {
            left: Box::new(lower_bool_expr(left, compartments)?),
            op: *op,
            right: Box::new(lower_bool_expr(right, compartments)?),
        }),
        Expr::Not { inner, .. } => Ok(HirExpr::Not(Box::new(lower_bool_expr(
            inner,
            compartments,
        )?))),
        Expr::SessionHasCompartment { name, span } => {
            let bit_mask = intern_compartment(compartments, name, *span)?;
            Ok(HirExpr::SessionHasCompartment(bit_mask))
        }
        Expr::CalledBefore { target, .. } => Ok(HirExpr::CalledBefore(target.clone())),
        Expr::HasVaultLabel { field, level, .. } => Ok(HirExpr::HasVaultLabel {
            field: field.clone(),
            level: *level,
        }),
        Expr::Compare {
            left,
            op,
            right,
            span,
        } => lower_comparison(left, *op, right, *span),
        Expr::InList {
            operand,
            list,
            span,
        } => lower_in_list(operand, list, *span),
        Expr::BuiltinCall { func, args, span } => lower_bool_builtin(*func, args, *span),
        Expr::Field(path, _) => {
            // Bare field in boolean context (`when verified` -> equivalent to `verified == true`)
            Ok(HirExpr::CompareScalar {
                left: HirScalar::Field(path.clone()),
                op: CompOp::Eq,
                right: HirScalar::Const(HirConst::Bool(true)),
            })
        }
        other => Err(HirError::TypeMismatch {
            message: "expected boolean guard expression".to_owned(),
            span: other.span(),
        }),
    }
}

fn lower_comparison(
    left: &Expr,
    op: CompOp,
    right: &Expr,
    span: Span,
) -> Result<HirExpr, HirError> {
    if matches!(left, Expr::SessionConfidentiality(_)) {
        let Expr::Lit(Literal::Conf(level), _) = right else {
            return Err(HirError::TypeMismatch {
                message: "'session.confidentiality' can only be compared against a confidentiality level (PUBLIC..SECRET)".to_owned(),
                span,
            });
        };
        return Ok(HirExpr::CompareSessionConf { op, level: *level });
    }

    if matches!(left, Expr::SessionIntegrity(_)) {
        let Expr::Lit(Literal::Integ(level), _) = right else {
            return Err(HirError::TypeMismatch {
                message: "'session.integrity' can only be compared against an integrity level (UNTRUSTED..SYSTEM)".to_owned(),
                span,
            });
        };
        return Ok(HirExpr::CompareSessionInteg { op, level: *level });
    }

    let (lhs, l_sort) = lower_scalar(left)?;
    let (rhs, r_sort) = lower_scalar(right)?;

    if l_sort != ScalarSort::Dynamic && r_sort != ScalarSort::Dynamic && l_sort != r_sort {
        return Err(HirError::TypeMismatch {
            message: format!("cannot compare incompatible scalar types ({l_sort:?} vs {r_sort:?})"),
            span,
        });
    }

    let effective_sort = if l_sort != ScalarSort::Dynamic {
        l_sort
    } else {
        r_sort
    };
    if effective_sort == ScalarSort::Bool && !matches!(op, CompOp::Eq | CompOp::Ne) {
        return Err(HirError::TypeMismatch {
            message: "boolean values only support '==' and '!=' comparisons".to_owned(),
            span,
        });
    }

    Ok(HirExpr::CompareScalar {
        left: lhs,
        op,
        right: rhs,
    })
}

fn lower_in_list(operand: &Expr, list: &[Literal], span: Span) -> Result<HirExpr, HirError> {
    if list.is_empty() {
        return Err(HirError::TypeMismatch {
            message: "'in [...]' list must contain at least one element".to_owned(),
            span,
        });
    }

    // Special typed semantic extractor: `email_domains(expr) in ["domain1.com", ...]`
    if let Expr::BuiltinCall {
        func: BuiltinFn::EmailDomains,
        args,
        span: fn_span,
    } = operand
    {
        let Some(first_arg) = args.first() else {
            return Err(HirError::TypeMismatch {
                message: "'email_domains' expects exactly 1 string argument".to_owned(),
                span: *fn_span,
            });
        };
        if args.len() != 1 {
            return Err(HirError::TypeMismatch {
                message: "'email_domains' expects exactly 1 string argument".to_owned(),
                span: *fn_span,
            });
        }
        let (header, sort) = lower_scalar(first_arg)?;
        if !matches!(sort, ScalarSort::Dynamic | ScalarSort::Str) {
            return Err(HirError::TypeMismatch {
                message: "'email_domains' argument must be a string or field".to_owned(),
                span: first_arg.span(),
            });
        }

        let mut allowed_domains = Vec::with_capacity(list.len());
        for item in list {
            let Literal::Str(raw_dom) = item else {
                return Err(HirError::TypeMismatch {
                    message: "'email_domains(...) in [...]' requires string domain literals"
                        .to_owned(),
                    span,
                });
            };
            let canon = canonicalize_domain(raw_dom).map_err(|e| HirError::TypeMismatch {
                message: format!("invalid domain '{raw_dom}' in allowlist: {e}"),
                span,
            })?;
            allowed_domains.push(canon);
        }

        return Ok(HirExpr::EmailDomainsIn {
            header,
            allowed_domains,
        });
    }

    // Special typed semantic extractor: `shell_commands(cmd) in ["git", "cargo"]`
    if let Expr::BuiltinCall {
        func: BuiltinFn::ShellCommands,
        args,
        span: fn_span,
    } = operand
    {
        let Some(first_arg) = args.first() else {
            return Err(HirError::TypeMismatch {
                message: "'shell_commands' expects exactly 1 string argument".to_owned(),
                span: *fn_span,
            });
        };
        if args.len() != 1 {
            return Err(HirError::TypeMismatch {
                message: "'shell_commands' expects exactly 1 string argument".to_owned(),
                span: *fn_span,
            });
        }
        let (command, sort) = lower_scalar(first_arg)?;
        if !matches!(sort, ScalarSort::Dynamic | ScalarSort::Str) {
            return Err(HirError::TypeMismatch {
                message: "'shell_commands' argument must be a string or field".to_owned(),
                span: first_arg.span(),
            });
        }
        let mut allowed_commands = Vec::with_capacity(list.len());
        for item in list {
            let Literal::Str(cmd_name) = item else {
                return Err(HirError::TypeMismatch {
                    message: "'shell_commands(...) in [...]' requires string command literals"
                        .to_owned(),
                    span,
                });
            };
            if cmd_name.trim().is_empty() {
                return Err(HirError::TypeMismatch {
                    message: "allowed shell command name must not be empty".to_owned(),
                    span,
                });
            }
            allowed_commands.push(cmd_name.clone());
        }
        return Ok(HirExpr::ShellCommandsIn {
            command,
            allowed_commands,
        });
    }

    if matches!(operand, Expr::SessionConfidentiality(_)) {
        let mut levels = Vec::with_capacity(list.len());
        for item in list {
            let Literal::Conf(c) = item else {
                return Err(HirError::TypeMismatch {
                    message: "'session.confidentiality in [...]' requires confidentiality levels"
                        .to_owned(),
                    span,
                });
            };
            levels.push(*c);
        }
        return Ok(HirExpr::SessionConfIn(levels));
    }

    if matches!(operand, Expr::SessionIntegrity(_)) {
        let mut levels = Vec::with_capacity(list.len());
        for item in list {
            let Literal::Integ(i) = item else {
                return Err(HirError::TypeMismatch {
                    message: "'session.integrity in [...]' requires integrity levels".to_owned(),
                    span,
                });
            };
            levels.push(*i);
        }
        return Ok(HirExpr::SessionIntegIn(levels));
    }

    let (scalar, op_sort) = lower_scalar(operand)?;
    let mut candidates = Vec::with_capacity(list.len());
    let mut elem_sort: Option<ScalarSort> = None;

    for lit in list {
        let (hc, lit_sort) = lower_const_lit(lit, span)?;
        if let Some(prev) = elem_sort
            && prev != lit_sort
        {
            return Err(HirError::TypeMismatch {
                message: "all literals in 'in [...]' list must have the same type".to_owned(),
                span,
            });
        }
        elem_sort = Some(lit_sort);
        if op_sort != ScalarSort::Dynamic && op_sort != lit_sort {
            return Err(HirError::TypeMismatch {
                message: "operand type does not match 'in [...]' element type".to_owned(),
                span,
            });
        }
        candidates.push(hc);
    }

    Ok(HirExpr::ScalarIn {
        operand: scalar,
        candidates,
    })
}

fn lower_bool_builtin(func: BuiltinFn, args: &[Expr], span: Span) -> Result<HirExpr, HirError> {
    match func {
        BuiltinFn::PathWithin
        | BuiltinFn::WindowsPathWithin
        | BuiltinFn::StartsWith
        | BuiltinFn::EndsWith => {
            let (Some(a0), Some(a1)) = (args.first(), args.get(1)) else {
                return Err(HirError::TypeMismatch {
                    message: format!("'{}' expects exactly 2 string arguments", func.as_str()),
                    span,
                });
            };
            if args.len() != 2 {
                return Err(HirError::TypeMismatch {
                    message: format!("'{}' expects exactly 2 string arguments", func.as_str()),
                    span,
                });
            }
            let (s0, sort0) = lower_scalar(a0)?;
            let (s1, sort1) = lower_scalar(a1)?;
            if !matches!(sort0, ScalarSort::Dynamic | ScalarSort::Str)
                || !matches!(sort1, ScalarSort::Dynamic | ScalarSort::Str)
            {
                return Err(HirError::TypeMismatch {
                    message: format!("'{}' arguments must be strings", func.as_str()),
                    span,
                });
            }

            if func == BuiltinFn::PathWithin
                && let HirScalar::Const(HirConst::Str(ref root_str)) = s1
            {
                let _ = canonical_lexical_path(root_str).map_err(|e| HirError::TypeMismatch {
                    message: format!("invalid sandbox root in 'path_within': {e}"),
                    span: a1.span(),
                })?;
            }
            if func == BuiltinFn::WindowsPathWithin
                && let HirScalar::Const(HirConst::Str(ref root_str)) = s1
            {
                let _ = limes_extractors::canonical_windows_path(root_str).map_err(|e| {
                    HirError::TypeMismatch {
                        message: format!("invalid Windows sandbox root in 'windows_path_within': {e}"),
                        span: a1.span(),
                    }
                })?;
            }

            Ok(match func {
                BuiltinFn::PathWithin => HirExpr::PathWithin {
                    candidate: s0,
                    sandbox_root: s1,
                },
                BuiltinFn::WindowsPathWithin => HirExpr::WindowsPathWithin {
                    candidate: s0,
                    sandbox_root: s1,
                },
                BuiltinFn::StartsWith => HirExpr::StartsWith {
                    haystack: s0,
                    prefix: s1,
                },
                _ => HirExpr::EndsWith {
                    haystack: s0,
                    suffix: s1,
                },
            })
        }
        BuiltinFn::Matches => {
            let (Some(a0), Some(a1)) = (args.first(), args.get(1)) else {
                return Err(HirError::TypeMismatch {
                    message: "'matches' expects (string_expr, \"regex_literal\")".to_owned(),
                    span,
                });
            };
            if args.len() != 2 {
                return Err(HirError::TypeMismatch {
                    message: "'matches' expects exactly 2 arguments".to_owned(),
                    span,
                });
            }
            let (haystack, sort0) = lower_scalar(a0)?;
            if !matches!(sort0, ScalarSort::Dynamic | ScalarSort::Str) {
                return Err(HirError::TypeMismatch {
                    message: "first argument to 'matches' must be a string or field".to_owned(),
                    span: a0.span(),
                });
            }
            let Expr::Lit(Literal::Str(pattern), pat_span) = a1 else {
                return Err(HirError::TypeMismatch {
                    message: "second argument to 'matches' must be a constant string regex literal"
                        .to_owned(),
                    span: a1.span(),
                });
            };
            let regex = LinearRegex::compile(pattern).map_err(|e| HirError::TypeMismatch {
                message: e.to_string(),
                span: *pat_span,
            })?;
            Ok(HirExpr::Matches { haystack, regex })
        }
        BuiltinFn::ShellNoSubshell
        | BuiltinFn::ShellNoNetwork
        | BuiltinFn::ShellNoSecretExposure
        | BuiltinFn::PathIsSecret
        | BuiltinFn::PathIsControlPlane
        | BuiltinFn::SqlIsReadOnly
        | BuiltinFn::UrlIsPublicHost
        | BuiltinFn::PowershellSafe => {
            let Some(a0) = args.first() else {
                return Err(HirError::TypeMismatch {
                    message: format!("'{}' expects exactly 1 string argument", func.as_str()),
                    span,
                });
            };
            if args.len() != 1 {
                return Err(HirError::TypeMismatch {
                    message: format!("'{}' expects exactly 1 string argument", func.as_str()),
                    span,
                });
            }
            let (arg, sort0) = lower_scalar(a0)?;
            if !matches!(sort0, ScalarSort::Dynamic | ScalarSort::Str) {
                return Err(HirError::TypeMismatch {
                    message: format!("'{}' argument must be a string or field", func.as_str()),
                    span: a0.span(),
                });
            }
            Ok(match func {
                BuiltinFn::ShellNoSubshell => HirExpr::ShellNoSubshell(arg),
                BuiltinFn::ShellNoNetwork => HirExpr::ShellNoNetwork(arg),
                BuiltinFn::ShellNoSecretExposure => HirExpr::ShellNoSecretExposure(arg),
                BuiltinFn::PathIsSecret => HirExpr::PathIsSecret(arg),
                BuiltinFn::PathIsControlPlane => HirExpr::PathIsControlPlane(arg),
                BuiltinFn::SqlIsReadOnly => HirExpr::SqlIsReadOnly(arg),
                BuiltinFn::UrlIsPublicHost => HirExpr::UrlIsPublicHost(arg),
                _ => HirExpr::PowershellSafe(arg),
            })
        }
        BuiltinFn::InTrustedText | BuiltinFn::ArgPresent => {
            let Some(a0) = args.first() else {
                return Err(HirError::TypeMismatch {
                    message: format!("'{}' expects exactly 1 string argument", func.as_str()),
                    span,
                });
            };
            if args.len() != 1 {
                return Err(HirError::TypeMismatch {
                    message: format!("'{}' expects exactly 1 string argument", func.as_str()),
                    span,
                });
            }
            let (value, sort0) = lower_scalar(a0)?;
            if !matches!(sort0, ScalarSort::Dynamic | ScalarSort::Str) {
                return Err(HirError::TypeMismatch {
                    message: format!("'{}' argument must be a string or field", func.as_str()),
                    span: a0.span(),
                });
            }
            Ok(match func {
                BuiltinFn::ArgPresent => HirExpr::ArgPresent(value),
                _ => HirExpr::InTrustedText(value),
            })
        }
        BuiltinFn::ShellPathsWithin => {
            let (Some(a0), Some(a1)) = (args.first(), args.get(1)) else {
                return Err(HirError::TypeMismatch {
                    message: "'shell_paths_within' expects exactly 2 string arguments".to_owned(),
                    span,
                });
            };
            if args.len() != 2 {
                return Err(HirError::TypeMismatch {
                    message: "'shell_paths_within' expects exactly 2 string arguments".to_owned(),
                    span,
                });
            }
            let (command, sort0) = lower_scalar(a0)?;
            let (sandbox_root, sort1) = lower_scalar(a1)?;
            if !matches!(sort0, ScalarSort::Dynamic | ScalarSort::Str)
                || !matches!(sort1, ScalarSort::Dynamic | ScalarSort::Str)
            {
                return Err(HirError::TypeMismatch {
                    message: "'shell_paths_within' arguments must be strings".to_owned(),
                    span,
                });
            }
            if let HirScalar::Const(HirConst::Str(ref root_str)) = sandbox_root {
                let _ = canonical_lexical_path(root_str).map_err(|e| HirError::TypeMismatch {
                    message: format!("invalid sandbox root in 'shell_paths_within': {e}"),
                    span: a1.span(),
                })?;
            }
            Ok(HirExpr::ShellPathsWithin {
                command,
                sandbox_root,
            })
        }
        BuiltinFn::ShellCommands => Err(HirError::TypeMismatch {
            message: "'shell_commands(...)' produces a command set and must be used with 'in [\"git\", ...]'"
                .to_owned(),
            span,
        }),
        BuiltinFn::EmailDomains => Err(HirError::TypeMismatch {
            message: "'email_domains(...)' produces a domain set and must be used with 'in [\"domain.com\", ...]'"
                .to_owned(),
            span,
        }),
        BuiltinFn::UrlHost | BuiltinFn::UrlScheme | BuiltinFn::CanonicalPath | BuiltinFn::Len => {
            Err(HirError::TypeMismatch {
                message: format!(
                    "'{}' returns a scalar value, not a boolean; compare its result (e.g., '{} == ...')",
                    func.as_str(),
                    func.as_str()
                ),
                span,
            })
        }
    }
}

fn lower_scalar(expr: &Expr) -> Result<(HirScalar, ScalarSort), HirError> {
    match expr {
        Expr::Lit(lit, span) => {
            let (c, sort) = lower_const_lit(lit, *span)?;
            Ok((HirScalar::Const(c), sort))
        }
        Expr::Field(path, _) => Ok((HirScalar::Field(path.clone()), ScalarSort::Dynamic)),
        Expr::BuiltinCall { func, args, span } => {
            let Some(first) = args.first() else {
                return Err(HirError::TypeMismatch {
                    message: format!("'{}' expects 1 argument", func.as_str()),
                    span: *span,
                });
            };
            if args.len() != 1 {
                return Err(HirError::TypeMismatch {
                    message: format!("'{}' expects exactly 1 argument", func.as_str()),
                    span: *span,
                });
            }
            let (inner, inner_sort) = lower_scalar(first)?;
            match func {
                BuiltinFn::UrlHost | BuiltinFn::UrlScheme | BuiltinFn::CanonicalPath => {
                    if !matches!(inner_sort, ScalarSort::Dynamic | ScalarSort::Str) {
                        return Err(HirError::TypeMismatch {
                            message: format!("'{}' expects a string argument", func.as_str()),
                            span: first.span(),
                        });
                    }
                    let wrapped = match func {
                        BuiltinFn::UrlHost => HirScalar::UrlHost(Box::new(inner)),
                        BuiltinFn::UrlScheme => HirScalar::UrlScheme(Box::new(inner)),
                        _ => HirScalar::CanonicalPath(Box::new(inner)),
                    };
                    Ok((wrapped, ScalarSort::Str))
                }
                BuiltinFn::Len => Ok((HirScalar::Len(Box::new(inner)), ScalarSort::Num)),
                _ => Err(HirError::TypeMismatch {
                    message: format!("'{}' cannot be used as a scalar operand", func.as_str()),
                    span: *span,
                }),
            }
        }
        other => Err(HirError::TypeMismatch {
            message: "expected scalar operand (field, literal, url_host, url_scheme, canonical_path, or len)"
                .to_owned(),
            span: other.span(),
        }),
    }
}

fn lower_const_lit(lit: &Literal, span: Span) -> Result<(HirConst, ScalarSort), HirError> {
    match lit {
        Literal::Str(s) => Ok((HirConst::Str(s.clone()), ScalarSort::Str)),
        Literal::Number(n) => Ok((HirConst::Number(*n), ScalarSort::Num)),
        Literal::Bool(b) => Ok((HirConst::Bool(*b), ScalarSort::Bool)),
        Literal::Conf(_) | Literal::Integ(_) => Err(HirError::TypeMismatch {
            message: "lattice constants (PUBLIC..SECRET / UNTRUSTED..SYSTEM) can only be compared against 'session.confidentiality' or 'session.integrity'".to_owned(),
            span,
        }),
    }
}
