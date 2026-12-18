//! Host pre-extraction of JSON/string atoms and the split-plane token summary.
//!
//! Boolean connectives, lattice comparisons, `called_before`, and budget
//! arithmetic stay in `policy.wasm`. This module only evaluates atoms that
//! need the payload, the vault, or a semantic extractor.

use limes_efa::{EfaProgram, VaultLabelLookup};
use limes_extractors::{
    bounded_token_in, canonical_lexical_path, email_domains_all_in, extract_url_host,
    extract_url_scheme, path_is_control_plane, path_is_secret, path_within, powershell_safe,
    shell_commands_in, shell_no_network, shell_no_secret_exposure, shell_no_subshell,
    shell_paths_within, sql_is_readonly, url_is_public_host, windows_path_within,
};
use limes_hir::{HirConst, HirExpr, HirLimitMetric, HirScalar};
use limes_syntax::CompOp;
use limes_types::{
    ActionEnvelope, BudgetDelta, CapabilityKind, FieldPath, FixedI64, LimesError, SecurityLabel,
    VaultTokenHandle, WindowSpec,
};
use serde_json::Value;

use crate::CodegenError;
use crate::frame::{
    ATOM_ERROR, ATOM_FALSE, ATOM_TRUE, DELTA_ERR, DELTA_OK, FLAG_HAS_CLEARANCE, FLAG_IS_ERROR,
    OFF_ATOMS, OFF_BUDGET_MASK, OFF_CAP_MASK, OFF_CLEAR_COMP, OFF_CLEAR_CONF, OFF_CLEAR_INTEG,
    OFF_DELTA_STATUS, OFF_DELTAS, OFF_FLAGS, OFF_NRES_IN, OFF_RES_IN, OFF_RULE_MASK, OFF_SPLIT,
    OFF_TIMESTAMP, OFF_TOK_COMP, OFF_TOK_CONF, OFF_TOK_INTEG, SPLIT_DENY, SPLIT_HYDRATE,
    SPLIT_NONE, blank_frame, put_i64, put_u8, put_u32, put_u64,
};

pub(crate) enum AllowArm {
    Always,
    When(CExpr),
}

pub(crate) struct CapAllows {
    pub index: u16,
    pub arms: Vec<AllowArm>,
}

pub(crate) enum CommitMode {
    Always,
    When(CExpr),
}

pub(crate) struct CEffect {
    pub index: u16,
    pub result_conf: Option<u8>,
    pub result_integ: Option<u8>,
    pub result_comp: u32,
    pub error_conf: Option<u8>,
    pub error_integ: Option<u8>,
    pub error_comp: u32,
    pub history_bit: Option<u16>,
    pub commit: CommitMode,
}

pub(crate) struct CRule {
    pub index: u16,
    pub verdict: u8,
    pub retryable: bool,
    pub when: Option<CExpr>,
}

pub(crate) struct CBudget {
    pub index: u16,
    pub ceiling: i64,
    pub sliding: bool,
    pub when: Option<CExpr>,
}

pub(crate) enum CExpr {
    Bool(bool),
    And(Box<CExpr>, Box<CExpr>),
    Or(Box<CExpr>, Box<CExpr>),
    Not(Box<CExpr>),
    SessionConf { op: CompOp, level: u8 },
    SessionInteg { op: CompOp, level: u8 },
    ConfIn(Vec<u8>),
    IntegIn(Vec<u8>),
    HasCompartment(u32),
    History(Option<u16>),
    Atom(u16),
}

pub(crate) struct CompiledPolicy {
    pub allows: Vec<CapAllows>,
    pub rules: Vec<CRule>,
    pub budgets: Vec<CBudget>,
    pub effects: Vec<CEffect>,
    pub atoms: Vec<HirExpr>,
}

pub(crate) fn compile_policy(program: &EfaProgram) -> Result<CompiledPolicy, CodegenError> {
    if program.capabilities.len() > crate::frame::MAX_TRACKED {
        return Err(CodegenError::TooLarge {
            what: "capabilities",
            count: program.capabilities.len(),
            max: crate::frame::MAX_TRACKED,
        });
    }
    if program.rules.len() > crate::frame::MAX_TRACKED {
        return Err(CodegenError::TooLarge {
            what: "rules",
            count: program.rules.len(),
            max: crate::frame::MAX_TRACKED,
        });
    }
    if program.budgets.len() > crate::frame::MAX_TRACKED {
        return Err(CodegenError::TooLarge {
            what: "budgets",
            count: program.budgets.len(),
            max: crate::frame::MAX_TRACKED,
        });
    }
    let mut atoms = Vec::new();
    let mut allows = Vec::new();
    let mut effects = Vec::new();
    for (idx, cap) in program.capabilities.iter().enumerate() {
        let index = u16::try_from(idx).unwrap_or(0);
        if !cap.allow_conditions.is_empty() {
            let mut arms = Vec::new();
            for cond in &cap.allow_conditions {
                match cond {
                    None => arms.push(AllowArm::Always),
                    Some(expr) => {
                        arms.push(AllowArm::When(compile_expr(expr, program, &mut atoms)?))
                    }
                }
            }
            allows.push(CapAllows { index, arms });
        }
        let commit = match &cap.on_result.commit_history_guard {
            None | Some(None) => CommitMode::Always,
            Some(Some(pred)) => CommitMode::When(compile_expr(pred, program, &mut atoms)?),
        };
        effects.push(CEffect {
            index,
            result_conf: cap.on_result.taint_conf.map(|c| c as u8),
            result_integ: cap.on_result.taint_integ.map(|c| c as u8),
            result_comp: cap.on_result.taint_compartments.0,
            error_conf: cap.on_error.taint_conf.map(|c| c as u8),
            error_integ: cap.on_error.taint_integ.map(|c| c as u8),
            error_comp: cap.on_error.taint_compartments.0,
            history_bit: cap.history_bit.map(|b| b.0),
            commit,
        });
    }
    let mut rules = Vec::new();
    for (idx, rule) in program.rules.iter().enumerate() {
        rules.push(CRule {
            index: u16::try_from(idx).unwrap_or(0),
            verdict: rule.verdict as u8,
            retryable: rule.condition.as_ref().is_some_and(contains_called_before),
            when: match &rule.condition {
                None => None,
                Some(expr) => Some(compile_expr(expr, program, &mut atoms)?),
            },
        });
    }
    let mut budgets = Vec::new();
    for (idx, budget) in program.budgets.iter().enumerate() {
        budgets.push(CBudget {
            index: u16::try_from(idx).unwrap_or(0),
            ceiling: budget.ceiling.as_fixed().raw_scaled(),
            sliding: matches!(budget.window, WindowSpec::SlidingMs(_)),
            when: match &budget.condition {
                None => None,
                Some(expr) => Some(compile_expr(expr, program, &mut atoms)?),
            },
        });
    }
    if atoms.len() > crate::frame::MAX_ATOMS {
        return Err(CodegenError::TooLarge {
            what: "host atoms",
            count: atoms.len(),
            max: crate::frame::MAX_ATOMS,
        });
    }
    Ok(CompiledPolicy {
        allows,
        rules,
        budgets,
        effects,
        atoms,
    })
}

fn compile_expr(
    expr: &HirExpr,
    program: &EfaProgram,
    atoms: &mut Vec<HirExpr>,
) -> Result<CExpr, CodegenError> {
    let compiled = match expr {
        HirExpr::BoolLit(v) => CExpr::Bool(*v),
        HirExpr::Logical { left, op, right } => {
            let l = compile_expr(left, program, atoms)?;
            let r = compile_expr(right, program, atoms)?;
            match op {
                limes_syntax::LogicalOp::And => CExpr::And(Box::new(l), Box::new(r)),
                limes_syntax::LogicalOp::Or => CExpr::Or(Box::new(l), Box::new(r)),
            }
        }
        HirExpr::Not(inner) => CExpr::Not(Box::new(compile_expr(inner, program, atoms)?)),
        HirExpr::CompareSessionConf { op, level } => CExpr::SessionConf {
            op: *op,
            level: *level as u8,
        },
        HirExpr::CompareSessionInteg { op, level } => CExpr::SessionInteg {
            op: *op,
            level: *level as u8,
        },
        HirExpr::SessionConfIn(levels) => CExpr::ConfIn(levels.iter().map(|l| *l as u8).collect()),
        HirExpr::SessionIntegIn(levels) => {
            CExpr::IntegIn(levels.iter().map(|l| *l as u8).collect())
        }
        HirExpr::SessionHasCompartment(bit_mask) => CExpr::HasCompartment(*bit_mask),
        HirExpr::CalledBefore(target) => {
            CExpr::History(program.layout.history_bit_for(target).map(|b| b.0))
        }
        other => {
            let index = u16::try_from(atoms.len()).unwrap_or(u16::MAX);
            atoms.push(other.clone());
            CExpr::Atom(index)
        }
    };
    Ok(compiled)
}

fn contains_called_before(expr: &HirExpr) -> bool {
    match expr {
        HirExpr::CalledBefore(_) => true,
        HirExpr::Logical { left, right, .. } => {
            contains_called_before(left) || contains_called_before(right)
        }
        HirExpr::Not(inner) => contains_called_before(inner),
        _ => false,
    }
}

/// Encodes a `before_call` fact frame for `program`.
///
/// # Errors
/// Returns [`CodegenError::TooLarge`] when the program exceeds the ABI masks.
pub fn encode_before_frame(
    program: &EfaProgram,
    envelope: &ActionEnvelope,
    vault: &dyn VaultLabelLookup,
) -> Result<Vec<u8>, CodegenError> {
    let compiled = compile_policy(program)?;
    let mut frame = blank_frame();
    put_u64(&mut frame, OFF_CAP_MASK, cap_mask(program, envelope));
    put_u64(&mut frame, OFF_RULE_MASK, rule_mask(program, envelope));
    put_u64(&mut frame, OFF_BUDGET_MASK, budget_mask(program, envelope));
    put_u64(&mut frame, OFF_TIMESTAMP, envelope.timestamp_ms);
    write_atoms(
        &mut frame,
        &compiled.atoms,
        &envelope.payload,
        vault,
        &envelope.trusted_text,
    );
    write_split(&mut frame, program, envelope, vault);
    write_deltas(&mut frame, program, envelope);
    Ok(frame)
}

/// Encodes an `after_call` fact frame, including the reservation receipt.
///
/// # Errors
/// Returns [`CodegenError::TooLarge`] when the program exceeds the ABI masks.
pub fn encode_after_frame(
    program: &EfaProgram,
    envelope: &ActionEnvelope,
    vault: &dyn VaultLabelLookup,
    reservations: &[(u16, i64)],
) -> Result<Vec<u8>, CodegenError> {
    let compiled = compile_policy(program)?;
    let mut frame = blank_frame();
    put_u64(&mut frame, OFF_CAP_MASK, cap_mask(program, envelope));
    put_u64(&mut frame, OFF_TIMESTAMP, envelope.timestamp_ms);
    let mut flags = 0_u32;
    if envelope.is_error {
        flags |= FLAG_IS_ERROR;
    }
    put_u32(&mut frame, OFF_FLAGS, flags);
    write_atoms(
        &mut frame,
        &compiled.atoms,
        &envelope.payload,
        vault,
        &envelope.trusted_text,
    );
    let n = reservations.len().min(crate::frame::MAX_RES);
    put_u32(&mut frame, OFF_NRES_IN, u32::try_from(n).unwrap_or(0));
    for (i, (slot, delta)) in reservations.iter().take(n).enumerate() {
        let at = OFF_RES_IN + i * 16;
        put_u32(&mut frame, at, u32::from(*slot));
        put_i64(&mut frame, at.saturating_add(8), *delta);
    }
    Ok(frame)
}

fn cap_mask(program: &EfaProgram, envelope: &ActionEnvelope) -> u64 {
    let mut mask = 0_u64;
    for (idx, cap) in program.capabilities.iter().enumerate() {
        if cap.kind == envelope.kind && cap.target.matches_concrete(&envelope.target) {
            mask |= 1_u64 << idx;
        }
    }
    mask
}

fn rule_mask(program: &EfaProgram, envelope: &ActionEnvelope) -> u64 {
    let mut mask = 0_u64;
    for (idx, rule) in program.rules.iter().enumerate() {
        if rule.kind == envelope.kind && rule.target.matches_concrete(&envelope.target) {
            mask |= 1_u64 << idx;
        }
    }
    mask
}

fn budget_mask(program: &EfaProgram, envelope: &ActionEnvelope) -> u64 {
    let mut mask = 0_u64;
    for (idx, budget) in program.budgets.iter().enumerate() {
        let applies = match &budget.metric {
            HirLimitMetric::Count(target) | HirLimitMetric::Sum { target, .. } => {
                envelope.kind == CapabilityKind::Tool && target.matches_concrete(&envelope.target)
            }
        };
        if applies {
            mask |= 1_u64 << idx;
        }
    }
    mask
}

fn write_atoms(
    frame: &mut [u8],
    atoms: &[HirExpr],
    payload: &Value,
    vault: &dyn VaultLabelLookup,
    trusted: &str,
) {
    for (idx, atom) in atoms.iter().enumerate() {
        let code = match eval_host_atom(atom, payload, vault, trusted) {
            Ok(true) => ATOM_TRUE,
            Ok(false) => ATOM_FALSE,
            Err(_) => ATOM_ERROR,
        };
        put_u8(frame, OFF_ATOMS + idx, code);
    }
}

fn write_deltas(frame: &mut [u8], program: &EfaProgram, envelope: &ActionEnvelope) {
    for (idx, budget) in program.budgets.iter().enumerate() {
        let applies = match &budget.metric {
            HirLimitMetric::Count(target) | HirLimitMetric::Sum { target, .. } => {
                envelope.kind == CapabilityKind::Tool && target.matches_concrete(&envelope.target)
            }
        };
        if !applies {
            continue;
        }
        match extract_delta(&budget.metric, &envelope.payload) {
            Ok(delta) => {
                put_u8(frame, OFF_DELTA_STATUS + idx, DELTA_OK);
                put_i64(frame, OFF_DELTAS + idx * 8, delta.as_fixed().raw_scaled());
            }
            Err(_) => put_u8(frame, OFF_DELTA_STATUS + idx, DELTA_ERR),
        }
    }
}

fn write_split(
    frame: &mut [u8],
    program: &EfaProgram,
    envelope: &ActionEnvelope,
    vault: &dyn VaultLabelLookup,
) {
    let matching = program.matching_capabilities(envelope.kind, &envelope.target);
    let mut flags = 0_u32;
    if let Some(clearance) = matching.iter().find_map(|c| c.explicit_clearance) {
        flags |= FLAG_HAS_CLEARANCE;
        put_u32(
            frame,
            OFF_CLEAR_CONF,
            u32::from(clearance.confidentiality as u8),
        );
        put_u32(frame, OFF_CLEAR_INTEG, u32::from(clearance.integrity as u8));
        put_u32(frame, OFF_CLEAR_COMP, clearance.compartments.0);
    }
    put_u32(frame, OFF_FLAGS, flags);

    let mut hydrated = Vec::new();
    for cap in &matching {
        for field in &cap.hydrated_fields {
            if !hydrated.iter().any(|e: &String| e == field) {
                hydrated.push(field.clone());
            }
        }
    }
    match classify_tokens(&envelope.payload, &hydrated, vault) {
        TokenClass::None => put_u32(frame, OFF_SPLIT, SPLIT_NONE),
        TokenClass::Deny => put_u32(frame, OFF_SPLIT, SPLIT_DENY),
        TokenClass::Hydrate(label) => {
            put_u32(frame, OFF_SPLIT, SPLIT_HYDRATE);
            put_u32(frame, OFF_TOK_CONF, u32::from(label.confidentiality as u8));
            put_u32(frame, OFF_TOK_INTEG, u32::from(label.integrity as u8));
            put_u32(frame, OFF_TOK_COMP, label.compartments.0);
        }
    }
}

enum TokenClass {
    None,
    Deny,
    Hydrate(SecurityLabel),
}

fn classify_tokens(
    payload: &Value,
    hydrated: &[String],
    vault: &dyn VaultLabelLookup,
) -> TokenClass {
    let mut joined: Option<SecurityLabel> = None;
    let result = match payload {
        Value::Object(map) => {
            let mut status = Ok(());
            for (key, val) in map {
                let allow = hydrated.iter().any(|name| name == key);
                if walk_tokens(val, allow, vault, &mut joined).is_err() {
                    status = Err(());
                    break;
                }
            }
            status
        }
        other => walk_tokens(other, false, vault, &mut joined),
    };
    match result {
        Err(()) => TokenClass::Deny,
        Ok(()) => match joined {
            Some(label) => TokenClass::Hydrate(label),
            None => TokenClass::None,
        },
    }
}

fn walk_tokens(
    node: &Value,
    allow_here: bool,
    vault: &dyn VaultLabelLookup,
    joined: &mut Option<SecurityLabel>,
) -> Result<(), ()> {
    match node {
        Value::String(text) => {
            if !VaultTokenHandle::contains_marker(text) {
                return Ok(());
            }
            let handle = VaultTokenHandle::parse(text).map_err(|_| ())?;
            let label = vault.lookup_token_label(&handle).ok_or(())?;
            if !allow_here {
                return Err(());
            }
            *joined = Some(match *joined {
                Some(prev) => prev.contaminate(label),
                None => label,
            });
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                walk_tokens(item, false, vault, joined)?;
            }
            Ok(())
        }
        Value::Object(map) => {
            for val in map.values() {
                walk_tokens(val, false, vault, joined)?;
            }
            Ok(())
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => Ok(()),
    }
}

fn extract_delta(metric: &HirLimitMetric, payload: &Value) -> Result<BudgetDelta, LimesError> {
    match metric {
        HirLimitMetric::Count(_) => BudgetDelta::try_new(FixedI64::from_integer(1)?),
        HirLimitMetric::Sum { field, .. } => sum_field(field, payload),
    }
}

fn sum_field(field: &FieldPath, payload: &Value) -> Result<BudgetDelta, LimesError> {
    let values = field.extract(payload);
    if values.is_empty() {
        return Err(LimesError::InvalidFixedPointLiteral {
            input: field.to_string(),
            reason: "summed budget field is missing from tool arguments",
        });
    }
    let mut total = BudgetDelta::ZERO;
    for value in values {
        let fx = json_to_fixed(value)?;
        total = total.checked_add(BudgetDelta::try_new(fx)?)?;
    }
    Ok(total)
}

fn eval_host_atom(
    expr: &HirExpr,
    payload: &Value,
    vault: &dyn VaultLabelLookup,
    trusted: &str,
) -> Result<bool, LimesError> {
    match expr {
        HirExpr::HasVaultLabel { field, level } => {
            let mut found = false;
            for item in field.extract(payload) {
                if let Value::String(text) = item
                    && let Ok(handle) = VaultTokenHandle::parse(text)
                    && let Some(label) = vault.lookup_token_label(&handle)
                    && label.confidentiality >= *level
                {
                    found = true;
                }
            }
            Ok(found)
        }
        HirExpr::EmailDomainsIn {
            header,
            allowed_domains,
        } => {
            let text = eval_string(header, payload)?;
            let refs: Vec<&str> = allowed_domains.iter().map(String::as_str).collect();
            email_domains_all_in(&text, &refs)
        }
        HirExpr::PathWithin {
            candidate,
            sandbox_root,
        } => {
            let cand = eval_string(candidate, payload)?;
            let root = eval_string(sandbox_root, payload)?;
            path_within(&cand, &root)
        }
        HirExpr::StartsWith { haystack, prefix } => {
            Ok(eval_string(haystack, payload)?.starts_with(&eval_string(prefix, payload)?))
        }
        HirExpr::EndsWith { haystack, suffix } => {
            Ok(eval_string(haystack, payload)?.ends_with(&eval_string(suffix, payload)?))
        }
        HirExpr::Matches { haystack, regex } => {
            Ok(regex.is_match(&eval_string(haystack, payload)?))
        }
        HirExpr::CompareScalar { left, op, right } => compare_consts(
            &eval_const(left, payload)?,
            *op,
            &eval_const(right, payload)?,
        ),
        HirExpr::ScalarIn {
            operand,
            candidates,
        } => {
            let value = eval_const(operand, payload)?;
            Ok(candidates.iter().any(|c| c == &value))
        }
        HirExpr::ShellCommandsIn {
            command,
            allowed_commands,
        } => {
            let cmd = eval_string(command, payload)?;
            let refs: Vec<&str> = allowed_commands.iter().map(String::as_str).collect();
            shell_commands_in(&cmd, &refs)
        }
        HirExpr::ShellNoSubshell(command) => shell_no_subshell(&eval_string(command, payload)?),
        HirExpr::ShellNoNetwork(command) => shell_no_network(&eval_string(command, payload)?),
        HirExpr::ShellNoSecretExposure(command) => {
            shell_no_secret_exposure(&eval_string(command, payload)?)
        }
        HirExpr::ShellPathsWithin {
            command,
            sandbox_root,
        } => {
            let cmd = eval_string(command, payload)?;
            let root = eval_string(sandbox_root, payload)?;
            shell_paths_within(&cmd, &root)
        }
        HirExpr::InTrustedText(value) => Ok(optional_trusted_string(value, payload)
            .is_some_and(|text| bounded_token_in(trusted, &text))),
        HirExpr::ArgPresent(value) => Ok(host_arg_present(value, payload)),
        HirExpr::PathIsSecret(path) => path_is_secret(&eval_string(path, payload)?),
        HirExpr::PathIsControlPlane(path) => path_is_control_plane(&eval_string(path, payload)?),
        HirExpr::SqlIsReadOnly(sql) => sql_is_readonly(&eval_string(sql, payload)?),
        HirExpr::UrlIsPublicHost(url) => url_is_public_host(&eval_string(url, payload)?),
        HirExpr::WindowsPathWithin {
            candidate,
            sandbox_root,
        } => {
            let cand = eval_string(candidate, payload)?;
            let root = eval_string(sandbox_root, payload)?;
            windows_path_within(&cand, &root)
        }
        HirExpr::PowershellSafe(cmd) => powershell_safe(&eval_string(cmd, payload)?),
        _ => Ok(false),
    }
}

fn eval_string(scalar: &HirScalar, payload: &Value) -> Result<String, LimesError> {
    match eval_const(scalar, payload)? {
        HirConst::Str(text) => Ok(text),
        _ => Err(LimesError::ExtractorFailure {
            extractor: "scalar_type",
            reason: "expected string value in JSON payload".to_owned(),
        }),
    }
}

fn eval_const(scalar: &HirScalar, payload: &Value) -> Result<HirConst, LimesError> {
    match scalar {
        HirScalar::Const(c) => Ok(c.clone()),
        HirScalar::Field(path) => {
            let vals = path.extract(payload);
            let Some(first) = vals.first() else {
                return Err(LimesError::ExtractorFailure {
                    extractor: "field_lookup",
                    reason: format!("missing required field '{path}' in payload"),
                });
            };
            if vals.len() != 1 {
                return Err(LimesError::ExtractorFailure {
                    extractor: "field_lookup",
                    reason: format!(
                        "field '{path}' matched multiple values where a single scalar was expected"
                    ),
                });
            }
            match *first {
                Value::String(text) => Ok(HirConst::Str(text.clone())),
                Value::Bool(flag) => Ok(HirConst::Bool(*flag)),
                Value::Number(_) => Ok(HirConst::Number(json_to_fixed(first)?)),
                _ => Err(LimesError::ExtractorFailure {
                    extractor: "field_lookup",
                    reason: format!("field '{path}' is not a scalar string/number/bool"),
                }),
            }
        }
        HirScalar::UrlHost(inner) => Ok(HirConst::Str(extract_url_host(&eval_string(
            inner, payload,
        )?)?)),
        HirScalar::UrlScheme(inner) => Ok(HirConst::Str(extract_url_scheme(&eval_string(
            inner, payload,
        )?)?)),
        HirScalar::CanonicalPath(inner) => Ok(HirConst::Str(canonical_lexical_path(
            &eval_string(inner, payload)?,
        )?)),
        HirScalar::Len(inner) => {
            if let HirScalar::Field(path) = inner.as_ref() {
                let vals = path.extract(payload);
                if let Some(Value::Array(items)) = vals.first()
                    && vals.len() == 1
                {
                    let len =
                        i64::try_from(items.len()).map_err(|_| LimesError::ArithmeticOverflow)?;
                    return Ok(HirConst::Number(FixedI64::from_integer(len)?));
                }
            }
            let text = eval_string(inner, payload)?;
            let len =
                i64::try_from(text.chars().count()).map_err(|_| LimesError::ArithmeticOverflow)?;
            Ok(HirConst::Number(FixedI64::from_integer(len)?))
        }
    }
}

fn json_to_fixed(val: &Value) -> Result<FixedI64, LimesError> {
    match val {
        Value::Number(num) => FixedI64::parse_decimal(&num.to_string()),
        _ => Err(LimesError::InvalidFixedPointLiteral {
            input: val.to_string(),
            reason: "expected JSON numeric value",
        }),
    }
}

fn compare_consts(lhs: &HirConst, op: CompOp, rhs: &HirConst) -> Result<bool, LimesError> {
    match (lhs, rhs) {
        (HirConst::Number(a), HirConst::Number(b)) => Ok(cmp_ord(*a, *b, op)),
        (HirConst::Str(a), HirConst::Str(b)) => Ok(cmp_ord(a, b, op)),
        (HirConst::Bool(a), HirConst::Bool(b)) => match op {
            CompOp::Eq => Ok(a == b),
            CompOp::Ne => Ok(a != b),
            _ => Err(LimesError::ExtractorFailure {
                extractor: "compare",
                reason: "ordering operator used on boolean values".to_owned(),
            }),
        },
        _ => Err(LimesError::ExtractorFailure {
            extractor: "compare",
            reason: "runtime scalar type mismatch in comparison".to_owned(),
        }),
    }
}

fn optional_trusted_string(scalar: &HirScalar, payload: &Value) -> Option<String> {
    match scalar {
        HirScalar::Const(HirConst::Str(text)) => Some(text.clone()),
        HirScalar::Field(path) => match path.extract(payload).as_slice() {
            [Value::String(text)] => Some((*text).clone()),
            _ => None,
        },
        _ => None,
    }
}

fn host_arg_present(scalar: &HirScalar, payload: &Value) -> bool {
    match scalar {
        HirScalar::Const(HirConst::Str(text)) => !text.is_empty(),
        HirScalar::Field(path) => matches!(
            path.extract(payload).as_slice(),
            [Value::String(_) | Value::Number(_) | Value::Bool(_)]
        ),
        _ => false,
    }
}

fn cmp_ord<T: Ord>(left: T, right: T, op: CompOp) -> bool {
    match op {
        CompOp::Eq => left == right,
        CompOp::Ne => left != right,
        CompOp::Lt => left < right,
        CompOp::Le => left <= right,
        CompOp::Gt => left > right,
        CompOp::Ge => left >= right,
    }
}
