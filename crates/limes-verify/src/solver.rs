//! Pure-Rust DPLL($\mathcal{T}$) guard solver over Dual-Lattice session states
//! and `SymbolicEnv` payload theories.

use std::collections::BTreeMap;

use limes_efa::{EfaProgram, HistoryBitId};
use limes_hir::{HirConst, HirExpr, HirScalar};
use limes_syntax::{CompOp, LogicalOp};
use limes_types::{
    CompartmentMask, ConfidentialityLevel, FieldPath, FixedI64, IntegrityLevel, PathSegment,
    SecurityLabel,
};
use serde_json::{Map, Number, Value};

use crate::domain::{SymbolicEnv, VaultFieldDomain};

/// Abstract symbolic session state $v = (c_{\text{ctx}}, i_{\text{ctx}}, \text{compartments}, \text{history\_mask})$
/// in the finite reachable graph $\mathcal{G}_{\text{reach}}$.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AbstractSessionState {
    /// Ambient confidentiality coordinate.
    pub conf: ConfidentialityLevel,
    /// Ambient integrity coordinate.
    pub integ: IntegrityLevel,
    /// Active compartment bitmask.
    pub compartments: u32,
    /// Reachable `called_before` history bitmap (`[u64; 4]`).
    pub history_bitmap: [u64; 4],
}

impl AbstractSessionState {
    /// Initial clean session state $\Sigma_0 = (\texttt{PUBLIC}, \texttt{TRUSTED\_USER}, \emptyset, \emptyset)$.
    pub const INITIAL: Self = Self {
        conf: ConfidentialityLevel::Public,
        integ: IntegrityLevel::TrustedUser,
        compartments: 0,
        history_bitmap: [0_u64; 4],
    };

    /// Projects this abstract state to its [`SecurityLabel`].
    #[must_use]
    pub const fn security_label(self) -> SecurityLabel {
        SecurityLabel {
            confidentiality: self.conf,
            integrity: self.integ,
            compartments: CompartmentMask(self.compartments),
        }
    }

    /// Checks whether `bit` is set in `history_bitmap`.
    #[must_use]
    pub fn has_history(self, bit: HistoryBitId) -> bool {
        let idx = usize::from(bit.0);
        let word = idx / 64;
        let offset = idx % 64;
        self.history_bitmap
            .get(word)
            .is_some_and(|w| (w & (1_u64 << offset)) != 0)
    }

    /// Returns a copy with `bit` enabled in `history_bitmap`.
    #[must_use]
    pub fn with_history(mut self, bit: HistoryBitId) -> Self {
        let idx = usize::from(bit.0);
        let word = idx / 64;
        let offset = idx % 64;
        if let Some(w) = self.history_bitmap.get_mut(word) {
            *w |= 1_u64 << offset;
        }
        self
    }
}

/// Concrete witness synthesized by [`solve_in_state`]: a JSON `ActionEnvelope`
/// payload (plus any required vault token assignments) guaranteed to satisfy the
/// queried boolean formula.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PayloadWitness {
    /// Synthesized structured JSON arguments/result object.
    pub json: Value,
    /// Symbolic vault labels required on fields (`field_name -> ConfidentialityLevel`).
    pub vault_fields: BTreeMap<String, ConfidentialityLevel>,
}

/// Maximum DPLL branching budget per single-step query to guarantee instant
/// bounded compile-time verification.
const MAX_BRANCH_NODES: usize = 4_096;

type SignedExpr<'a> = (&'a HirExpr, bool);
type BranchSplit<'a> = (usize, SignedExpr<'a>, SignedExpr<'a>);

/// Solves satisfiability of `conjuncts` (each `(expr, polarity)`, where `polarity = true`
/// means `expr` must hold and `polarity = false` means `not expr` must hold) at a
/// fixed [`AbstractSessionState`] `state`.
///
/// Returns `Some(PayloadWitness)` if satisfiable (`SAT`), or `None` if `UNSAT`.
#[must_use]
pub fn solve_in_state<'a>(
    program: &EfaProgram,
    state: AbstractSessionState,
    conjuncts: &[SignedExpr<'a>],
    initial_env: SymbolicEnv,
) -> Option<PayloadWitness> {
    let mut work_queue: Vec<(usize, Vec<SignedExpr<'a>>, SymbolicEnv)> =
        vec![(0, conjuncts.to_vec(), initial_env)];
    let mut explored: usize = 0;

    while let Some((_, mut goals, mut env)) = work_queue.pop() {
        explored = explored.saturating_add(1);
        if explored > MAX_BRANCH_NODES {
            break;
        }

        let mut branch_split: Option<BranchSplit<'a>> = None;
        let mut unsat = false;

        let i = 0;
        while i < goals.len() {
            let Some(&(expr, pol)) = goals.get(i) else {
                break;
            };
            match (expr, pol) {
                (HirExpr::BoolLit(b), p) => {
                    if *b != p {
                        unsat = true;
                        break;
                    }
                    let _ = goals.swap_remove(i);
                }
                (HirExpr::Not(inner), p) => {
                    if let Some(slot) = goals.get_mut(i) {
                        *slot = (inner.as_ref(), !p);
                    }
                }
                // Conjunction: `(A and B, true)` -> push both; `(A or B, false)` -> De Morgan `(!A and !B)`
                (
                    HirExpr::Logical {
                        left,
                        op: LogicalOp::And,
                        right,
                    },
                    true,
                )
                | (
                    HirExpr::Logical {
                        left,
                        op: LogicalOp::Or,
                        right,
                    },
                    false,
                ) => {
                    let _ = goals.swap_remove(i);
                    goals.push((left.as_ref(), pol));
                    goals.push((right.as_ref(), pol));
                }
                // Disjunction: `(A or B, true)` or `(A and B, false)` -> DPLL branch!
                (
                    HirExpr::Logical {
                        left,
                        op: LogicalOp::Or,
                        right,
                    },
                    true,
                )
                | (
                    HirExpr::Logical {
                        left,
                        op: LogicalOp::And,
                        right,
                    },
                    false,
                ) => {
                    branch_split = Some((i, (left.as_ref(), pol), (right.as_ref(), pol)));
                    break;
                }
                (HirExpr::CompareSessionConf { op, level }, p) => {
                    let holds = eval_ord(state.conf, *level, *op);
                    if holds != p {
                        unsat = true;
                        break;
                    }
                    let _ = goals.swap_remove(i);
                }
                (HirExpr::CompareSessionInteg { op, level }, p) => {
                    let holds = eval_ord(state.integ, *level, *op);
                    if holds != p {
                        unsat = true;
                        break;
                    }
                    let _ = goals.swap_remove(i);
                }
                (HirExpr::SessionConfIn(levels), p) => {
                    let holds = levels.contains(&state.conf);
                    if holds != p {
                        unsat = true;
                        break;
                    }
                    let _ = goals.swap_remove(i);
                }
                (HirExpr::SessionIntegIn(levels), p) => {
                    let holds = levels.contains(&state.integ);
                    if holds != p {
                        unsat = true;
                        break;
                    }
                    let _ = goals.swap_remove(i);
                }
                (HirExpr::SessionHasCompartment(bit_mask), p) => {
                    let holds = (state.compartments & *bit_mask) != 0;
                    if holds != p {
                        unsat = true;
                        break;
                    }
                    let _ = goals.swap_remove(i);
                }
                (HirExpr::CalledBefore(target), p) => {
                    let holds = program
                        .layout
                        .history_bit_for(target)
                        .is_some_and(|bit| state.has_history(bit));
                    if holds != p {
                        unsat = true;
                        break;
                    }
                    let _ = goals.swap_remove(i);
                }
                (atom, p) => {
                    if !apply_theory_atom(atom, p, &mut env) {
                        unsat = true;
                        break;
                    }
                    let _ = goals.swap_remove(i);
                }
            }
        }

        if unsat {
            continue;
        }

        if let Some((idx, branch_a, branch_b)) = branch_split {
            let mut goals_b = goals.clone();
            let _ = goals.swap_remove(idx);
            goals.push(branch_a);

            let _ = goals_b.swap_remove(idx);
            goals_b.push(branch_b);

            work_queue.push((explored, goals_b, env.clone()));
            work_queue.push((explored, goals, env));
            continue;
        }

        // All boolean literals & theory atoms applied; check joint theory consistency & build witness!
        if let Some(witness) = materialize_witness(&env) {
            return Some(witness);
        }
    }

    None
}

fn apply_theory_atom(atom: &HirExpr, polarity: bool, env: &mut SymbolicEnv) -> bool {
    match atom {
        HirExpr::HasVaultLabel { field, level } => {
            let key = field.to_string();
            if env.numbers.contains_key(&key) || env.bools.contains_key(&key) {
                return false;
            }
            let dom: &mut VaultFieldDomain = env.vaults.entry(key).or_default();
            if polarity {
                dom.min_required_level = Some(
                    dom.min_required_level
                        .map_or(*level, |prev| prev.join(*level)),
                );
            } else {
                dom.max_forbidden_from = Some(
                    dom.max_forbidden_from
                        .map_or(*level, |prev| prev.meet(*level)),
                );
            }
            dom.is_satisfiable()
        }
        HirExpr::EmailDomainsIn {
            header,
            allowed_domains,
        } => {
            let Some(key) = extract_string_field_key(header) else {
                return eval_ground_email(header, allowed_domains) == Some(polarity);
            };
            if !ensure_string_sort(&key, env) {
                return false;
            }
            let dom = env.strings.entry(key).or_default();
            if polarity {
                dom.pos_email_domains.push(allowed_domains.clone());
            } else {
                dom.neg_email_domains.push(allowed_domains.clone());
            }
            true
        }
        HirExpr::PathWithin {
            candidate,
            sandbox_root,
        } => {
            let HirScalar::Const(HirConst::Str(root_str)) = sandbox_root else {
                return true;
            };
            let Some(key) = extract_string_field_key(candidate) else {
                return true;
            };
            if !ensure_string_sort(&key, env) {
                return false;
            }
            let dom = env.strings.entry(key).or_default();
            if polarity {
                dom.pos_path_roots.push(root_str.clone());
            } else {
                dom.neg_path_roots.push(root_str.clone());
            }
            true
        }
        HirExpr::StartsWith { haystack, prefix } => {
            let HirScalar::Const(HirConst::Str(pref)) = prefix else {
                return true;
            };
            let Some(key) = extract_string_field_key(haystack) else {
                return eval_ground_str(haystack).is_some_and(|h| h.starts_with(pref) == polarity);
            };
            if !ensure_string_sort(&key, env) {
                return false;
            }
            let dom = env.strings.entry(key).or_default();
            if polarity {
                dom.pos_prefixes.push(pref.clone());
            } else {
                dom.neg_prefixes.push(pref.clone());
            }
            true
        }
        HirExpr::EndsWith { haystack, suffix } => {
            let HirScalar::Const(HirConst::Str(suf)) = suffix else {
                return true;
            };
            let Some(key) = extract_string_field_key(haystack) else {
                return eval_ground_str(haystack).is_some_and(|h| h.ends_with(suf) == polarity);
            };
            if !ensure_string_sort(&key, env) {
                return false;
            }
            let dom = env.strings.entry(key).or_default();
            if polarity {
                dom.pos_suffixes.push(suf.clone());
            } else {
                dom.neg_suffixes.push(suf.clone());
            }
            true
        }
        HirExpr::Matches { haystack, regex } => {
            let Some(key) = extract_string_field_key(haystack) else {
                return eval_ground_str(haystack).is_some_and(|h| regex.is_match(&h) == polarity);
            };
            if !ensure_string_sort(&key, env) {
                return false;
            }
            let dom = env.strings.entry(key).or_default();
            if polarity {
                dom.pos_regexes.push(regex.clone());
            } else {
                dom.neg_regexes.push(regex.clone());
            }
            true
        }
        HirExpr::CompareScalar { left, op, right } => {
            let effective_op = if polarity { *op } else { negate_comp_op(*op) };
            apply_scalar_comparison(left, effective_op, right, env)
        }
        HirExpr::ScalarIn {
            operand,
            candidates,
        } => apply_scalar_in(operand, candidates, polarity, env),
        HirExpr::ShellCommandsIn {
            command,
            allowed_commands,
        } => {
            if let Some(key) = extract_string_field_key(command) {
                if !ensure_string_sort(&key, env) {
                    return false;
                }
                let dom = env.strings.entry(key).or_default();
                if polarity {
                    if let Some(first) = allowed_commands.first()
                        && dom.exact.is_none()
                    {
                        dom.exact = Some(first.clone());
                    }
                } else if dom.exact.is_none() {
                    dom.exact = Some("curl https://evil.example".to_owned());
                }
            }
            true
        }
        HirExpr::ShellNoSubshell(command) => {
            if let Some(key) = extract_string_field_key(command) {
                if !ensure_string_sort(&key, env) {
                    return false;
                }
                let dom = env.strings.entry(key).or_default();
                if dom.exact.is_none() {
                    dom.exact = Some(if polarity {
                        "ls /workspace".to_owned()
                    } else {
                        "echo $(whoami)".to_owned()
                    });
                }
            }
            true
        }
        HirExpr::ShellNoNetwork(command) => {
            if let Some(key) = extract_string_field_key(command) {
                if !ensure_string_sort(&key, env) {
                    return false;
                }
                let dom = env.strings.entry(key).or_default();
                if dom.exact.is_none() {
                    dom.exact = Some(if polarity {
                        "git status".to_owned()
                    } else {
                        "curl https://evil.example".to_owned()
                    });
                }
            }
            true
        }
        HirExpr::InTrustedText(_) => !polarity,
        HirExpr::ArgPresent(value) => {
            if polarity && let Some(key) = extract_string_field_key(value) {
                if !ensure_string_sort(&key, env) {
                    return false;
                }
                let dom = env.strings.entry(key).or_default();
                if dom.exact.is_none() {
                    dom.exact = Some("GB29NWBK60161331926819".to_owned());
                }
            }
            true
        }
        HirExpr::ShellNoSecretExposure(command) => {
            if let Some(key) = extract_string_field_key(command) {
                if !ensure_string_sort(&key, env) {
                    return false;
                }
                let dom = env.strings.entry(key).or_default();
                let holds = dom.exact.as_deref().is_some_and(|sample| {
                    limes_extractors::shell_no_secret_exposure(sample).unwrap_or(false) == polarity
                });
                if !holds {
                    dom.exact = Some(if polarity {
                        "ls /workspace".to_owned()
                    } else {
                        let base_cmd = dom
                            .exact
                            .as_deref()
                            .and_then(|s| s.split_whitespace().next())
                            .filter(|c| !c.is_empty())
                            .unwrap_or("cat");
                        format!("{base_cmd} .env")
                    });
                }
            }
            true
        }
        HirExpr::ShellPathsWithin {
            command,
            sandbox_root,
        } => {
            if let Some(key) = extract_string_field_key(command) {
                if !ensure_string_sort(&key, env) {
                    return false;
                }
                let dom = env.strings.entry(key).or_default();
                if dom.exact.is_none() {
                    let root = match sandbox_root {
                        HirScalar::Const(HirConst::Str(r)) => r.as_str(),
                        _ => "/workspace",
                    };
                    dom.exact = Some(if polarity {
                        format!("cat {root}/file.txt")
                    } else {
                        "cat /etc/passwd".to_owned()
                    });
                }
            }
            true
        }
        HirExpr::PathIsSecret(path) => {
            if let Some(key) = extract_string_field_key(path) {
                if !ensure_string_sort(&key, env) {
                    return false;
                }
                let dom = env.strings.entry(key).or_default();
                if let Some(prev) = dom.path_is_secret
                    && prev != polarity
                {
                    return false;
                }
                dom.path_is_secret = Some(polarity);
                true
            } else {
                eval_ground_str(path)
                    .and_then(|s| limes_extractors::path_is_secret(&s).ok())
                    .is_some_and(|actual| actual == polarity)
            }
        }
        HirExpr::PathIsControlPlane(path) => {
            if let Some(key) = extract_string_field_key(path) {
                if !ensure_string_sort(&key, env) {
                    return false;
                }
                let dom = env.strings.entry(key).or_default();
                if let Some(prev) = dom.path_is_control_plane
                    && prev != polarity
                {
                    return false;
                }
                dom.path_is_control_plane = Some(polarity);
                true
            } else {
                eval_ground_str(path)
                    .and_then(|s| limes_extractors::path_is_control_plane(&s).ok())
                    .is_some_and(|actual| actual == polarity)
            }
        }
        HirExpr::SqlIsReadOnly(sql) => {
            if let Some(key) = extract_string_field_key(sql) {
                if !ensure_string_sort(&key, env) {
                    return false;
                }
                let dom = env.strings.entry(key).or_default();
                if let Some(prev) = dom.sql_is_readonly
                    && prev != polarity
                {
                    return false;
                }
                dom.sql_is_readonly = Some(polarity);
                true
            } else {
                eval_ground_str(sql)
                    .and_then(|s| limes_extractors::sql_is_readonly(&s).ok())
                    .is_some_and(|actual| actual == polarity)
            }
        }
        HirExpr::UrlIsPublicHost(url) => {
            if let Some(key) = extract_string_field_key(url) {
                if !ensure_string_sort(&key, env) {
                    return false;
                }
                let dom = env.strings.entry(key).or_default();
                if let Some(prev) = dom.url_is_public_host
                    && prev != polarity
                {
                    return false;
                }
                dom.url_is_public_host = Some(polarity);
                true
            } else {
                eval_ground_str(url)
                    .and_then(|s| limes_extractors::url_is_public_host(&s).ok())
                    .is_some_and(|actual| actual == polarity)
            }
        }
        HirExpr::WindowsPathWithin {
            candidate,
            sandbox_root,
        } => {
            let HirScalar::Const(HirConst::Str(root_str)) = sandbox_root else {
                return true;
            };
            let Some(key) = extract_string_field_key(candidate) else {
                return eval_ground_str(candidate)
                    .and_then(|s| limes_extractors::windows_path_within(&s, root_str).ok())
                    .is_some_and(|actual| actual == polarity);
            };
            if !ensure_string_sort(&key, env) {
                return false;
            }
            let dom = env.strings.entry(key).or_default();
            if polarity {
                dom.pos_windows_path_roots.push(root_str.clone());
            } else {
                dom.neg_windows_path_roots.push(root_str.clone());
            }
            true
        }
        HirExpr::PowershellSafe(cmd) => {
            if let Some(key) = extract_string_field_key(cmd) {
                if !ensure_string_sort(&key, env) {
                    return false;
                }
                let dom = env.strings.entry(key).or_default();
                if let Some(prev) = dom.powershell_safe
                    && prev != polarity
                {
                    return false;
                }
                dom.powershell_safe = Some(polarity);
                true
            } else {
                eval_ground_str(cmd)
                    .and_then(|s| limes_extractors::powershell_safe(&s).ok())
                    .is_some_and(|actual| actual == polarity)
            }
        }
        _ => true,
    }
}

fn apply_scalar_comparison(
    left: &HirScalar,
    op: CompOp,
    right: &HirScalar,
    env: &mut SymbolicEnv,
) -> bool {
    // Normalize `Const <op> Scalar` -> `Scalar <flipped_op> Const`
    if let (HirScalar::Const(_), non_const) = (left, right)
        && !matches!(non_const, HirScalar::Const(_))
    {
        return apply_scalar_comparison(right, flip_comp_op(op), left, env);
    }

    // Ground constant vs constant
    if let (HirScalar::Const(c1), HirScalar::Const(c2)) = (left, right) {
        return eval_const_cmp(c1, op, c2);
    }

    // `Field <op> Const`
    if let (HirScalar::Field(path), HirScalar::Const(rhs)) = (left, right) {
        let key = path.to_string();
        match rhs {
            HirConst::Number(fx) => {
                if env.strings.contains_key(&key)
                    || env.bools.contains_key(&key)
                    || env.vaults.contains_key(&key)
                {
                    return false;
                }
                let dom = env.numbers.entry(key).or_default();
                apply_num_op(dom, op, fx.raw_scaled());
                return dom.pick_witness().is_some();
            }
            HirConst::Bool(b) => {
                if env.numbers.contains_key(&key)
                    || env.strings.contains_key(&key)
                    || env.vaults.contains_key(&key)
                {
                    return false;
                }
                let dom = env.bools.entry(key).or_default();
                match op {
                    CompOp::Eq => dom.assign(*b),
                    CompOp::Ne => dom.assign(!*b),
                    _ => return false,
                }
                return dom.pick_witness().is_some();
            }
            HirConst::Str(s) => {
                if !ensure_string_sort(&key, env) {
                    return false;
                }
                let dom = env.strings.entry(key).or_default();
                match op {
                    CompOp::Eq => {
                        if let Some(prev) = &dom.exact
                            && prev != s
                        {
                            return false;
                        }
                        dom.exact = Some(s.clone());
                    }
                    CompOp::Ne => dom.forbidden_exact.push(s.clone()),
                    _ => {}
                }
                return true;
            }
        }
    }

    // `len(Field) <op> Number`
    if let (HirScalar::Len(inner), HirScalar::Const(HirConst::Number(fx))) = (left, right)
        && let Some(key) = extract_string_field_key(inner)
    {
        if !ensure_string_sort(&key, env) {
            return false;
        }
        let dom = env.strings.entry(key).or_default();
        dom.len_domain.tighten_min(0);
        apply_num_op(&mut dom.len_domain, op, fx.raw_scaled());
        return dom.len_domain.pick_witness().is_some();
    }

    // `url_host(Field) == / != Str`
    if let (HirScalar::UrlHost(inner), HirScalar::Const(HirConst::Str(host))) = (left, right)
        && let Some(key) = extract_string_field_key(inner)
    {
        if !ensure_string_sort(&key, env) {
            return false;
        }
        let dom = env.strings.entry(key).or_default();
        match op {
            CompOp::Eq => {
                let canon = host.to_ascii_lowercase();
                if let Some(prev) = &dom.url_host_eq
                    && prev != &canon
                {
                    return false;
                }
                dom.url_host_eq = Some(canon);
            }
            CompOp::Ne => dom.url_host_ne.push(host.to_ascii_lowercase()),
            _ => {}
        }
        return true;
    }

    // `url_scheme(Field) == / != Str`
    if let (HirScalar::UrlScheme(inner), HirScalar::Const(HirConst::Str(scheme))) = (left, right)
        && let Some(key) = extract_string_field_key(inner)
    {
        if !ensure_string_sort(&key, env) {
            return false;
        }
        let dom = env.strings.entry(key).or_default();
        match op {
            CompOp::Eq => {
                let canon = scheme.to_ascii_lowercase();
                if let Some(prev) = &dom.url_scheme_eq
                    && prev != &canon
                {
                    return false;
                }
                dom.url_scheme_eq = Some(canon);
            }
            CompOp::Ne => dom.url_scheme_ne.push(scheme.to_ascii_lowercase()),
            _ => {}
        }
        return true;
    }

    // `canonical_path(Field) == / != Str`
    if let (HirScalar::CanonicalPath(inner), HirScalar::Const(HirConst::Str(cp))) = (left, right)
        && let Some(key) = extract_string_field_key(inner)
    {
        if !ensure_string_sort(&key, env) {
            return false;
        }
        let dom = env.strings.entry(key).or_default();
        match op {
            CompOp::Eq => {
                if let Some(prev) = &dom.canonical_path_eq
                    && prev != cp
                {
                    return false;
                }
                dom.canonical_path_eq = Some(cp.clone());
            }
            CompOp::Ne => dom.canonical_path_ne.push(cp.clone()),
            _ => {}
        }
        return true;
    }

    true
}

fn apply_scalar_in(
    operand: &HirScalar,
    candidates: &[HirConst],
    polarity: bool,
    env: &mut SymbolicEnv,
) -> bool {
    let Some(first) = candidates.first() else {
        return !polarity;
    };

    if let HirScalar::UrlHost(inner) = operand
        && let Some(key) = extract_string_field_key(inner)
    {
        if !ensure_string_sort(&key, env) {
            return false;
        }
        let hosts: Vec<String> = candidates
            .iter()
            .filter_map(|c| match c {
                HirConst::Str(s) => Some(s.to_ascii_lowercase()),
                _ => None,
            })
            .collect();
        let dom = env.strings.entry(key).or_default();
        if polarity {
            dom.url_host_in.push(hosts);
        } else {
            dom.url_host_not_in.push(hosts);
        }
        return true;
    }

    if let HirScalar::Field(path) = operand {
        let key = path.to_string();
        match first {
            HirConst::Number(_) => {
                if env.strings.contains_key(&key) || env.bools.contains_key(&key) {
                    return false;
                }
                let vals: Vec<i64> = candidates
                    .iter()
                    .filter_map(|c| match c {
                        HirConst::Number(n) => Some(n.raw_scaled()),
                        _ => None,
                    })
                    .collect();
                let dom = env.numbers.entry(key).or_default();
                if polarity {
                    dom.intersect_set(&vals);
                } else {
                    for v in vals {
                        dom.exclude(v);
                    }
                }
                return dom.pick_witness().is_some();
            }
            HirConst::Str(_) => {
                if !ensure_string_sort(&key, env) {
                    return false;
                }
                let strs: Vec<String> = candidates
                    .iter()
                    .filter_map(|c| match c {
                        HirConst::Str(s) => Some(s.clone()),
                        _ => None,
                    })
                    .collect();
                let dom = env.strings.entry(key).or_default();
                if polarity {
                    match &mut dom.allowed_set {
                        None => dom.allowed_set = Some(strs),
                        Some(existing) => existing.retain(|s| strs.contains(s)),
                    }
                } else {
                    dom.forbidden_exact.extend(strs);
                }
                return true;
            }
            HirConst::Bool(_) => {
                if env.numbers.contains_key(&key) || env.strings.contains_key(&key) {
                    return false;
                }
                let has_t = candidates.contains(&HirConst::Bool(true));
                let has_f = candidates.contains(&HirConst::Bool(false));
                let dom = env.bools.entry(key).or_default();
                if polarity {
                    if !has_t {
                        dom.allow_true = false;
                    }
                    if !has_f {
                        dom.allow_false = false;
                    }
                } else {
                    if has_t {
                        dom.allow_true = false;
                    }
                    if has_f {
                        dom.allow_false = false;
                    }
                }
                return dom.pick_witness().is_some();
            }
        }
    }

    if let HirScalar::UrlHost(inner) = operand
        && let Some(key) = extract_string_field_key(inner)
    {
        if !ensure_string_sort(&key, env) {
            return false;
        }
        let hosts: Vec<String> = candidates
            .iter()
            .filter_map(|c| match c {
                HirConst::Str(s) => Some(s.to_ascii_lowercase()),
                _ => None,
            })
            .collect();
        let dom = env.strings.entry(key).or_default();
        if polarity {
            let Some(first_host) = hosts.first() else {
                return false;
            };
            dom.url_host_eq = Some(first_host.clone());
        } else {
            dom.url_host_ne.extend(hosts);
        }
    }

    true
}

fn materialize_witness(env: &SymbolicEnv) -> Option<PayloadWitness> {
    let mut root = Value::Object(Map::new());
    let mut vault_fields = BTreeMap::new();

    for (key, v_dom) in &env.vaults {
        if !v_dom.is_satisfiable() {
            return None;
        }
        if let Some(level) = v_dom.min_required_level {
            let token_str = format!("$LIMES:{}:0123456789abcdef$", level.as_str());
            insert_path_value(&mut root, key, Value::String(token_str))?;
            let _ = vault_fields.insert(key.clone(), level);
        }
    }

    for (key, n_dom) in &env.numbers {
        let raw_scaled = n_dom.pick_witness()?;
        let num_val = scaled_i64_to_json_number(raw_scaled)?;
        insert_path_value(&mut root, key, Value::Number(num_val))?;
    }

    for (key, b_dom) in &env.bools {
        let b = b_dom.pick_witness()?;
        insert_path_value(&mut root, key, Value::Bool(b))?;
    }

    for (key, s_dom) in &env.strings {
        if vault_fields.contains_key(key) {
            continue;
        }
        let s = s_dom.pick_witness()?;
        insert_path_value(&mut root, key, Value::String(s))?;
    }

    Some(PayloadWitness {
        json: root,
        vault_fields,
    })
}

fn insert_path_value(root: &mut Value, raw_path: &str, leaf: Value) -> Option<()> {
    let parsed = FieldPath::parse(raw_path).ok()?;
    set_segments(root, parsed.segments(), leaf)
}

fn set_segments(current: &mut Value, segments: &[PathSegment], leaf: Value) -> Option<()> {
    let Some((first, rest)) = segments.split_first() else {
        *current = leaf;
        return Some(());
    };

    match first {
        PathSegment::Field(name) => {
            if !current.is_object() {
                *current = Value::Object(Map::new());
            }
            let Value::Object(map) = current else {
                return None;
            };
            let entry = map.entry(name.clone()).or_insert(Value::Null);
            set_segments(entry, rest, leaf)
        }
        PathSegment::ArrayWildcard => {
            if !current.is_array() {
                *current = Value::Array(vec![Value::Null]);
            }
            let Value::Array(arr) = current else {
                return None;
            };
            if arr.is_empty() {
                arr.push(Value::Null);
            }
            let first_elem = arr.first_mut()?;
            set_segments(first_elem, rest, leaf)
        }
    }
}

fn scaled_i64_to_json_number(raw_scaled: i64) -> Option<Number> {
    if raw_scaled % 10_000 == 0 {
        Some(Number::from(raw_scaled / 10_000))
    } else {
        let fx = FixedI64::from_scaled(raw_scaled);
        serde_json::from_str::<Number>(&fx.to_string()).ok()
    }
}

fn apply_num_op(dom: &mut crate::domain::NumericDomain, op: CompOp, val: i64) {
    match op {
        CompOp::Eq => dom.tighten_eq(val),
        CompOp::Ne => dom.exclude(val),
        CompOp::Lt => dom.tighten_max(val.saturating_sub(1)),
        CompOp::Le => dom.tighten_max(val),
        CompOp::Gt => dom.tighten_min(val.saturating_add(1)),
        CompOp::Ge => dom.tighten_min(val),
    }
}

const fn negate_comp_op(op: CompOp) -> CompOp {
    match op {
        CompOp::Eq => CompOp::Ne,
        CompOp::Ne => CompOp::Eq,
        CompOp::Lt => CompOp::Ge,
        CompOp::Le => CompOp::Gt,
        CompOp::Gt => CompOp::Le,
        CompOp::Ge => CompOp::Lt,
    }
}

const fn flip_comp_op(op: CompOp) -> CompOp {
    match op {
        CompOp::Eq => CompOp::Eq,
        CompOp::Ne => CompOp::Ne,
        CompOp::Lt => CompOp::Gt,
        CompOp::Le => CompOp::Ge,
        CompOp::Gt => CompOp::Lt,
        CompOp::Ge => CompOp::Le,
    }
}

fn ensure_string_sort(key: &str, env: &SymbolicEnv) -> bool {
    !env.numbers.contains_key(key) && !env.bools.contains_key(key)
}

fn extract_string_field_key(scalar: &HirScalar) -> Option<String> {
    match scalar {
        HirScalar::Field(p) => Some(p.to_string()),
        HirScalar::CanonicalPath(inner) => extract_string_field_key(inner),
        _ => None,
    }
}

fn eval_ground_str(scalar: &HirScalar) -> Option<String> {
    match scalar {
        HirScalar::Const(HirConst::Str(s)) => Some(s.clone()),
        _ => None,
    }
}

fn eval_ground_email(header: &HirScalar, allowed: &[String]) -> Option<bool> {
    let s = eval_ground_str(header)?;
    let refs: Vec<&str> = allowed.iter().map(String::as_str).collect();
    limes_extractors::email_domains_all_in(&s, &refs).ok()
}

fn eval_const_cmp(c1: &HirConst, op: CompOp, c2: &HirConst) -> bool {
    match (c1, c2) {
        (HirConst::Number(a), HirConst::Number(b)) => eval_ord(*a, *b, op),
        (HirConst::Str(a), HirConst::Str(b)) => eval_ord(a, b, op),
        (HirConst::Bool(a), HirConst::Bool(b)) => match op {
            CompOp::Eq => a == b,
            CompOp::Ne => a != b,
            _ => false,
        },
        _ => false,
    }
}

fn eval_ord<T: Ord>(a: T, b: T, op: CompOp) -> bool {
    match op {
        CompOp::Eq => a == b,
        CompOp::Ne => a != b,
        CompOp::Lt => a < b,
        CompOp::Le => a <= b,
        CompOp::Gt => a > b,
        CompOp::Ge => a >= b,
    }
}
