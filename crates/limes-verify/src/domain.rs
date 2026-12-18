//! Decidable theory domains (Fixed-Point Intervals, Booleans, Vault Labels,
//! and Canonical Strings/Regexes) with concrete witness synthesis.

use std::collections::BTreeMap;

use limes_extractors::{
    LinearRegex, canonical_lexical_path, email_domains_all_in, extract_url_host,
    extract_url_scheme, path_is_control_plane, path_is_secret, path_within, powershell_safe,
    sql_is_readonly, url_is_public_host, windows_path_within,
};
use limes_types::{ConfidentialityLevel, FixedI64};
use regex_syntax::hir::{Class, Hir, HirKind, Literal as HirLit};

/// Closed 64-bit integer interval `[min, max]` with point exclusions and optional
/// finite allowlist, solving quantifier-free linear bounds over $10^{-4}$ `FixedI64`.
#[derive(Debug, Clone)]
pub struct NumericDomain {
    /// Inclusive lower bound in scaled $10^{-4}$ units.
    pub min: i64,
    /// Inclusive upper bound in scaled $10^{-4}$ units.
    pub max: i64,
    /// Point values forbidden by `!=` or `not in [...]`.
    pub excluded: Vec<i64>,
    /// Optional finite set imposed by `in [...]`.
    pub allowed_set: Option<Vec<i64>>,
}

impl Default for NumericDomain {
    fn default() -> Self {
        Self {
            // Reasonable default symbolic range avoiding overflow when converted to JSON numbers
            min: -10_000_000_000_000,
            max: 10_000_000_000_000,
            excluded: Vec::new(),
            allowed_set: None,
        }
    }
}

impl NumericDomain {
    /// Tightens `x >= bound`.
    pub fn tighten_min(&mut self, bound: i64) {
        if bound > self.min {
            self.min = bound;
        }
    }

    /// Tightens `x <= bound`.
    pub fn tighten_max(&mut self, bound: i64) {
        if bound < self.max {
            self.max = bound;
        }
    }

    /// Tightens `x == exact`.
    pub fn tighten_eq(&mut self, exact: i64) {
        self.tighten_min(exact);
        self.tighten_max(exact);
    }

    /// Adds a disequality `x != val`.
    pub fn exclude(&mut self, val: i64) {
        if !self.excluded.contains(&val) {
            self.excluded.push(val);
        }
    }

    /// Intersects with a finite set `x in values`.
    pub fn intersect_set(&mut self, values: &[i64]) {
        match &mut self.allowed_set {
            None => {
                self.allowed_set = Some(values.to_vec());
            }
            Some(existing) => {
                existing.retain(|v| values.contains(v));
            }
        }
    }

    /// Synthesizes a concrete scaled `i64` satisfying all active bounds, or
    /// returns `None` if the domain is unsatisfiable (`UNSAT`).
    #[must_use]
    pub fn pick_witness(&self) -> Option<i64> {
        if self.min > self.max {
            return None;
        }

        if let Some(allowed) = &self.allowed_set {
            return allowed
                .iter()
                .copied()
                .find(|&v| v >= self.min && v <= self.max && !self.excluded.contains(&v));
        }

        // Prefer 0 or positive small integers when inside `[min, max]` for clean readable witnesses
        let preferred = [0_i64, 10_000, 500_000, 1_000_000];
        for cand in preferred {
            if cand >= self.min && cand <= self.max && !self.excluded.contains(&cand) {
                return Some(cand);
            }
        }

        // Deterministic scan from `min`; takes at most `excluded.len() + 1` steps!
        let mut cursor = self.min;
        let max_steps = self.excluded.len().saturating_add(2);
        for _ in 0..max_steps {
            if cursor > self.max {
                return None;
            }
            if !self.excluded.contains(&cursor) {
                return Some(cursor);
            }
            cursor = cursor.checked_add(1)?;
        }
        None
    }
}

/// Boolean variable domain (`{false, true}`).
#[derive(Debug, Clone, Copy)]
pub struct BoolDomain {
    /// Whether `true` remains consistent.
    pub allow_true: bool,
    /// Whether `false` remains consistent.
    pub allow_false: bool,
}

impl Default for BoolDomain {
    fn default() -> Self {
        Self {
            allow_true: true,
            allow_false: true,
        }
    }
}

impl BoolDomain {
    /// Restricts domain to `val`.
    pub fn assign(&mut self, val: bool) {
        if val {
            self.allow_false = false;
        } else {
            self.allow_true = false;
        }
    }

    /// Picks a concrete `bool` witness or `None` if `UNSAT`.
    #[must_use]
    pub const fn pick_witness(self) -> Option<bool> {
        if self.allow_true {
            Some(true)
        } else if self.allow_false {
            Some(false)
        } else {
            None
        }
    }
}

/// Symbolic vault token constraint domain on a field (`has_vault_label`).
#[derive(Debug, Clone, Default)]
pub struct VaultFieldDomain {
    /// Minimum confidentiality level required by positive `has_vault_label(f, L)`.
    pub min_required_level: Option<ConfidentialityLevel>,
    /// Lowest level forbidden by `not has_vault_label(f, L)` (meaning level must be `< L` or unvaulted).
    pub max_forbidden_from: Option<ConfidentialityLevel>,
}

impl VaultFieldDomain {
    /// Checks consistency of positive and negative vault-label constraints.
    #[must_use]
    pub fn is_satisfiable(&self) -> bool {
        if let (Some(req), Some(forbid_ge)) = (self.min_required_level, self.max_forbidden_from)
            && req >= forbid_ge
        {
            return false;
        }
        true
    }
}

/// Combined constraint store on a symbolic string variable supporting prefixes,
/// suffixes, exact sets, regexes, RFC-5322 email domains, RFC-3986 URLs, POSIX
/// paths, and character length intervals.
#[derive(Debug, Clone, Default)]
pub struct StringDomain {
    /// Exact equality requirement if set (`s == exact`).
    pub exact: Option<String>,
    /// Forbidden exact strings (`s != x`).
    pub forbidden_exact: Vec<String>,
    /// Optional finite set (`s in [...]`).
    pub allowed_set: Option<Vec<String>>,
    /// Required prefixes (`starts_with`).
    pub pos_prefixes: Vec<String>,
    /// Forbidden prefixes (`not starts_with`).
    pub neg_prefixes: Vec<String>,
    /// Required suffixes (`ends_with`).
    pub pos_suffixes: Vec<String>,
    /// Forbidden suffixes (`not ends_with`).
    pub neg_suffixes: Vec<String>,
    /// Required regular expressions (`matches`).
    pub pos_regexes: Vec<LinearRegex>,
    /// Forbidden regular expressions (`not matches`).
    pub neg_regexes: Vec<LinearRegex>,
    /// Positive `email_domains(s) in D` sets.
    pub pos_email_domains: Vec<Vec<String>>,
    /// Negative `not (email_domains(s) in D)` sets.
    pub neg_email_domains: Vec<Vec<String>>,
    /// Positive `path_within(s, root)` roots.
    pub pos_path_roots: Vec<String>,
    /// Negative `not path_within(s, root)` roots.
    pub neg_path_roots: Vec<String>,
    /// Constraints on `url_host(s)`.
    pub url_host_eq: Option<String>,
    /// Forbidden `url_host(s)`.
    pub url_host_ne: Vec<String>,
    /// Positive `url_host(s) in [...]` host allowlists.
    pub url_host_in: Vec<Vec<String>>,
    /// Negative `not (url_host(s) in [...])` host denylists.
    pub url_host_not_in: Vec<Vec<String>>,
    /// Constraints on `url_scheme(s)`.
    pub url_scheme_eq: Option<String>,
    /// Forbidden `url_scheme(s)`.
    pub url_scheme_ne: Vec<String>,
    /// Constraints on `canonical_path(s)`.
    pub canonical_path_eq: Option<String>,
    /// Forbidden `canonical_path(s)`.
    pub canonical_path_ne: Vec<String>,
    /// Required polarity for `path_is_secret(s)`.
    pub path_is_secret: Option<bool>,
    /// Required polarity for `path_is_control_plane(s)`.
    pub path_is_control_plane: Option<bool>,
    /// Required polarity for `sql_is_readonly(s)`.
    pub sql_is_readonly: Option<bool>,
    /// Required polarity for `url_is_public_host(s)`.
    pub url_is_public_host: Option<bool>,
    /// Positive `windows_path_within(s, root)` roots.
    pub pos_windows_path_roots: Vec<String>,
    /// Negative `not windows_path_within(s, root)` roots.
    pub neg_windows_path_roots: Vec<String>,
    /// Required polarity for `powershell_safe(s)`.
    pub powershell_safe: Option<bool>,
    /// Character-length numeric domain (`len(s)` in $10^{-4}$ scaled units).
    pub len_domain: NumericDomain,
}

impl StringDomain {
    /// Fast algebraic inconsistency check + concrete string witness synthesis
    /// verified against every active constraint.
    #[must_use]
    pub fn pick_witness(&self) -> Option<String> {
        // 1. Prefix compatibility: any two positive prefixes must be prefix-comparable
        let longest_prefix = self.merge_prefixes()?;
        // 2. Suffix compatibility: any two positive suffixes must be suffix-comparable
        let longest_suffix = self.merge_suffixes()?;

        // 3. Generate deterministic candidate pool tailored to active semantic extractors
        let mut candidates: Vec<String> = Vec::new();

        if let Some(ex) = &self.exact {
            candidates.push(ex.clone());
        }
        if let Some(set) = &self.allowed_set {
            candidates.extend(set.iter().cloned());
        }
        if let Some(cp) = &self.canonical_path_eq {
            candidates.push(cp.clone());
        }

        // Email-domain aware candidates
        if !self.pos_email_domains.is_empty() || !self.neg_email_domains.is_empty() {
            if let Some(first_list) = self.pos_email_domains.first() {
                for dom in first_list {
                    candidates.push(format!("alice@{dom}"));
                    candidates.push(format!("bob@{dom}"));
                }
            }
            // External valid email that satisfies `not (email_domains(to) in [...])`
            candidates.push("external_user@unaffiliated-example.org".to_owned());
            candidates.push("partner@another-domain.net".to_owned());
        }

        // Path-sandbox, secret, and control-plane aware candidates
        if !self.pos_path_roots.is_empty()
            || !self.neg_path_roots.is_empty()
            || self.path_is_secret.is_some()
            || self.path_is_control_plane.is_some()
        {
            for root in &self.pos_path_roots {
                if root == "/" {
                    candidates.push("/file.txt".to_owned());
                    candidates.push("/.env".to_owned());
                    candidates.push("/.limes/policy.limes".to_owned());
                } else {
                    candidates.push(format!("{root}/document.txt"));
                    candidates.push(format!("{root}/.env"));
                    candidates.push(format!("{root}/.limes/policy.limes"));
                    candidates.push(root.clone());
                }
            }
            candidates.push("/outside_sandbox/other.txt".to_owned());
            candidates.push("/outside_sandbox/.env".to_owned());
            candidates.push("/outside_sandbox/.limes/policy.limes".to_owned());
            candidates.push("/workspace/src/main.rs".to_owned());
            candidates.push("/workspace/.env".to_owned());
            candidates.push("/workspace/.limes/policy.limes".to_owned());
            candidates.push("/var/tmp/data.json".to_owned());
        }

        // SQL read-only AST aware candidates
        if self.sql_is_readonly.is_some() {
            candidates.push("SELECT id FROM items LIMIT 1".to_owned());
            candidates.push("DROP TABLE items".to_owned());
        }

        // Windows path sandbox aware candidates
        if !self.pos_windows_path_roots.is_empty() || !self.neg_windows_path_roots.is_empty() {
            for root in &self.pos_windows_path_roots {
                let norm = root.trim_end_matches(['\\', '/']);
                candidates.push(format!("{norm}\\src\\main.rs"));
                candidates.push(format!("{norm}\\document.txt"));
                candidates.push(root.clone());
            }
            candidates.push(r"C:\Windows\win.ini".to_owned());
            candidates.push(r"D:\outside\secret.txt".to_owned());
        }

        // PowerShell AST aware candidates
        if self.powershell_safe.is_some() {
            candidates.push("git status".to_owned());
            candidates.push("powershell -EncodedCommand SQBFAFgA".to_owned());
        }

        // URL host/scheme/SSRF aware candidates
        if self.url_host_eq.is_some()
            || !self.url_host_ne.is_empty()
            || !self.url_host_in.is_empty()
            || !self.url_host_not_in.is_empty()
            || self.url_scheme_eq.is_some()
            || !self.url_scheme_ne.is_empty()
            || self.url_is_public_host.is_some()
        {
            let scheme = self.url_scheme_eq.as_deref().unwrap_or("https");
            let alt_scheme = if scheme == "https" { "http" } else { "https" };
            for list in &self.url_host_in {
                for h in list {
                    let host_fmt = if h.contains(':') && !h.starts_with('[') {
                        format!("[{h}]")
                    } else {
                        h.clone()
                    };
                    candidates.push(format!("{scheme}://{host_fmt}/resource"));
                    candidates.push(format!("{alt_scheme}://{host_fmt}/resource"));
                }
            }
            let host = self
                .url_host_eq
                .as_deref()
                .unwrap_or("external-service.example.org");
            candidates.push(format!("{scheme}://{host}/resource"));
            candidates.push(format!("{scheme}://127.0.0.1/admin"));
            candidates.push(format!("{alt_scheme}://127.0.0.1/admin"));
            candidates.push("http://fallback-alt.example.net/resource".to_owned());
            candidates.push("https://alt-host.example.com/v1".to_owned());
        }

        // Regex-synthesized candidates from `regex_syntax::hir::Hir`
        for re in &self.pos_regexes {
            if let Some(sample) = synthesize_hir_sample(re.hir()) {
                for root in &self.pos_path_roots {
                    let trimmed = sample.trim_start_matches('/');
                    if root == "/" {
                        candidates.push(format!("/{trimmed}"));
                    } else {
                        candidates.push(format!("{root}/{trimmed}"));
                    }
                }
                if !longest_prefix.is_empty() || !longest_suffix.is_empty() {
                    candidates.push(format!("{longest_prefix}{sample}{longest_suffix}"));
                }
                candidates.push(sample);
            }
        }

        // Prefix + Suffix combined constructive witnesses with varying fillers/lengths
        let target_char_len = self
            .len_domain
            .pick_witness()
            .map(|scaled| usize::try_from(core::cmp::max(0, scaled / 10_000)).unwrap_or(0));

        for filler in ["", "a", "x", "value", "alpha_1", "beta_2"] {
            candidates.push(format!("{longest_prefix}{filler}{longest_suffix}"));
        }
        if let Some(req_len) = target_char_len
            && req_len <= 4_096
        {
            let base_chars = longest_prefix.chars().count() + longest_suffix.chars().count();
            if req_len >= base_chars {
                let pad = "a".repeat(req_len - base_chars);
                candidates.push(format!("{longest_prefix}{pad}{longest_suffix}"));
            } else if longest_prefix.starts_with(&longest_suffix)
                && longest_prefix.chars().count() == req_len
            {
                candidates.push(longest_prefix.clone());
            }
        }

        // Test every candidate against the complete conjunction of string constraints
        candidates.into_iter().find(|cand| self.satisfies_all(cand))
    }

    fn merge_prefixes(&self) -> Option<String> {
        let mut longest = String::new();
        for p in &self.pos_prefixes {
            if p.len() >= longest.len() {
                if !p.starts_with(&longest) {
                    return None;
                }
                longest.clone_from(p);
            } else if !longest.starts_with(p) {
                return None;
            }
        }
        for neg in &self.neg_prefixes {
            if longest.starts_with(neg) && !neg.is_empty() {
                return None;
            }
        }
        if self.neg_prefixes.iter().any(String::is_empty) {
            return None; // `not starts_with(s, "")` is universally false!
        }
        Some(longest)
    }

    fn merge_suffixes(&self) -> Option<String> {
        let mut longest = String::new();
        for s in &self.pos_suffixes {
            if s.len() >= longest.len() {
                if !s.ends_with(&longest) {
                    return None;
                }
                longest.clone_from(s);
            } else if !longest.ends_with(s) {
                return None;
            }
        }
        for neg in &self.neg_suffixes {
            if longest.ends_with(neg) && !neg.is_empty() {
                return None;
            }
        }
        if self.neg_suffixes.iter().any(String::is_empty) {
            return None;
        }
        Some(longest)
    }

    /// Exact semantic evaluation verifying `candidate` satisfies all stored constraints.
    #[must_use]
    pub fn satisfies_all(&self, candidate: &str) -> bool {
        if let Some(ex) = &self.exact
            && candidate != ex
        {
            return false;
        }
        if self.forbidden_exact.iter().any(|f| f == candidate) {
            return false;
        }
        if let Some(set) = &self.allowed_set
            && !set.iter().any(|item| item == candidate)
        {
            return false;
        }
        if !self.pos_prefixes.iter().all(|p| candidate.starts_with(p)) {
            return false;
        }
        if self.neg_prefixes.iter().any(|p| candidate.starts_with(p)) {
            return false;
        }
        if !self.pos_suffixes.iter().all(|s| candidate.ends_with(s)) {
            return false;
        }
        if self.neg_suffixes.iter().any(|s| candidate.ends_with(s)) {
            return false;
        }
        if !self.pos_regexes.iter().all(|re| re.is_match(candidate)) {
            return false;
        }
        if self.neg_regexes.iter().any(|re| re.is_match(candidate)) {
            return false;
        }

        // Email domain constraints (fail-closed: invalid email fails both positive AND negative guards!)
        for dom_set in &self.pos_email_domains {
            let refs: Vec<&str> = dom_set.iter().map(String::as_str).collect();
            if !matches!(email_domains_all_in(candidate, &refs), Ok(true)) {
                return false;
            }
        }
        for dom_set in &self.neg_email_domains {
            let refs: Vec<&str> = dom_set.iter().map(String::as_str).collect();
            if !matches!(email_domains_all_in(candidate, &refs), Ok(false)) {
                return false;
            }
        }

        // Path containment constraints
        for root in &self.pos_path_roots {
            if !matches!(path_within(candidate, root), Ok(true)) {
                return false;
            }
        }
        for root in &self.neg_path_roots {
            if !matches!(path_within(candidate, root), Ok(false)) {
                return false;
            }
        }

        // URL host / scheme constraints
        if let Some(expected_host) = &self.url_host_eq {
            let Ok(actual) = extract_url_host(candidate) else {
                return false;
            };
            if &actual != expected_host {
                return false;
            }
        }
        for bad_host in &self.url_host_ne {
            let Ok(actual) = extract_url_host(candidate) else {
                return false;
            };
            if &actual == bad_host {
                return false;
            }
        }
        for allowed in &self.url_host_in {
            let Ok(actual) = extract_url_host(candidate) else {
                return false;
            };
            if !allowed.iter().any(|h| h == &actual) {
                return false;
            }
        }
        for forbidden in &self.url_host_not_in {
            let Ok(actual) = extract_url_host(candidate) else {
                return false;
            };
            if forbidden.iter().any(|h| h == &actual) {
                return false;
            }
        }
        if let Some(expected_scheme) = &self.url_scheme_eq {
            let Ok(actual) = extract_url_scheme(candidate) else {
                return false;
            };
            if &actual != expected_scheme {
                return false;
            }
        }
        for bad_scheme in &self.url_scheme_ne {
            let Ok(actual) = extract_url_scheme(candidate) else {
                return false;
            };
            if &actual == bad_scheme {
                return false;
            }
        }

        // Canonical path equality/inequality
        if let Some(expected_cp) = &self.canonical_path_eq {
            let Ok(actual) = canonical_lexical_path(candidate) else {
                return false;
            };
            if &actual != expected_cp {
                return false;
            }
        }
        for bad_cp in &self.canonical_path_ne {
            let Ok(actual) = canonical_lexical_path(candidate) else {
                return false;
            };
            if &actual == bad_cp {
                return false;
            }
        }
        if let Some(expected) = self.path_is_secret
            && path_is_secret(candidate).ok() != Some(expected)
        {
            return false;
        }
        if let Some(expected) = self.path_is_control_plane
            && path_is_control_plane(candidate).ok() != Some(expected)
        {
            return false;
        }
        if let Some(expected) = self.sql_is_readonly
            && sql_is_readonly(candidate).ok() != Some(expected)
        {
            return false;
        }
        if let Some(expected) = self.url_is_public_host
            && url_is_public_host(candidate).ok() != Some(expected)
        {
            return false;
        }
        for root in &self.pos_windows_path_roots {
            if !matches!(windows_path_within(candidate, root), Ok(true)) {
                return false;
            }
        }
        for root in &self.neg_windows_path_roots {
            if !matches!(windows_path_within(candidate, root), Ok(false)) {
                return false;
            }
        }
        if let Some(expected) = self.powershell_safe
            && powershell_safe(candidate).ok() != Some(expected)
        {
            return false;
        }

        // Length interval check
        let Ok(char_count) = i64::try_from(candidate.chars().count()) else {
            return false;
        };
        let Ok(scaled_len) = FixedI64::from_integer(char_count) else {
            return false;
        };
        let raw_len = scaled_len.raw_scaled();
        if raw_len < self.len_domain.min
            || raw_len > self.len_domain.max
            || self.len_domain.excluded.contains(&raw_len)
        {
            return false;
        }
        if let Some(allowed_lens) = &self.len_domain.allowed_set
            && !allowed_lens.contains(&raw_len)
        {
            return false;
        }

        true
    }
}

/// Synthesizes a minimal UTF-8 sample string accepted by a `regex_syntax::hir::Hir`
/// node via structural induction.
#[must_use]
pub fn synthesize_hir_sample(hir: &Hir) -> Option<String> {
    match hir.kind() {
        HirKind::Empty | HirKind::Look(_) => Some(String::new()),
        HirKind::Literal(HirLit(bytes)) => core::str::from_utf8(bytes).ok().map(str::to_owned),
        HirKind::Class(class) => match class {
            Class::Unicode(u) => u.iter().next().map(|r| r.start().to_string()),
            Class::Bytes(b) => b
                .iter()
                .next()
                .and_then(|r| char::from_u32(u32::from(r.start())))
                .map(|c| c.to_string()),
        },
        HirKind::Repetition(rep) => {
            let count = usize::try_from(rep.min).unwrap_or(0);
            if count == 0 {
                return Some(String::new());
            }
            let unit = synthesize_hir_sample(&rep.sub)?;
            Some(unit.repeat(core::cmp::min(count, 64)))
        }
        HirKind::Capture(cap) => synthesize_hir_sample(&cap.sub),
        HirKind::Concat(subs) => {
            let mut out = String::new();
            for sub in subs {
                out.push_str(&synthesize_hir_sample(sub)?);
            }
            Some(out)
        }
        HirKind::Alternation(alts) => alts.iter().find_map(synthesize_hir_sample),
    }
}

/// Symbolic variable environment mapping canonical field paths (`"amount"`, `"to"`)
/// to their active theory domains.
#[derive(Debug, Clone, Default)]
pub struct SymbolicEnv {
    /// Numeric field domains.
    pub numbers: BTreeMap<String, NumericDomain>,
    /// Boolean field domains.
    pub bools: BTreeMap<String, BoolDomain>,
    /// String field domains.
    pub strings: BTreeMap<String, StringDomain>,
    /// Vault-token field domains.
    pub vaults: BTreeMap<String, VaultFieldDomain>,
}
