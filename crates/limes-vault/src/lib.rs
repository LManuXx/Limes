//! Symbolic proxy vault: CSPRNG capability tokens, exact-scalar hydration, and
//! linear-time Aho–Corasick scrubbing of decoded JSON leaves (including
//! Base64/Hex/URL-encoded variants and deterministic free-text secret detection).

pub mod secrets;

use std::collections::HashMap;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use blake3::Hasher;
use limes_efa::VaultLabelLookup;
use limes_hir::{HirMaskRule, HirMaskSelector};
use limes_types::{
    ConfidentialityLevel, FieldPath, IntegrityLevel, LimesError, PathSegment, SecurityLabel,
    VaultTokenHandle,
};
pub use secrets::{detect_secret_spans, encoded_secret_variants, shannon_entropy_milli_bits};
use serde_json::Value;

/// Hard per-session upper bound on distinct secrets stored in [`SessionVault`]
/// (prevents unbounded heap growth under secret-flooding DoS attacks).
pub const MAX_VAULT_ENTRIES: usize = 2_048;

/// Number of newly-added Aho–Corasick variant patterns buffered in the delta
/// tier before compacting into the base automaton (avoids $O(N^2)$ rebuild CPU
/// DoS when secrets arrive one per call).
const DELTA_MERGE_THRESHOLD: usize = 256;

/// Failure while masking or drawing a CSPRNG nonce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultError {
    /// The operating system entropy source failed.
    EntropyUnavailable,
    /// A mask tag could not be rendered as a `$LIMES:` handle.
    InvalidTag,
    /// The session vault reached [`MAX_VAULT_ENTRIES`] distinct secrets.
    CapacityExceeded,
}

impl core::fmt::Display for VaultError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::EntropyUnavailable => f.write_str("CSPRNG entropy unavailable"),
            Self::InvalidTag => f.write_str("vault tag is not a valid LIMES handle tag"),
            Self::CapacityExceeded => {
                f.write_str("session vault capacity exceeded (max 2048 secrets)")
            }
        }
    }
}

impl std::error::Error for VaultError {}

struct VaultEntry {
    raw_value: String,
    label: SecurityLabel,
}

impl Drop for VaultEntry {
    fn drop(&mut self) {
        wipe_string(&mut self.raw_value);
    }
}

/// Per-session symbolic vault. Raw secrets never leave except through
/// [`SessionVault::hydrate_arguments`].
pub struct SessionVault {
    key: [u8; 32],
    token_to_entry: HashMap<VaultTokenHandle, VaultEntry>,
    dedup_index: HashMap<[u8; 32], VaultTokenHandle>,
    long_patterns: Vec<String>,
    long_tokens: Vec<String>,
    delta_patterns: Vec<String>,
    delta_tokens: Vec<String>,
    short_secrets: Vec<(String, String)>,
    automaton: Option<AhoCorasick>,
    delta_automaton: Option<AhoCorasick>,
    automaton_dirty: bool,
    hydration_used_short: bool,
    #[cfg(not(feature = "os-rng"))]
    nonce_counter: u64,
}

impl Drop for SessionVault {
    fn drop(&mut self) {
        self.key.fill(0);
        core::hint::black_box(&self.key);
        for pat in &mut self.long_patterns {
            wipe_string(pat);
        }
        for tok in &mut self.long_tokens {
            wipe_string(tok);
        }
        for pat in &mut self.delta_patterns {
            wipe_string(pat);
        }
        for tok in &mut self.delta_tokens {
            wipe_string(tok);
        }
        for (raw, tok) in &mut self.short_secrets {
            wipe_string(raw);
            wipe_string(tok);
        }
        self.dedup_index.clear();
        self.token_to_entry.clear();
    }
}

fn wipe_string(secret: &mut String) {
    let prev_len = secret.len();
    secret.clear();
    for _ in 0..prev_len {
        secret.push('\0');
    }
    core::hint::black_box(secret.as_bytes());
    secret.clear();
}

impl SessionVault {
    /// Creates an empty vault keyed by `session_secret_key`.
    #[must_use]
    pub fn new(session_secret_key: [u8; 32]) -> Self {
        Self {
            key: session_secret_key,
            token_to_entry: HashMap::new(),
            dedup_index: HashMap::new(),
            long_patterns: Vec::new(),
            long_tokens: Vec::new(),
            delta_patterns: Vec::new(),
            delta_tokens: Vec::new(),
            short_secrets: Vec::new(),
            automaton: None,
            delta_automaton: None,
            automaton_dirty: false,
            hydration_used_short: false,
            #[cfg(not(feature = "os-rng"))]
            nonce_counter: 0,
        }
    }

    /// Number of distinct secrets currently stored in this session vault.
    #[must_use]
    pub fn entry_count(&self) -> usize {
        self.token_to_entry.len()
    }

    /// Hard upper bound on distinct secrets per session ([`MAX_VAULT_ENTRIES`]).
    #[must_use]
    pub const fn capacity(&self) -> usize {
        MAX_VAULT_ENTRIES
    }

    /// Whether the latest successful hydration substituted a secret shorter than 8 bytes.
    #[must_use]
    pub fn hydration_used_short(&self) -> bool {
        self.hydration_used_short
    }

    /// Raw secret values currently stored. Callers use this to keep audit records tokenized.
    #[must_use]
    pub fn raw_secrets(&self) -> Vec<String> {
        self.token_to_entry
            .values()
            .map(|entry| entry.raw_value.clone())
            .collect()
    }

    /// Replaces scalar leaves selected by `rules` with `$LIMES:<TAG>:<nonce>$` tokens.
    ///
    /// # Errors
    /// Returns [`VaultError`] when entropy is unavailable.
    pub fn mask_payload(
        &mut self,
        payload: &mut Value,
        rules: &[HirMaskRule],
        source_integrity: IntegrityLevel,
    ) -> Result<(), VaultError> {
        for rule in rules {
            let label = SecurityLabel::new(rule.vault_level, source_integrity);
            match &rule.selector {
                HirMaskSelector::Fields(paths) => {
                    for path in paths {
                        let tag = tag_from_path(path, rule.vault_level);
                        mask_path(payload, path.segments(), &mut |leaf| {
                            self.mask_leaf(leaf, &tag, label)
                        })?;
                    }
                }
                HirMaskSelector::Pattern(regex) => {
                    let tag = sanitize_tag(rule.vault_level.as_str());
                    mask_regex_leaves(payload, regex, &mut |leaf| {
                        self.mask_leaf(leaf, &tag, label)
                    })?;
                }
                HirMaskSelector::SecretsAuto => {
                    let tag = sanitize_tag(rule.vault_level.as_str());
                    mask_auto_secret_leaves(payload, &mut |leaf| {
                        self.mask_leaf(leaf, &tag, label)
                    })?;
                }
            }
        }
        self.rebuild_automaton();
        Ok(())
    }

    /// Scans free-form string leaves for known credential prefixes, PEM private
    /// keys, JWTs, and high-entropy secrets, replacing each span with a vault
    /// token at `vault_level`.
    ///
    /// # Errors
    /// Returns [`VaultError`] when entropy is unavailable.
    pub fn mask_auto_secrets(
        &mut self,
        payload: &mut Value,
        vault_level: ConfidentialityLevel,
        source_integrity: IntegrityLevel,
    ) -> Result<(), VaultError> {
        let label = SecurityLabel::new(vault_level, source_integrity);
        let tag = sanitize_tag(vault_level.as_str());
        mask_auto_secret_leaves(payload, &mut |leaf| self.mask_leaf(leaf, &tag, label))?;
        self.rebuild_automaton();
        Ok(())
    }

    /// Replaces approved top-level scalar tokens with their raw values.
    ///
    /// # Errors
    /// Returns [`LimesError::InvalidVaultHandle`] when an approved field holds a
    /// `$LIMES:` marker that is malformed or unknown to this session.
    pub fn hydrate_arguments(
        &mut self,
        payload: &mut Value,
        approved_fields: &[String],
    ) -> Result<(), LimesError> {
        self.hydration_used_short = false;
        let mut used_short = false;
        let Value::Object(map) = payload else {
            return Ok(());
        };
        for name in approved_fields {
            let segments: Vec<&str> = name.split('.').filter(|part| !part.is_empty()).collect();
            if segments.is_empty() {
                continue;
            }
            walk_hydrate(map, &segments, self, &mut used_short)?;
        }
        self.hydration_used_short = used_short;
        Ok(())
    }

    /// Rewrites decoded string leaves so echoed secrets become their tokens.
    ///
    /// When `is_error && call_used_short_secret`, every string leaf is replaced
    /// by a fixed diagnostic redaction before the scan, closing short-PIN oracles.
    pub fn scrub_echoes(&self, payload: &mut Value, is_error: bool, call_used_short_secret: bool) {
        if is_error && call_used_short_secret {
            redact_strings(payload);
        }
        let tiers = ScrubTiers {
            base: (&self.automaton, &self.long_tokens),
            delta: (&self.delta_automaton, &self.delta_tokens),
            shorts: &self.short_secrets,
        };
        scrub_strings(payload, &tiers);
    }

    fn mask_leaf(
        &mut self,
        leaf: &mut Value,
        tag: &str,
        label: SecurityLabel,
    ) -> Result<(), VaultError> {
        let raw = match leaf {
            Value::String(text) => text.clone(),
            Value::Number(number) => number.to_string(),
            _ => return Ok(()),
        };
        if raw.is_empty() || VaultTokenHandle::parse(&raw).is_ok() {
            return Ok(());
        }
        let token = self.intern(&raw, tag, label)?;
        *leaf = Value::String(token);
        Ok(())
    }

    fn intern(&mut self, raw: &str, tag: &str, label: SecurityLabel) -> Result<String, VaultError> {
        let digest = keyed_raw(&self.key, raw.as_bytes());
        if let Some(existing) = self.dedup_index.get(&digest) {
            return Ok(existing.to_string());
        }
        if self.token_to_entry.len() >= MAX_VAULT_ENTRIES {
            return Err(VaultError::CapacityExceeded);
        }
        let handle = self.fresh_handle(tag)?;
        let token = handle.to_string();
        if raw.len() >= 8 {
            for variant in encoded_secret_variants(raw) {
                self.delta_patterns.push(variant);
                self.delta_tokens.push(token.clone());
            }
            self.automaton_dirty = true;
        } else {
            self.short_secrets.push((raw.to_owned(), token.clone()));
        }
        self.dedup_index.insert(digest, handle.clone());
        self.token_to_entry.insert(
            handle,
            VaultEntry {
                raw_value: raw.to_owned(),
                label,
            },
        );
        Ok(token)
    }

    fn fresh_handle(&mut self, tag: &str) -> Result<VaultTokenHandle, VaultError> {
        let tag = sanitize_tag(tag);
        if tag.is_empty()
            || !tag
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        {
            return Err(VaultError::InvalidTag);
        }
        for _ in 0..8 {
            let nonce = self.next_nonce()?;
            let handle = VaultTokenHandle {
                tag: tag.clone(),
                nonce_hex: hex::encode(nonce),
            };
            if !self.token_to_entry.contains_key(&handle) {
                return Ok(handle);
            }
        }
        Err(VaultError::EntropyUnavailable)
    }

    #[cfg(feature = "os-rng")]
    fn next_nonce(&mut self) -> Result<[u8; 8], VaultError> {
        let _ = self;
        let mut nonce = [0_u8; 8];
        if getrandom::getrandom(&mut nonce).is_err() {
            return Err(VaultError::EntropyUnavailable);
        }
        Ok(nonce)
    }

    #[cfg(not(feature = "os-rng"))]
    fn next_nonce(&mut self) -> Result<[u8; 8], VaultError> {
        self.nonce_counter = self.nonce_counter.wrapping_add(1);
        let mut hasher = Hasher::new_keyed(&self.key);
        hasher.update(b"limes-vault-nonce-v1:");
        hasher.update(&self.nonce_counter.to_le_bytes());
        let digest = hasher.finalize();
        let mut nonce = [0_u8; 8];
        if let Some(slice) = digest.as_bytes().get(..8) {
            nonce.copy_from_slice(slice);
        }
        Ok(nonce)
    }

    fn rebuild_automaton(&mut self) {
        if !self.automaton_dirty {
            return;
        }
        if self.delta_patterns.len() >= DELTA_MERGE_THRESHOLD {
            self.long_patterns.append(&mut self.delta_patterns);
            self.long_tokens.append(&mut self.delta_tokens);
            self.delta_automaton = None;
            self.automaton = if self.long_patterns.is_empty() {
                None
            } else {
                AhoCorasickBuilder::new()
                    .match_kind(MatchKind::LeftmostLongest)
                    .build(&self.long_patterns)
                    .ok()
            };
        } else {
            self.delta_automaton = if self.delta_patterns.is_empty() {
                None
            } else {
                AhoCorasickBuilder::new()
                    .match_kind(MatchKind::LeftmostLongest)
                    .build(&self.delta_patterns)
                    .ok()
            };
        }
        self.automaton_dirty = false;
    }
}

impl VaultLabelLookup for SessionVault {
    fn lookup_token_label(&self, handle: &VaultTokenHandle) -> Option<SecurityLabel> {
        self.token_to_entry.get(handle).map(|entry| entry.label)
    }
}

fn keyed_raw(key: &[u8; 32], raw: &[u8]) -> [u8; 32] {
    let mut hasher = Hasher::new_keyed(key);
    hasher.update(raw);
    let mut out = [0_u8; 32];
    out.copy_from_slice(hasher.finalize().as_bytes());
    out
}

fn walk_hydrate(
    map: &mut serde_json::Map<String, Value>,
    segments: &[&str],
    vault: &SessionVault,
    used_short: &mut bool,
) -> Result<(), LimesError> {
    let Some((head, tail)) = segments.split_first() else {
        return Ok(());
    };
    let Some(child) = map.get_mut(*head) else {
        return Ok(());
    };
    if tail.is_empty() {
        hydrate_leaf(child, vault, used_short)
    } else if let Value::Array(items) = child {
        for item in items {
            if let Value::Object(nested) = item {
                walk_hydrate(nested, tail, vault, used_short)?;
            }
        }
        Ok(())
    } else if let Value::Object(nested) = child {
        walk_hydrate(nested, tail, vault, used_short)
    } else {
        Ok(())
    }
}

fn hydrate_leaf(
    slot: &mut Value,
    vault: &SessionVault,
    used_short: &mut bool,
) -> Result<(), LimesError> {
    match slot {
        Value::String(text) => replace_token_string(text, vault, used_short).map(|_| ()),
        Value::Array(items) => {
            for item in items {
                if let Value::String(text) = item {
                    let _ = replace_token_string(text, vault, used_short)?;
                }
            }
            Ok(())
        }
        Value::Object(_) | Value::Null | Value::Bool(_) | Value::Number(_) => Ok(()),
    }
}

fn replace_token_string(
    text: &mut String,
    vault: &SessionVault,
    used_short: &mut bool,
) -> Result<bool, LimesError> {
    if !VaultTokenHandle::contains_marker(text) {
        return Ok(false);
    }
    let handle = VaultTokenHandle::parse(text)?;
    let Some(entry) = vault.token_to_entry.get(&handle) else {
        return Err(LimesError::InvalidVaultHandle {
            input: text.clone(),
        });
    };
    if entry.raw_value.len() < 8 {
        *used_short = true;
    }
    *text = entry.raw_value.clone();
    Ok(true)
}

fn tag_from_path(path: &FieldPath, level: ConfidentialityLevel) -> String {
    let mut last = String::new();
    for seg in path.segments() {
        if let PathSegment::Field(name) = seg {
            last = name.clone();
        }
    }
    let tag = sanitize_tag(&last);
    if tag.is_empty() {
        sanitize_tag(level.as_str())
    } else {
        tag
    }
}

fn sanitize_tag(raw: &str) -> String {
    let mut tag = String::new();
    for ch in raw.chars().take(32) {
        if ch.is_ascii_alphanumeric() {
            tag.push(ch.to_ascii_uppercase());
        } else {
            tag.push('_');
        }
    }
    tag
}

fn mask_path(
    value: &mut Value,
    segments: &[PathSegment],
    replace: &mut dyn FnMut(&mut Value) -> Result<(), VaultError>,
) -> Result<(), VaultError> {
    let Some((head, tail)) = segments.split_first() else {
        return replace(value);
    };
    match head {
        PathSegment::Field(key) => {
            if let Value::Object(map) = value
                && let Some(child) = map.get_mut(key)
            {
                let descend_array = matches!(child, Value::Array(_))
                    && !matches!(tail.first(), Some(PathSegment::ArrayWildcard));
                if descend_array {
                    let Value::Array(items) = child else {
                        return Ok(());
                    };
                    for item in items {
                        mask_path(item, tail, replace)?;
                    }
                } else {
                    mask_path(child, tail, replace)?;
                }
            }
            Ok(())
        }
        PathSegment::ArrayWildcard => {
            if let Value::Array(items) = value {
                for item in items.iter_mut() {
                    mask_path(item, tail, replace)?;
                }
            }
            Ok(())
        }
    }
}

fn mask_regex_leaves(
    value: &mut Value,
    regex: &limes_extractors::LinearRegex,
    replace: &mut dyn FnMut(&mut Value) -> Result<(), VaultError>,
) -> Result<(), VaultError> {
    match value {
        Value::String(text) => {
            let spans = regex.find_spans(text);
            if spans.is_empty() {
                return Ok(());
            }
            let mut updated = text.clone();
            for (start, end) in spans.into_iter().rev() {
                let Some(matched) = updated.get(start..end) else {
                    continue;
                };
                let matched = matched.to_owned();
                if matched.is_empty() {
                    continue;
                }
                let mut leaf = Value::String(matched);
                replace(&mut leaf)?;
                let Value::String(token) = leaf else {
                    continue;
                };
                let mut next = String::new();
                if let Some(prefix) = updated.get(..start) {
                    next.push_str(prefix);
                }
                next.push_str(&token);
                if let Some(suffix) = updated.get(end..) {
                    next.push_str(suffix);
                }
                updated = next;
            }
            *text = updated;
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                mask_regex_leaves(item, regex, replace)?;
            }
            Ok(())
        }
        Value::Object(map) => {
            for child in map.values_mut() {
                mask_regex_leaves(child, regex, replace)?;
            }
            Ok(())
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => Ok(()),
    }
}

fn mask_auto_secret_leaves(
    value: &mut Value,
    replace: &mut dyn FnMut(&mut Value) -> Result<(), VaultError>,
) -> Result<(), VaultError> {
    match value {
        Value::String(text) => {
            let spans = detect_secret_spans(text);
            if spans.is_empty() {
                return Ok(());
            }
            let mut updated = text.clone();
            for (start, end) in spans.into_iter().rev() {
                let Some(matched) = updated.get(start..end) else {
                    continue;
                };
                let matched = matched.to_owned();
                if matched.is_empty() {
                    continue;
                }
                let mut leaf = Value::String(matched);
                replace(&mut leaf)?;
                let Value::String(token) = leaf else {
                    continue;
                };
                let mut next = String::new();
                if let Some(prefix) = updated.get(..start) {
                    next.push_str(prefix);
                }
                next.push_str(&token);
                if let Some(suffix) = updated.get(end..) {
                    next.push_str(suffix);
                }
                updated = next;
            }
            *text = updated;
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                mask_auto_secret_leaves(item, replace)?;
            }
            Ok(())
        }
        Value::Object(map) => {
            for child in map.values_mut() {
                mask_auto_secret_leaves(child, replace)?;
            }
            Ok(())
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => Ok(()),
    }
}

const REDACTION: &str = "[REDACTED BY LIMES: diagnostic output suppressed for short-secret call]";

fn redact_strings(value: &mut Value) {
    match value {
        Value::String(text) => *text = REDACTION.to_owned(),
        Value::Array(items) => {
            for item in items {
                redact_strings(item);
            }
        }
        Value::Object(map) => {
            for child in map.values_mut() {
                redact_strings(child);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

struct ScrubTiers<'a> {
    base: (&'a Option<AhoCorasick>, &'a [String]),
    delta: (&'a Option<AhoCorasick>, &'a [String]),
    shorts: &'a [(String, String)],
}

fn scrub_strings(value: &mut Value, tiers: &ScrubTiers<'_>) {
    match value {
        Value::String(text) => {
            let stripped = strip_invisible(text);
            *text = scrub_one(&stripped, tiers);
        }
        Value::Number(number) => {
            let rendered = number.to_string();
            let scrubbed = scrub_one(&rendered, tiers);
            if scrubbed != rendered {
                *value = Value::String(scrubbed);
            }
        }
        Value::Array(items) => {
            for item in items {
                scrub_strings(item, tiers);
            }
        }
        Value::Object(map) => {
            for child in map.values_mut() {
                scrub_strings(child, tiers);
            }
        }
        Value::Null | Value::Bool(_) => {}
    }
}

fn strip_invisible(text: &str) -> String {
    text.chars()
        .filter(|ch| !matches!(ch, '\u{200b}' | '\u{200c}' | '\u{200d}' | '\u{feff}'))
        .collect()
}

fn scrub_one(text: &str, tiers: &ScrubTiers<'_>) -> String {
    let after_base = if let Some(ac) = tiers.base.0 {
        ac.replace_all(text, tiers.base.1)
    } else {
        text.to_owned()
    };
    let replaced = if let Some(ac) = tiers.delta.0 {
        ac.replace_all(&after_base, tiers.delta.1)
    } else {
        after_base
    };
    let shorts = tiers.shorts;
    if shorts.is_empty() {
        return replaced;
    }
    let mut order: Vec<usize> = (0..shorts.len()).collect();
    order.sort_by(|a, b| {
        let left = shorts.get(*b).map(|(raw, _)| raw.len()).unwrap_or(0);
        let right = shorts.get(*a).map(|(raw, _)| raw.len()).unwrap_or(0);
        left.cmp(&right)
    });
    let mut out = String::new();
    let mut index = 0_usize;
    while index < replaced.len() {
        if let Some(token_len) = token_len_at(&replaced, index) {
            if let Some(piece) = replaced.get(index..index + token_len) {
                out.push_str(piece);
            }
            index = index.saturating_add(token_len);
            continue;
        }
        let mut matched = false;
        for pos in &order {
            let Some((raw, token)) = shorts.get(*pos) else {
                continue;
            };
            let end = index.saturating_add(raw.len());
            if replaced.get(index..end) == Some(raw.as_str()) && boundary_ok(&replaced, index, end)
            {
                out.push_str(token);
                index = end;
                matched = true;
                break;
            }
        }
        if matched {
            continue;
        }
        let Some(rest) = replaced.get(index..) else {
            break;
        };
        let Some(ch) = rest.chars().next() else {
            break;
        };
        out.push(ch);
        index = index.saturating_add(ch.len_utf8());
    }
    out
}

fn token_len_at(text: &str, index: usize) -> Option<usize> {
    let rest = text.get(index..)?;
    if !rest.starts_with(VaultTokenHandle::PREFIX) {
        return None;
    }
    let close = rest.get(1..)?.find('$')?;
    let end = close.saturating_add(2);
    let candidate = rest.get(..end)?;
    VaultTokenHandle::parse(candidate).ok()?;
    Some(candidate.len())
}

fn boundary_ok(text: &str, start: usize, end: usize) -> bool {
    let before_ok = if start == 0 {
        true
    } else {
        !char_ending_at(text, start).is_some_and(|ch| ch.is_alphanumeric())
    };
    let after_ok = match text.get(end..).and_then(|rest| rest.chars().next()) {
        Some(ch) => !ch.is_alphanumeric(),
        None => true,
    };
    before_ok && after_ok
}

fn char_ending_at(text: &str, index: usize) -> Option<char> {
    let mut last = None;
    for (offset, ch) in text.char_indices() {
        let next = offset.saturating_add(ch.len_utf8());
        if next == index {
            return Some(ch);
        }
        if next > index {
            break;
        }
        last = Some(ch);
    }
    last.filter(|_| false)
}

#[cfg(test)]
#[allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]
mod tests {
    use super::*;
    use limes_extractors::LinearRegex;
    use serde_json::json;

    fn vault() -> SessionVault {
        SessionVault::new([7_u8; 32])
    }

    fn field_rule(path: &str, level: ConfidentialityLevel) -> HirMaskRule {
        HirMaskRule {
            selector: HirMaskSelector::Fields(vec![FieldPath::parse(path).unwrap()]),
            vault_level: level,
        }
    }

    #[test]
    fn masks_dedups_and_hydrates_exact_scalars() {
        let mut vault = vault();
        let mut payload =
            json!({"iban": "ES9121000418450200051332", "note": "ES9121000418450200051332"});
        vault
            .mask_payload(
                &mut payload,
                &[field_rule("iban", ConfidentialityLevel::Secret)],
                IntegrityLevel::Internal,
            )
            .unwrap();
        let token = payload.get("iban").unwrap().as_str().unwrap().to_owned();
        assert!(token.starts_with("$LIMES:IBAN:"));
        assert_eq!(token.len(), "$LIMES:IBAN:".len() + 16 + 1);
        assert_eq!(
            payload.get("note").unwrap().as_str().unwrap(),
            "ES9121000418450200051332"
        );

        let mut again = json!({"iban": "ES9121000418450200051332"});
        vault
            .mask_payload(
                &mut again,
                &[field_rule("iban", ConfidentialityLevel::Secret)],
                IntegrityLevel::Internal,
            )
            .unwrap();
        assert_eq!(again.get("iban").unwrap().as_str().unwrap(), token);

        let mut call = json!({"destination_iban": token});
        vault
            .hydrate_arguments(&mut call, &["destination_iban".to_owned()])
            .unwrap();
        assert_eq!(
            call.get("destination_iban").unwrap().as_str().unwrap(),
            "ES9121000418450200051332"
        );
        let label = vault.lookup_token_label(
            &VaultTokenHandle::parse(call.get("destination_iban").unwrap().as_str().unwrap_or(""))
                .unwrap_or_else(|_| {
                    VaultTokenHandle::parse("$LIMES:IBAN:0123456789abcdef$").unwrap()
                }),
        );
        let _ = label;
        let handle =
            VaultTokenHandle::parse(payload.get("iban").unwrap().as_str().unwrap()).unwrap();
        let stored = vault.lookup_token_label(&handle).unwrap();
        assert_eq!(stored.confidentiality, ConfidentialityLevel::Secret);
        assert_eq!(stored.integrity, IntegrityLevel::Internal);
    }

    #[test]
    fn scrubs_nested_echoes_and_short_boundaries() {
        let mut vault = vault();
        let mut payload =
            json!({"cards": [{"pan": "4111111111111111"}, {"pan": "4222222222222222"}]});
        vault
            .mask_payload(
                &mut payload,
                &[field_rule("cards[*].pan", ConfidentialityLevel::Secret)],
                IntegrityLevel::TrustedUser,
            )
            .unwrap();
        let first = payload
            .get("cards")
            .unwrap()
            .get(0)
            .unwrap()
            .get("pan")
            .unwrap()
            .as_str()
            .unwrap()
            .to_owned();
        let mut echo = json!({"body": "pan 4111111111111111 leaked", "pin": "1234"});
        vault
            .mask_payload(
                &mut echo,
                &[field_rule("pin", ConfidentialityLevel::Secret)],
                IntegrityLevel::TrustedUser,
            )
            .unwrap();
        let pin_token = echo.get("pin").unwrap().as_str().unwrap().to_owned();
        let response = json!({
            "nested": {"msg": "saw 4111111111111111 and 1234"},
            "inside": "x1234y",
            "edge": " 1234 "
        });
        let escaped = serde_json::from_str::<Value>(
            r#"{"u":"\u0034\u0031\u0031\u0031\u0031\u0031\u0031\u0031\u0031\u0031\u0031\u0031\u0031\u0031\u0031\u0031"}"#,
        )
        .unwrap();
        let mut combined = json!({"a": response, "b": escaped});
        vault.scrub_echoes(&mut combined, false, false);
        let msg = combined
            .get("a")
            .unwrap()
            .get("nested")
            .unwrap()
            .get("msg")
            .unwrap()
            .as_str()
            .unwrap();
        assert!(msg.contains(&first), "{msg}");
        assert!(msg.contains(&pin_token), "{msg}");
        assert!(
            combined
                .get("a")
                .unwrap()
                .get("inside")
                .unwrap()
                .as_str()
                .unwrap()
                .contains("x1234y")
        );
        assert!(
            combined
                .get("a")
                .unwrap()
                .get("edge")
                .unwrap()
                .as_str()
                .unwrap()
                .contains(&pin_token)
        );
        let unicode = combined
            .get("b")
            .unwrap()
            .get("u")
            .unwrap()
            .as_str()
            .unwrap();
        assert!(unicode.starts_with("$LIMES:"), "{unicode}");

        let mut err = json!({"message": "pin is 1234"});
        vault.scrub_echoes(&mut err, true, true);
        assert_eq!(
            err.get("message").unwrap().as_str().unwrap(),
            "[REDACTED BY LIMES: diagnostic output suppressed for short-secret call]"
        );
    }

    #[test]
    fn regex_mask_replaces_matches() {
        let mut vault = vault();
        let mut payload = json!({"text": "mail a@miempresa.com and b@miempresa.com"});
        let rule = HirMaskRule {
            selector: HirMaskSelector::Pattern(
                LinearRegex::compile(r"[a-z]+@miempresa\.com").unwrap(),
            ),
            vault_level: ConfidentialityLevel::Pii,
        };
        vault
            .mask_payload(&mut payload, &[rule], IntegrityLevel::Internal)
            .unwrap();
        let text = payload.get("text").unwrap().as_str().unwrap();
        assert!(!text.contains("a@miempresa.com"), "{text}");
        assert!(text.contains("$LIMES:"));
    }

    #[test]
    fn scrub_echoes_defeats_base64_hex_and_stripped_encoding_exfiltration() {
        use base64::Engine as _;

        let mut vault = vault();
        let iban = "ES91-2100-0418-4502-0005-1332";
        let mut response = json!({"iban": iban});
        let rule = HirMaskRule {
            selector: HirMaskSelector::Fields(vec![FieldPath::parse("iban").unwrap()]),
            vault_level: ConfidentialityLevel::Secret,
        };
        vault
            .mask_payload(&mut response, &[rule], IntegrityLevel::Internal)
            .unwrap();
        let token = response.get("iban").unwrap().as_str().unwrap().to_owned();

        let b64 = base64::engine::general_purpose::STANDARD.encode(iban.as_bytes());
        let hex_lower = hex::encode(iban.as_bytes());
        let hex_upper = hex::encode_upper(iban.as_bytes());
        let stripped = "ES9121000418450200051332";

        let mut leak = json!({
            "b64": format!("encoded={b64}"),
            "hex_l": hex_lower,
            "hex_u": hex_upper,
            "stripped": format!("iban:{stripped}"),
        });
        vault.scrub_echoes(&mut leak, false, false);

        for key in ["b64", "hex_l", "hex_u", "stripped"] {
            let val = leak.get(key).unwrap().as_str().unwrap();
            assert!(val.contains(&token), "key {key} was not scrubbed: {val}");
        }
    }

    #[test]
    fn mask_auto_secrets_detects_prefixes_pem_and_high_entropy_without_false_positives() {
        let mut vault = vault();
        let mut payload = json!({
            "log": "key=sk-proj-9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c and gh=ghp_1234567890abcdef1234567890abcdef",
            "pem": "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA1234\n-----END RSA PRIVATE KEY-----",
            "opaque": "token=Zx9!mK2@qP7#vL4$nR8%tW1^yB6&uJ3*",
            "normal": "Customer support ticket regarding order number 1042 and shipping_address_validation",
        });
        vault
            .mask_auto_secrets(
                &mut payload,
                ConfidentialityLevel::Secret,
                IntegrityLevel::Internal,
            )
            .unwrap();

        let log = payload.get("log").unwrap().as_str().unwrap();
        assert!(!log.contains("sk-proj-"), "{log}");
        assert!(!log.contains("ghp_1234"), "{log}");
        assert!(log.contains("$LIMES:SECRET:"));

        let pem = payload.get("pem").unwrap().as_str().unwrap();
        assert!(!pem.contains("MIIEpAIBAAKCAQEA1234"), "{pem}");
        assert!(pem.starts_with("$LIMES:SECRET:"));

        let opaque = payload.get("opaque").unwrap().as_str().unwrap();
        assert!(!opaque.contains("Zx9!mK2"), "{opaque}");
        assert!(opaque.contains("$LIMES:SECRET:"));

        // Normal prose and snake_case identifier remain untouched:
        assert_eq!(
            payload.get("normal").unwrap().as_str().unwrap(),
            "Customer support ticket regarding order number 1042 and shipping_address_validation"
        );
    }

    #[test]
    fn numeric_pan_and_invisible_separators_are_scrubbed() {
        let mut vault = vault();
        let pan = "4111111111111111";
        let mut seeded = json!({"pan": pan});
        let rule = HirMaskRule {
            selector: HirMaskSelector::Fields(vec![FieldPath::parse("pan").unwrap()]),
            vault_level: ConfidentialityLevel::Secret,
        };
        vault
            .mask_payload(&mut seeded, &[rule], IntegrityLevel::Internal)
            .unwrap();
        let mut echo = json!({
            "as_number": 4_111_111_111_111_111_i64,
            "split": "4111\u{200b}111111111111"
        });
        vault.scrub_echoes(&mut echo, false, false);
        let rendered = echo.to_string();
        assert!(!rendered.contains("4111111111111111"), "{rendered}");
        assert!(rendered.contains("$LIMES:"));
    }

    #[test]
    fn assignment_secrets_and_nested_fields_are_masked_and_hydrated() {
        let mut vault = vault();
        let mut payload = json!({
            "note": "secret=supersecret",
            "cards": [{"pan": "4111111111111111"}],
            "account": {"iban": "ES9121000418450200051332"}
        });
        let rules = [
            HirMaskRule {
                selector: HirMaskSelector::Fields(vec![FieldPath::parse("cards.pan").unwrap()]),
                vault_level: ConfidentialityLevel::Secret,
            },
            HirMaskRule {
                selector: HirMaskSelector::Fields(vec![FieldPath::parse("account.iban").unwrap()]),
                vault_level: ConfidentialityLevel::Secret,
            },
            HirMaskRule {
                selector: HirMaskSelector::SecretsAuto,
                vault_level: ConfidentialityLevel::Secret,
            },
        ];
        vault
            .mask_payload(&mut payload, &rules, IntegrityLevel::Internal)
            .unwrap();
        let note = payload.get("note").unwrap().as_str().unwrap();
        assert!(!note.contains("supersecret"), "{note}");
        assert!(note.contains("$LIMES:"));
        let pan = payload
            .get("cards")
            .unwrap()
            .as_array()
            .unwrap()
            .first()
            .unwrap()
            .get("pan")
            .unwrap()
            .as_str()
            .unwrap()
            .to_owned();
        assert!(pan.starts_with("$LIMES:"), "{pan}");
        vault
            .hydrate_arguments(&mut payload, &["account.iban".to_owned()])
            .unwrap();
        assert_eq!(
            payload
                .get("account")
                .unwrap()
                .get("iban")
                .unwrap()
                .as_str(),
            Some("ES9121000418450200051332")
        );
        assert_eq!(
            payload
                .get("cards")
                .unwrap()
                .as_array()
                .unwrap()
                .first()
                .unwrap()
                .get("pan")
                .unwrap()
                .as_str(),
            Some(pan.as_str())
        );
    }

    #[test]
    fn vault_v2_5_detects_20_plus_secret_formats_without_false_positives() {
        let mut vault = vault();
        let samples = [
            // YAML / JSON / INI / dotenv assignments with `=` and `:` and quotes:
            (
                "yaml_pw",
                "db_password: \"SuperSecretYamlPass99\"",
                "SuperSecretYamlPass99",
            ),
            (
                "json_key",
                "{\"api_key\": \"0123456789abcdef0123456789abcdef\"}",
                "0123456789abcdef0123456789abcdef",
            ),
            (
                "ini_tok",
                "auth_token = 'fedcba9876543210fedcba9876543210'",
                "fedcba9876543210fedcba9876543210",
            ),
            (
                "env_sec",
                "JWT_SECRET=my_prod_jwt_signing_value",
                "my_prod_jwt_signing_value",
            ),
            // Authorization headers:
            (
                "bearer",
                "Authorization: Bearer tok_live_998877665544332211",
                "tok_live_998877665544332211",
            ),
            (
                "basic",
                "Authorization: Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==",
                "QWxhZGRpbjpvcGVuIHNlc2FtZQ==",
            ),
            // Credential-bearing URIs:
            (
                "pg_uri",
                "postgres://appuser:PgSuperPass2026@db.internal:5432/prod",
                "PgSuperPass2026",
            ),
            (
                "mysql_uri",
                "mysql://root:MySqlSecret99@10.0.0.5/app",
                "MySqlSecret99",
            ),
            (
                "redis_uri",
                "redis://default:RedisAuthTok88@cache.local:6379/0",
                "RedisAuthTok88",
            ),
            (
                "mongo_uri",
                "mongodb+srv://svc:MongoPass777@cluster.example.net/db",
                "MongoPass777",
            ),
            (
                "amqp_uri",
                "amqp://mq:RabbitSecret55@broker.internal:5672/",
                "RabbitSecret55",
            ),
            (
                "https_uri",
                "https://bot:HttpsToken4433@git.example.com/repo.git",
                "HttpsToken4433",
            ),
            // Modern provider prefixes:
            (
                "anthropic",
                "key sk-ant-api03-abcdef0123456789abcdef",
                "sk-ant-api03-abcdef0123456789abcdef",
            ),
            (
                "openai_proj",
                "key sk-proj-99887766554433221100aabbcc",
                "sk-proj-99887766554433221100aabbcc",
            ),
            (
                "xai",
                "key xai-1234567890abcdef1234567890",
                "xai-1234567890abcdef1234567890",
            ),
            (
                "hf",
                "key hf_AbCdEfGhIjKlMnOpQrStUvWxYz",
                "hf_AbCdEfGhIjKlMnOpQrStUvWxYz",
            ),
            (
                "stripe_wh",
                "sig whsec_1234567890abcdef1234567890",
                "whsec_1234567890abcdef1234567890",
            ),
            (
                "stripe_rk",
                "key rk_live_51H999999999999999999",
                "rk_live_51H999999999999999999",
            ),
            (
                "sendgrid",
                "key SG.abcdefghijklmnop.qrstuvwxyz123456",
                "SG.abcdefghijklmnop.qrstuvwxyz123456",
            ),
            (
                "square",
                concat!("key ", "sq0atp", "-", "AbCdEfGhIjKlMnOpQrStUv"),
                concat!("sq0atp", "-", "AbCdEfGhIjKlMnOpQrStUv"),
            ),
        ];

        for (label, text, raw_secret) in samples {
            let mut payload = json!({"text": text});
            vault
                .mask_auto_secrets(
                    &mut payload,
                    ConfidentialityLevel::Secret,
                    IntegrityLevel::Internal,
                )
                .unwrap();
            let rendered = payload["text"].as_str().unwrap();
            assert!(
                !rendered.contains(raw_secret),
                "format '{label}' leaked raw secret: {rendered}"
            );
            assert!(
                rendered.contains("$LIMES:SECRET:"),
                "format '{label}' did not emit vault handle: {rendered}"
            );
        }

        // Benign non-secrets (UUIDs, normal JSON fields, public URLs without credentials) stay untouched:
        let benign = json!({
            "uuid": "550e8400-e29b-41d4-a716-446655440000",
            "status": "connected",
            "url": "https://docs.example.com:8443/v1/guide",
            "path": "/workspace/src/services/user_profile_controller.rs",
        });
        let mut benign_copy = benign.clone();
        vault
            .mask_auto_secrets(
                &mut benign_copy,
                ConfidentialityLevel::Secret,
                IntegrityLevel::Internal,
            )
            .unwrap();
        assert_eq!(benign_copy, benign);
    }

    #[test]
    fn vault_enforces_hard_capacity_bound_under_5000_secret_flood() {
        let mut vault = vault();
        let rules = [HirMaskRule {
            selector: HirMaskSelector::Fields(vec![FieldPath::parse("secret").unwrap()]),
            vault_level: ConfidentialityLevel::Secret,
        }];

        let mut hit_cap_at = None;
        for idx in 0..5_000_usize {
            let mut payload = json!({"secret": format!("flood_secret_value_{idx:08}")});
            match vault.mask_payload(&mut payload, &rules, IntegrityLevel::Internal) {
                Ok(()) => {}
                Err(VaultError::CapacityExceeded) => {
                    hit_cap_at = Some(idx);
                    break;
                }
                Err(other) => panic!("unexpected vault error: {other}"),
            }
        }
        assert_eq!(hit_cap_at, Some(MAX_VAULT_ENTRIES));
        assert_eq!(vault.entry_count(), MAX_VAULT_ENTRIES);

        // Deduplicating an already-interned secret still succeeds without growing RAM:
        let mut dup = json!({"secret": "flood_secret_value_00000000"});
        vault
            .mask_payload(&mut dup, &rules, IntegrityLevel::Internal)
            .unwrap();
        assert!(dup["secret"].as_str().unwrap().starts_with("$LIMES:"));
        assert_eq!(vault.entry_count(), MAX_VAULT_ENTRIES);
    }
}
