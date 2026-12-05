//! Canonical RFC-5322 recipient list domain extractor with Unicode NFC and
//! IDNA Punycode normalization.

use limes_types::LimesError;
use unicode_normalization::UnicodeNormalization;

/// Extracts and canonicalizes the domain of **every** recipient in a single or
/// multi-recipient (`','` or `';'` separated) email address header.
///
/// # Security Properties (Fail-Closed)
/// - Defeats the multi-recipient suffix bypass (`"attacker@evil.org, ok@corp.com"`
///   returns `["evil.org", "corp.com"]` instead of matching `ends_with("@corp.com")`).
/// - Rejects RFC-5322 quoted strings (`"`), comments (`(` / `)`), route-addresses,
///   control characters, unbalanced `<...>`, and multiple `@` signs to eliminate
///   parser differentials against downstream SMTP libraries.
/// - Normalizes Unicode NFC and converts internationalized domains to lowercase
///   ASCII Punycode via UTS #46 (`idna::domain_to_ascii_strict`), defeating
///   Cyrillic/Greek homograph attacks (e.g., `mіempresa.com` -> `xn--mempresa-thh.com`).
///
/// # Errors
/// Returns [`LimesError::ExtractorFailure`] if the header is empty or contains
/// any malformed address entry.
pub fn extract_email_domains(header: &str) -> Result<Vec<String>, LimesError> {
    if header.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(email_err(
            "control characters are forbidden in email headers",
        ));
    }
    if header.contains('"') || header.contains('(') || header.contains(')') {
        return Err(email_err(
            "RFC-5322 quoted-strings and comments are rejected to prevent parser differentials",
        ));
    }

    let trimmed = header.trim();
    if trimmed.is_empty() {
        return Err(email_err("empty email recipient header"));
    }

    let mut domains = Vec::new();
    for raw_entry in trimmed.split([',', ';']) {
        let entry = raw_entry.trim();
        if entry.is_empty() {
            return Err(email_err("empty recipient slot in address list"));
        }

        let addr_spec = extract_addr_spec(entry)?;
        let domain = parse_and_canonicalize_addr_spec(addr_spec)?;
        domains.push(domain);
    }

    Ok(domains)
}

/// Canonicalizes a single domain name (Unicode NFC + IDNA ASCII strict + lowercase).
///
/// # Errors
/// Returns [`LimesError::ExtractorFailure`] if the domain is invalid or empty.
pub fn canonicalize_domain(raw_domain: &str) -> Result<String, LimesError> {
    let trimmed = raw_domain.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return Err(email_err("empty domain name"));
    }
    if trimmed.starts_with('[') || trimmed.ends_with(']') {
        return Err(email_err("IP-literal email domains are rejected"));
    }

    let nfc: String = trimmed.nfc().collect();
    let ascii = idna::domain_to_ascii_strict(&nfc)
        .map_err(|_| email_err("IDNA UTS #46 domain canonicalization failed"))?;

    let lower = ascii.to_ascii_lowercase();
    if lower.is_empty()
        || lower.starts_with('.')
        || lower.contains("..")
        || !lower.contains('.')
        || !lower
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
    {
        return Err(email_err("domain must be a valid multi-label DNS hostname"));
    }

    Ok(lower)
}

/// Evaluates universal domain containment: returns `Ok(true)` iff `header` is
/// syntactically valid, non-empty, and **every** extracted recipient domain
/// belongs to `allowed_domains`.
///
/// # Errors
/// Returns [`LimesError::ExtractorFailure`] if `header` or any entry in
/// `allowed_domains` is syntactically invalid.
pub fn email_domains_all_in(header: &str, allowed_domains: &[&str]) -> Result<bool, LimesError> {
    let extracted = extract_email_domains(header)?;
    let mut canonical_allowed = Vec::with_capacity(allowed_domains.len());
    for candidate in allowed_domains {
        canonical_allowed.push(canonicalize_domain(candidate)?);
    }

    Ok(extracted
        .iter()
        .all(|dom| canonical_allowed.iter().any(|allowed| allowed == dom)))
}

fn extract_addr_spec(entry: &str) -> Result<&str, LimesError> {
    let open_count = entry.bytes().filter(|&b| b == b'<').count();
    let close_count = entry.bytes().filter(|&b| b == b'>').count();

    match (open_count, close_count) {
        (0, 0) => Ok(entry),
        (1, 1) => {
            if !entry.ends_with('>') {
                return Err(email_err("trailing text after '>' in angle-addr"));
            }
            let Some((_, inside_with_ket)) = entry.split_once('<') else {
                return Err(email_err("malformed angle-addr"));
            };
            let Some(inside) = inside_with_ket.strip_suffix('>') else {
                return Err(email_err("missing closing '>'"));
            };
            Ok(inside.trim())
        }
        _ => Err(email_err(
            "unbalanced or multiple angle brackets in recipient",
        )),
    }
}

fn parse_and_canonicalize_addr_spec(addr_spec: &str) -> Result<String, LimesError> {
    if addr_spec.chars().any(char::is_whitespace) || addr_spec.contains(':') {
        return Err(email_err(
            "whitespace or source-route ':' inside addr-spec is forbidden",
        ));
    }

    let Some((local, domain)) = addr_spec.split_once('@') else {
        return Err(email_err("missing '@' in email address"));
    };

    if local.is_empty() || domain.contains('@') {
        return Err(email_err("empty local-part or multiple '@' symbols"));
    }

    if local.starts_with('.') || local.ends_with('.') || local.contains("..") {
        return Err(email_err("invalid dot placement in email local-part"));
    }

    canonicalize_domain(domain)
}

fn email_err(reason: &str) -> LimesError {
    LimesError::ExtractorFailure {
        extractor: "email_domains",
        reason: reason.to_owned(),
    }
}
