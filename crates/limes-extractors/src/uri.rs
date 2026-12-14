//! Canonical RFC-3986 / WHATWG URL host and scheme extractors resistant to
//! `userinfo` credential spoofing and IDNA homograph attacks.

use limes_types::LimesError;
use url::{Host, Url};

/// Normalized components of a validated URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalUrl {
    /// Lowercase ASCII scheme (e.g., `"https"`).
    pub scheme: String,
    /// Canonical lowercase ASCII / Punycode host (never includes port or userinfo).
    pub host: String,
    /// Explicit or scheme-default port if present.
    pub port: Option<u16>,
    /// Normalized URL path.
    pub path: String,
}

/// Parses and canonicalizes a URL, rejecting ambiguous `username:password@`
/// userinfo credentials fail-closed.
///
/// # Security Properties
/// - Defeats `https://miempresa.com@evil.org/leak` spoofing by forbidding
///   embedded `userinfo` outright.
/// - Converts internationalized domain names to lowercase ASCII Punycode.
///
/// # Errors
/// Returns [`LimesError::ExtractorFailure`] if the URL is relative, malformed,
/// lacks a host, contains control characters, or embeds `userinfo`.
pub fn parse_canonical_url(raw: &str) -> Result<CanonicalUrl, LimesError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7F) {
        return Err(url_err(
            "URL must not be empty or contain whitespace/control bytes",
        ));
    }
    // Reject backslashes before WHATWG parsing to prevent RFC-3986 vs WHATWG
    // host-confusion differentials such as `https://corp.com\@evil.org/steal`.
    if trimmed.contains('\\') {
        return Err(url_err(
            "backslashes are forbidden in URLs to prevent parser-differential host spoofing",
        ));
    }

    let parsed = Url::parse(trimmed).map_err(|e| url_err(&format!("invalid URL: {e}")))?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(url_err(
            "embedded userinfo ('user@host') is forbidden to prevent host-spoofing attacks",
        ));
    }

    let host_obj = parsed
        .host()
        .ok_or_else(|| url_err("URL does not contain an authority host"))?;

    let host = match host_obj {
        Host::Domain(dom) => dom.trim_end_matches('.').to_ascii_lowercase(),
        Host::Ipv4(v4) => v4.to_string(),
        Host::Ipv6(v6) => format!("[{v6}]"),
    };

    if host.is_empty() {
        return Err(url_err("empty URL host"));
    }

    Ok(CanonicalUrl {
        scheme: parsed.scheme().to_ascii_lowercase(),
        host,
        port: parsed.port_or_known_default(),
        path: parsed.path().to_owned(),
    })
}

/// Extracts the canonical lowercase ASCII / Punycode host from `raw`.
///
/// # Errors
/// Returns [`LimesError::ExtractorFailure`] on malformed or spoofed URLs.
pub fn extract_url_host(raw: &str) -> Result<String, LimesError> {
    Ok(parse_canonical_url(raw)?.host)
}

/// Extracts the canonical lowercase URI scheme (e.g., `"https"`) from `raw`.
///
/// # Errors
/// Returns [`LimesError::ExtractorFailure`] on malformed or spoofed URLs.
pub fn extract_url_scheme(raw: &str) -> Result<String, LimesError> {
    Ok(parse_canonical_url(raw)?.scheme)
}

fn url_err(reason: &str) -> LimesError {
    LimesError::ExtractorFailure {
        extractor: "url_host",
        reason: reason.to_owned(),
    }
}
