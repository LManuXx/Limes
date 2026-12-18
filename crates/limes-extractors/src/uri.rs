//! Canonical RFC-3986 / WHATWG URL host and scheme extractors resistant to
//! `userinfo` credential spoofing and IDNA homograph attacks.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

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

/// Returns `true` if `ip` belongs to a non-public, loopback, link-local,
/// RFC-1918 private, CGNAT, ULA, IPv4-mapped/NAT64, documentation, or reserved
/// address range that must be blocked by SSRF defenses.
///
/// Shared as the single source of truth between [`url_is_public_host`] (policy
/// layer) and the HTTP upstream dialer (`adapters/limes-mcp/src/http.rs`).
#[must_use]
pub fn ip_is_non_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || is_cgnat_v4(v4)
                || a == 0
                || (a == 198 && matches!(b, 18 | 19))
                || a >= 240
        }
        IpAddr::V6(v6) => {
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                return ip_is_non_public(IpAddr::V4(mapped_v4));
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_unique_local_v6(v6)
                || is_link_local_v6(v6)
                || is_nat64_or_compat_v6(v6)
                || is_documentation_v6(v6)
        }
    }
}

/// Returns `Ok(true)` iff `raw` parses as a canonical URL whose authority host
/// is a public Internet host (not an IPv4/IPv6 loopback, RFC-1918 private,
/// CGNAT, link-local/cloud-metadata, ULA, NAT64, `*.localhost`, `*.local`,
/// `*.internal`, `*.home.arpa`, cloud metadata hostname, or bare single-label
/// intranet hostname).
///
/// # Security Note
/// This is a pure deterministic host/CIDR check (safe inside WASM and
/// `limes verify`). DNS rebinding is additionally blocked at dial time by the
/// HTTP gateway's resolved-address check using [`ip_is_non_public`].
///
/// # Errors
/// Returns [`LimesError::ExtractorFailure`] on malformed or spoofed URLs.
pub fn url_is_public_host(raw: &str) -> Result<bool, LimesError> {
    let parsed = parse_canonical_url(raw)?;
    let host = parsed.host.as_str();

    // Bracketed IPv6 literal (`[::1]`, `[::ffff:127.0.0.1]`, `[fe80::1]`).
    if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        let Ok(v6) = inner.parse::<Ipv6Addr>() else {
            return Ok(false);
        };
        return Ok(!ip_is_non_public(IpAddr::V6(v6)));
    }

    // IPv4 literal (`127.0.0.1`, `10.0.0.1`, `169.254.169.254`, ...).
    if let Ok(v4) = host.parse::<Ipv4Addr>() {
        return Ok(!ip_is_non_public(IpAddr::V4(v4)));
    }

    // Reject reserved local / cloud metadata / intranet hostnames and bare
    // single-label names without a dot (e.g., `http://redis/`, `http://metadata/`).
    if matches!(
        host,
        "localhost"
            | "localhost.localdomain"
            | "ip6-localhost"
            | "ip6-loopback"
            | "metadata"
            | "metadata.google.internal"
            | "metadata.goog"
            | "instance-data"
    ) || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host.ends_with(".home.arpa")
        || host.ends_with(".localdomain")
        || !host.contains('.')
    {
        return Ok(false);
    }

    Ok(true)
}

const fn is_cgnat_v4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 100 && (b & 0b1100_0000) == 0b0100_0000
}

const fn is_unique_local_v6(ip: Ipv6Addr) -> bool {
    let [s0, ..] = ip.segments();
    (s0 & 0xfe00) == 0xfc00
}

const fn is_link_local_v6(ip: Ipv6Addr) -> bool {
    let [s0, ..] = ip.segments();
    (s0 & 0xffc0) == 0xfe80
}

const fn is_documentation_v6(ip: Ipv6Addr) -> bool {
    let [s0, s1, ..] = ip.segments();
    s0 == 0x2001 && s1 == 0x0db8
}

const fn is_nat64_or_compat_v6(ip: Ipv6Addr) -> bool {
    let [s0, s1, s2, s3, s4, s5, _, _] = ip.segments();
    let well_known_nat64 = s0 == 0x0064 && s1 == 0xff9b && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0;
    let local_nat64 = s0 == 0x0064 && s1 == 0xff9b && s2 == 0x0001;
    let ipv4_compat = s0 == 0 && s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0;
    well_known_nat64 || local_nat64 || ipv4_compat
}

fn url_err(reason: &str) -> LimesError {
    LimesError::ExtractorFailure {
        extractor: "url_host",
        reason: reason.to_owned(),
    }
}
