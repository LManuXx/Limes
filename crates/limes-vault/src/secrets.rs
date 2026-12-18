//! Anti-encoding Aho–Corasick variant generation and deterministic, integer-only
//! free-text secret detection for [`crate::SessionVault`] (M6.3).

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};

/// Minimum length for high-entropy heuristic tokens (prevents false positives on
/// normal prose identifiers).
const MIN_ENTROPY_TOKEN_LEN: usize = 24;

/// Minimum Shannon entropy in milli-bits per byte (`3.800` bits/byte).
const MIN_ENTROPY_MILLI_BITS: u32 = 3_800;

/// Known high-confidence credential prefixes.
const KNOWN_SECRET_PREFIXES: &[&str] = &[
    "sk-ant-",
    "sk-proj-",
    "sk-",
    "sk_live_",
    "sk_test_",
    "rk_live_",
    "rk_test_",
    "whsec_",
    "xai-",
    "hf_",
    "SG.",
    "sq0atp-",
    "sq0csp-",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "AKIA",
    "ASIA",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xoxr-",
    "xoxe-",
    "AIza",
    "glpat-",
    "npm_",
    "pypi-",
];

/// Generates the deduplicated list of Aho–Corasick search variants for a secret
/// of length `>= 8` bytes so trivial encoding exfiltration (Base64, Base64URL,
/// Hex, URL percent-encoding, separator stripping) is scrubbed in the same
/// linear $O(n)$ pass.
#[must_use]
pub fn encoded_secret_variants(raw: &str) -> Vec<String> {
    let mut variants = Vec::with_capacity(8);
    push_unique(&mut variants, raw.to_owned());

    let stripped: String = raw.chars().filter(char::is_ascii_alphanumeric).collect();
    if stripped.len() >= 8 {
        push_unique(&mut variants, stripped);
    }

    let bytes = raw.as_bytes();
    push_unique(&mut variants, STANDARD.encode(bytes));
    push_unique(&mut variants, STANDARD_NO_PAD.encode(bytes));
    push_unique(&mut variants, URL_SAFE_NO_PAD.encode(bytes));
    push_unique(&mut variants, hex::encode(bytes));
    push_unique(&mut variants, hex::encode_upper(bytes));

    let pct = percent_encode_non_unreserved(bytes);
    if pct.len() >= 8 {
        push_unique(&mut variants, pct);
    }
    let pct_all_hi = percent_encode_non_alnum(bytes, true);
    if pct_all_hi.len() >= 8 {
        push_unique(&mut variants, pct_all_hi);
    }
    let pct_all_lo = percent_encode_non_alnum(bytes, false);
    if pct_all_lo.len() >= 8 {
        push_unique(&mut variants, pct_all_lo);
    }

    variants
}

/// Finds strictly ascending, non-overlapping byte spans `(start, end)` of
/// likely secrets in free-form text using known credential prefixes, PEM
/// private key blocks, JWT shapes, `=` / `:` assignments (YAML/JSON/INI/dotenv),
/// `Bearer`/`Basic` authorization headers, credential-bearing URIs, and
/// integer-only Shannon entropy.
#[must_use]
pub fn detect_secret_spans(text: &str) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut idx = 0;

    push_assignment_spans(text, &mut spans);
    push_auth_header_spans(text, &mut spans);
    push_credential_uri_spans(text, &mut spans);
    while idx < len {
        // 1. PEM private key blocks: `-----BEGIN ... PRIVATE KEY-----` ... `-----END ...-----`
        if let Some(rest) = text.get(idx..)
            && rest.starts_with("-----BEGIN ")
            && let Some(header_end) = rest.find("-----")
            && let Some(after_begin) = rest.get(header_end + 5..)
            && let Some(second_dash) = after_begin.find("-----")
        {
            let header_slice = rest.get(..header_end + 5 + second_dash + 5).unwrap_or("");
            if header_slice.contains("PRIVATE KEY") {
                let end_offset = if let Some(end_marker) = rest.find("-----END ") {
                    let tail = rest.get(end_marker + 9..).unwrap_or("");
                    if let Some(close) = tail.find("-----") {
                        end_marker + 9 + close + 5
                    } else {
                        rest.len()
                    }
                } else {
                    rest.len()
                };
                spans.push((idx, idx + end_offset));
                idx += end_offset;
                continue;
            }
        }

        // 2. Token-delimited scanning.
        let Some(&b) = bytes.get(idx) else {
            break;
        };
        if !is_secret_token_byte(b) {
            idx += 1;
            continue;
        }
        let start = idx;
        while let Some(&next) = bytes.get(idx) {
            if is_secret_token_byte(next) {
                idx += 1;
            } else {
                break;
            }
        }
        // Preserve trailing Base64 `=` padding when attached to a token.
        while bytes.get(idx) == Some(&b'=') && idx > start {
            idx += 1;
        }
        let end = idx;
        let Some(token) = text.get(start..end) else {
            continue;
        };
        if token.starts_with("$LIMES:") {
            continue;
        }
        if is_detected_secret(token) && !span_overlaps(&spans, start, end) {
            spans.push((start, end));
        }
    }

    normalize_spans(&mut spans);
    spans
}

fn normalize_spans(spans: &mut Vec<(usize, usize)>) {
    spans.sort_by_key(|&(start, end)| (start, core::cmp::Reverse(end)));
    let mut kept: Vec<(usize, usize)> = Vec::with_capacity(spans.len());
    let mut last_end = 0_usize;
    for &(start, end) in spans.iter() {
        if start < end && start >= last_end {
            kept.push((start, end));
            last_end = end;
        }
    }
    *spans = kept;
}

fn push_assignment_spans(text: &str, spans: &mut Vec<(usize, usize)>) {
    let bytes = text.as_bytes();
    let mut idx = 0_usize;
    while idx < bytes.len() {
        let Some(&sep) = bytes.get(idx) else {
            break;
        };
        let is_sep =
            sep == b'=' || (sep == b':' && bytes.get(idx.saturating_add(1)) != Some(&b'/'));
        if !is_sep {
            idx = idx.saturating_add(1);
            continue;
        }

        // Walk backward over horizontal whitespace and optional closing quote around key.
        let mut key_end = idx;
        while key_end > 0 && matches!(bytes.get(key_end.saturating_sub(1)), Some(b' ' | b'\t')) {
            key_end = key_end.saturating_sub(1);
        }
        if key_end > 0 && matches!(bytes.get(key_end.saturating_sub(1)), Some(b'"' | b'\'')) {
            key_end = key_end.saturating_sub(1);
        }
        let mut key_start = key_end;
        while key_start > 0 {
            let Some(&byte) = bytes.get(key_start.saturating_sub(1)) else {
                break;
            };
            if byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-' {
                key_start = key_start.saturating_sub(1);
            } else {
                break;
            }
        }
        let Some(key) = text.get(key_start..key_end) else {
            idx = idx.saturating_add(1);
            continue;
        };
        // Never re-tokenize inside an existing `$LIMES:<TAG>:<16-hex>$` vault handle.
        if text
            .get(..key_start)
            .is_some_and(|prefix| prefix.ends_with("$LIMES:"))
        {
            idx = idx.saturating_add(1);
            continue;
        }
        let key_folded = key.to_ascii_lowercase().replace('-', "_");
        if !is_secret_assignment_key(&key_folded) {
            idx = idx.saturating_add(1);
            continue;
        }

        // Walk forward over horizontal whitespace after separator.
        let mut cursor = idx.saturating_add(1);
        while matches!(bytes.get(cursor), Some(b' ' | b'\t')) {
            cursor = cursor.saturating_add(1);
        }

        let (val_start, val_end, next_idx) = match bytes.get(cursor) {
            Some(&q @ (b'"' | b'\'')) => {
                let start = cursor.saturating_add(1);
                let mut end = start;
                while let Some(&b) = bytes.get(end) {
                    if b == b'\\' && end.saturating_add(1) < bytes.len() {
                        end = end.saturating_add(2);
                        continue;
                    }
                    if b == q || b == b'\n' || b == b'\r' {
                        break;
                    }
                    end = end.saturating_add(1);
                }
                let advance = if bytes.get(end) == Some(&q) {
                    end.saturating_add(1)
                } else {
                    end
                };
                (start, end, advance)
            }
            _ => {
                let start = cursor;
                let mut end = start;
                while let Some(&byte) = bytes.get(end) {
                    if byte.is_ascii_whitespace()
                        || matches!(byte, b'&' | b'"' | b'\'' | b',' | b';' | b')' | b'}' | b']')
                    {
                        break;
                    }
                    end = end.saturating_add(1);
                }
                (start, end, end)
            }
        };

        let Some(value) = text.get(val_start..val_end) else {
            break;
        };
        if !value.starts_with("$LIMES:") {
            let digit_pin = matches!(key_folded.as_str(), "pin" | "cvv" | "otp")
                && (4..=8).contains(&value.len())
                && value.bytes().all(|byte| byte.is_ascii_digit());
            if (digit_pin || value.len() >= 8) && !span_overlaps(spans, val_start, val_end) {
                spans.push((val_start, val_end));
            }
        }
        idx = next_idx.max(idx.saturating_add(1));
    }
}

fn push_auth_header_spans(text: &str, spans: &mut Vec<(usize, usize)>) {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut i = 0_usize;
    while i < len {
        let preceded_by_word = i > 0
            && bytes
                .get(i.saturating_sub(1))
                .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_');
        if !preceded_by_word {
            let scheme_len = if starts_with_ignore_ascii_case(bytes, i, b"bearer") {
                Some(6)
            } else if starts_with_ignore_ascii_case(bytes, i, b"basic") {
                Some(5)
            } else {
                None
            };
            if let Some(slen) = scheme_len {
                let after_scheme = i.saturating_add(slen);
                if matches!(bytes.get(after_scheme), Some(b' ' | b'\t')) {
                    let mut tok_start = after_scheme;
                    while matches!(bytes.get(tok_start), Some(b' ' | b'\t')) {
                        tok_start = tok_start.saturating_add(1);
                    }
                    let mut tok_end = tok_start;
                    while let Some(&b) = bytes.get(tok_end) {
                        if b.is_ascii_alphanumeric()
                            || matches!(b, b'-' | b'_' | b'.' | b'+' | b'/' | b'=')
                        {
                            tok_end = tok_end.saturating_add(1);
                        } else {
                            break;
                        }
                    }
                    if let Some(tok) = text.get(tok_start..tok_end)
                        && tok.len() >= 12
                        && !tok.starts_with("$LIMES:")
                        && !span_overlaps(spans, tok_start, tok_end)
                    {
                        spans.push((tok_start, tok_end));
                        i = tok_end;
                        continue;
                    }
                }
            }
        }
        i = i.saturating_add(1);
    }
}

fn push_credential_uri_spans(text: &str, spans: &mut Vec<(usize, usize)>) {
    let bytes = text.as_bytes();
    let mut search_from = 0_usize;
    while let Some(rel) = text.get(search_from..).and_then(|s| s.find("://")) {
        let sep = search_from.saturating_add(rel);
        let mut scheme_start = sep;
        while scheme_start > 0 {
            let Some(&b) = bytes.get(scheme_start.saturating_sub(1)) else {
                break;
            };
            if b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.' {
                scheme_start = scheme_start.saturating_sub(1);
            } else {
                break;
            }
        }
        let scheme = text
            .get(scheme_start..sep)
            .unwrap_or("")
            .to_ascii_lowercase();
        let auth_start = sep.saturating_add(3);
        search_from = auth_start;
        if !matches!(
            scheme.as_str(),
            "postgres"
                | "postgresql"
                | "mysql"
                | "redis"
                | "rediss"
                | "amqp"
                | "amqps"
                | "mongodb"
                | "mongodb+srv"
                | "http"
                | "https"
        ) {
            continue;
        }
        let mut auth_end = auth_start;
        while let Some(&b) = bytes.get(auth_end) {
            if b.is_ascii_whitespace()
                || matches!(
                    b,
                    b'/' | b'?' | b'#' | b'"' | b'\'' | b',' | b';' | b')' | b'}' | b']'
                )
            {
                break;
            }
            auth_end = auth_end.saturating_add(1);
        }
        let Some(authority) = text.get(auth_start..auth_end) else {
            continue;
        };
        let Some(at_rel) = authority.rfind('@') else {
            continue;
        };
        let Some(userinfo) = authority.get(..at_rel) else {
            continue;
        };
        let Some(colon_rel) = userinfo.find(':') else {
            continue;
        };
        let pass_start = auth_start.saturating_add(colon_rel).saturating_add(1);
        let pass_end = auth_start.saturating_add(at_rel);
        if let Some(pass) = text.get(pass_start..pass_end)
            && pass.len() >= 4
            && !pass.starts_with("$LIMES:")
            && !span_overlaps(spans, pass_start, pass_end)
        {
            spans.push((pass_start, pass_end));
        }
    }
}

fn starts_with_ignore_ascii_case(haystack: &[u8], offset: usize, needle: &[u8]) -> bool {
    let Some(slice) = haystack.get(offset..offset.saturating_add(needle.len())) else {
        return false;
    };
    slice.eq_ignore_ascii_case(needle)
}

fn span_overlaps(spans: &[(usize, usize)], start: usize, end: usize) -> bool {
    spans
        .iter()
        .any(|(left, right)| start < *right && end > *left)
}

fn is_secret_assignment_key(key: &str) -> bool {
    if matches!(
        key,
        "secret"
            | "password"
            | "passwd"
            | "pwd"
            | "token"
            | "api_key"
            | "apikey"
            | "private_key"
            | "access_key"
            | "client_secret"
            | "signing_key"
            | "master_key"
            | "webhook_secret"
            | "pin"
            | "cvv"
            | "otp"
    ) {
        return true;
    }
    key.ends_with("_secret")
        || key.ends_with("_password")
        || key.ends_with("_passwd")
        || key.ends_with("_token")
        || key.ends_with("_api_key")
        || key.ends_with("_apikey")
        || key.ends_with("_private_key")
        || key.ends_with("_access_key")
        || key.ends_with("_signing_key")
}

fn is_detected_secret(token: &str) -> bool {
    if token.len() < 16 {
        return false;
    }
    if KNOWN_SECRET_PREFIXES
        .iter()
        .any(|prefix| token.starts_with(prefix))
    {
        return true;
    }
    // JWT shape: three base64url segments starting with `eyJ`.
    if token.starts_with("eyJ") && token.bytes().filter(|&b| b == b'.').count() == 2 {
        return true;
    }
    // Plain URLs without credentials and absolute filesystem paths are handled
    // by `push_credential_uri_spans` / `push_assignment_spans`; skip generic
    // entropy flagging so normal URLs (`https://docs.example.com:8443/v1/guide`)
    // are not corrupted.
    if token.starts_with("http://") || token.starts_with("https://") || token.starts_with('/') {
        return false;
    }
    if token.len() < MIN_ENTROPY_TOKEN_LEN {
        return false;
    }
    // Require at least 3 character classes to avoid flagging long camelCase/snake_case identifiers.
    let mut has_upper = false;
    let mut has_lower = false;
    let mut has_digit = false;
    let mut has_symbol = false;
    for b in token.bytes() {
        if b.is_ascii_uppercase() {
            has_upper = true;
        } else if b.is_ascii_lowercase() {
            has_lower = true;
        } else if b.is_ascii_digit() {
            has_digit = true;
        } else {
            has_symbol = true;
        }
    }
    let classes =
        u8::from(has_upper) + u8::from(has_lower) + u8::from(has_digit) + u8::from(has_symbol);
    if classes < 3 {
        return false;
    }
    shannon_entropy_milli_bits(token.as_bytes()) >= MIN_ENTROPY_MILLI_BITS
}

/// Computes Shannon entropy in milli-bits per byte (`bits * 1000`) using pure
/// integer arithmetic (zero floating-point operations, Invariant #6).
#[must_use]
pub fn shannon_entropy_milli_bits(data: &[u8]) -> u32 {
    let n = u32::try_from(data.len()).unwrap_or(u32::MAX);
    if n <= 1 {
        return 0;
    }
    let mut counts = [0_u32; 256];
    for &b in data {
        if let Some(slot) = counts.get_mut(usize::from(b)) {
            *slot = slot.saturating_add(1);
        }
    }
    let log_n = u64::from(log2_milli(n));
    let mut weighted_sum: u64 = 0;
    for count in counts {
        if count > 0 {
            weighted_sum =
                weighted_sum.saturating_add(u64::from(count) * u64::from(log2_milli(count)));
        }
    }
    let avg_log_c = weighted_sum / u64::from(n);
    u32::try_from(log_n.saturating_sub(avg_log_c)).unwrap_or(0)
}

/// 17-point lookup table for `round(1000 * log2(1 + k/16))`, `k = 0..=16`.
const LOG2_MANTISSA_TABLE: [u32; 17] = [
    0, 87, 170, 248, 322, 392, 459, 524, 585, 644, 700, 755, 807, 858, 907, 954, 1_000,
];

/// Integer approximation of `1000 * log2(x)` for `x >= 1`.
fn log2_milli(x: u32) -> u32 {
    if x <= 1 {
        return 0;
    }
    let exp = 31 - x.leading_zeros();
    // Normalize x into `[1 << 16, 2 << 16)` to extract 4 index bits + fractional bits.
    let norm = if exp >= 16 {
        x >> (exp - 16)
    } else {
        x << (16 - exp)
    };
    let frac = norm & 0xFFFF;
    let idx = usize::try_from(frac >> 12).unwrap_or(0);
    let rem = frac & 0x0FFF;
    let lo = LOG2_MANTISSA_TABLE.get(idx).copied().unwrap_or(0);
    let hi = LOG2_MANTISSA_TABLE.get(idx + 1).copied().unwrap_or(1_000);
    let interp = lo + ((hi - lo) * rem) / 4_096;
    exp * 1_000 + interp
}

fn is_secret_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'-' | b'_'
                | b'.'
                | b'+'
                | b'/'
                | b'$'
                | b':'
                | b'!'
                | b'@'
                | b'#'
                | b'%'
                | b'^'
                | b'&'
                | b'*'
                | b'~'
        )
}

fn percent_encode_non_unreserved(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push('%');
            let hi = usize::from(b >> 4);
            let lo = usize::from(b & 0x0F);
            if let Some(&h) = HEX.get(hi) {
                out.push(char::from(h));
            }
            if let Some(&l) = HEX.get(lo) {
                out.push(char::from(l));
            }
        }
    }
    out
}

fn percent_encode_non_alnum(bytes: &[u8], uppercase: bool) -> String {
    let hex_chars: &[u8; 16] = if uppercase {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        if b.is_ascii_alphanumeric() {
            out.push(char::from(b));
        } else {
            out.push('%');
            let hi = usize::from(b >> 4);
            let lo = usize::from(b & 0x0F);
            if let Some(&h) = hex_chars.get(hi) {
                out.push(char::from(h));
            }
            if let Some(&l) = hex_chars.get(lo) {
                out.push(char::from(l));
            }
        }
    }
    out
}

fn push_unique(items: &mut Vec<String>, candidate: String) {
    if !candidate.is_empty() && !items.iter().any(|existing| existing == &candidate) {
        items.push(candidate);
    }
}
