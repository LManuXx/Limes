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
    "sk-",
    "sk_live_",
    "sk_test_",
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

/// Finds non-overlapping byte spans `(start, end)` of likely secrets in
/// free-form text using known credential prefixes, PEM headers, JWT shapes,
/// and integer-only Shannon entropy.
#[must_use]
pub fn detect_secret_spans(text: &str) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut idx = 0;

    push_assignment_spans(text, &mut spans);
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

    spans
}

fn push_assignment_spans(text: &str, spans: &mut Vec<(usize, usize)>) {
    let bytes = text.as_bytes();
    let mut idx = 0_usize;
    while idx < bytes.len() {
        if bytes.get(idx) != Some(&b'=') {
            idx = idx.saturating_add(1);
            continue;
        }
        let key_end = idx;
        let mut key_start = idx;
        while key_start > 0 {
            let Some(byte) = bytes.get(key_start.saturating_sub(1)) else {
                break;
            };
            if byte.is_ascii_alphanumeric() || *byte == b'_' {
                key_start = key_start.saturating_sub(1);
            } else {
                break;
            }
        }
        let Some(key) = text.get(key_start..key_end) else {
            idx = idx.saturating_add(1);
            continue;
        };
        let key_folded = key.to_ascii_lowercase();
        if !is_secret_assignment_key(&key_folded) {
            idx = idx.saturating_add(1);
            continue;
        }
        let val_start = idx.saturating_add(1);
        let mut val_end = val_start;
        while let Some(byte) = bytes.get(val_end) {
            if byte.is_ascii_whitespace()
                || *byte == b'&'
                || *byte == b'"'
                || *byte == b'\''
                || *byte == b','
                || *byte == b';'
            {
                break;
            }
            val_end = val_end.saturating_add(1);
        }
        let Some(value) = text.get(val_start..val_end) else {
            break;
        };
        let digit_pin = matches!(key_folded.as_str(), "pin" | "cvv" | "otp")
            && (4..=8).contains(&value.len())
            && value.bytes().all(|byte| byte.is_ascii_digit());
        if digit_pin || value.len() >= 8 {
            spans.push((val_start, val_end));
        }
        idx = val_end.max(idx.saturating_add(1));
    }
}

fn span_overlaps(spans: &[(usize, usize)], start: usize, end: usize) -> bool {
    spans
        .iter()
        .any(|(left, right)| start < *right && end > *left)
}

fn is_secret_assignment_key(key: &str) -> bool {
    matches!(
        key,
        "secret" | "password" | "passwd" | "token" | "api_key" | "apikey" | "pin" | "cvv" | "otp"
    )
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
