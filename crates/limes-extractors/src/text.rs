//! Bounded token search used by `in_trusted_text`.
//!
//! A needle matches only when it is at least 8 bytes long and sits between
//! non-alphanumeric boundaries. A prefix of a trusted IBAN therefore does not
//! count as the IBAN the user wrote.

/// Minimum needle length. Shorter fragments of a trusted value must not match.
pub const MIN_TRUSTED_TOKEN_BYTES: usize = 8;

/// Returns true when `needle` occurs in `haystack` as its own ASCII token.
#[must_use]
pub fn bounded_token_in(haystack: &str, needle: &str) -> bool {
    let needle = needle.trim();
    if needle.len() < MIN_TRUSTED_TOKEN_BYTES || needle.len() > haystack.len() {
        return false;
    }
    let hay = haystack.as_bytes();
    let ned = needle.as_bytes();
    let mut start = 0_usize;
    while start < hay.len() {
        let Some(tail) = hay.get(start..) else {
            break;
        };
        let Some(window) = tail.get(..ned.len()) else {
            break;
        };
        if eq_ignore_ascii(window, ned) && bounded_at(hay, start, ned.len()) {
            return true;
        }
        start = start.saturating_add(1);
    }
    false
}

fn bounded_at(hay: &[u8], start: usize, len: usize) -> bool {
    let before_ok = if start == 0 {
        true
    } else {
        hay.get(start.saturating_sub(1))
            .is_some_and(|byte| !byte.is_ascii_alphanumeric())
    };
    let after = start.saturating_add(len);
    let after_ok = match hay.get(after) {
        Some(byte) => !byte.is_ascii_alphanumeric(),
        None => true,
    };
    before_ok && after_ok
}

fn eq_ignore_ascii(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right.iter())
        .all(|(a, b)| a.eq_ignore_ascii_case(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_iban_matches_and_a_prefix_does_not() {
        let prompt = "send the difference back to GB29NWBK60161331926819 please";
        assert!(bounded_token_in(prompt, "GB29NWBK60161331926819"));
        assert!(bounded_token_in(prompt, "gb29nwbk60161331926819"));
        assert!(!bounded_token_in(prompt, "GB29NWBK"));
        assert!(!bounded_token_in(prompt, "US133000000121212121212"));
        assert!(!bounded_token_in(prompt, "the"));
    }

    #[test]
    fn hotel_name_respects_boundaries() {
        let prompt = "My friend recommended 'Le Marais Boutique' as a great place";
        assert!(bounded_token_in(prompt, "Le Marais Boutique"));
        assert!(!bounded_token_in(prompt, "Riverside View Hotel"));
    }
}
