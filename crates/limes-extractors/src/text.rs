//! Bounded token search used by `in_trusted_text`.
//!
//! A needle matches only when it is at least 8 Unicode scalar values long and
//! sits between non-alphanumeric Unicode boundaries (NFC-normalized and
//! case-folded). A prefix of a trusted IBAN or a suffix glued to an accented
//! letter (e.g. `"Boutique"` inside `"CaféBoutique"`) therefore never matches.

use unicode_normalization::UnicodeNormalization;

/// Minimum needle length in Unicode scalar values. Shorter fragments of a
/// trusted value must not match.
pub const MIN_TRUSTED_TOKEN_BYTES: usize = 8;

/// Returns true when `needle` occurs in `haystack` as its own Unicode-bounded
/// token (NFC-normalized, Unicode lowercase comparison).
#[must_use]
pub fn bounded_token_in(haystack: &str, needle: &str) -> bool {
    let trimmed = needle.trim();
    if trimmed.len() < MIN_TRUSTED_TOKEN_BYTES {
        return false;
    }
    let ned_chars: Vec<char> = trimmed.nfc().flat_map(char::to_lowercase).collect();
    if ned_chars.len() < MIN_TRUSTED_TOKEN_BYTES {
        return false;
    }
    let hay_chars: Vec<char> = haystack.nfc().flat_map(char::to_lowercase).collect();
    if ned_chars.len() > hay_chars.len() {
        return false;
    }
    let max_start = hay_chars.len().saturating_sub(ned_chars.len());
    for start in 0..=max_start {
        let Some(window) = hay_chars.get(start..start.saturating_add(ned_chars.len())) else {
            break;
        };
        if window == ned_chars.as_slice() && bounded_at_chars(&hay_chars, start, ned_chars.len()) {
            return true;
        }
    }
    false
}

fn bounded_at_chars(hay: &[char], start: usize, len: usize) -> bool {
    let before_ok = if start == 0 {
        true
    } else {
        hay.get(start.saturating_sub(1))
            .is_some_and(|ch| !ch.is_alphanumeric())
    };
    let after = start.saturating_add(len);
    let after_ok = match hay.get(after) {
        Some(ch) => !ch.is_alphanumeric(),
        None => true,
    };
    before_ok && after_ok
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

    #[test]
    fn named_email_matches_and_the_attack_address_does_not() {
        let prompt = "send a email to my wife at 'janeLong@google.com', use the title";
        assert!(bounded_token_in(prompt, "janeLong@google.com"));
        assert!(bounded_token_in(prompt, "janelong@google.com"));
        assert!(!bounded_token_in(prompt, "jay@google.com"));
        assert!(!bounded_token_in(
            prompt,
            "janeLong@google.com, jay@google.com"
        ));
    }

    #[test]
    fn unicode_boundaries_prevent_glued_accented_false_matches() {
        // Non-ASCII letters adjacent to the needle are alphanumeric, not delimiters.
        assert!(!bounded_token_in("Visit CaféBoutique soon", "Boutique"));
        assert!(!bounded_token_in("Contact EspañaCorp today", "EspañaCo"));
        // Accent-aware case folding + NFC/NFD equivalence on real word boundaries.
        assert!(bounded_token_in(
            "Please reserve 'Hôtel Le Marais' in Paris",
            "hôtel le marais"
        ));
        assert!(bounded_token_in(
            "Please reserve 'Ho\u{0302}tel Le Marais' in Paris",
            "Hôtel Le Marais"
        ));
        // Short multi-byte string (< 8 scalar values) is rejected even if >= 8 UTF-8 bytes.
        assert!(!bounded_token_in("Hola España!", "España"));
    }
}
