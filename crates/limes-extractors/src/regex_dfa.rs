//! Linear-time regular expression engine (`matches`) backed exclusively by
//! Thompson NFA / hybrid DFA automata (zero PCRE backreferences, zero ReDoS).

use limes_types::LimesError;
use regex_automata::meta::Regex;
use regex_syntax::ParserBuilder;
use regex_syntax::hir::Hir;

/// Maximum compiled NFA/DFA size (1 MiB) permitted for a single `.limes` regex
/// pattern to prevent compile-time memory exhaustion.
pub const MAX_REGEX_DFA_BYTES: usize = 1_048_576;

/// Compiled linear-time regular expression guaranteed free of catastrophic
/// backtracking and inspectable as [`Hir`] by `limes-verify`.
#[derive(Debug, Clone)]
pub struct LinearRegex {
    pattern: String,
    hir: Hir,
    automaton: Regex,
}

impl LinearRegex {
    /// Compiles a regular expression pattern into a bounded Thompson NFA / DFA.
    ///
    /// PCRE backreferences (`\1`) and arbitrary lookarounds are inherently
    /// unsupported by `regex-syntax`, preserving regular-language closure
    /// properties required for decidable static verification (`limes verify`).
    ///
    /// # Errors
    /// Returns [`LimesError::ExtractorFailure`] if the pattern is syntactically
    /// invalid or exceeds [`MAX_REGEX_DFA_BYTES`].
    pub fn compile(pattern: &str) -> Result<Self, LimesError> {
        let hir = ParserBuilder::new()
            .nest_limit(64)
            .build()
            .parse(pattern)
            .map_err(|e| LimesError::ExtractorFailure {
                extractor: "matches",
                reason: format!("invalid regular expression '{pattern}': {e}"),
            })?;

        let cfg = Regex::config()
            .nfa_size_limit(Some(MAX_REGEX_DFA_BYTES))
            .dfa_size_limit(Some(MAX_REGEX_DFA_BYTES));

        let automaton = Regex::builder()
            .configure(cfg)
            .build_from_hir(&hir)
            .map_err(|e| LimesError::ExtractorFailure {
                extractor: "matches",
                reason: format!("regex automaton size/build failure for '{pattern}': {e}"),
            })?;

        Ok(Self {
            pattern: pattern.to_owned(),
            hir,
            automaton,
        })
    }

    /// Returns the original pattern text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.pattern
    }

    /// Returns the structured [`Hir`] tree for static analysis in `limes-verify`.
    #[must_use]
    pub const fn hir(&self) -> &Hir {
        &self.hir
    }

    /// Checks whether `haystack` matches this regular expression in guaranteed
    /// worst-case $O(|\text{haystack}|)$ time.
    #[must_use]
    pub fn is_match(&self, haystack: &str) -> bool {
        self.automaton.is_match(haystack)
    }

    /// Returns non-overlapping match byte ranges in left-to-right order.
    ///
    /// Zero-length matches are omitted so callers can replace spans without
    /// looping. The search stays on the Thompson NFA / hybrid DFA.
    #[must_use]
    pub fn find_spans(&self, haystack: &str) -> Vec<(usize, usize)> {
        let mut out = Vec::new();
        for m in self.automaton.find_iter(haystack) {
            if m.end() > m.start() {
                out.push((m.start(), m.end()));
            }
        }
        out
    }
}
