//! Pure deterministic POSIX lexical path canonicalizer and sandbox boundary
//! verifier (`canonical_path` and `path_within`).

use limes_types::LimesError;
use unicode_normalization::UnicodeNormalization;

/// Resolves an absolute POSIX path lexically (without host filesystem I/O so it
/// executes deterministically inside WASM and static verifiers).
///
/// # Security Properties (Fail-Closed)
/// - Normalizes Unicode NFC first (preventing NFD/NFC macOS/Linux filename splits).
/// - Rejects NUL bytes (`\0`), control characters, relative paths, and Windows
///   backslashes (`\`) so `..\..\etc\passwd` cannot smuggle traversal past `/`.
/// - Resolves `.` and `..` components deterministically.
///
/// # Errors
/// Returns [`LimesError::ExtractorFailure`] if `raw` is not an absolute POSIX
/// path or contains forbidden characters.
pub fn canonical_lexical_path(raw: &str) -> Result<String, LimesError> {
    if raw.is_empty() {
        return Err(path_err("empty path"));
    }
    if raw.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(path_err("NUL or control characters are forbidden in paths"));
    }
    if raw.contains('\\') {
        return Err(path_err(
            "backslash '\\' is forbidden in canonical POSIX paths",
        ));
    }

    let nfc: String = raw.nfc().collect();
    if !nfc.starts_with('/') {
        return Err(path_err("path must be absolute (start with '/')"));
    }

    let mut stack: Vec<&str> = Vec::new();
    for segment in nfc.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                let _ = stack.pop();
            }
            normal => stack.push(normal),
        }
    }

    if stack.is_empty() {
        Ok("/".to_owned())
    } else {
        let mut out = String::with_capacity(nfc.len());
        for comp in stack {
            out.push('/');
            out.push_str(comp);
        }
        Ok(out)
    }
}

/// Checks whether `candidate_path` (after canonical lexical resolution) resides
/// strictly inside or at `sandbox_root` on exact directory component boundaries.
///
/// # Security Properties
/// - Defeats `/workspace/public/../../etc/passwd` traversal (`-> /etc/passwd`, returns `Ok(false)`).
/// - Defeats sibling prefix confusion: `path_within("/workspace/public_leak/a", "/workspace/public")`
///   returns `Ok(false)`.
///
/// # Errors
/// Returns [`LimesError::ExtractorFailure`] if either path is malformed or relative.
pub fn path_within(candidate_path: &str, sandbox_root: &str) -> Result<bool, LimesError> {
    let canon_candidate = canonical_lexical_path(candidate_path)?;
    let canon_root = canonical_lexical_path(sandbox_root)?;

    if canon_root == "/" {
        return Ok(true);
    }

    if canon_candidate == canon_root {
        return Ok(true);
    }

    let Some(rest) = canon_candidate.strip_prefix(&canon_root) else {
        return Ok(false);
    };

    Ok(rest.starts_with('/'))
}

fn path_err(reason: &str) -> LimesError {
    LimesError::ExtractorFailure {
        extractor: "canonical_path",
        reason: reason.to_owned(),
    }
}
