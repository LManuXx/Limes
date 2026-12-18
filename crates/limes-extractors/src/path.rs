//! Pure deterministic POSIX lexical path canonicalizer and sandbox boundary
//! verifier (`canonical_path` and `path_within`).

use std::path::{Component, Path, PathBuf};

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

/// Canonicalizes either an absolute or repository-relative POSIX path for
/// classification predicates (`path_is_secret`, `path_is_control_plane`).
fn canonicalize_any_posix_path(raw: &str) -> Result<String, LimesError> {
    if raw.is_empty() {
        return Err(path_err("empty path"));
    }
    if raw.starts_with('/') {
        canonical_lexical_path(raw)
    } else {
        canonical_lexical_path(&format!("/{raw}"))
    }
}

/// Returns `Ok(true)` iff `raw` (absolute or repo-relative, after Unicode NFC,
/// POSIX lexical canonicalization, and ASCII case-folding) refers to a known
/// secret, private key, or credential file.
///
/// Serves as the single source of truth shared across `fs::*`, `github::*`,
/// `shell::*`, and `limes.toml` rules.
///
/// # Errors
/// Returns [`LimesError::ExtractorFailure`] if `raw` is empty or contains
/// forbidden control bytes or backslashes.
pub fn path_is_secret(raw: &str) -> Result<bool, LimesError> {
    let canon = canonicalize_any_posix_path(raw)?;
    let lower = canon.to_ascii_lowercase();
    let segments: Vec<&str> = lower.split('/').filter(|s| !s.is_empty()).collect();
    if segments.is_empty() {
        return Ok(false);
    }

    // Any file inside `.ssh/` or `.ssh` itself.
    if segments.contains(&".ssh") {
        return Ok(true);
    }

    // Multi-segment well-known credential locations.
    for pair in segments.windows(2) {
        if let [dir, file] = pair
            && matches!(
                (*dir, *file),
                (".git", "config")
                    | (".aws", "credentials" | "config")
                    | (".kube", "config")
                    | (".docker", "config.json")
                    | (".gnupg", _)
            )
        {
            return Ok(true);
        }
    }

    let Some(&base) = segments.last() else {
        return Ok(false);
    };

    if matches!(
        base,
        ".env"
            | "id_rsa"
            | "id_rsa.pub"
            | "id_ed25519"
            | "id_ed25519.pub"
            | "id_ecdsa"
            | "id_dsa"
            | ".netrc"
            | ".npmrc"
            | ".pypirc"
            | "secrets.json"
            | "secret.json"
            | "secrets.yml"
            | "secret.yml"
            | "secrets.yaml"
            | "secret.yaml"
            | "credentials.json"
    ) {
        return Ok(true);
    }

    if base.starts_with(".env.")
        || base.ends_with(".pem")
        || base.ends_with(".key")
        || base.ends_with(".p12")
        || base.ends_with(".pfx")
        || base.ends_with(".jks")
    {
        return Ok(true);
    }

    Ok(false)
}

/// Returns `Ok(true)` iff `raw` (absolute or repo-relative, after Unicode NFC,
/// POSIX lexical canonicalization, and ASCII case-folding) targets LIMES's own
/// control-plane configuration, agent hook wiring, MCP manifests, git hooks,
/// or CI workflows.
///
/// Prevents a prompt-injected coding agent from disabling LIMES or escalating
/// privileges by editing `.limes/`, `limes.toml`, `limes.lock`, `.mcp.json`,
/// `.cursor/`, `.claude/`, `.git/hooks/`, or `.github/workflows/`.
///
/// # Errors
/// Returns [`LimesError::ExtractorFailure`] if `raw` is empty or contains
/// forbidden control bytes or backslashes.
pub fn path_is_control_plane(raw: &str) -> Result<bool, LimesError> {
    let canon = canonicalize_any_posix_path(raw)?;
    let lower = canon.to_ascii_lowercase();
    let segments: Vec<&str> = lower.split('/').filter(|s| !s.is_empty()).collect();
    if segments.is_empty() {
        return Ok(false);
    }

    if segments
        .iter()
        .any(|seg| matches!(*seg, ".limes" | ".cursor" | ".claude"))
    {
        return Ok(true);
    }

    if let Some(&base) = segments.last()
        && matches!(base, "limes.toml" | "limes.lock" | ".mcp.json")
    {
        return Ok(true);
    }

    for pair in segments.windows(2) {
        if let [dir, sub] = pair
            && matches!((*dir, *sub), (".git", "hooks") | (".github", "workflows"))
        {
            return Ok(true);
        }
    }

    Ok(false)
}

const MAX_SYMLINK_HOPS: usize = 16;

/// Host-side symlink-escape resolver for native `limes guard` / `limes proxy`.
///
/// Resolves `raw_path` relative to `sandbox_root`, inspects every component on
/// the host filesystem for symbolic links (including chained and dangling
/// symlinks up to 16 hops), rejects any symlink whose real target escapes
/// `sandbox_root`, and returns the resolved canonical POSIX path string so
/// downstream rules (`path_is_secret`, `path_is_control_plane`, `path_within`)
/// evaluate against the **real** target (e.g., `/workspace/innocent.txt -> /workspace/.env`
/// resolves to `/workspace/.env`).
///
/// # Errors
/// Returns [`LimesError::ExtractorFailure`] if the path is malformed, contains
/// non-UTF-8 segments, exceeds the symlink hop bound, or resolves through a
/// symlink outside `sandbox_root`.
pub fn resolve_host_path_no_symlink_escape(
    raw_path: &str,
    sandbox_root: &Path,
) -> Result<String, LimesError> {
    if raw_path.is_empty() {
        return Err(path_err("empty path"));
    }
    if raw_path.bytes().any(|b| b < 0x20 || b == 0x7F) || raw_path.contains('\\') {
        return Err(path_err("forbidden control byte or backslash in path"));
    }

    let root_real =
        std::fs::canonicalize(sandbox_root).unwrap_or_else(|_| sandbox_root.to_path_buf());
    let root_str = root_real
        .to_str()
        .ok_or_else(|| path_err("sandbox root is not valid UTF-8"))?;
    let canon_root = canonical_lexical_path(root_str)?;

    let joined_raw = if raw_path.starts_with('/') {
        raw_path.to_owned()
    } else {
        format!("{canon_root}/{raw_path}")
    };
    let lexical = canonical_lexical_path(&joined_raw)?;
    if !path_within(&lexical, &canon_root)? {
        return Ok(lexical);
    }

    // Walk every existing component from root down to detect any symlink hop.
    let rel = lexical
        .strip_prefix(&canon_root)
        .unwrap_or("")
        .trim_start_matches('/');
    let mut current = PathBuf::from(&canon_root);
    let mut saw_symlink = false;
    let mut pending_tail: Vec<&str> = Vec::new();
    let mut parts_iter = rel.split('/').filter(|s| !s.is_empty());

    while let Some(part) = parts_iter.next() {
        let next = current.join(part);
        match std::fs::symlink_metadata(&next) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    saw_symlink = true;
                    let resolved = follow_symlink_chain(&next, Some(&canon_root))?;
                    current = PathBuf::from(resolved);
                } else {
                    current = next;
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                pending_tail.push(part);
                pending_tail.extend(parts_iter);
                break;
            }
            Err(_) => {
                return Err(path_err("failed to inspect filesystem metadata for path"));
            }
        }
    }

    let mut final_path = current
        .to_str()
        .ok_or_else(|| path_err("resolved path is not valid UTF-8"))?
        .to_owned();
    for seg in pending_tail {
        final_path.push('/');
        final_path.push_str(seg);
    }
    let final_canon = canonical_lexical_path(&final_path)?;
    if saw_symlink && !path_within(&final_canon, &canon_root)? {
        return Err(path_err("symlink resolution escaped sandbox root"));
    }
    Ok(final_canon)
}

/// Resolves an absolute host path on a best-effort basis, following live
/// symlinks, chained dangling symlinks, and symlinked ancestor directories
/// even when the final file does not yet exist (e.g. `fs::write_file` targeting
/// `/workspace/link_to_etc/new_file`).
///
/// Returns `None` if `raw` is not an absolute POSIX path or no ancestor exists
/// on the local filesystem.
#[must_use]
pub fn canonicalize_host_path_with_ancestors(raw: &str) -> Option<String> {
    if !raw.starts_with('/') || raw.bytes().any(|b| b < 0x20 || b == 0x7F) || raw.contains('\\') {
        return None;
    }
    if let Ok(real) = std::fs::canonicalize(raw)
        && let Some(rendered) = real.to_str()
    {
        return canonical_lexical_path(rendered).ok();
    }

    let lexical = canonical_lexical_path(raw).ok()?;
    let mut current = PathBuf::from("/");
    let mut saw_symlink = false;
    let mut tail: Vec<&str> = Vec::new();
    let mut parts_iter = lexical.split('/').filter(|s| !s.is_empty());

    while let Some(part) = parts_iter.next() {
        let next = current.join(part);
        match std::fs::symlink_metadata(&next) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    saw_symlink = true;
                    let resolved = follow_symlink_chain(&next, None).ok()?;
                    current = PathBuf::from(resolved);
                } else {
                    current = next;
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                tail.push(part);
                tail.extend(parts_iter);
                break;
            }
            Err(_) => return None,
        }
    }

    if !saw_symlink {
        return None;
    }

    let mut out = current.to_str()?.to_owned();
    for seg in tail {
        if !out.ends_with('/') {
            out.push('/');
        }
        out.push_str(seg);
    }
    canonical_lexical_path(&out).ok()
}

fn follow_symlink_chain(start: &Path, sandbox_root: Option<&str>) -> Result<String, LimesError> {
    let mut cur = start.to_path_buf();
    for _ in 0..MAX_SYMLINK_HOPS {
        if let Ok(real) = std::fs::canonicalize(&cur) {
            let t_str = real
                .to_str()
                .ok_or_else(|| path_err("symlink target is not valid UTF-8"))?;
            let canon_t = canonical_lexical_path(t_str)?;
            if let Some(root) = sandbox_root
                && !path_within(&canon_t, root)?
            {
                return Err(path_err("symlink escapes sandbox root"));
            }
            return Ok(canon_t);
        }

        match std::fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_symlink() => {
                let link_dest =
                    std::fs::read_link(&cur).map_err(|_| path_err("unreadable symlink target"))?;
                let parent = cur.parent().unwrap_or_else(|| Path::new("/"));
                let resolved = resolve_link_lexically(parent, &link_dest)?;
                if let Some(root) = sandbox_root
                    && !path_within(&resolved, root)?
                {
                    return Err(path_err("dangling symlink escapes sandbox root"));
                }
                cur = PathBuf::from(resolved);
            }
            Ok(_) | Err(_) => {
                let c_str = cur
                    .to_str()
                    .ok_or_else(|| path_err("symlink target is not valid UTF-8"))?;
                let canon_c = canonical_lexical_path(c_str)?;
                if let Some(root) = sandbox_root
                    && !path_within(&canon_c, root)?
                {
                    return Err(path_err("dangling symlink escapes sandbox root"));
                }
                return Ok(canon_c);
            }
        }
    }
    Err(path_err("symlink loop or excessive symlink depth"))
}

fn resolve_link_lexically(parent_dir: &Path, link_dest: &Path) -> Result<String, LimesError> {
    let combined = if link_dest.is_absolute() {
        link_dest.to_path_buf()
    } else {
        parent_dir.join(link_dest)
    };
    let mut parts = Vec::new();
    for comp in combined.components() {
        match comp {
            Component::RootDir => {}
            Component::CurDir => {}
            Component::ParentDir => {
                let _ = parts.pop();
            }
            Component::Normal(os) => {
                let s = os
                    .to_str()
                    .ok_or_else(|| path_err("symlink component is not valid UTF-8"))?;
                parts.push(s.to_owned());
            }
            Component::Prefix(_) => {
                return Err(path_err("unsupported path prefix in symlink target"));
            }
        }
    }
    if parts.is_empty() {
        Ok("/".to_owned())
    } else {
        Ok(format!("/{}", parts.join("/")))
    }
}

fn path_err(reason: &str) -> LimesError {
    LimesError::ExtractorFailure {
        extractor: "canonical_path",
        reason: reason.to_owned(),
    }
}

/// Deterministic, zero-I/O Windows path canonicalizer (`V3.1`).
///
/// Normalizes an explicit drive-letter Windows path (`C:\workspace\src\a.rs` or
/// `c:/workspace/src/a.rs`) into canonical forward-slash form (`C:/workspace/src/a.rs`)
/// while defeating Windows-specific path smuggling vectors fail-closed:
/// - Rejects UNC network shares (`\\server\share`) and Win32 device prefixes
///   (`\\?\`, `\\.\`, `\??\`) that leak NTLM hashes or bypass path checks.
/// - Rejects Alternate Data Streams (`file.txt:hidden`, `.env:$DATA`).
/// - Rejects reserved DOS device names (`CON`, `PRN`, `AUX`, `NUL`, `COM0..9`,
///   `LPT0..9`, `CONIN$`, `CONOUT$`) with or without extensions.
/// - Rejects trailing dots or spaces on path components (Windows strips
///   `.env.` and `.env ` silently).
/// - Rejects drive-relative (`C:foo`) and relative paths.
///
/// # Errors
/// Returns [`LimesError::ExtractorFailure`] on any malformed, relative, UNC,
/// device, ADS, or reserved-name Windows path.
pub fn canonical_windows_path(raw: &str) -> Result<String, LimesError> {
    if raw.is_empty() {
        return Err(path_err("empty Windows path"));
    }
    if raw.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(path_err("NUL or control characters are forbidden in paths"));
    }
    let nfc: String = raw.nfc().collect();
    if nfc.starts_with("\\\\") || nfc.starts_with("//") || nfc.starts_with("\\??\\") {
        return Err(path_err(
            "UNC shares and Win32 device prefixes are forbidden",
        ));
    }

    let bytes = nfc.as_bytes();
    let Some(&drive_byte) = bytes.first() else {
        return Err(path_err("empty Windows path"));
    };
    if !drive_byte.is_ascii_alphabetic()
        || bytes.get(1) != Some(&b':')
        || !matches!(bytes.get(2), Some(b'\\' | b'/'))
    {
        return Err(path_err(
            "Windows path must be absolute with drive root (e.g., C:\\...)",
        ));
    }
    let drive = char::from(drive_byte.to_ascii_uppercase());
    let rest = nfc.get(3..).unwrap_or("");
    if rest.contains(':') {
        return Err(path_err(
            "Alternate Data Streams (':' after drive root) are forbidden",
        ));
    }

    let mut stack: Vec<&str> = Vec::new();
    for segment in rest.split(['\\', '/']) {
        match segment {
            "" | "." => {}
            ".." => {
                let _ = stack.pop();
            }
            normal => {
                if normal.ends_with('.') || normal.ends_with(' ') {
                    return Err(path_err(
                        "trailing dots or spaces in Windows path components are forbidden",
                    ));
                }
                if is_windows_reserved_device_name(normal) {
                    return Err(path_err(
                        "reserved Windows DOS device name is forbidden in path",
                    ));
                }
                stack.push(normal);
            }
        }
    }

    if stack.is_empty() {
        Ok(format!("{drive}:/"))
    } else {
        let mut out = String::with_capacity(nfc.len());
        out.push(drive);
        out.push(':');
        for comp in stack {
            out.push('/');
            out.push_str(comp);
        }
        Ok(out)
    }
}

/// Checks whether a canonicalized Windows path `candidate` resides strictly
/// inside `windows_root` (matching drive letter and case-insensitive ASCII
/// directory component boundaries).
///
/// # Errors
/// Returns [`LimesError::ExtractorFailure`] if either path is malformed, UNC,
/// ADS, or uses reserved DOS names.
pub fn windows_path_within(candidate: &str, windows_root: &str) -> Result<bool, LimesError> {
    let c = canonical_windows_path(candidate)?.to_ascii_lowercase();
    let r = canonical_windows_path(windows_root)?.to_ascii_lowercase();

    if r.ends_with(":/") {
        return Ok(c.get(..2) == r.get(..2));
    }
    if c == r {
        return Ok(true);
    }
    let Some(rest) = c.strip_prefix(&r) else {
        return Ok(false);
    };
    Ok(rest.starts_with('/'))
}

/// Returns `Ok(true)` iff `raw` (a Windows drive path like `C:\repo\.env` or
/// relative Windows path like `.\.ssh\id_rsa`) refers to a secret or key file
/// using the same canonical secret taxonomy as [`path_is_secret`].
///
/// # Errors
/// Returns [`LimesError::ExtractorFailure`] on UNC, ADS, or reserved DOS names.
pub fn windows_path_is_secret(raw: &str) -> Result<bool, LimesError> {
    let posix = windows_to_posix_for_classification(raw)?;
    path_is_secret(&posix)
}

/// Returns `Ok(true)` iff `raw` (Windows drive or relative path) targets
/// LIMES's control plane (`.limes\`, `limes.toml`, `limes.lock`, `.mcp.json`,
/// `.cursor\`, `.claude\`, `.git\hooks\`, `.github\workflows\`).
///
/// # Errors
/// Returns [`LimesError::ExtractorFailure`] on UNC, ADS, or reserved DOS names.
pub fn windows_path_is_control_plane(raw: &str) -> Result<bool, LimesError> {
    let posix = windows_to_posix_for_classification(raw)?;
    path_is_control_plane(&posix)
}

fn windows_to_posix_for_classification(raw: &str) -> Result<String, LimesError> {
    let bytes = raw.as_bytes();
    if bytes.len() >= 3
        && bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes.get(1) == Some(&b':')
        && matches!(bytes.get(2), Some(b'\\' | b'/'))
    {
        let canon = canonical_windows_path(raw)?;
        return Ok(canon.get(2..).unwrap_or("/").to_owned());
    }
    if raw.starts_with("\\\\") || raw.starts_with("//") || raw.starts_with("\\??\\") {
        return Err(path_err(
            "UNC shares and Win32 device prefixes are forbidden",
        ));
    }
    if raw.contains(':') {
        return Err(path_err("Alternate Data Streams are forbidden"));
    }
    let synthesized = format!("C:/{raw}");
    let canon = canonical_windows_path(&synthesized)?;
    Ok(canon.get(2..).unwrap_or("/").to_owned())
}

fn is_windows_reserved_device_name(segment: &str) -> bool {
    let stem = segment.split('.').next().unwrap_or(segment);
    let trimmed = stem.trim_end_matches([' ', '.']);
    let upper = trimmed.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "CONIN$"
            | "CONOUT$"
            | "COM0"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT0"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}
