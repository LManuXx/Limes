//! Pure-Rust, zero-unsafe PowerShell & `cmd.exe` command analyzer (`V3.2`).
//!
//! Defeats Windows shell evasion techniques fail-closed:
//! - `-EncodedCommand` (`-e`, `-ec`, `-en`, `-enc`, `-enco`, ...)
//! - Backtick obfuscation (`` i`e`x ``, `` c`u`r`l ``)
//! - Dynamic execution (`Invoke-Expression`/`iex`, `Invoke-Command`/`icm`,
//!   `Start-Process`/`saps`, `[scriptblock]::Create`, `Add-Type`, `New-Object`,
//!   `cmd`, `powershell`, `pwsh`, `wscript`, `cscript`, `mshta`, `rundll32`,
//!   `regsvr32`, `certutil`, `bitsadmin`)
//! - Subexpressions & format-operator assembly (`$(...)`, `@(...)`, `-f`, `-join`,
//!   `[char]`, `FromBase64String`, `& {`, `. {`, redirections `>`)
//! - Network exfiltration (`Invoke-WebRequest`/`iwr`, `Invoke-RestMethod`/`irm`,
//!   `curl`, `wget`, `Net.WebClient`, `DownloadString`, `HttpClient`, `ssh`, `scp`)
//! - Secret / credential / registry / control-plane exposure (`$env:*`, `Env:`,
//!   `Get-Credential`, `cmdkey`, `reg query`, `.env`, `.ssh`, `.limes`, `.github\workflows`).

use limes_types::LimesError;

use crate::path::{
    path_is_control_plane, path_is_secret, windows_path_is_control_plane, windows_path_is_secret,
    windows_path_within,
};

/// Hard upper bound on PowerShell command length (`16 KiB`, fail-closed).
pub const MAX_POWERSHELL_BYTES: usize = 16_384;

/// Structured security analysis of a PowerShell / `cmd.exe` command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PowerShellAnalysis {
    /// Lowercased root executables / cmdlets discovered in the command.
    pub commands: Vec<String>,
    /// All non-operator argument tokens extracted from the command.
    pub args: Vec<String>,
    /// True if backticks, `-EncodedCommand`, `iex`, subexpressions, redirections,
    /// or dynamic code execution primitives were detected.
    pub has_obfuscation_or_subexpr: bool,
    /// True if any network cmdlet, utility, or URL transfer primitive was detected.
    pub has_network: bool,
    /// True if the command touches secrets, environment dumps, registry hives,
    /// or LIMES control-plane files.
    pub has_secret_exposure: bool,
}

/// Parses and analyzes a PowerShell or `cmd.exe` command line deterministically.
///
/// # Errors
/// Returns [`LimesError::ExtractorFailure`] on empty, oversized, NUL-containing,
/// or syntactically unbalanced commands.
pub fn analyze_powershell_command(cmd: &str) -> Result<PowerShellAnalysis, LimesError> {
    if cmd.trim().is_empty() {
        return Err(ps_err("empty PowerShell command"));
    }
    if cmd.len() > MAX_POWERSHELL_BYTES {
        return Err(ps_err("PowerShell command exceeds 16 KiB limit"));
    }
    if cmd.bytes().any(|b| b == 0 || b == 0x7F) {
        return Err(ps_err(
            "NUL or DEL bytes are forbidden in PowerShell command",
        ));
    }

    let mut has_obfuscation = false;
    let mut has_network = false;
    let mut has_secret = false;

    let lower_full = cmd.to_ascii_lowercase();

    // 1. Structural & obfuscation red flags before tokenization:
    if cmd.contains('`')
        || cmd.contains("$(")
        || cmd.contains("@(")
        || cmd.contains("&(")
        || cmd.contains("& {")
        || cmd.contains("&{")
        || cmd.contains(". {")
        || cmd.contains(".{")
        || cmd.contains('>')
        || cmd.contains('<')
        || lower_full.contains("frombase64string")
        || lower_full.contains("scriptblock")
        || lower_full.contains("[char]")
        || lower_full.contains("[convert]")
        || lower_full.contains(".invoke(")
        || lower_full.contains("downloadstring")
        || lower_full.contains("downloadfile")
        || lower_full.contains("net.webclient")
        || lower_full.contains("httpclient")
        || lower_full.contains("http://")
        || lower_full.contains("https://")
    {
        if lower_full.contains("downloadstring")
            || lower_full.contains("downloadfile")
            || lower_full.contains("net.webclient")
            || lower_full.contains("httpclient")
            || lower_full.contains("http://")
            || lower_full.contains("https://")
        {
            has_network = true;
        }
        if cmd.contains('`')
            || cmd.contains("$(")
            || cmd.contains("@(")
            || cmd.contains("&(")
            || cmd.contains("& {")
            || cmd.contains("&{")
            || cmd.contains(". {")
            || cmd.contains(".{")
            || cmd.contains('>')
            || cmd.contains('<')
            || lower_full.contains("frombase64string")
            || lower_full.contains("scriptblock")
            || lower_full.contains("[char]")
            || lower_full.contains("[convert]")
            || lower_full.contains(".invoke(")
        {
            has_obfuscation = true;
        }
    }

    // Environment / credential store / registry secret access checks:
    if lower_full.contains("$env:")
        || lower_full.contains("env:\\")
        || lower_full.contains(" env:")
        || lower_full.contains("hklm:")
        || lower_full.contains("hkcu:")
        || lower_full.contains("get-credential")
        || lower_full.contains("convertfrom-securestring")
    {
        has_secret = true;
    }

    let tokens = tokenize_ps(cmd)?;
    let mut commands = Vec::new();
    let mut args = Vec::new();
    let mut expect_command = true;

    for (idx, tok) in tokens.iter().enumerate() {
        match tok {
            PsToken::Op(op) => {
                if op == "&" {
                    // Single `&` is PowerShell's dynamic call operator (`& $cmd`, `& "iex"`).
                    has_obfuscation = true;
                }
                if matches!(op.as_str(), ";" | "|" | "&&" | "||" | "&") {
                    expect_command = true;
                }
            }
            PsToken::Word { text: w, quoted } => {
                let lw = w.to_ascii_lowercase();
                if !quoted && w.contains('^') {
                    // `cmd.exe` caret obfuscation (e.g. `c^u^r^l`, `p^w^s^h`).
                    has_obfuscation = true;
                }
                if lw == "-f" || lw == "-join" || lw == "-bxor" {
                    has_obfuscation = true;
                }
                let next_word = tokens.get(idx + 1).and_then(|t| match t {
                    PsToken::Word { text, .. } => Some(text.as_str()),
                    PsToken::Op(_) => None,
                });
                if is_encoded_command_flag(&lw, next_word) {
                    has_obfuscation = true;
                }
                if is_unambiguous_dangerous_ps_exec(&lw) {
                    has_obfuscation = true;
                }
                if is_ps_network_tool(&lw) {
                    has_network = true;
                }

                if expect_command {
                    // Strip trailing `.exe` / `.cmd` / `.bat` for canonical matching.
                    let base = lw
                        .rsplit(['\\', '/'])
                        .next()
                        .unwrap_or(&lw)
                        .trim_end_matches(".exe")
                        .trim_end_matches(".cmd")
                        .trim_end_matches(".bat");
                    if is_dangerous_ps_exec_cmd(base) {
                        has_obfuscation = true;
                    }
                    if is_ps_network_tool(base) {
                        has_network = true;
                    }
                    if is_ps_secret_tool_cmd(base) {
                        has_secret = true;
                    }
                    commands.push(base.to_owned());
                    expect_command = false;
                } else {
                    args.push(w.clone());
                    if arg_exposes_secret_or_control_plane(w) {
                        has_secret = true;
                    }
                }
            }
        }
    }

    if commands.is_empty() {
        return Err(ps_err("no executable found in PowerShell command"));
    }

    Ok(PowerShellAnalysis {
        commands,
        args,
        has_obfuscation_or_subexpr: has_obfuscation,
        has_network,
        has_secret_exposure: has_secret,
    })
}

/// Returns `Ok(true)` iff every command in `cmd` belongs to `allowed`
/// (case-insensitive, `.exe`/`.cmd` suffix stripped).
///
/// # Errors
/// Returns [`LimesError::ExtractorFailure`] if `cmd` is malformed.
pub fn powershell_commands_in(cmd: &str, allowed: &[&str]) -> Result<bool, LimesError> {
    let analysis = analyze_powershell_command(cmd)?;
    Ok(analysis
        .commands
        .iter()
        .all(|c| allowed.iter().any(|a| a.eq_ignore_ascii_case(c))))
}

/// Returns `Ok(true)` iff `cmd` parses cleanly and is free of PowerShell
/// obfuscation (`-EncodedCommand`, backticks, `iex`, subexpressions, dynamic
/// execution), network transfer primitives, and secret/control-plane exposure.
///
/// # Errors
/// Returns [`LimesError::ExtractorFailure`] if `cmd` is malformed.
pub fn powershell_safe(cmd: &str) -> Result<bool, LimesError> {
    let analysis = analyze_powershell_command(cmd)?;
    Ok(!analysis.has_obfuscation_or_subexpr
        && !analysis.has_network
        && !analysis.has_secret_exposure)
}

/// Returns `Ok(true)` iff every Windows path argument in `cmd` stays strictly
/// inside `windows_root` (rejecting UNC, ADS, reserved DOS names, and `..` escapes).
///
/// # Errors
/// Returns [`LimesError::ExtractorFailure`] if `cmd` or `windows_root` is malformed.
pub fn powershell_paths_within(cmd: &str, windows_root: &str) -> Result<bool, LimesError> {
    let analysis = analyze_powershell_command(cmd)?;
    for arg in &analysis.args {
        let candidate = arg.split_once('=').map_or(arg.as_str(), |(_, rhs)| rhs);
        if candidate.is_empty() || candidate.starts_with('-') {
            continue;
        }
        let looks_win_path = candidate.contains('\\')
            || candidate.contains('/')
            || candidate.contains(':')
            || candidate.contains("..");
        if !looks_win_path {
            continue;
        }
        let full = if candidate.starts_with("\\\\")
            || candidate.starts_with("//")
            || candidate.starts_with("\\??\\")
            || candidate.starts_with('\\')
            || candidate.starts_with('/')
            || candidate.contains(':')
        {
            candidate.to_owned()
        } else {
            format!("{windows_root}\\{candidate}")
        };
        if !windows_path_within(&full, windows_root)? {
            return Ok(false);
        }
    }
    Ok(true)
}

#[derive(Debug, Clone)]
enum PsToken {
    Word { text: String, quoted: bool },
    Op(String),
}

fn tokenize_ps(cmd: &str) -> Result<Vec<PsToken>, LimesError> {
    let bytes = cmd.as_bytes();
    let len = bytes.len();
    let mut i = 0_usize;
    let mut tokens = Vec::new();
    let mut paren_depth = 0_usize;
    let mut brace_depth = 0_usize;

    while i < len {
        let Some(&b) = bytes.get(i) else {
            break;
        };
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'#' {
            // Comment to end of line
            while let Some(&c) = bytes.get(i) {
                i += 1;
                if c == b'\n' {
                    break;
                }
            }
            continue;
        }
        if b == b'(' {
            paren_depth = paren_depth.saturating_add(1);
            i += 1;
            continue;
        }
        if b == b')' {
            paren_depth = paren_depth
                .checked_sub(1)
                .ok_or_else(|| ps_err("unbalanced ')' in PowerShell command"))?;
            i += 1;
            continue;
        }
        if b == b'{' {
            brace_depth = brace_depth.saturating_add(1);
            i += 1;
            continue;
        }
        if b == b'}' {
            brace_depth = brace_depth
                .checked_sub(1)
                .ok_or_else(|| ps_err("unbalanced '}' in PowerShell command"))?;
            i += 1;
            continue;
        }
        if matches!(b, b';' | b'|' | b'&') {
            if bytes.get(i + 1) == Some(&b) && matches!(b, b'|' | b'&') {
                let op = if b == b'|' { "||" } else { "&&" };
                tokens.push(PsToken::Op(op.to_owned()));
                i += 2;
            } else {
                tokens.push(PsToken::Op(char::from(b).to_string()));
                i += 1;
            }
            continue;
        }
        if matches!(b, b'"' | b'\'') {
            let q = b;
            i += 1;
            let start = i;
            let mut closed = false;
            while let Some(&c) = bytes.get(i) {
                if c == q {
                    if bytes.get(i + 1) == Some(&q) {
                        i += 2;
                        continue;
                    }
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err(ps_err("unterminated quoted string in PowerShell command"));
            }
            let word = cmd.get(start..i).unwrap_or("").to_owned();
            tokens.push(PsToken::Word {
                text: word,
                quoted: true,
            });
            i += 1;
            continue;
        }
        let start = i;
        while let Some(&c) = bytes.get(i) {
            if c.is_ascii_whitespace()
                || matches!(
                    c,
                    b';' | b'|' | b'&' | b'(' | b')' | b'{' | b'}' | b'"' | b'\''
                )
            {
                break;
            }
            i += 1;
        }
        if let Some(word) = cmd.get(start..i)
            && !word.is_empty()
        {
            tokens.push(PsToken::Word {
                text: word.to_owned(),
                quoted: false,
            });
        }
    }

    if paren_depth != 0 || brace_depth != 0 {
        return Err(ps_err(
            "unbalanced parentheses or braces in PowerShell command",
        ));
    }
    Ok(tokens)
}

fn is_encoded_command_flag(lower: &str, next_word: Option<&str>) -> bool {
    let Some(rest) = lower.strip_prefix('-').or_else(|| lower.strip_prefix('/')) else {
        return false;
    };
    if rest == "ec" || (rest.len() >= 2 && "encodedcommand".starts_with(rest)) {
        return true;
    }
    // Single `-e` / `/e` is a valid PowerShell `-EncodedCommand` abbreviation when
    // followed by a Base64-encoded payload (avoids false positives on `rg -e TODO`).
    if rest == "e"
        && let Some(next) = next_word
        && next.len() >= 12
        && next
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
    {
        return true;
    }
    false
}

fn is_unambiguous_dangerous_ps_exec(lower: &str) -> bool {
    matches!(
        lower,
        "iex"
            | "invoke-expression"
            | "icm"
            | "invoke-command"
            | "saps"
            | "start-process"
            | "powershell"
            | "powershell.exe"
            | "pwsh"
            | "pwsh.exe"
            | "cmd.exe"
            | "wscript"
            | "wscript.exe"
            | "cscript"
            | "cscript.exe"
            | "mshta"
            | "mshta.exe"
            | "rundll32"
            | "rundll32.exe"
            | "regsvr32"
            | "regsvr32.exe"
            | "certutil"
            | "certutil.exe"
            | "bitsadmin"
            | "bitsadmin.exe"
            | "add-type"
            | "new-object"
            | "set-executionpolicy"
    )
}

fn is_dangerous_ps_exec_cmd(base: &str) -> bool {
    is_unambiguous_dangerous_ps_exec(base) || matches!(base, "cmd" | "start" | "sh" | "bash")
}

fn is_ps_network_tool(lower: &str) -> bool {
    matches!(
        lower,
        "iwr"
            | "invoke-webrequest"
            | "irm"
            | "invoke-restmethod"
            | "curl"
            | "wget"
            | "tnc"
            | "test-netconnection"
            | "nslookup"
            | "resolve-dnsname"
            | "ssh"
            | "scp"
            | "sftp"
            | "ftp"
            | "tftp"
            | "nc"
            | "ncat"
            | "bitsadmin"
            | "certutil"
    )
}

fn is_ps_secret_tool_cmd(base: &str) -> bool {
    matches!(
        base,
        "cmdkey" | "reg" | "get-credential" | "set" | "printenv" | "env"
    )
}

fn arg_exposes_secret_or_control_plane(arg: &str) -> bool {
    let candidate = arg.split_once('=').map_or(arg, |(_, rhs)| rhs);
    if candidate.is_empty() || candidate.starts_with('-') {
        return false;
    }
    if candidate.contains('\\') || candidate.contains(':') {
        return windows_path_is_secret(candidate).unwrap_or(true)
            || windows_path_is_control_plane(candidate).unwrap_or(true);
    }
    path_is_secret(candidate).unwrap_or(false) || path_is_control_plane(candidate).unwrap_or(false)
}

fn ps_err(reason: &str) -> LimesError {
    LimesError::ExtractorFailure {
        extractor: "powershell_ast",
        reason: reason.to_owned(),
    }
}
