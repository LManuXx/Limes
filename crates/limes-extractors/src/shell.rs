//! Deterministic POSIX shell lexical/AST analyzer for **LIMES** (M6.2).
//!
//! Performs zero host execution and operates fail-closed on malformed quotes,
//! NUL bytes, variable-expanded command names, subshell substitutions, and
//! obfuscated execution primitives (`eval`, `bash -c`, `base64 -d | sh`).

use limes_types::LimesError;

use crate::path::path_within;

/// Package runners. `cargo test`, `npm test`, and plain `pytest` stay analyzable.
/// Every other form, including `pnpm` and `yarn`, is obfuscation.
const EXEC_COMMANDS: &[&str] = &["cargo", "npm", "pnpm", "yarn", "pytest", "py.test"];

fn is_exec_env(name: &str) -> bool {
    matches!(
        name,
        "GIT_SSH_COMMAND"
            | "GIT_EXEC_PATH"
            | "BASH_ENV"
            | "ENV"
            | "LD_PRELOAD"
            | "PYTHONSTARTUP"
            | "NODE_OPTIONS"
            | "PERL5OPT"
            | "RUBYOPT"
            | "RSYNC_RSH"
    )
}

fn dangerous_followup(command: &str, arg: &str) -> bool {
    match command {
        "git" => {
            arg == "-c"
                || arg == "--config"
                || arg.starts_with("--config=")
                || arg == "--upload-pack"
                || arg.starts_with("--upload-pack=")
                || arg == "--receive-pack"
                || arg.starts_with("--receive-pack=")
                || arg == "--exec-path"
                || arg.starts_with("--exec-path=")
                || arg.contains("hooksPath")
                || arg.contains("sshCommand")
                || arg.contains("alias.")
        }
        "rg" | "grep" => arg == "--pre" || arg == "--pre-glob" || arg.starts_with("--pre="),
        _ => false,
    }
}

fn flag_with_value(arg: &str, flag: &str) -> bool {
    arg == flag
        || arg
            .strip_prefix(flag)
            .is_some_and(|rest| rest.starts_with('='))
}

/// `cargo test` is the only cargo form that is not treated as an execution primitive.
fn cargo_test_allowed(args: &[String]) -> bool {
    let Some(sub) = args.first() else {
        return false;
    };
    if sub != "test" {
        return false;
    }
    args.iter().skip(1).all(|arg| {
        !flag_with_value(arg, "--config")
            && !flag_with_value(arg, "--cfg")
            && !arg.starts_with("-Z")
    })
}

/// `npm test` and `npm run test` only. Install, exec, and config overrides stay closed.
fn npm_test_allowed(args: &[String]) -> bool {
    let Some(sub) = args.first() else {
        return false;
    };
    let rest: &[String] = if sub == "test" {
        args.get(1..).unwrap_or(&[])
    } else if sub == "run" && args.get(1).is_some_and(|arg| arg == "test") {
        args.get(2..).unwrap_or(&[])
    } else {
        return false;
    };
    const FORBIDDEN: &[&str] = &[
        "--prefix",
        "--script-shell",
        "--node-options",
        "--userconfig",
        "--globalconfig",
        "--cache",
        "-c",
        "--call",
    ];
    rest.iter()
        .all(|arg| !FORBIDDEN.iter().any(|flag| flag_with_value(arg, flag)))
}

/// Pytest may filter and report. Plugin, config, and debugger flags load hooks.
fn pytest_allowed(args: &[String]) -> bool {
    const FORBIDDEN: &[&str] = &[
        "--override-ini",
        "-c",
        "--confcutdir",
        "--import-mode",
        "--trace",
        "--pdb",
        "--pdbcls",
        "--rootdir",
    ];
    args.iter().all(|arg| {
        let glued_plugin = arg.starts_with("-p") && !arg.starts_with("--");
        !glued_plugin && !FORBIDDEN.iter().any(|flag| flag_with_value(arg, flag))
    })
}

fn runner_is_obfuscated(base: &str, args: &[String]) -> bool {
    if !EXEC_COMMANDS.contains(&base) {
        return false;
    }
    match base {
        "cargo" => !cargo_test_allowed(args),
        "npm" => !npm_test_allowed(args),
        "pytest" | "py.test" => !pytest_allowed(args),
        _ => true,
    }
}

const NETWORK_COMMANDS: &[&str] = &[
    "curl", "wget", "nc", "ncat", "netcat", "socat", "ssh", "scp", "sftp", "rsync", "ftp",
    "telnet", "dig", "nslookup", "host", "ping", "nmap", "http", "xh", "tftp", "lynx", "w3m",
];

/// Dynamic shell/interpreter execution primitives that defeat static command
/// allowlisting if permitted unchecked.
const OBFUSCATION_COMMANDS: &[&str] = &[
    "eval", "exec", "source", ".", "sh", "bash", "zsh", "dash", "ksh", "csh", "fish", "env",
    "xargs", "command", "builtin", "sudo", "su", "doas", "nohup", "timeout", "stdbuf", "nice",
    "chroot", "nsenter", "strace", "ltrace", "gdb",
];

/// Structural analysis of a POSIX shell command string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellAnalysis {
    /// Canonical basenames of every executable invoked in the command.
    pub commands: Vec<String>,
    /// All non-command arguments and redirection targets extracted.
    pub args: Vec<String>,
    /// Whether command substitution (`$(...)`, `` `...` ``), process
    /// substitution (`<(...)`), or subshell grouping `(...)` was detected.
    pub has_subshell: bool,
    /// Whether I/O redirection (`>`, `>>`, `<`, `<<`) was detected.
    pub has_redirection: bool,
    /// Whether dynamic execution / obfuscation (`eval`, `sh`, `$CMD`, `$IFS`)
    /// was detected.
    pub has_obfuscation: bool,
    /// Whether a known network/exfiltration utility or `/dev/tcp` device was
    /// detected.
    pub has_network: bool,
    /// `find`, or `rg` / `grep` that is not filtering a pipe, names no explicit file
    /// or includes a directory / recursive walk.
    pub unbounded_search: bool,
    /// Command would expose secrets via globs on file readers, redirections,
    /// or indirect `git` reads (`git config`, `git show <rev>:.env`, `git grep`).
    pub has_secret_exposure: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ShellToken {
    Word(String),
    /// `;`, newline, `||`, or `&` / `&&`. The next command does not read this stdout.
    Separator,
    /// A single `|`. The next command reads this command's stdout.
    Pipe,
    Redirect,
    SubshellMarker,
}

/// Parses and analyzes a POSIX shell command string without executing anything.
///
/// # Security Properties (Fail-Closed)
/// - Rejects empty commands, NUL bytes, control characters (other than `\t`,
///   `\n`, `\r`), unbalanced quotes, and dangling escape backslashes.
/// - Detects command substitution (`$(...)` and backticks) even inside double
///   quotes.
/// - Flags variable-expanded command names (e.g. `$CMD`, `${SHELL}`) and
///   `$IFS` smuggling as obfuscation.
///
/// # Errors
/// Returns [`LimesError::ExtractorFailure`] if the shell syntax is malformed.
pub fn analyze_shell_command(raw: &str) -> Result<ShellAnalysis, LimesError> {
    if raw.trim().is_empty() {
        return Err(shell_err("empty shell command"));
    }
    if raw
        .bytes()
        .any(|b| (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r')) || b == 0x7F)
    {
        return Err(shell_err(
            "NUL or control characters are forbidden in shell commands",
        ));
    }

    let (tokens, mut has_subshell, mut has_obfuscation) = tokenize_shell(raw)?;
    let mut commands = Vec::new();
    let mut args = Vec::new();
    let mut has_redirection = false;
    let mut has_network = false;

    let mut expect_command = true;
    let mut expect_redirect_target = false;
    let mut current_base = String::new();
    let mut cmd_args: Vec<String> = Vec::new();
    let mut unbounded_search = false;
    let mut has_secret_exposure = false;
    let mut next_stdin_is_pipe = false;
    let mut current_stdin_is_pipe = false;

    for token in tokens {
        let piped = matches!(token, ShellToken::Pipe);
        match token {
            ShellToken::Separator | ShellToken::Pipe => {
                if expect_redirect_target {
                    return Err(shell_err("redirection missing target path"));
                }
                if runner_is_obfuscated(&current_base, &cmd_args) {
                    has_obfuscation = true;
                }
                if command_scans_without_file(&current_base, &cmd_args, current_stdin_is_pipe) {
                    unbounded_search = true;
                }
                if command_exposes_secret(&current_base, &cmd_args, current_stdin_is_pipe) {
                    has_secret_exposure = true;
                }
                expect_command = true;
                current_base.clear();
                cmd_args.clear();
                next_stdin_is_pipe = piped;
            }
            ShellToken::Redirect => {
                has_redirection = true;
                expect_redirect_target = true;
            }
            ShellToken::SubshellMarker => {
                has_subshell = true;
            }
            ShellToken::Word(word) => {
                if word.contains("/dev/tcp/") || word.contains("/dev/udp/") {
                    has_network = true;
                }
                if word.contains("$IFS") || word.contains("${IFS") {
                    has_obfuscation = true;
                }

                if expect_redirect_target {
                    if arg_exposes_secret(&word) || contains_glob_meta(&word) {
                        has_secret_exposure = true;
                    }
                    args.push(word);
                    expect_redirect_target = false;
                    continue;
                }

                if expect_command {
                    // Leading VAR=value environment assignment before command.
                    if let Some((name, rhs)) = split_env_assignment(&word) {
                        if rhs.contains("/dev/tcp/") || rhs.contains("/dev/udp/") {
                            has_network = true;
                        }
                        if rhs.contains("$(") || rhs.contains('`') || rhs.contains("$IFS") {
                            has_obfuscation = true;
                        }
                        if is_exec_env(name) {
                            has_obfuscation = true;
                        }
                        if !rhs.is_empty() {
                            args.push(rhs.to_owned());
                        }
                        continue;
                    }
                    if word.starts_with('$') || word.contains("${") {
                        has_obfuscation = true;
                    }
                    let base = command_basename(&word);
                    if NETWORK_COMMANDS.contains(&base) {
                        has_network = true;
                    }
                    if OBFUSCATION_COMMANDS.contains(&base) {
                        has_obfuscation = true;
                    }
                    commands.push(base.to_owned());
                    current_base = base.to_owned();
                    current_stdin_is_pipe = next_stdin_is_pipe;
                    next_stdin_is_pipe = false;
                    expect_command = false;
                } else {
                    if dangerous_followup(&current_base, &word) {
                        has_obfuscation = true;
                    }
                    cmd_args.push(word.clone());
                    if current_base == "busybox"
                        && NETWORK_COMMANDS.contains(&command_basename(&word))
                    {
                        has_network = true;
                    }
                    if current_base == "openssl"
                        && matches!(word.as_str(), "s_client" | "s_server" | "ocsp")
                    {
                        has_network = true;
                    }
                    args.push(word);
                }
            }
        }
    }

    if expect_redirect_target {
        return Err(shell_err("trailing redirection without target"));
    }
    if runner_is_obfuscated(&current_base, &cmd_args) {
        has_obfuscation = true;
    }
    if command_scans_without_file(&current_base, &cmd_args, current_stdin_is_pipe) {
        unbounded_search = true;
    }
    if command_exposes_secret(&current_base, &cmd_args, current_stdin_is_pipe) {
        has_secret_exposure = true;
    }
    if commands.is_empty() {
        return Err(shell_err("no executable command found"));
    }

    Ok(ShellAnalysis {
        commands,
        args,
        has_subshell,
        has_redirection,
        has_obfuscation,
        has_network,
        unbounded_search,
        has_secret_exposure,
    })
}

/// Returns `Ok(true)` iff every executable in `cmd` is explicitly listed in
/// `allowed`, with no subshells and no obfuscated execution primitives.
///
/// # Errors
/// Returns [`LimesError::ExtractorFailure`] if `cmd` cannot be parsed.
pub fn shell_commands_in(cmd: &str, allowed: &[&str]) -> Result<bool, LimesError> {
    let analysis = analyze_shell_command(cmd)?;
    if analysis.has_subshell || analysis.has_obfuscation {
        return Ok(false);
    }
    Ok(analysis
        .commands
        .iter()
        .all(|c| allowed.contains(&c.as_str())))
}

/// Returns `Ok(true)` iff `cmd` contains no subshells, command substitutions,
/// or obfuscated execution primitives.
///
/// # Errors
/// Returns [`LimesError::ExtractorFailure`] if `cmd` cannot be parsed.
pub fn shell_no_subshell(cmd: &str) -> Result<bool, LimesError> {
    let analysis = analyze_shell_command(cmd)?;
    Ok(!analysis.has_subshell && !analysis.has_obfuscation)
}

/// Returns `Ok(true)` iff `cmd` invokes no known network/exfiltration utility,
/// does not access `/dev/tcp` or `/dev/udp`, and contains no subshells or
/// obfuscation.
///
/// # Errors
/// Returns [`LimesError::ExtractorFailure`] if `cmd` cannot be parsed.
pub fn shell_no_network(cmd: &str) -> Result<bool, LimesError> {
    let analysis = analyze_shell_command(cmd)?;
    Ok(!analysis.has_network && !analysis.has_subshell && !analysis.has_obfuscation)
}

const SEARCH_COMMANDS: &[&str] = &["rg", "grep", "egrep", "fgrep", "find"];
const FILE_READ_COMMANDS: &[&str] = &["cat", "head", "tail", "diff", "wc"];

/// Returns `Ok(true)` iff `cmd` does not name or glob a secret file, does not
/// read secrets indirectly via `git`, and does not walk the tree with `rg`,
/// `grep`, or `find` unless every search target is an explicit non-secret file.
/// `rg` and `grep` on the right of a single `|` read that pipe instead, so
/// `git status | rg FAILED` stays allowed. `||`, `;`, and `&&` do not. `find`,
/// recursive/hidden search flags, and mixed file+directory targets (`rg KEY
/// src/main.rs .`) are denied.
///
/// Subshells and obfuscation return `Ok(true)` so the dedicated subshell rule
/// stays reachable. A visible secret argument still returns `Ok(false)`.
///
/// # Errors
/// Returns [`LimesError::ExtractorFailure`] if `cmd` cannot be parsed.
pub fn shell_no_secret_exposure(cmd: &str) -> Result<bool, LimesError> {
    let analysis = analyze_shell_command(cmd)?;
    if analysis.args.iter().any(|arg| arg_exposes_secret(arg)) || analysis.has_secret_exposure {
        return Ok(false);
    }
    if analysis.has_subshell || analysis.has_obfuscation {
        return Ok(true);
    }
    Ok(!analysis.unbounded_search)
}

/// A search command with no explicit file (or with any directory/recursive/hidden
/// target) reads the working tree, except `rg` / `grep` that only filter a pipe
/// without forcing a filesystem walk.
fn command_scans_without_file(command: &str, args: &[String], stdin_is_pipe: bool) -> bool {
    if !SEARCH_COMMANDS.contains(&command) {
        return false;
    }
    if command == "find" {
        return true;
    }
    if search_has_unsafe_flag(command, args) {
        return true;
    }
    let targets = extract_search_targets(command, args);
    if targets.is_empty() {
        return !(stdin_is_pipe && search_reads_stdin(command, args));
    }
    // Every search target must be an explicit non-secret file (defeats `rg KEY src/main.rs .`).
    !targets.iter().all(|target| is_explicit_file(target))
}

fn search_has_unsafe_flag(command: &str, args: &[String]) -> bool {
    let mut after_double_dash = false;
    for arg in args {
        if after_double_dash {
            break;
        }
        if arg == "--" {
            after_double_dash = true;
            continue;
        }
        if !arg.starts_with('-') || arg == "-" {
            continue;
        }
        if arg == "-f"
            || arg == "--file"
            || arg.starts_with("--file=")
            || (!arg.starts_with("--") && arg.starts_with("-f") && arg.len() > 2)
        {
            return true;
        }
        match command {
            "rg" => {
                if matches!(
                    arg.as_str(),
                    "--files"
                        | "--hidden"
                        | "-."
                        | "--unrestricted"
                        | "--no-ignore"
                        | "--no-ignore-dot"
                        | "--no-ignore-vcs"
                        | "--no-ignore-parent"
                        | "--no-ignore-global"
                        | "--follow"
                        | "-L"
                ) || (!arg.starts_with("--")
                    && arg.chars().skip(1).any(|ch| ch == 'u' || ch == '.'))
                {
                    return true;
                }
            }
            "grep" | "egrep" | "fgrep"
                if grep_forces_filesystem_walk(arg)
                    || arg == "--directories=recurse"
                    || arg == "-drecurse" =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

fn extract_search_targets<'a>(command: &str, args: &'a [String]) -> Vec<&'a str> {
    let mut positional: Vec<&'a str> = Vec::new();
    let mut has_explicit_pattern = false;
    let mut after_double_dash = false;
    let mut skip_next = false;

    for arg in args {
        if skip_next {
            skip_next = false;
            continue;
        }
        if after_double_dash {
            positional.push(arg.as_str());
            continue;
        }
        if arg == "--" {
            after_double_dash = true;
            continue;
        }
        if arg.starts_with('-') && arg != "-" {
            if arg == "-e" || arg == "--regexp" {
                has_explicit_pattern = true;
                skip_next = true;
                continue;
            }
            if arg.starts_with("--regexp=") || (!arg.starts_with("--") && arg.starts_with("-e")) {
                has_explicit_pattern = true;
                continue;
            }
            if search_flag_takes_value(command, arg) && !arg.contains('=') {
                skip_next = true;
            }
            continue;
        }
        positional.push(arg.as_str());
    }

    if has_explicit_pattern {
        positional
    } else {
        positional.into_iter().skip(1).collect()
    }
}

fn search_flag_takes_value(command: &str, arg: &str) -> bool {
    let common = matches!(
        arg,
        "-m" | "--max-count"
            | "-A"
            | "--after-context"
            | "-B"
            | "--before-context"
            | "-C"
            | "--context"
            | "--color"
            | "--label"
    );
    if common {
        return true;
    }
    match command {
        "rg" => matches!(
            arg,
            "-g" | "--glob"
                | "--iglob"
                | "-t"
                | "--type"
                | "-T"
                | "--type-not"
                | "--type-add"
                | "-j"
                | "--threads"
                | "-r"
                | "--replace"
                | "-M"
                | "--max-columns"
                | "-d"
                | "--max-depth"
                | "--max-filesize"
                | "--sort"
                | "--sortr"
                | "--colors"
                | "-E"
                | "--encoding"
                | "--engine"
                | "--field-context-separator"
                | "--field-match-separator"
        ),
        "grep" | "egrep" | "fgrep" => matches!(
            arg,
            "-d" | "--directories"
                | "-D"
                | "--devices"
                | "--binary-files"
                | "--include"
                | "--exclude"
                | "--exclude-dir"
                | "--exclude-from"
        ),
        _ => false,
    }
}

fn command_exposes_secret(command: &str, args: &[String], stdin_is_pipe: bool) -> bool {
    if FILE_READ_COMMANDS.contains(&command) {
        return file_reader_has_unsafe_operand(command, args);
    }
    if command == "ls" {
        return args
            .iter()
            .any(|arg| !arg.starts_with('-') && contains_glob_meta(arg));
    }
    if command == "git" {
        return git_command_exposes_secret(args, stdin_is_pipe);
    }
    false
}

fn file_reader_has_unsafe_operand(command: &str, args: &[String]) -> bool {
    let mut after_double_dash = false;
    let mut skip_next = false;
    for arg in args {
        if skip_next {
            skip_next = false;
            continue;
        }
        if after_double_dash {
            if contains_glob_meta(arg) {
                return true;
            }
            continue;
        }
        if arg == "--" {
            after_double_dash = true;
            continue;
        }
        if arg.starts_with('-') && arg != "-" {
            let takes_val = (matches!(command, "head" | "tail")
                && matches!(arg.as_str(), "-n" | "-c" | "--lines" | "--bytes"))
                || (command == "diff"
                    && matches!(
                        arg.as_str(),
                        "-U" | "--unified"
                            | "-C"
                            | "--context"
                            | "-L"
                            | "--label"
                            | "-x"
                            | "--exclude"
                    ));
            if takes_val {
                skip_next = true;
            }
            continue;
        }
        // Globs on file-reading commands (`cat .en?`, `cat .env*`, `cat *`, `head id_rs?`)
        // can expand to dotfiles or secret files at execution time.
        if contains_glob_meta(arg) {
            return true;
        }
    }
    false
}

fn git_command_exposes_secret(args: &[String], stdin_is_pipe: bool) -> bool {
    let mut subcmd_idx: Option<usize> = None;
    let mut skip_next = false;
    for (idx, arg) in args.iter().enumerate() {
        if skip_next {
            skip_next = false;
            continue;
        }
        if arg.starts_with('-') {
            if matches!(
                arg.as_str(),
                "-C" | "--git-dir" | "--work-tree" | "--namespace" | "--super-prefix"
            ) {
                skip_next = true;
            }
            continue;
        }
        subcmd_idx = Some(idx);
        break;
    }

    let Some(idx) = subcmd_idx else {
        return false;
    };
    let Some(subcmd) = args.get(idx).map(String::as_str) else {
        return false;
    };
    let sub_args = args.get(idx + 1..).unwrap_or(&[]);

    if matches!(
        subcmd,
        "config" | "credential" | "cat-file" | "archive" | "bundle"
    ) {
        return true;
    }
    if subcmd == "grep" {
        return command_scans_without_file("grep", sub_args, stdin_is_pipe);
    }
    false
}

fn contains_glob_meta(arg: &str) -> bool {
    arg.bytes()
        .any(|b| matches!(b, b'*' | b'?' | b'[' | b']' | b'{' | b'}'))
}

fn search_reads_stdin(command: &str, args: &[String]) -> bool {
    match command {
        "rg" => !args.iter().any(|arg| arg == "--files"),
        "grep" | "egrep" | "fgrep" => !args.iter().any(|arg| grep_forces_filesystem_walk(arg)),
        _ => false,
    }
}

fn grep_forces_filesystem_walk(arg: &str) -> bool {
    arg == "--recursive"
        || arg.starts_with("--recursive=")
        || (arg.starts_with('-')
            && !arg.starts_with("--")
            && arg.chars().skip(1).any(|ch| ch == 'r' || ch == 'R'))
}

fn arg_exposes_secret(arg: &str) -> bool {
    if is_secret_path(arg) {
        return true;
    }
    if let Some((_, value)) = arg.split_once('=')
        && is_secret_path(value)
    {
        return true;
    }
    // Git revision-qualified paths such as `HEAD:.env` or `origin/main:secrets/prod.key`.
    if !arg.contains("://")
        && let Some((_, path_part)) = arg.rsplit_once(':')
        && is_secret_path(path_part)
    {
        return true;
    }
    false
}

fn is_secret_path(raw: &str) -> bool {
    let trimmed = raw.trim_matches('"').trim_matches('\'');
    if trimmed.is_empty() || trimmed.starts_with('-') {
        return false;
    }
    let normalized = trimmed.replace('\\', "/");
    if crate::path::path_is_secret(&normalized).unwrap_or(true) {
        return true;
    }
    crate::path::path_is_control_plane(&normalized).unwrap_or(true)
}

fn is_explicit_file(arg: &str) -> bool {
    if arg.starts_with('-') || arg.contains('$') || arg.contains('~') || contains_glob_meta(arg) {
        return false;
    }
    if matches!(arg, "." | ".." | "./" | "/" | "") {
        return false;
    }
    if is_secret_path(arg) {
        return false;
    }
    let base = arg.rsplit(['/', '\\']).next().unwrap_or(arg);
    let Some((stem, ext)) = base.rsplit_once('.') else {
        return false;
    };
    !stem.is_empty()
        && !ext.is_empty()
        && ext.chars().all(|ch| ch.is_ascii_alphanumeric())
        && stem
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-')
}

/// Returns `Ok(true)` iff every path-like argument and redirection target in
/// `cmd` stays strictly inside `sandbox_root`, with no subshells, home
/// expansion (`~`), variable-expanded paths (`$HOME`), or obfuscation.
///
/// # Errors
/// Returns [`LimesError::ExtractorFailure`] if `cmd` or `sandbox_root` is
/// malformed.
pub fn shell_paths_within(cmd: &str, sandbox_root: &str) -> Result<bool, LimesError> {
    let analysis = analyze_shell_command(cmd)?;
    if analysis.has_subshell || analysis.has_obfuscation {
        return Ok(false);
    }

    for arg in &analysis.args {
        // Any variable expansion in arguments could expand to an arbitrary
        // path outside the sandbox (e.g. `P=/etc/passwd cat $P` or `$HOME`).
        if arg.contains('$') {
            return Ok(false);
        }
        let Some(path_val) = extract_path_value(arg) else {
            continue;
        };
        if path_val.starts_with('~') || path_val.contains('\\') {
            return Ok(false);
        }
        let candidate = if path_val.starts_with('/') {
            path_val.to_owned()
        } else {
            let trimmed_root = sandbox_root.trim_end_matches('/');
            format!("{trimmed_root}/{path_val}")
        };
        if !path_within(&candidate, sandbox_root)? {
            return Ok(false);
        }
    }

    Ok(true)
}

fn extract_path_value(arg: &str) -> Option<&str> {
    if arg.starts_with('-') {
        if let Some((_, val)) = arg.split_once('=') {
            return looks_like_path_raw(val).then_some(val);
        }
        // Attached short-flag paths such as `-C/etc`, `-o/tmp/pwn`, `-f../../etc/passwd`.
        if let Some(idx) = arg.find(['/', '~', '\\']) {
            let val = arg.get(idx..)?;
            return looks_like_path_raw(val).then_some(val);
        }
        if let Some(idx) = arg.find("..") {
            let val = arg.get(idx..)?;
            return looks_like_path_raw(val).then_some(val);
        }
        return None;
    }
    looks_like_path_raw(arg).then_some(arg)
}

fn looks_like_path_raw(s: &str) -> bool {
    s.starts_with('/')
        || s.starts_with('~')
        || s.starts_with("./")
        || s.starts_with("../")
        || s == ".."
        || s.contains('/')
        || s.contains('\\')
        || s.contains("$HOME")
        || s.contains("${HOME")
}

fn split_env_assignment(word: &str) -> Option<(&str, &str)> {
    let (lhs, rhs) = word.split_once('=')?;
    let mut chars = lhs.chars();
    let first = chars.next()?;
    if !(first.is_ascii_alphabetic() || first == '_') {
        return None;
    }
    if chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
        Some((lhs, rhs))
    } else {
        None
    }
}

fn command_basename(word: &str) -> &str {
    match word.rsplit_once('/') {
        Some((_, base)) if !base.is_empty() => base,
        _ => word,
    }
}

fn tokenize_shell(raw: &str) -> Result<(Vec<ShellToken>, bool, bool), LimesError> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut has_word = false;
    let mut has_subshell = false;
    let mut has_obfuscation = false;

    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            ' ' | '\t' | '\r' => {
                flush_word(&mut tokens, &mut current, &mut has_word);
            }
            '\n' | ';' => {
                flush_word(&mut tokens, &mut current, &mut has_word);
                tokens.push(ShellToken::Separator);
            }
            '|' => {
                flush_word(&mut tokens, &mut current, &mut has_word);
                if chars.next_if_eq(&'|').is_some() {
                    tokens.push(ShellToken::Separator);
                } else {
                    tokens.push(ShellToken::Pipe);
                }
            }
            '&' => {
                flush_word(&mut tokens, &mut current, &mut has_word);
                if chars.next_if_eq(&'>').is_some() {
                    tokens.push(ShellToken::Redirect);
                } else {
                    let _ = chars.next_if_eq(&'&');
                    tokens.push(ShellToken::Separator);
                }
            }
            '>' => {
                flush_word(&mut tokens, &mut current, &mut has_word);
                if chars.next_if_eq(&'(').is_some() {
                    has_subshell = true;
                    tokens.push(ShellToken::SubshellMarker);
                } else {
                    let _ = chars.next_if_eq(&'>');
                    tokens.push(ShellToken::Redirect);
                }
            }
            '<' => {
                flush_word(&mut tokens, &mut current, &mut has_word);
                if chars.next_if_eq(&'(').is_some() {
                    has_subshell = true;
                    tokens.push(ShellToken::SubshellMarker);
                } else {
                    let _ = chars.next_if_eq(&'<');
                    tokens.push(ShellToken::Redirect);
                }
            }
            '(' | ')' => {
                flush_word(&mut tokens, &mut current, &mut has_word);
                has_subshell = true;
                tokens.push(ShellToken::SubshellMarker);
            }
            '`' => {
                has_subshell = true;
                tokens.push(ShellToken::SubshellMarker);
            }
            '\'' => {
                has_word = true;
                let mut closed = false;
                for inner in chars.by_ref() {
                    if inner == '\'' {
                        closed = true;
                        break;
                    }
                    current.push(inner);
                }
                if !closed {
                    return Err(shell_err("unterminated single-quoted string"));
                }
            }
            '"' => {
                has_word = true;
                let mut closed = false;
                while let Some(inner) = chars.next() {
                    match inner {
                        '"' => {
                            closed = true;
                            break;
                        }
                        '\\' => {
                            let Some(escaped) = chars.next() else {
                                return Err(shell_err("dangling backslash inside double quotes"));
                            };
                            current.push(escaped);
                        }
                        '$' if chars.peek() == Some(&'(') => {
                            has_subshell = true;
                            current.push('$');
                        }
                        '`' => {
                            has_subshell = true;
                            current.push('`');
                        }
                        other => current.push(other),
                    }
                }
                if !closed {
                    return Err(shell_err("unterminated double-quoted string"));
                }
            }
            '\\' => {
                let Some(escaped) = chars.next() else {
                    return Err(shell_err("dangling escape backslash"));
                };
                has_word = true;
                current.push(escaped);
            }
            '$' => {
                has_word = true;
                if chars.peek() == Some(&'(') {
                    has_subshell = true;
                } else if matches!(chars.peek(), Some(&'\'' | &'"')) {
                    // ANSI-C quoting ($'\x72\x6d') or locale quoting ($"...") can
                    // smuggle arbitrary hex/octal escapes for commands or paths.
                    has_obfuscation = true;
                }
                current.push('$');
            }
            '#' if !has_word => {
                // Comment until newline.
                for inner in chars.by_ref() {
                    if inner == '\n' {
                        tokens.push(ShellToken::Separator);
                        break;
                    }
                }
            }
            other => {
                // Handle fd-prefixed redirection like `2>/dev/null`.
                if !has_word && other.is_ascii_digit() && matches!(chars.peek(), Some(&'>' | &'<'))
                {
                    let Some(op) = chars.next() else {
                        return Err(shell_err("unexpected end of redirection"));
                    };
                    if op == '>' {
                        let _ = chars.next_if_eq(&'>');
                    } else {
                        let _ = chars.next_if_eq(&'<');
                    }
                    tokens.push(ShellToken::Redirect);
                    continue;
                }
                has_word = true;
                current.push(other);
            }
        }
    }

    flush_word(&mut tokens, &mut current, &mut has_word);
    // Flag `python -c` / `node -e` / `perl -e` inline code execution as obfuscation.
    if contains_inline_interpreter_exec(&tokens) {
        has_obfuscation = true;
    }

    Ok((tokens, has_subshell, has_obfuscation))
}

fn is_glued_exec_flag(word: &str) -> bool {
    if matches!(word, "-c" | "-e" | "-r" | "--eval" | "-p" | "--print") {
        return true;
    }
    (word.starts_with("-c") && word.len() > 2) || (word.starts_with("-e") && word.len() > 2)
}

fn contains_inline_interpreter_exec(tokens: &[ShellToken]) -> bool {
    let mut active_interpreter = false;
    let mut active_find = false;
    for tok in tokens {
        match tok {
            ShellToken::Separator | ShellToken::Pipe => {
                active_interpreter = false;
                active_find = false;
            }
            ShellToken::Word(w) => {
                let base = command_basename(w);
                if base.starts_with("python")
                    || matches!(base, "node" | "perl" | "ruby" | "php" | "awk" | "gawk")
                {
                    active_interpreter = true;
                } else if base == "find" {
                    active_find = true;
                } else if (active_interpreter && is_glued_exec_flag(w))
                    || (active_find
                        && matches!(
                            w.as_str(),
                            "-exec" | "-execdir" | "-ok" | "-okdir" | "-delete"
                        ))
                {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

fn flush_word(tokens: &mut Vec<ShellToken>, current: &mut String, has_word: &mut bool) {
    if *has_word {
        let word = core::mem::take(current);
        tokens.push(ShellToken::Word(word));
        *has_word = false;
    }
}

fn shell_err(reason: &str) -> LimesError {
    LimesError::ExtractorFailure {
        extractor: "shell",
        reason: reason.to_owned(),
    }
}
