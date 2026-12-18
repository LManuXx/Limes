//! Pure-Rust, zero-unsafe PostgreSQL/ANSI SQL lexer and read-only structural
//! verifier (`sql_is_readonly`).
//!
//! Replaces brittle raw-string SQL regular expressions with a deterministic
//! tokenizer that understands:
//! - Single-line (`-- ...`) and nested block (`/* /* ... */ */`) comments,
//! - Single-quoted string literals (`'a; b'`, `''`, `E'...'`), preventing false
//!   positives on semicolons or keywords inside data values,
//! - Double-quoted identifiers (`"pg_read_file"`), preventing quoting bypasses,
//! - PostgreSQL dollar-quoted strings (`$$...$$`, `$tag$...$tag$`),
//! - Multi-statement chaining, data-modifying CTEs (`WITH d AS (DELETE ...)`),
//!   locking/mutating `SELECT` clauses (`INTO`, `FOR UPDATE`/`SHARE`),
//!   privileged functions (`pg_read_file`, `lo_*`, `dblink*`, `*_to_xml`,
//!   `pg_sleep`, `set_config`, `pg_advisory_*`), and sensitive system catalogs
//!   (`pg_shadow`, `pg_authid`, `pg_file_settings`, `pg_stat_activity`).

use limes_types::LimesError;

/// Hard upper bound on SQL input size (`64 KiB`, fail-closed anti-DoS).
pub const MAX_SQL_BYTES: usize = 65_536;

/// Hard upper bound on token count per SQL query (`8_192`, fail-closed).
const MAX_SQL_TOKENS: usize = 8_192;

#[derive(Debug, Clone, PartialEq, Eq)]
enum SqlToken {
    /// Bare keyword or unquoted identifier (stored ASCII-lowercased).
    Word(String),
    /// Double-quoted identifier (unquoted and ASCII-lowercased).
    QuotedIdent(String),
    /// Single-quoted or dollar-quoted string literal (ignored for keywords/semicolons).
    StringLit,
    /// Numeric literal.
    Number,
    /// Statement separator `;`.
    Semicolon,
    /// Opening parenthesis `(`.
    LParen,
    /// Closing parenthesis `)`.
    RParen,
    /// Schema/member separator `.`.
    Dot,
    /// Any other operator or punctuation (e.g., `,`, `=`, `+`, `::`).
    Punct,
}

/// Returns `Ok(true)` iff `sql` is a syntactically valid, single-statement,
/// strictly read-only SQL query (`SELECT`, `WITH ... SELECT`, `SHOW`, or
/// `VALUES`) free of DDL/DML, mutating CTEs, row locks (`FOR UPDATE`/`SHARE`),
/// `SELECT ... INTO`, privileged server/file/network/DoS functions, and
/// credential-bearing PostgreSQL system catalogs.
///
/// Any malformed/unterminated literal or comment, empty query, oversized input,
/// or stacked statement fails closed (`Ok(false)`).
///
/// # Errors
/// Returns [`LimesError::ExtractorFailure`] only if `sql` contains forbidden
/// NUL bytes or exceeds [`MAX_SQL_BYTES`].
pub fn sql_is_readonly(sql: &str) -> Result<bool, LimesError> {
    if sql.len() > MAX_SQL_BYTES {
        return Err(sql_err("SQL input exceeds 64 KiB safety limit"));
    }
    if sql.bytes().any(|b| b == 0) {
        return Err(sql_err("NUL bytes are forbidden in SQL"));
    }

    let Ok(tokens) = tokenize_sql(sql) else {
        // Unclosed comment, string, identifier, or dollar-quote -> fail closed.
        return Ok(false);
    };

    if tokens.is_empty() {
        return Ok(false);
    }

    // Split into non-empty top-level statements separated by `;`.
    // A single trailing `;` (followed only by comments/whitespace) is permitted.
    let mut statements: Vec<&[SqlToken]> = Vec::new();
    let mut start = 0_usize;
    for (idx, tok) in tokens.iter().enumerate() {
        if matches!(tok, SqlToken::Semicolon) {
            if let Some(slice) = tokens.get(start..idx)
                && !slice.is_empty()
            {
                statements.push(slice);
            }
            start = idx.saturating_add(1);
        }
    }
    if let Some(tail) = tokens.get(start..)
        && !tail.is_empty()
    {
        statements.push(tail);
    }

    if statements.len() != 1 {
        return Ok(false);
    }
    let Some(&stmt) = statements.first() else {
        return Ok(false);
    };

    // Root token must be a pure read-only statement starter.
    // Leading `(` is permitted only for parenthesized SELECT/VALUES (`(SELECT 1) UNION (SELECT 2)`).
    let first_word = stmt.iter().find_map(|tok| match tok {
        SqlToken::LParen => None,
        SqlToken::Word(w) => Some(w.as_str()),
        _ => Some(""),
    });
    if !matches!(first_word, Some("select" | "with" | "show" | "values")) {
        return Ok(false);
    }

    // Check every token across the statement (including CTEs and subqueries).
    let mut paren_depth: usize = 0;
    for (idx, tok) in stmt.iter().enumerate() {
        match tok {
            SqlToken::LParen => {
                paren_depth = paren_depth.saturating_add(1);
            }
            SqlToken::RParen => {
                let Some(next_depth) = paren_depth.checked_sub(1) else {
                    return Ok(false);
                };
                paren_depth = next_depth;
            }
            SqlToken::Word(word) => {
                if is_forbidden_sql_keyword(word) {
                    return Ok(false);
                }
                if word == "for" && is_locking_for_clause(stmt, idx) {
                    return Ok(false);
                }
                if is_forbidden_system_catalog(word) {
                    return Ok(false);
                }
                if is_forbidden_function_name(word) {
                    return Ok(false);
                }
            }
            SqlToken::QuotedIdent(ident) => {
                // Quoted identifiers can invoke privileged functions or query
                // system catalogs (`pg_catalog."pg_read_file"(...)`, `"pg_shadow"`).
                if is_forbidden_system_catalog(ident) || is_forbidden_function_name(ident) {
                    return Ok(false);
                }
            }
            SqlToken::StringLit | SqlToken::Number | SqlToken::Dot | SqlToken::Punct => {}
            SqlToken::Semicolon => return Ok(false),
        }
    }

    if paren_depth != 0 {
        return Ok(false);
    }

    Ok(true)
}

/// Checks if a `FOR` keyword starts a row-locking clause (`FOR UPDATE`,
/// `FOR NO KEY UPDATE`, `FOR SHARE`, `FOR KEY SHARE`).
fn is_locking_for_clause(stmt: &[SqlToken], for_idx: usize) -> bool {
    let next1 = stmt.get(for_idx.saturating_add(1));
    let next2 = stmt.get(for_idx.saturating_add(2));
    let next3 = stmt.get(for_idx.saturating_add(3));
    match next1 {
        Some(SqlToken::Word(w)) if matches!(w.as_str(), "update" | "share") => true,
        Some(SqlToken::Word(w)) if w == "key" => {
            matches!(next2, Some(SqlToken::Word(w2)) if w2 == "share")
        }
        Some(SqlToken::Word(w)) if w == "no" => {
            matches!(next2, Some(SqlToken::Word(w2)) if w2 == "key")
                && matches!(next3, Some(SqlToken::Word(w3)) if w3 == "update")
        }
        _ => false,
    }
}

fn is_forbidden_sql_keyword(word: &str) -> bool {
    matches!(
        word,
        "insert"
            | "update"
            | "delete"
            | "merge"
            | "drop"
            | "alter"
            | "truncate"
            | "create"
            | "grant"
            | "revoke"
            | "copy"
            | "execute"
            | "call"
            | "do"
            | "set"
            | "reset"
            | "vacuum"
            | "lock"
            | "prepare"
            | "deallocate"
            | "listen"
            | "notify"
            | "unlisten"
            | "load"
            | "discard"
            | "cluster"
            | "reindex"
            | "refresh"
            | "comment"
            | "security"
            | "reassign"
            | "import"
            | "checkpoint"
            | "begin"
            | "commit"
            | "rollback"
            | "savepoint"
            | "explain"
            | "analyze"
            | "analyse"
            | "into"
    )
}

fn is_forbidden_function_name(ident: &str) -> bool {
    if ident.starts_with("dblink")
        || ident.starts_with("pg_advisory_")
        || ident.starts_with("pg_read_")
        || ident.starts_with("pg_ls_")
        || ident.starts_with("pg_sleep")
        || ident.starts_with("lo_")
        || ident.starts_with("http_")
        || ident.ends_with("_to_xml")
        || ident.ends_with("_to_xml_and_xmlschema")
        || ident.ends_with("_to_xmlschema")
    {
        return true;
    }
    matches!(
        ident,
        "set_config"
            | "pg_terminate_backend"
            | "pg_cancel_backend"
            | "pg_reload_conf"
            | "pg_rotate_logfile"
            | "pg_stat_file"
            | "pg_write_file"
            | "pg_export_snapshot"
            | "pg_switch_wal"
            | "pg_switch_xlog"
            | "pg_create_restore_point"
            | "pg_start_backup"
            | "pg_stop_backup"
            | "pg_backup_start"
            | "pg_backup_stop"
            | "pg_import_system_collations"
            | "pg_copy_logical_replication_slot"
            | "pg_create_logical_replication_slot"
            | "pg_create_physical_replication_slot"
            | "pg_drop_replication_slot"
    )
}

fn is_forbidden_system_catalog(ident: &str) -> bool {
    matches!(
        ident,
        "pg_shadow"
            | "pg_authid"
            | "pg_auth_members"
            | "pg_file_settings"
            | "pg_hba_file_rules"
            | "pg_stat_activity"
            | "pg_settings"
            | "pg_user"
            | "pg_roles"
            | "pg_config"
    )
}

fn tokenize_sql(sql: &str) -> Result<Vec<SqlToken>, ()> {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut i = 0_usize;
    let mut tokens = Vec::new();

    while i < len {
        if tokens.len() >= MAX_SQL_TOKENS {
            return Err(());
        }
        let Some(&b) = bytes.get(i) else {
            break;
        };

        // Whitespace
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }

        // Single-line comment `-- ...`
        if b == b'-' && bytes.get(i + 1) == Some(&b'-') {
            i += 2;
            while let Some(&c) = bytes.get(i) {
                i += 1;
                if c == b'\n' {
                    break;
                }
            }
            continue;
        }

        // Nested block comment `/* ... */` (PostgreSQL supports nesting!)
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            let mut depth = 1_usize;
            while i < len && depth > 0 {
                if bytes.get(i) == Some(&b'/') && bytes.get(i + 1) == Some(&b'*') {
                    depth = depth.saturating_add(1);
                    i += 2;
                } else if bytes.get(i) == Some(&b'*') && bytes.get(i + 1) == Some(&b'/') {
                    depth = depth.saturating_sub(1);
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if depth != 0 {
                return Err(());
            }
            continue;
        }

        // PostgreSQL escape string `E'...'` / `e'...'`
        if matches!(b, b'E' | b'e') && bytes.get(i + 1) == Some(&b'\'') {
            i += 2;
            let mut closed = false;
            while let Some(&c) = bytes.get(i) {
                if c == b'\\' {
                    i = i.saturating_add(2);
                    continue;
                }
                if c == b'\'' {
                    if bytes.get(i + 1) == Some(&b'\'') {
                        i = i.saturating_add(2);
                        continue;
                    }
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err(());
            }
            tokens.push(SqlToken::StringLit);
            continue;
        }

        // Standard single-quoted string `'...'`
        if b == b'\'' {
            i += 1;
            let mut closed = false;
            while let Some(&c) = bytes.get(i) {
                if c == b'\'' {
                    if bytes.get(i + 1) == Some(&b'\'') {
                        i = i.saturating_add(2);
                        continue;
                    }
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err(());
            }
            tokens.push(SqlToken::StringLit);
            continue;
        }

        // PostgreSQL dollar-quoted string `$$...$$` or `$tag$...$tag$`
        if b == b'$'
            && let Some((tag_end, tag)) = parse_dollar_tag(bytes, i)
        {
            i = tag_end;
            let mut closed = false;
            while i < len {
                if bytes.get(i) == Some(&b'$')
                    && let Some(slice) = bytes.get(i..i.saturating_add(tag.len()))
                    && slice == tag
                {
                    i = i.saturating_add(tag.len());
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err(());
            }
            tokens.push(SqlToken::StringLit);
            continue;
        }

        // PostgreSQL Unicode-escaped quoted identifier `U&"..."` / `u&"..."`
        // can disguise privileged identifiers via `\0066` escapes -> fail closed.
        if matches!(b, b'U' | b'u')
            && bytes.get(i + 1) == Some(&b'&')
            && bytes.get(i + 2) == Some(&b'"')
        {
            return Err(());
        }

        // Double-quoted identifier `"..."`
        if b == b'"' {
            i += 1;
            let mut ident = String::new();
            let mut seg_start = i;
            let mut closed = false;
            while let Some(&c) = bytes.get(i) {
                if c == b'"' {
                    let piece = sql.get(seg_start..i).ok_or(())?;
                    ident.push_str(&piece.to_ascii_lowercase());
                    if bytes.get(i + 1) == Some(&b'"') {
                        ident.push('"');
                        i = i.saturating_add(2);
                        seg_start = i;
                        continue;
                    }
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err(());
            }
            tokens.push(SqlToken::QuotedIdent(ident));
            continue;
        }

        // Unquoted word / keyword / identifier
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while let Some(&c) = bytes.get(i) {
                if c.is_ascii_alphanumeric() || c == b'_' || c == b'$' {
                    i += 1;
                } else {
                    break;
                }
            }
            let raw = sql.get(start..i).ok_or(())?;
            tokens.push(SqlToken::Word(raw.to_ascii_lowercase()));
            continue;
        }

        // Numeric literal
        if b.is_ascii_digit() {
            while let Some(&c) = bytes.get(i) {
                if c.is_ascii_alphanumeric() || c == b'.' {
                    i += 1;
                } else {
                    break;
                }
            }
            tokens.push(SqlToken::Number);
            continue;
        }

        match b {
            b';' => {
                tokens.push(SqlToken::Semicolon);
                i += 1;
            }
            b'(' => {
                tokens.push(SqlToken::LParen);
                i += 1;
            }
            b')' => {
                tokens.push(SqlToken::RParen);
                i += 1;
            }
            b'.' => {
                tokens.push(SqlToken::Dot);
                i += 1;
            }
            _ => {
                tokens.push(SqlToken::Punct);
                i += 1;
            }
        }
    }

    Ok(tokens)
}

fn parse_dollar_tag(bytes: &[u8], start: usize) -> Option<(usize, &[u8])> {
    if bytes.get(start) != Some(&b'$') {
        return None;
    }
    let mut j = start.saturating_add(1);
    while let Some(&c) = bytes.get(j) {
        if c == b'$' {
            let end = j.saturating_add(1);
            let tag = bytes.get(start..end)?;
            return Some((end, tag));
        }
        if j == start + 1 {
            if !(c.is_ascii_alphabetic() || c == b'_') {
                return None;
            }
        } else if !(c.is_ascii_alphanumeric() || c == b'_') {
            return None;
        }
        j += 1;
    }
    None
}

fn sql_err(reason: &str) -> LimesError {
    LimesError::ExtractorFailure {
        extractor: "sql_is_readonly",
        reason: reason.to_owned(),
    }
}
