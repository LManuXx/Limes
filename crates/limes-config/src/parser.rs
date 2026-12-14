//! Zero-dependency, fail-closed TOML subset parser for `limes.toml` (M7.3).
//!
//! Supports `[table]`, `[[array_of_tables]]`, string literals, booleans,
//! integers, string arrays, and inline string-array maps (`{ "k" = ["v"] }`).
//! Rejects duplicate keys, malformed escapes, and syntax errors fail-closed.

use std::collections::BTreeMap;

use crate::ConfigError;

/// Parsed TOML value supported by `limes.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TomlValue {
    Str(String),
    Bool(bool),
    Int(u64),
    StrList(Vec<String>),
    StrListMap(BTreeMap<String, Vec<String>>),
}

/// Single TOML table mapping key name to `(value, 1-based line number)`.
pub(crate) type TomlTable = BTreeMap<String, (TomlValue, usize)>;

/// Parsed `limes.toml` document split into named tables and array-of-tables.
#[derive(Debug, Default)]
pub(crate) struct TomlDoc {
    pub tables: BTreeMap<String, TomlTable>,
    pub array_tables: BTreeMap<String, Vec<TomlTable>>,
}

enum ActiveTarget {
    Table(String),
    ArrayTable(String, usize),
}

/// Parses a `limes.toml` source string into a structured [`TomlDoc`].
pub(crate) fn parse_toml(source: &str) -> Result<TomlDoc, ConfigError> {
    let mut doc = TomlDoc::default();
    let mut active: Option<ActiveTarget> = None;

    for (idx, raw_line) in source.lines().enumerate() {
        let line_no = idx + 1;
        let line = strip_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }

        if let Some(rest) = line.strip_prefix("[[") {
            let Some(name) = rest.strip_suffix("]]") else {
                return Err(ConfigError::Parse {
                    line: line_no,
                    message: "unclosed '[[' array table header".to_owned(),
                });
            };
            let name = name.trim();
            validate_section_name(name, line_no)?;
            let vec = doc.array_tables.entry(name.to_owned()).or_default();
            let entry_idx = vec.len();
            vec.push(BTreeMap::new());
            active = Some(ActiveTarget::ArrayTable(name.to_owned(), entry_idx));
            continue;
        }

        if let Some(rest) = line.strip_prefix('[') {
            let Some(name) = rest.strip_suffix(']') else {
                return Err(ConfigError::Parse {
                    line: line_no,
                    message: "unclosed '[' table header".to_owned(),
                });
            };
            let name = name.trim();
            validate_section_name(name, line_no)?;
            if doc.tables.contains_key(name) {
                return Err(ConfigError::Parse {
                    line: line_no,
                    message: format!("duplicate table '[{name}]'"),
                });
            }
            let _ = doc.tables.insert(name.to_owned(), BTreeMap::new());
            active = Some(ActiveTarget::Table(name.to_owned()));
            continue;
        }

        let Some((raw_key, raw_val)) = split_key_value(line) else {
            return Err(ConfigError::Parse {
                line: line_no,
                message: "expected 'key = value' assignment".to_owned(),
            });
        };
        let key = raw_key.trim();
        validate_key_name(key, line_no)?;
        let value = parse_value(raw_val.trim(), line_no)?;

        let Some(ref target) = active else {
            return Err(ConfigError::Parse {
                line: line_no,
                message: format!("key '{key}' must appear inside a '[section]' header"),
            });
        };

        let map = match target {
            ActiveTarget::Table(name) => doc.tables.get_mut(name),
            ActiveTarget::ArrayTable(name, i) => {
                doc.array_tables.get_mut(name).and_then(|v| v.get_mut(*i))
            }
        };
        let Some(map) = map else {
            return Err(ConfigError::Parse {
                line: line_no,
                message: "internal table state missing".to_owned(),
            });
        };
        if map.contains_key(key) {
            return Err(ConfigError::Parse {
                line: line_no,
                message: format!("duplicate key '{key}'"),
            });
        }
        let _ = map.insert(key.to_owned(), (value, line_no));
    }

    Ok(doc)
}

fn validate_section_name(name: &str, line: usize) -> Result<(), ConfigError> {
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(ConfigError::Parse {
            line,
            message: format!("invalid section name '{name}'"),
        });
    }
    Ok(())
}

fn validate_key_name(key: &str, line: usize) -> Result<(), ConfigError> {
    if key.is_empty()
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(ConfigError::Parse {
            line,
            message: format!("invalid key name '{key}'"),
        });
    }
    Ok(())
}

fn strip_comment(line: &str) -> &str {
    let mut in_str = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if in_str {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
        } else if ch == '"' {
            in_str = true;
        } else if ch == '#' {
            return line.get(..idx).unwrap_or(line);
        }
    }
    line
}

fn split_key_value(line: &str) -> Option<(&str, &str)> {
    let mut in_str = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if in_str {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
        } else if ch == '"' {
            in_str = true;
        } else if ch == '=' {
            let lhs = line.get(..idx)?;
            let rhs = line.get(idx + 1..)?;
            return Some((lhs, rhs));
        }
    }
    None
}

fn parse_value(raw: &str, line: usize) -> Result<TomlValue, ConfigError> {
    if raw == "true" {
        return Ok(TomlValue::Bool(true));
    }
    if raw == "false" {
        return Ok(TomlValue::Bool(false));
    }
    if raw.starts_with('"') {
        let (parsed, rest) = parse_quoted_string(raw, line)?;
        if !rest.trim().is_empty() {
            return Err(ConfigError::Parse {
                line,
                message: "unexpected trailing characters after string literal".to_owned(),
            });
        }
        return Ok(TomlValue::Str(parsed));
    }
    if raw.starts_with('[') {
        let (list, rest) = parse_str_array(raw, line)?;
        if !rest.trim().is_empty() {
            return Err(ConfigError::Parse {
                line,
                message: "unexpected trailing characters after array".to_owned(),
            });
        }
        return Ok(TomlValue::StrList(list));
    }
    if raw.starts_with('{') {
        let map = parse_inline_str_list_map(raw, line)?;
        return Ok(TomlValue::StrListMap(map));
    }
    if raw.bytes().all(|b| b.is_ascii_digit()) && !raw.is_empty() {
        let num = raw.parse::<u64>().map_err(|_| ConfigError::Parse {
            line,
            message: format!("integer '{raw}' overflows u64"),
        })?;
        return Ok(TomlValue::Int(num));
    }
    Err(ConfigError::Parse {
        line,
        message: format!("unsupported TOML value '{raw}'"),
    })
}

fn parse_quoted_string(input: &str, line: usize) -> Result<(String, &str), ConfigError> {
    let Some(rest) = input.strip_prefix('"') else {
        return Err(ConfigError::Parse {
            line,
            message: "expected opening '\"'".to_owned(),
        });
    };
    let mut out = String::new();
    let mut chars = rest.char_indices();
    while let Some((idx, ch)) = chars.next() {
        match ch {
            '"' => {
                let tail = rest.get(idx + 1..).unwrap_or("");
                return Ok((out, tail));
            }
            '\\' => {
                let Some((_, esc)) = chars.next() else {
                    return Err(ConfigError::Parse {
                        line,
                        message: "dangling escape in string literal".to_owned(),
                    });
                };
                match esc {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    other => {
                        return Err(ConfigError::Parse {
                            line,
                            message: format!("unsupported escape '\\{other}'"),
                        });
                    }
                }
            }
            c if (c as u32) < 0x20 => {
                return Err(ConfigError::Parse {
                    line,
                    message: "control characters are forbidden inside string literals".to_owned(),
                });
            }
            c => out.push(c),
        }
    }
    Err(ConfigError::Parse {
        line,
        message: "unterminated string literal".to_owned(),
    })
}

fn parse_str_array(input: &str, line: usize) -> Result<(Vec<String>, &str), ConfigError> {
    let Some(mut cur) = input.strip_prefix('[') else {
        return Err(ConfigError::Parse {
            line,
            message: "expected '['".to_owned(),
        });
    };
    let mut items = Vec::new();
    loop {
        cur = cur.trim_start();
        if let Some(after) = cur.strip_prefix(']') {
            return Ok((items, after));
        }
        let (item, rest) = parse_quoted_string(cur, line)?;
        items.push(item);
        cur = rest.trim_start();
        if let Some(after_comma) = cur.strip_prefix(',') {
            cur = after_comma;
        } else if let Some(after_end) = cur.strip_prefix(']') {
            return Ok((items, after_end));
        } else {
            return Err(ConfigError::Parse {
                line,
                message: "expected ',' or ']' in string array".to_owned(),
            });
        }
    }
}

fn parse_inline_str_list_map(
    input: &str,
    line: usize,
) -> Result<BTreeMap<String, Vec<String>>, ConfigError> {
    let Some(mut cur) = input.strip_prefix('{') else {
        return Err(ConfigError::Parse {
            line,
            message: "expected '{'".to_owned(),
        });
    };
    let mut map = BTreeMap::new();
    loop {
        cur = cur.trim_start();
        if let Some(after) = cur.strip_prefix('}') {
            if !after.trim().is_empty() {
                return Err(ConfigError::Parse {
                    line,
                    message: "unexpected trailing tokens after inline table".to_owned(),
                });
            }
            return Ok(map);
        }
        let (key, rest) = parse_quoted_string(cur, line)?;
        let rest = rest.trim_start();
        let Some(after_eq) = rest.strip_prefix('=') else {
            return Err(ConfigError::Parse {
                line,
                message: format!("expected '=' after inline table key '{key}'"),
            });
        };
        let (list, rest) = parse_str_array(after_eq.trim_start(), line)?;
        if map.contains_key(&key) {
            return Err(ConfigError::Parse {
                line,
                message: format!("duplicate inline table key '{key}'"),
            });
        }
        let _ = map.insert(key, list);
        cur = rest.trim_start();
        if let Some(after_comma) = cur.strip_prefix(',') {
            cur = after_comma;
        } else if let Some(after_end) = cur.strip_prefix('}') {
            if !after_end.trim().is_empty() {
                return Err(ConfigError::Parse {
                    line,
                    message: "unexpected trailing tokens after inline table".to_owned(),
                });
            }
            return Ok(map);
        } else {
            return Err(ConfigError::Parse {
                line,
                message: "expected ',' or '}' in inline table".to_owned(),
            });
        }
    }
}
