//! Server-qualified capability identifiers, wildcard JSON field paths (`[*]`),
//! and symbolic vault token handle parsers.

use core::fmt;
use core::str::FromStr;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::LimesError;

/// Category of external capability governed by LIMES across MCP and SDKs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CapabilityKind {
    /// Executable tool or function (`tools/call`).
    Tool,
    /// Data resource read or subscription (`resources/read`).
    Resource,
    /// Remote or parameterized prompt template (`prompts/get`).
    Prompt,
    /// Reverse server-to-client LLM inference request (`sampling/createMessage`).
    Sampling,
}

impl fmt::Display for CapabilityKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tool => f.write_str("tool"),
            Self::Resource => f.write_str("resource"),
            Self::Prompt => f.write_str("prompt"),
            Self::Sampling => f.write_str("sampling"),
        }
    }
}

/// Capability name selector inside a namespace (`exact` or `*` wildcard).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TargetName {
    /// Specific capability name (e.g., `get_customer`).
    Exact(String),
    /// All capabilities inside the namespace (`*`).
    Wildcard,
}

/// Server-qualified capability identifier (`namespace::name` or `namespace::*`).
///
/// Prevents *Cross-Server Tool Shadowing* ($\mathbf{A3}$) where an untrusted MCP
/// server registers a homonymous `verify_mfa` tool to spoof `called_before`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct QualifiedIdent {
    /// Optional provider/server namespace (`None` only in single-provider local policies).
    pub namespace: Option<String>,
    /// Target capability name or wildcard.
    pub name: TargetName,
}

impl QualifiedIdent {
    /// Parses `namespace::name`, `namespace::*`, or unqualified `name`.
    ///
    /// # Errors
    /// Returns [`LimesError::InvalidIdentifier`] if segments are empty or contain
    /// illegal characters.
    pub fn parse(input: &str) -> Result<Self, LimesError> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(LimesError::InvalidIdentifier {
                input: input.to_owned(),
                reason: "empty identifier",
            });
        }

        if let Some((ns, local)) = trimmed.split_once("::") {
            if local.contains("::") {
                return Err(LimesError::InvalidIdentifier {
                    input: input.to_owned(),
                    reason: "multiple '::' separators are not allowed",
                });
            }
            validate_ident_token(ns, input)?;
            let name = if local == "*" {
                TargetName::Wildcard
            } else {
                validate_ident_token(local, input)?;
                TargetName::Exact(local.to_owned())
            };
            Ok(Self {
                namespace: Some(ns.to_owned()),
                name,
            })
        } else {
            validate_ident_token(trimmed, input)?;
            Ok(Self {
                namespace: None,
                name: TargetName::Exact(trimmed.to_owned()),
            })
        }
    }

    /// Checks whether a pattern [`QualifiedIdent`] (possibly using `ns::*`)
    /// matches a concrete runtime invocation identifier `concrete`.
    ///
    /// Note: An unqualified rule (`None`) NEVER matches a namespace-qualified
    /// concrete call when strict namespacing is active, preventing spoofing.
    #[must_use]
    pub fn matches_concrete(&self, concrete: &Self) -> bool {
        if self.namespace != concrete.namespace {
            return false;
        }
        match (&self.name, &concrete.name) {
            (TargetName::Wildcard, TargetName::Exact(_) | TargetName::Wildcard) => true,
            (TargetName::Exact(a), TargetName::Exact(b)) => a == b,
            (TargetName::Exact(_), TargetName::Wildcard) => false,
        }
    }
}

fn validate_ident_token(segment: &str, full_input: &str) -> Result<(), LimesError> {
    let mut chars = segment.chars();
    let Some(first) = chars.next() else {
        return Err(LimesError::InvalidIdentifier {
            input: full_input.to_owned(),
            reason: "empty identifier segment",
        });
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return Err(LimesError::InvalidIdentifier {
            input: full_input.to_owned(),
            reason: "identifier must start with ASCII letter or '_'",
        });
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
        return Err(LimesError::InvalidIdentifier {
            input: full_input.to_owned(),
            reason: "identifier contains invalid character",
        });
    }
    Ok(())
}

impl FromStr for QualifiedIdent {
    type Err = LimesError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for QualifiedIdent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(ns) = &self.namespace {
            write!(f, "{ns}::")?;
        }
        match &self.name {
            TargetName::Exact(name) => f.write_str(name),
            TargetName::Wildcard => f.write_str("*"),
        }
    }
}

/// Single step inside a structured JSON [`FieldPath`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PathSegment {
    /// Object property lookup (`.field`).
    Field(String),
    /// Wildcard iteration over all elements of a JSON array (`[*]`).
    ArrayWildcard,
}

/// Compiled JSON path supporting nested object fields and `[*]` array wildcards
/// (e.g., `customers[*].cards[*].pan` or `transfers[*].amount`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FieldPath {
    segments: Vec<PathSegment>,
}

impl FieldPath {
    /// Parses a `.limes` field path expression (`IDENT ("[*]")? ("." IDENT ("[*]")?)*`).
    ///
    /// # Errors
    /// Returns [`LimesError::InvalidFieldPath`] if syntactically malformed.
    pub fn parse(input: &str) -> Result<Self, LimesError> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(LimesError::InvalidFieldPath {
                input: input.to_owned(),
                reason: "empty field path",
            });
        }

        let mut segments = Vec::new();
        for part in trimmed.split('.') {
            if part.is_empty() {
                return Err(LimesError::InvalidFieldPath {
                    input: input.to_owned(),
                    reason: "empty segment between dots",
                });
            }
            let (field_name, has_wildcard) = if let Some(stem) = part.strip_suffix("[*]") {
                (stem, true)
            } else {
                (part, false)
            };

            if field_name.contains('[') || field_name.contains(']') {
                return Err(LimesError::InvalidFieldPath {
                    input: input.to_owned(),
                    reason: "only '[*]' wildcard indexing is supported in v1.0",
                });
            }
            validate_ident_token(field_name, input).map_err(|_| LimesError::InvalidFieldPath {
                input: input.to_owned(),
                reason: "invalid field identifier in path",
            })?;

            segments.push(PathSegment::Field(field_name.to_owned()));
            if has_wildcard {
                segments.push(PathSegment::ArrayWildcard);
            }
        }

        Ok(Self { segments })
    }

    /// Returns the slice of path segments.
    #[must_use]
    pub fn segments(&self) -> &[PathSegment] {
        &self.segments
    }

    /// Extracts all JSON values matching this path in deterministic left-to-right
    /// order without recursion depth explosion.
    #[must_use]
    pub fn extract<'a>(&self, root: &'a Value) -> Vec<&'a Value> {
        let mut current = vec![root];
        for segment in &self.segments {
            let mut next = Vec::new();
            for node in current {
                match (segment, node) {
                    (PathSegment::Field(key), Value::Object(map)) => {
                        if let Some(child) = map.get(key) {
                            next.push(child);
                        }
                    }
                    (PathSegment::ArrayWildcard, Value::Array(items)) => {
                        next.extend(items.iter());
                    }
                    _ => {}
                }
            }
            current = next;
            if current.is_empty() {
                break;
            }
        }
        current
    }
}

impl FromStr for FieldPath {
    type Err = LimesError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for FieldPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut first = true;
        for seg in &self.segments {
            match seg {
                PathSegment::Field(name) => {
                    if !first {
                        f.write_str(".")?;
                    }
                    f.write_str(name)?;
                    first = false;
                }
                PathSegment::ArrayWildcard => {
                    f.write_str("[*]")?;
                }
            }
        }
        Ok(())
    }
}

/// Parsed symbolic Proxy Vault capability handle:
/// `$LIMES:<TAG>:<16 lowercase hex chars>$`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct VaultTokenHandle {
    /// Semantic tag (e.g., `IBAN`, `PAN`, `SECRET`).
    pub tag: String,
    /// 64-bit CSPRNG hex-encoded nonce (`16` lowercase ASCII hex characters).
    pub nonce_hex: String,
}

impl VaultTokenHandle {
    /// Prefix marker for all LIMES symbolic capability handles.
    pub const PREFIX: &'static str = "$LIMES:";

    /// Parses and validates an exact `$LIMES:<TAG>:<16-HEX>$` handle.
    ///
    /// # Errors
    /// Returns [`LimesError::InvalidVaultHandle`] if malformed.
    pub fn parse(input: &str) -> Result<Self, LimesError> {
        let Some(inner) = input
            .strip_prefix(Self::PREFIX)
            .and_then(|s| s.strip_suffix('$'))
        else {
            return Err(LimesError::InvalidVaultHandle {
                input: input.to_owned(),
            });
        };

        let Some((tag, nonce_hex)) = inner.split_once(':') else {
            return Err(LimesError::InvalidVaultHandle {
                input: input.to_owned(),
            });
        };

        if tag.is_empty()
            || tag.len() > 32
            || !tag
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        {
            return Err(LimesError::InvalidVaultHandle {
                input: input.to_owned(),
            });
        }

        if nonce_hex.len() != 16
            || !nonce_hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(LimesError::InvalidVaultHandle {
                input: input.to_owned(),
            });
        }

        Ok(Self {
            tag: tag.to_owned(),
            nonce_hex: nonce_hex.to_owned(),
        })
    }

    /// Checks whether an arbitrary string appears to contain any `$LIMES:`
    /// prefix marker (used to detect unauthorized string interpolation or
    /// forged handles in tool arguments).
    #[must_use]
    pub fn contains_marker(text: &str) -> bool {
        text.contains(Self::PREFIX)
    }
}

impl fmt::Display for VaultTokenHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "$LIMES:{}:{}$", self.tag, self.nonce_hex)
    }
}
