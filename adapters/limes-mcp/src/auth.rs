//! Fail-closed EdDSA (Ed25519) JWT authentication for Streamable HTTP MCP
//! principals (M8.3).
//!
//! Defeats `alg: "none"` downgrades, algorithm confusion, missing/expired `exp`,
//! future `nbf`, and header/principal injection.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde_json::{Value, json};

/// Maximum accepted JWT length (`8 KiB`).
const MAX_JWT_BYTES: usize = 8_192;

/// Maximum principal `sub` length (`128` bytes).
const MAX_SUBJECT_BYTES: usize = 128;

/// Allowed clock skew for `nbf` validation (`30` seconds).
const NBF_SKEW_SECS: u64 = 30;

/// Verified identity extracted from an EdDSA JWT Bearer token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPrincipal {
    /// Authenticated principal identifier (`sub` claim).
    pub principal_id: String,
    /// Expiration timestamp in Unix seconds (`exp` claim).
    pub exp_unix_s: u64,
}

/// Why a Bearer JWT was rejected (always fail-closed to HTTP 401).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthError(pub String);

impl core::fmt::Display for AuthError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for AuthError {}

/// Verifies `Authorization: Bearer <jwt>` tokens signed with Ed25519 (`alg: "EdDSA"`).
#[derive(Debug, Clone)]
pub struct JwtEdDsaAuthenticator {
    verifying_key: VerifyingKey,
    expected_issuer: Option<String>,
}

impl JwtEdDsaAuthenticator {
    /// Creates an authenticator pinned to `verifying_key`.
    #[must_use]
    pub const fn new(verifying_key: VerifyingKey) -> Self {
        Self {
            verifying_key,
            expected_issuer: None,
        }
    }

    /// Requires the JWT `iss` claim to match `issuer`.
    #[must_use]
    pub fn with_issuer(mut self, issuer: impl Into<String>) -> Self {
        self.expected_issuer = Some(issuer.into());
        self
    }

    /// Parses and cryptographically verifies an `Authorization` header value
    /// against `now_unix_s`.
    ///
    /// # Errors
    /// Returns [`AuthError`] if the header is missing `Bearer `, signature is
    /// invalid, `alg != "EdDSA"`, `exp` is missing/expired, or `sub` is invalid.
    pub fn verify_authorization_header(
        &self,
        header_value: &str,
        now_unix_s: u64,
    ) -> Result<VerifiedPrincipal, AuthError> {
        let Some(token) = header_value
            .trim()
            .strip_prefix("Bearer ")
            .or_else(|| header_value.trim().strip_prefix("bearer "))
        else {
            return Err(AuthError("missing Bearer prefix".to_owned()));
        };
        self.verify_token(token.trim(), now_unix_s)
    }

    /// Verifies a raw compact JWT (`header.payload.signature`) at `now_unix_s`.
    ///
    /// # Errors
    /// Returns [`AuthError`] on any cryptographic or claim failure.
    pub fn verify_token(
        &self,
        token: &str,
        now_unix_s: u64,
    ) -> Result<VerifiedPrincipal, AuthError> {
        if token.is_empty() || token.len() > MAX_JWT_BYTES {
            return Err(AuthError("JWT empty or exceeds size limit".to_owned()));
        }
        let mut parts = token.split('.');
        let (Some(h_b64), Some(p_b64), Some(s_b64), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(AuthError(
                "JWT must have exactly 3 dot-separated segments".to_owned(),
            ));
        };

        let header_bytes = URL_SAFE_NO_PAD
            .decode(h_b64)
            .map_err(|_| AuthError("invalid base64url JWT header".to_owned()))?;
        let header: Value = serde_json::from_slice(&header_bytes)
            .map_err(|_| AuthError("invalid JSON JWT header".to_owned()))?;
        if header.get("alg").and_then(Value::as_str) != Some("EdDSA") {
            return Err(AuthError("JWT alg must be 'EdDSA'".to_owned()));
        }

        let sig_bytes = URL_SAFE_NO_PAD
            .decode(s_b64)
            .map_err(|_| AuthError("invalid base64url JWT signature".to_owned()))?;
        let sig_arr: [u8; 64] = sig_bytes
            .as_slice()
            .try_into()
            .map_err(|_| AuthError("EdDSA signature must be 64 bytes".to_owned()))?;
        let signature = Signature::from_bytes(&sig_arr);
        let signing_input = format!("{h_b64}.{p_b64}");
        self.verifying_key
            .verify(signing_input.as_bytes(), &signature)
            .map_err(|_| AuthError("JWT EdDSA signature verification failed".to_owned()))?;

        let payload_bytes = URL_SAFE_NO_PAD
            .decode(p_b64)
            .map_err(|_| AuthError("invalid base64url JWT payload".to_owned()))?;
        let claims: Value = serde_json::from_slice(&payload_bytes)
            .map_err(|_| AuthError("invalid JSON JWT payload".to_owned()))?;

        let exp = claims
            .get("exp")
            .and_then(Value::as_u64)
            .ok_or_else(|| AuthError("JWT missing required numeric 'exp' claim".to_owned()))?;
        if now_unix_s >= exp {
            return Err(AuthError("JWT expired".to_owned()));
        }

        if let Some(nbf) = claims.get("nbf").and_then(Value::as_u64)
            && now_unix_s.saturating_add(NBF_SKEW_SECS) < nbf
        {
            return Err(AuthError("JWT not yet valid (nbf)".to_owned()));
        }

        if let Some(ref expected_iss) = self.expected_issuer
            && claims.get("iss").and_then(Value::as_str) != Some(expected_iss.as_str())
        {
            return Err(AuthError("JWT issuer mismatch".to_owned()));
        }

        let sub = claims
            .get("sub")
            .and_then(Value::as_str)
            .ok_or_else(|| AuthError("JWT missing required string 'sub' claim".to_owned()))?;
        if sub.is_empty()
            || sub.len() > MAX_SUBJECT_BYTES
            || !sub
                .bytes()
                .all(|b| b.is_ascii_graphic() && !matches!(b, b'\r' | b'\n'))
        {
            return Err(AuthError(
                "JWT 'sub' claim contains invalid characters".to_owned(),
            ));
        }

        Ok(VerifiedPrincipal {
            principal_id: sub.to_owned(),
            exp_unix_s: exp,
        })
    }
}

/// Signs a compact EdDSA JWT for `sub` valid until `exp_unix_s`.
#[must_use]
pub fn sign_jwt_eddsa(
    signing_key: &SigningKey,
    sub: &str,
    exp_unix_s: u64,
    issuer: Option<&str>,
) -> String {
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"EdDSA","typ":"JWT"}"#);
    let mut claims = json!({
        "sub": sub,
        "exp": exp_unix_s,
    });
    if let (Some(iss), Some(map)) = (issuer, claims.as_object_mut()) {
        let _ = map.insert("iss".to_owned(), Value::String(iss.to_owned()));
    }
    let payload = URL_SAFE_NO_PAD.encode(claims.to_string().as_bytes());
    let signing_input = format!("{header}.{payload}");
    let sig = signing_key.sign(signing_input.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig.to_bytes());
    format!("{signing_input}.{sig_b64}")
}
