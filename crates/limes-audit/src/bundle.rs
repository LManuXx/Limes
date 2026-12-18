//! Cryptographically signed enterprise policy bundles (`Ed25519` + RFC-8785 JCS, V2.1).
//!
//! Allows security teams to sign a compiled, verified `.limes` policy (alongside
//! its `policy.wasm` SHA-256 digest, optional `limes.lock`, and optional
//! expiration timestamp) with an organizational `Ed25519` key. Clients running
//! `limes proxy --bundle ... --org-pubkey <hex>` or `limes guard --bundle ...`
//! fail closed on any tampering, unknown signer key, or expiration.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::jcs::to_jcs_bytes;

/// Bundle wire-format version.
pub const BUNDLE_FORMAT_VERSION: u32 = 1;

const BUNDLE_DOMAIN_SEP: &[u8] = b"limes-policy-bundle-v1\0";

/// Verification or construction failure for a [`SignedPolicyBundle`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BundleError {
    /// Unsupported wire format version.
    UnsupportedVersion(u32),
    /// Signer public key is malformed or does not match the trusted org key.
    UntrustedSigner,
    /// The bundle has reached or passed `expires_at_unix_s`.
    Expired {
        /// Expiration timestamp in Unix seconds.
        expires_at_unix_s: u64,
        /// Current host clock in Unix seconds.
        now_unix_s: u64,
    },
    /// The Ed25519 signature failed verification or could not be decoded.
    InvalidSignature,
    /// Compiled `policy.wasm` digest does not match the signed manifest digest.
    WasmDigestMismatch {
        /// Expected hex SHA-256 recorded in the signed bundle.
        expected: String,
        /// Actual hex SHA-256 computed after compilation.
        actual: String,
    },
    /// Canonical JSON serialization failed.
    Serialization(String),
}

impl core::fmt::Display for BundleError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::UnsupportedVersion(v) => write!(f, "unsupported policy bundle version {v}"),
            Self::UntrustedSigner => {
                f.write_str("policy bundle signer does not match trusted organization public key")
            }
            Self::Expired {
                expires_at_unix_s,
                now_unix_s,
            } => write!(
                f,
                "policy bundle expired at {expires_at_unix_s} (current time: {now_unix_s})"
            ),
            Self::InvalidSignature => f.write_str("policy bundle Ed25519 signature is invalid"),
            Self::WasmDigestMismatch { expected, actual } => write!(
                f,
                "policy bundle WASM SHA-256 mismatch (expected {expected}, got {actual})"
            ),
            Self::Serialization(msg) => write!(f, "policy bundle serialization error: {msg}"),
        }
    }
}

impl std::error::Error for BundleError {}

#[derive(Debug, Clone, Serialize)]
struct UnsignedManifest<'a> {
    format_version: u32,
    policy_source: &'a str,
    policy_wasm_sha256: &'a str,
    lockfile_json: Option<&'a str>,
    issued_at_unix_s: u64,
    expires_at_unix_s: Option<u64>,
    signer_pubkey_hex: &'a str,
}

/// Self-contained, Ed25519-signed policy bundle for fleet distribution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedPolicyBundle {
    /// Bundle schema version (must be [`BUNDLE_FORMAT_VERSION`]).
    pub format_version: u32,
    /// Canonical `.limes` policy source.
    pub policy_source: String,
    /// Hex-encoded SHA-256 digest of the compiled `policy.wasm` bytecode.
    pub policy_wasm_sha256: String,
    /// Optional embedded `limes.lock` JSON pinned by the organization.
    pub lockfile_json: Option<String>,
    /// Unix timestamp (seconds) when the bundle was signed.
    pub issued_at_unix_s: u64,
    /// Optional Unix timestamp (seconds) after which the bundle fails closed.
    pub expires_at_unix_s: Option<u64>,
    /// Hex-encoded 32-byte Ed25519 verifying key of the signer.
    pub signer_pubkey_hex: String,
    /// Hex-encoded 64-byte Ed25519 signature over domain-separated JCS manifest.
    pub signature_hex: String,
}

impl SignedPolicyBundle {
    /// Signs a verified `.limes` policy, its compiled `policy.wasm` bytes, and
    /// an optional `limes.lock` payload with `signing_key`.
    ///
    /// # Errors
    /// Returns [`BundleError::Serialization`] if JCS canonicalization fails.
    pub fn sign(
        policy_source: String,
        policy_wasm_bytes: &[u8],
        lockfile_json: Option<String>,
        issued_at_unix_s: u64,
        expires_at_unix_s: Option<u64>,
        signing_key: &SigningKey,
    ) -> Result<Self, BundleError> {
        let policy_wasm_sha256 = hex::encode(Sha256::digest(policy_wasm_bytes));
        let signer_pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());
        let manifest = UnsignedManifest {
            format_version: BUNDLE_FORMAT_VERSION,
            policy_source: &policy_source,
            policy_wasm_sha256: &policy_wasm_sha256,
            lockfile_json: lockfile_json.as_deref(),
            issued_at_unix_s,
            expires_at_unix_s,
            signer_pubkey_hex: &signer_pubkey_hex,
        };
        let payload = canonical_signing_bytes(&manifest)?;
        let sig = signing_key.sign(&payload);
        Ok(Self {
            format_version: BUNDLE_FORMAT_VERSION,
            policy_source,
            policy_wasm_sha256,
            lockfile_json,
            issued_at_unix_s,
            expires_at_unix_s,
            signer_pubkey_hex,
            signature_hex: hex::encode(sig.to_bytes()),
        })
    }

    /// Verifies wire version, signer identity against `trusted_org_pubkey`,
    /// expiration against `now_unix_s`, and the Ed25519 signature.
    ///
    /// # Errors
    /// Returns [`BundleError`] on any mismatch, tampering, or expiration.
    pub fn verify(
        &self,
        trusted_org_pubkey: &VerifyingKey,
        now_unix_s: u64,
    ) -> Result<(), BundleError> {
        if self.format_version != BUNDLE_FORMAT_VERSION {
            return Err(BundleError::UnsupportedVersion(self.format_version));
        }
        let expected_pubkey_hex = hex::encode(trusted_org_pubkey.to_bytes());
        if !ct_eq_str(&self.signer_pubkey_hex, &expected_pubkey_hex) {
            return Err(BundleError::UntrustedSigner);
        }
        if let Some(exp) = self.expires_at_unix_s
            && now_unix_s >= exp
        {
            return Err(BundleError::Expired {
                expires_at_unix_s: exp,
                now_unix_s,
            });
        }
        let sig_bytes = hex::decode(&self.signature_hex)
            .ok()
            .filter(|b| b.len() == 64)
            .ok_or(BundleError::InvalidSignature)?;
        let mut sig_arr = [0_u8; 64];
        sig_arr.copy_from_slice(&sig_bytes);
        let signature = Signature::from_bytes(&sig_arr);

        let manifest = UnsignedManifest {
            format_version: self.format_version,
            policy_source: &self.policy_source,
            policy_wasm_sha256: &self.policy_wasm_sha256,
            lockfile_json: self.lockfile_json.as_deref(),
            issued_at_unix_s: self.issued_at_unix_s,
            expires_at_unix_s: self.expires_at_unix_s,
            signer_pubkey_hex: &self.signer_pubkey_hex,
        };
        let payload = canonical_signing_bytes(&manifest)?;
        trusted_org_pubkey
            .verify(&payload, &signature)
            .map_err(|_| BundleError::InvalidSignature)
    }

    /// Verifies that freshly compiled `policy.wasm` bytes match the signed
    /// `policy_wasm_sha256` digest in this bundle.
    ///
    /// # Errors
    /// Returns [`BundleError::WasmDigestMismatch`] if the digest differs.
    pub fn verify_wasm_digest(&self, compiled_wasm: &[u8]) -> Result<(), BundleError> {
        let actual = hex::encode(Sha256::digest(compiled_wasm));
        if ct_eq_str(&self.policy_wasm_sha256, &actual) {
            Ok(())
        } else {
            Err(BundleError::WasmDigestMismatch {
                expected: self.policy_wasm_sha256.clone(),
                actual,
            })
        }
    }
}

fn canonical_signing_bytes(manifest: &UnsignedManifest<'_>) -> Result<Vec<u8>, BundleError> {
    let val = serde_json::to_value(manifest)
        .map_err(|err| BundleError::Serialization(err.to_string()))?;
    let jcs = to_jcs_bytes(&val);
    let mut out = Vec::with_capacity(BUNDLE_DOMAIN_SEP.len().saturating_add(jcs.len()));
    out.extend_from_slice(BUNDLE_DOMAIN_SEP);
    out.extend_from_slice(&jcs);
    Ok(out)
}

fn ct_eq_str(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn signed_bundle_verifies_and_fails_closed_on_tamper_wrong_key_or_expiry() {
        let org_key = SigningKey::from_bytes(&[0x44; 32]);
        let other_key = SigningKey::from_bytes(&[0x99; 32]);
        let wasm = b"\0asm\x01\x00\x00\x00";

        let bundle = SignedPolicyBundle::sign(
            "policy P version \"1.0\" { default deny }".to_owned(),
            wasm,
            Some("{\"tools\":{}}".to_owned()),
            1_700_000_000,
            Some(1_700_003_600),
            &org_key,
        )
        .unwrap();

        // Valid before expiry with trusted key:
        assert!(
            bundle
                .verify(&org_key.verifying_key(), 1_700_000_100)
                .is_ok()
        );
        assert!(bundle.verify_wasm_digest(wasm).is_ok());

        // Wrong org key -> UntrustedSigner:
        assert_eq!(
            bundle.verify(&other_key.verifying_key(), 1_700_000_100),
            Err(BundleError::UntrustedSigner)
        );

        // Expired -> Expired:
        assert!(matches!(
            bundle.verify(&org_key.verifying_key(), 1_700_003_600),
            Err(BundleError::Expired { .. })
        ));

        // 1-char tamper in policy source -> InvalidSignature:
        let mut tampered = bundle.clone();
        tampered.policy_source = "policy P version \"1.0\" { default allow }".to_owned();
        assert_eq!(
            tampered.verify(&org_key.verifying_key(), 1_700_000_100),
            Err(BundleError::InvalidSignature)
        );

        // Tampered WASM digest check -> WasmDigestMismatch:
        assert!(matches!(
            bundle.verify_wasm_digest(b"wrong-wasm"),
            Err(BundleError::WasmDigestMismatch { .. })
        ));
    }
}
