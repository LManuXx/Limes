#![no_main]

use libfuzzer_sys::fuzz_target;
use limes_types::{ConfidentialityLevel, IntegrityLevel};
use limes_vault::SessionVault;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = limes_vault::detect_secret_spans(text);
        let _ = limes_vault::encoded_secret_variants(text);
        let mut vault = SessionVault::new([0x42; 32]);
        let mut payload = serde_json::json!({"text": text});
        let _ = vault.mask_auto_secrets(
            &mut payload,
            ConfidentialityLevel::Secret,
            IntegrityLevel::Internal,
        );
        vault.scrub_echoes(&mut payload, false, false);
    }
});
