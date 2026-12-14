#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = limes_extractors::extract_email_domains(text);
        let _ = limes_extractors::parse_canonical_url(text);
        let _ = limes_extractors::canonical_lexical_path(text);
        let _ = limes_vault::detect_secret_spans(text);
        let _ = limes_types::FixedI64::parse_decimal(text);
    }
});
