#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = limes_syntax::parse_policy(text);
        let _ = limes_hir::compile_str_to_hir(text);
        let _ = limes_config::compile_toml_to_limes(text);
    }
});
