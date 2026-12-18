#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = limes_extractors::sql_is_readonly(text);
        let _ = limes_extractors::url_is_public_host(text);
        let _ = limes_extractors::path_is_secret(text);
        let _ = limes_extractors::path_is_control_plane(text);
    }
});
