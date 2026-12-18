#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(input) = std::str::from_utf8(data) {
        let _ = limes_extractors::canonical_windows_path(input);
        let _ = limes_extractors::windows_path_within(input, r"C:\workspace");
        let _ = limes_extractors::windows_path_is_secret(input);
        let _ = limes_extractors::windows_path_is_control_plane(input);
        let _ = limes_extractors::analyze_powershell_command(input);
        let _ = limes_extractors::powershell_safe(input);
        let _ = limes_extractors::powershell_paths_within(input, r"C:\workspace");
    }
});
