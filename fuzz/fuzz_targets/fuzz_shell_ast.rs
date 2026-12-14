#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(cmd) = std::str::from_utf8(data) {
        let _ = limes_extractors::analyze_shell_command(cmd);
        let allow = ["git", "cargo", "rg", "ls", "cat"];
        let _ = limes_extractors::shell_commands_in(cmd, &allow);
        let _ = limes_extractors::shell_no_subshell(cmd);
        let _ = limes_extractors::shell_no_network(cmd);
        let _ = limes_extractors::shell_paths_within(cmd, "/workspace");
    }
});
