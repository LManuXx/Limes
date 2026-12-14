#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = limes_mcp::HttpUpstream::parse_url(text);
        let _ = limes_mcp::GatewayTopology::parse_toml(text);
    }
});
