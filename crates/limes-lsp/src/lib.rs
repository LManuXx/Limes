//! Pure-Rust Language Server Protocol (LSP) engine for `.limes` policies (`limes lsp` — M7.4).

pub mod analysis;
pub mod protocol;
pub mod server;

pub use analysis::{
    LspDiagnostic, LspPosition, LspRange, analyze_document, completion_items, format_document,
    hover_at,
};
pub use protocol::{MAX_LSP_MESSAGE_BYTES, ProtocolError, read_message, write_message};
pub use server::LspServer;

#[cfg(test)]
#[allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]
mod tests {
    use std::io::Cursor;

    use serde_json::json;

    use super::*;

    #[test]
    fn lsp_reports_syntax_hir_and_formal_verification_diagnostics() {
        let clean = r#"
policy Clean version "1.0" {
  default deny
  pin_schemas true
  tool git::status { allow_call }
}
"#;
        assert!(analyze_document(clean).is_empty());

        let syntax_bad = "policy Broken { tool git::status { allow_call ";
        let syn_diags = analyze_document(syntax_bad);
        assert_eq!(syn_diags.len(), 1);
        assert_eq!(syn_diags[0].code, "syntax");

        let hir_bad = r#"
policy BadHydrate {
  default deny
  tool bank::pay {
    allow_call
    hydrate fields ["iban"]
  }
}
"#;
        let hir_diags = analyze_document(hir_bad);
        assert_eq!(hir_diags.len(), 1);
        assert_eq!(hir_diags[0].code, "hir");

        let shadowed = r#"
policy Shadowed {
  default deny
  tool bank::pay { allow_call }
  rule AlwaysDeny {
    deny tool bank::pay(amount)
  }
  rule DeadRule {
    require_approval tool bank::pay(amount)
      when amount > 100.00
  }
}
"#;
        let verify_diags = analyze_document(shadowed);
        assert!(!verify_diags.is_empty());
        assert!(verify_diags.iter().any(|d| d.code == "verify"));
    }

    #[test]
    fn lsp_server_roundtrip_initialize_diagnostics_format_hover_and_rejects_oversized() {
        let mut input = Vec::new();
        let msgs = vec![
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
            json!({
                "jsonrpc": "2.0",
                "method": "textDocument/didOpen",
                "params": {
                    "textDocument": {
                        "uri": "file:///demo.limes",
                        "languageId": "limes",
                        "version": 1,
                        "text": "policy Demo { default deny tool shell::exec { allow_call } rule S { deny tool shell::exec(cmd) when not shell_no_network(cmd) } }"
                    }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "textDocument/hover",
                "params": {
                    "textDocument": {"uri": "file:///demo.limes"},
                    "position": {"line": 0, "character": 106}
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "textDocument/formatting",
                "params": { "textDocument": {"uri": "file:///demo.limes"} }
            }),
            json!({"jsonrpc": "2.0", "id": 4, "method": "shutdown", "params": null}),
            json!({"jsonrpc": "2.0", "method": "exit"}),
        ];
        for m in &msgs {
            write_message(&mut input, m).unwrap();
        }

        let mut reader = Cursor::new(input);
        let mut output = Vec::new();
        let mut server = LspServer::new();
        server.run(&mut reader, &mut output).unwrap();

        let mut out_reader = Cursor::new(output);
        let mut responses = Vec::new();
        while let Some(msg) = read_message(&mut out_reader).unwrap() {
            responses.push(msg);
        }
        assert_eq!(responses.len(), 5);
        assert_eq!(responses[0]["result"]["serverInfo"]["name"], "limes-lsp");
        assert_eq!(responses[1]["method"], "textDocument/publishDiagnostics");
        assert!(
            responses[1]["params"]["diagnostics"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        assert!(
            responses[2]["result"]["contents"]["value"]
                .as_str()
                .unwrap()
                .contains("shell_no_network")
        );
        assert!(
            responses[3]["result"][0]["newText"]
                .as_str()
                .unwrap()
                .contains("policy Demo")
        );

        // Oversized Content-Length is rejected fail-closed (anti-OOM DoS):
        let giant = format!("Content-Length: {}\r\n\r\n", MAX_LSP_MESSAGE_BYTES + 1);
        let mut bad_reader = Cursor::new(giant.into_bytes());
        assert!(read_message(&mut bad_reader).is_err());
    }
}
