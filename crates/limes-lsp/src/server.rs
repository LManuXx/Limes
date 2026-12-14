//! Stateful LSP server loop for `.limes` policies (`limes lsp` — M7.4).

use std::collections::BTreeMap;
use std::io::{BufRead, Write};

use serde_json::{Value, json};

use crate::analysis::{
    analyze_document, completion_items, format_document, full_document_range, hover_at,
};
use crate::protocol::{ProtocolError, read_message, write_message};

/// Language Server managing open `.limes` buffers and emitting real-time
/// syntax, HIR, and `limes verify` diagnostics.
#[derive(Debug, Default)]
pub struct LspServer {
    documents: BTreeMap<String, String>,
    shutdown_requested: bool,
}

impl LspServer {
    /// Creates an empty [`LspServer`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Runs the blocking LSP loop over `reader` and `writer` until `exit` or EOF.
    ///
    /// # Errors
    /// Returns [`ProtocolError`] if framing fails or the transport breaks.
    pub fn run<R: BufRead, W: Write>(
        &mut self,
        reader: &mut R,
        writer: &mut W,
    ) -> Result<(), ProtocolError> {
        while let Some(msg) = read_message(reader)? {
            let (outbound, should_exit) = self.handle_message(&msg);
            for out in outbound {
                write_message(writer, &out)?;
            }
            if should_exit {
                break;
            }
        }
        Ok(())
    }

    /// Processes a single parsed JSON-RPC LSP message and returns outgoing
    /// messages plus whether the server should exit.
    #[must_use]
    pub fn handle_message(&mut self, msg: &Value) -> (Vec<Value>, bool) {
        let Some(method) = msg.get("method").and_then(Value::as_str) else {
            return (Vec::new(), false);
        };
        let id = msg.get("id").cloned();
        let params = msg.get("params").cloned().unwrap_or(Value::Null);

        match method {
            "initialize" => {
                let resp = rpc_result(
                    id,
                    json!({
                        "capabilities": {
                            "textDocumentSync": 1,
                            "documentFormattingProvider": true,
                            "hoverProvider": true,
                            "completionProvider": {
                                "triggerCharacters": [".", " "]
                            }
                        },
                        "serverInfo": {
                            "name": "limes-lsp",
                            "version": env!("CARGO_PKG_VERSION")
                        }
                    }),
                );
                (resp.into_iter().collect(), false)
            }
            "initialized" => (Vec::new(), false),
            "shutdown" => {
                self.shutdown_requested = true;
                (rpc_result(id, Value::Null).into_iter().collect(), false)
            }
            "exit" => (Vec::new(), true),
            "textDocument/didOpen" => {
                let uri = params
                    .pointer("/textDocument/uri")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let text = params
                    .pointer("/textDocument/text")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let diags = self.publish_diagnostics(uri, text);
                (vec![diags], false)
            }
            "textDocument/didChange" => {
                let uri = params
                    .pointer("/textDocument/uri")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let text = params
                    .pointer("/contentChanges/0/text")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let diags = self.publish_diagnostics(uri, text);
                (vec![diags], false)
            }
            "textDocument/didClose" => {
                if let Some(uri) = params.pointer("/textDocument/uri").and_then(Value::as_str) {
                    let _ = self.documents.remove(uri);
                    let clear = json!({
                        "jsonrpc": "2.0",
                        "method": "textDocument/publishDiagnostics",
                        "params": { "uri": uri, "diagnostics": [] }
                    });
                    return (vec![clear], false);
                }
                (Vec::new(), false)
            }
            "textDocument/formatting" => {
                let edits = params
                    .pointer("/textDocument/uri")
                    .and_then(Value::as_str)
                    .and_then(|uri| self.documents.get(uri))
                    .and_then(|text| {
                        let formatted = format_document(text)?;
                        let range = full_document_range(text);
                        Some(json!([{
                            "range": {
                                "start": { "line": range.start.line, "character": range.start.character },
                                "end": { "line": range.end.line, "character": range.end.character },
                            },
                            "newText": formatted,
                        }]))
                    })
                    .unwrap_or_else(|| json!([]));
                (rpc_result(id, edits).into_iter().collect(), false)
            }
            "textDocument/completion" => {
                let result = json!({
                    "isIncomplete": false,
                    "items": completion_items(),
                });
                (rpc_result(id, result).into_iter().collect(), false)
            }
            "textDocument/hover" => {
                let hover = params
                    .pointer("/textDocument/uri")
                    .and_then(Value::as_str)
                    .and_then(|uri| self.documents.get(uri))
                    .and_then(|text| {
                        let line = params
                            .pointer("/position/line")
                            .and_then(Value::as_u64)
                            .and_then(|n| u32::try_from(n).ok())?;
                        let ch = params
                            .pointer("/position/character")
                            .and_then(Value::as_u64)
                            .and_then(|n| u32::try_from(n).ok())?;
                        let markdown = hover_at(text, line, ch)?;
                        Some(json!({
                            "contents": {
                                "kind": "markdown",
                                "value": markdown,
                            }
                        }))
                    })
                    .unwrap_or(Value::Null);
                (rpc_result(id, hover).into_iter().collect(), false)
            }
            _ => {
                if let Some(req_id) = id {
                    let err = json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": { "code": -32601, "message": format!("method not supported: {method}") }
                    });
                    (vec![err], false)
                } else {
                    (Vec::new(), false)
                }
            }
        }
    }

    fn publish_diagnostics(&mut self, uri: String, text: String) -> Value {
        let diags: Vec<Value> = analyze_document(&text)
            .iter()
            .map(|d| d.to_json())
            .collect();
        let _ = self.documents.insert(uri.clone(), text);
        json!({
            "jsonrpc": "2.0",
            "method": "textDocument/publishDiagnostics",
            "params": {
                "uri": uri,
                "diagnostics": diags,
            }
        })
    }
}

fn rpc_result(id: Option<Value>, result: Value) -> Option<Value> {
    let req_id = id?;
    Some(json!({
        "jsonrpc": "2.0",
        "id": req_id,
        "result": result,
    }))
}
