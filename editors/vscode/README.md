# LIMES Editor Support (VS Code / VSCodium)

Provides TextMate syntax highlighting for `.limes` policies and integrates with the pure-Rust `limes lsp` language server (`cli/limes-cli`) for real-time:

- Syntax & HIR semantic diagnostics
- Formal static verification (`limes verify` shadowed rules, unreachable rules, vacuous capabilities, multi-step leak traces)
- Document formatting (`limes fmt`)
- Lattice & extractor hover documentation and completion

## Usage

1. Build and install `limes`:
   ```bash
   cargo install --path cli/limes-cli
   ```
2. Launch the LSP server directly from any LSP-capable editor (Neovim, Helix, Zed, VS Code):
   ```bash
   limes lsp
   ```
