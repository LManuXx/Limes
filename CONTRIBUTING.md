# Contributing to LIMES

Thank you for contributing to **LIMES**. Before submitting a pull request, please review the **10 Non-Negotiable Engineering Invariants** in [`AGENTS.md`](AGENTS.md):

1. **Fail-Closed Always:** Every parser, extractor, WASM fuel, budget, schema-lock, or internal error must return `Verdict::Deny`.
2. **Zero-Trust Default (`default deny`):** Undeclared tools, resources, prompts, and sampling are denied and hidden from `tools/list`.
3. **Zero `unsafe`, Zero Panics, Zero Floats in Production:** Enforced mechanically by workspace lints (`unsafe_code = "forbid"`, `missing_docs = "deny"`, `clippy::unwrap_used = "deny"`, `clippy::expect_used = "deny"`, `clippy::panic = "deny"`, `clippy::indexing_slicing = "deny"`, `clippy::float_arithmetic = "deny"`). Only minimal FFI crates (`bindings/c-abi`, `adapters/limes-envoy-wasm`) may use bounded FFI `unsafe`.
4. **Hermetic WASM:** `policy.wasm` must have `0` WASI imports and keep `SessionState <= 4096 B`.
5. **No Raw Secrets in Audit Logs:** Never persist vaulted secret values to disk or stderr.

## Required Quality Gates Before Opening a PR

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
cargo test --workspace
cargo build --release -p limes-cli -p limes-cabi
cargo test --manifest-path adapters/limes-envoy-wasm/Cargo.toml
cargo build --release --target wasm32-unknown-unknown --manifest-path adapters/limes-envoy-wasm/Cargo.toml
PYTHONPATH=bindings/python python3 -m unittest discover -v -s bindings/python/tests
node --test bindings/node/test/limes_guard.test.mjs
bash demos/coding-shield/run.sh
```

## Adding or Updating Policies

Every policy under `policies/` must pass `limes verify <policy.limes>` with `0 findings` and include an adversarial regression test demonstrating both allowed benign behavior and denied attack behavior.
