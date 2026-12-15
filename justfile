# LIMES Monorepo Automation Recipes
# Run with `just <recipe>` or execute the underlying cargo commands directly.

default: check clippy test doc

# Fast workspace typecheck
check:
    cargo check --workspace --all-targets

# Enforce Zero-Panic, Zero-Float, and Pedantic Quality Gates
clippy:
    cargo clippy --workspace --all-targets -- -D warnings

# Run unit, integration, adversarial, and property-based (proptest) suites
test:
    cargo test --workspace

# Verify 100% public API documentation coverage
doc:
    RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps

# Run release-mode empirical latency & footprint microbenchmarks
bench:
    cargo run --release -p limes-adversarial --example latency_bench

# Run extreme adversarial, chaos, fuzz, and 50k-call soak test bench (X1-X16)
extreme:
    bash tests/adversarial/extreme.sh

# Formally verify all production MCP policy packs (GitHub, Postgres, Slack, Stripe)
verify-packs:
    cargo build --release -p limes-cli
    for f in policies/packs/*.limes; do ./target/release/limes verify "$f" || exit 1; done

# Run 30-second Coding-Agent Shield demo (init + wrap + coding-safe + watch)
demo-coding:
    bash demos/coding-shield/run.sh

# Build deployable Envoy Proxy-Wasm v0.2.1 filter (wasm32-unknown-unknown)
envoy-wasm:
    cargo build --release --target wasm32-unknown-unknown --manifest-path adapters/limes-envoy-wasm/Cargo.toml

# Build C-ABI shared library and run Python SDK test suite
sdk-python:
    cargo build --release -p limes-cabi
    PYTHONPATH=bindings/python python3 -m unittest discover -v -s bindings/python/tests

# Build limes CLI bridge and run Node.js / TypeScript SDK test suite
sdk-node:
    cargo build --release -p limes-cli
    node --test bindings/node/test/limes_guard.test.mjs

# Recompile both English and Spanish LaTeX scientific papers
papers:
    cd docs/paper/en && tectonic -o .. main.tex && mv ../main.pdf ../limes-paper-en.pdf
    cd docs/paper/es && tectonic -o .. main.tex && mv ../main.pdf ../limes-paper-es.pdf

# Assemble and preview the GitHub Pages frontend locally at http://127.0.0.1:8089
site-preview:
    rm -rf _site && mkdir -p _site/assets _site/papers
    cp -r site/* _site/
    cp docs/assets/limes-logo.svg docs/assets/limes-icon.svg _site/assets/
    cp docs/paper/limes-paper-en.pdf docs/paper/limes-paper-es.pdf _site/papers/
    node --check _site/data.js && node --check _site/app.js
    python3 -m http.server 8089 -d _site
