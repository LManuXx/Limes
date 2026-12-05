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

# Recompile both English and Spanish LaTeX scientific papers
papers:
    cd docs/paper/en && tectonic -o .. main.tex && mv ../main.pdf ../limes-paper-en.pdf
    cd docs/paper/es && tectonic -o .. main.tex && mv ../main.pdf ../limes-paper-es.pdf
