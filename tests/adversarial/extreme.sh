#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

echo "=== [1/2] Running LIMES Extreme Adversarial & Chaos Test Bench (X1-X16) ==="
cargo test --release -p limes-adversarial --test extreme_bench -- --nocapture

echo ""
echo "=== [2/2] Running LIMES Extreme Throughput & Soak Stress Benchmark (X11) ==="
cargo run --release -p limes-adversarial --example extreme_stress
