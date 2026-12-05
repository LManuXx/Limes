#!/usr/bin/env bash
# Release microbenchmark: before_call and full round trip.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
export PATH="/home/manu/.var/app/com.vscodium.codium/data/cargo/bin:${PATH}"
cd "${ROOT}"
exec cargo run --release -p limes-adversarial --example latency_bench
