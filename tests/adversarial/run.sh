#!/usr/bin/env bash
# A1–A7 against the real WASM engine, vault, audit chain, and MCP firewall.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
export PATH="/home/manu/.var/app/com.vscodium.codium/data/cargo/bin:${PATH}"
cd "${ROOT}"
exec cargo test -p limes-adversarial -- --nocapture
