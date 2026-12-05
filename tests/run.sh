#!/usr/bin/env bash
# Full workspace test suite.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export PATH="/home/manu/.var/app/com.vscodium.codium/data/cargo/bin:${PATH}"
cd "${ROOT}"
exec cargo test --workspace
