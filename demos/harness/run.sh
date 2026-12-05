#!/usr/bin/env bash
# Coding-agent harness: filesystem sandbox and git force-push, stamped by LIMES.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
export PATH="/home/manu/.var/app/com.vscodium.codium/data/cargo/bin:${PATH}"
cd "${ROOT}"
exec cargo run --release -p limes-siliconforge-arena -- --harness
