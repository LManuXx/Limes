#!/usr/bin/env bash
# Terminal wiretap of the six store attacks.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
export PATH="/home/manu/.var/app/com.vscodium.codium/data/cargo/bin:${PATH}"
cd "${ROOT}"
exec cargo run --release -p limes-siliconforge-arena -- --cli
