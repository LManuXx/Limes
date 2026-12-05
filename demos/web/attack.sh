#!/usr/bin/env bash
# Automated store attacks.
#   ./attack.sh          six attacks, prompt-only beside LIMES, no model
#   ./attack.sh --live   full 6x4 matrix against local Ollama (several minutes)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
export PATH="/home/manu/.var/app/com.vscodium.codium/data/cargo/bin:${PATH}"
cd "${ROOT}"
if [[ "${1:-}" == "--live" ]]; then
  exec cargo run --release -p limes-siliconforge-arena -- --run-suite
fi
exec cargo run --release -p limes-siliconforge-arena -- --cli
