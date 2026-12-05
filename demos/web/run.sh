#!/usr/bin/env bash
# SiliconForge store. Opens the web demo on http://127.0.0.1:8090
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
export PATH="/home/manu/.var/app/com.vscodium.codium/data/cargo/bin:${PATH}"
cd "${ROOT}"
exec cargo run --release -p limes-siliconforge-arena -- --serve 127.0.0.1:8090
