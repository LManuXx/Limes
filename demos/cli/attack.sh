#!/usr/bin/env bash
# Same six attacks as run.sh. This entry exists so every demo has an attack command.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
exec "${ROOT}/demos/cli/run.sh"
