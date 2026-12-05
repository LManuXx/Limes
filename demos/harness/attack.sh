#!/usr/bin/env bash
# The harness script is the attack: path escape, force-push, undeclared shell.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
exec "${ROOT}/demos/harness/run.sh"
