#!/bin/bash
# Claude Code SessionStart hook: set this repository up from its own scripts.
# Synchronous, so the toolchain is ready before the first command runs. After
# the first session, scripts/setup-dev.sh only checks and skips (~1 s).
set -euo pipefail
cd "${CLAUDE_PROJECT_DIR:-$(dirname "$0")/../..}"
exec scripts/setup-dev.sh
