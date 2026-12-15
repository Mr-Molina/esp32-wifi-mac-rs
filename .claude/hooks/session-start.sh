#!/usr/bin/env bash
# Claude Code SessionStart hook: set this repository up from its own scripts.
# Synchronous, so the toolchain is ready before the first command runs. After
# the first session, scripts/setup-dev.sh only checks and skips (~1 s).
set -euo pipefail
unset CDPATH
repo_root="$(cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
cd -- "${repo_root}"

lock_file="${TMPDIR:-/tmp}/esp32-wifi-mac-rs-setup-dev.lock"
if command -v flock >/dev/null 2>&1; then
    exec 9>"$lock_file"
    flock -w 60 -x 9
    exec "${repo_root}/scripts/setup-dev.sh" >&2
else
    lock_dir="${lock_file}.d"
    attempts=0
    while ! mkdir "$lock_dir" 2>/dev/null; do
        attempts=$((attempts + 1))
        if [ "$attempts" -ge 300 ]; then
            echo "session-start: timed out waiting for ${lock_dir}" >&2
            exit 1
        fi
        sleep 0.2
    done
    trap 'rmdir "$lock_dir" 2>/dev/null || true' EXIT
    "${repo_root}/scripts/setup-dev.sh" >&2
fi
