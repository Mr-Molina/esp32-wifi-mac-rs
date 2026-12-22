#!/usr/bin/env bash
# One-shot, idempotent development setup for esp32-wifi-mac-rs.
#
# Installs only what is missing, so it is cheap to re-run (the Claude Code
# SessionStart hook runs it on every session start):
#   1. rustup + stable toolchain with rustfmt, clippy, rust-analyzer
#   2. cargo-deny
#   3. espup and the pinned `esp` Xtensa toolchain (rust-toolchain.toml)
#   4. upstream esp-wifi-sys-esp32 0.4.0 for the seam crate (fetch-upstream.sh)
# Then puts the Xtensa GCC and libclang on the environment:
#   - in Claude Code, by appending to $CLAUDE_ENV_FILE;
#   - elsewhere, `source "${ESP_EXPORT_FILE}"` (printed at the end).
#
# Bump the pins below together with CI and CLAUDE.md.
set -euo pipefail

ESP_TOOLCHAIN_VERSION=1.97.0.0   # `rustc +esp --version` ends in "(1.97.0.0)"
ESPUP_VERSION=0.19.0
CARGO_DENY_VERSION=0.22.3
RUSTUP_INIT_SHA256=d890e2fef6fa991b19cde2e608199bc1dca4e37f41f884edf8849ff693048de6
ESP_EXPORT_FILE="${ESP_EXPORT_FILE:-$HOME/export-esp.sh}"

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
log() { echo "setup-dev: $*" >&2; }

# Tools are installed with the stable toolchain from $HOME, so the repo's
# rust-toolchain.toml (which names `esp`) cannot get in the way before `esp`
# exists.
stable() { (cd "$HOME" && RUSTUP_TOOLCHAIN=stable "$@"); }

# 1. rustup + stable --------------------------------------------------------
export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
if ! command -v rustup >/dev/null 2>&1; then
  log "installing rustup"
  # Download to a temp file and verify pinned SHA-256 before executing.
  trap 'rm -f "${rustup_tmp:-}"' EXIT
  rustup_tmp="$(mktemp)"
  curl --proto '=https' --tlsv1.2 -sSf -o "${rustup_tmp}" https://static.rust-lang.org/rustup/rustup-init.sh
  actual_sha256="$(sha256sum "${rustup_tmp}" | cut -d' ' -f1)"
  if [ "${actual_sha256}" != "${RUSTUP_INIT_SHA256}" ]; then
    rm -f "${rustup_tmp}"
    log "ERROR: rustup-init.sh SHA-256 mismatch (expected ${RUSTUP_INIT_SHA256}, got ${actual_sha256})"
    exit 1
  fi
  sh "${rustup_tmp}" -y --no-modify-path --profile minimal --default-toolchain stable
  rm -f "${rustup_tmp}"
fi
installed="$(rustup component list --installed --toolchain stable 2>/dev/null || true)"
for c in rustfmt clippy rust-analyzer; do
  if ! grep -q "^${c}" <<<"${installed}"; then
    log "adding stable component ${c}"
    rustup toolchain install stable --profile minimal --component "${c}" >/dev/null
  fi
done

# 2. cargo-deny --------------------------------------------------------------
if ! command -v cargo-deny >/dev/null 2>&1; then
  log "installing cargo-deny ${CARGO_DENY_VERSION} (one-time build, a few minutes)"
  stable cargo install --locked cargo-deny --version "${CARGO_DENY_VERSION}"
fi

# 3. espup + pinned esp toolchain -------------------------------------------
esp_ok() {
  rustup toolchain list | grep -q '^esp' \
    && (cd "$HOME" && rustc +esp --version 2>/dev/null) | grep -qF "(${ESP_TOOLCHAIN_VERSION})" \
    && [ -f "${ESP_EXPORT_FILE}" ]
}
if ! esp_ok; then
  if ! espup --version 2>/dev/null | grep -qF " ${ESPUP_VERSION}"; then
    log "installing espup ${ESPUP_VERSION}"
    stable cargo install --locked --force espup --version "${ESPUP_VERSION}"
  fi
  log "installing esp toolchain ${ESP_TOOLCHAIN_VERSION} (one-time, large download)"
  # --skip-version-parse: the version is pinned exactly, so espup need not
  # query the GitHub API (blocked or rate-limited on some networks); the
  # release assets themselves are plain downloads.
  (cd "$HOME" && espup install --skip-version-parse --targets esp32 \
    --toolchain-version "${ESP_TOOLCHAIN_VERSION}" \
    --export-file "${ESP_EXPORT_FILE}")
fi

# 4. upstream crate for the seam --------------------------------------------
"${repo_root}/scripts/fetch-upstream.sh"

# Environment ----------------------------------------------------------------
if [ -n "${CLAUDE_ENV_FILE:-}" ]; then
  env_marker="# esp32-wifi-mac-rs setup-dev"
  if [ ! -f "${CLAUDE_ENV_FILE}" ] || ! grep -qF "${env_marker}" "${CLAUDE_ENV_FILE}"; then
    {
      echo "${env_marker}"
      printf 'export PATH=%q:"$PATH"\n' "${CARGO_HOME:-$HOME/.cargo}/bin"
      cat "${ESP_EXPORT_FILE}"
    } >>"${CLAUDE_ENV_FILE}"
  fi
  log "environment exported to this Claude Code session"
else
  log "done. In each new shell run:  source \"${ESP_EXPORT_FILE}\""
fi
