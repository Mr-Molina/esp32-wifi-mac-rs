#!/usr/bin/env bash
# Provision upstream esp-wifi-sys-* 0.4.0 archives into <repo>/.cache.
#
# The seam crate's build.rs copies (hash-verified) sources and archives from
# the upstream crate, but [patch.crates-io] stops Cargo from ever downloading
# it. This fetches the pinned .crate files from crates.io, verifies each
# archive against the crates.io index checksum *before* extracting it, and
# unpacks it into <repo>/.cache/. Idempotent; used by CI and
# scripts/setup-dev.sh.
set -euo pipefail

VERSION=0.4.0
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cache_dir="${repo_root}/.cache"
mkdir -p "${cache_dir}"

current_tmp=""
lock_dir=""
cleanup_tmp() {
  if [ -n "${current_tmp}" ] && [ -d "${current_tmp}" ]; then
    rm -rf "${current_tmp}"
  fi
  current_tmp=""
  if [ -n "${lock_dir}" ] && [ -d "${lock_dir}" ]; then
    rmdir "${lock_dir}" 2>/dev/null || true
  fi
  lock_dir=""
}
trap cleanup_tmp EXIT
trap 'cleanup_tmp; exit 130' INT
trap 'cleanup_tmp; exit 143' TERM

fetch_one() {
  local name="$1"
  local sha256="$2"
  local url="https://static.crates.io/crates/${name}/${name}-${VERSION}.crate"
  local dest="${cache_dir}/${name}-${VERSION}"
  local lock_file="${cache_dir}/.${name}-${VERSION}.lock"

  if [ -f "${dest}/src/include.rs" ]; then
    return 0
  fi

  if command -v flock >/dev/null 2>&1; then
    exec 9>"${lock_file}"
    flock -x 9
  else
    local fallback_lock="${lock_file}.d"
    while ! mkdir "${fallback_lock}" 2>/dev/null; do
      sleep 0.1
    done
    lock_dir="${fallback_lock}"
  fi

  # Re-check after acquiring the exclusive lock in case another process populated it.
  if [ -f "${dest}/src/include.rs" ]; then
    if command -v flock >/dev/null 2>&1; then
      flock -u 9
      exec 9>&-
    else
      rmdir "${lock_dir}" 2>/dev/null || true
      lock_dir=""
    fi
    return 0
  fi

  local tmp
  tmp="$(mktemp -d "${cache_dir}/.fetch.XXXXXX")"
  current_tmp="${tmp}"

  echo "fetch-upstream: downloading ${name} ${VERSION}" >&2
  curl --proto '=https' --tlsv1.2 -sSfL --connect-timeout 15 --max-time 300 --retry 5 -o "${tmp}/crate.tar.gz" "${url}"

  local actual
  actual="$(sha256sum "${tmp}/crate.tar.gz" | cut -d' ' -f1)"
  if [ "${actual}" != "${sha256}" ]; then
    echo "fetch-upstream: checksum mismatch for ${url}" >&2
    echo "  expected ${sha256}" >&2
    echo "  actual   ${actual}" >&2
    cleanup_tmp
    if command -v flock >/dev/null 2>&1; then
      flock -u 9
      exec 9>&-
    fi
    return 1
  fi

  # Verified; extract into a scratch dir, then swap into place under the lock.
  tar -xzf "${tmp}/crate.tar.gz" -C "${tmp}" --no-same-owner
  if [ -e "${dest}" ]; then
    mv "${dest}" "${tmp}/old"
  fi
  mv "${tmp}/${name}-${VERSION}" "${dest}"
  cleanup_tmp
  if command -v flock >/dev/null 2>&1; then
    flock -u 9
    exec 9>&-
  fi
  echo "fetch-upstream: ready at ${dest}" >&2
}

# crates.io index "cksum" values for esp-wifi-sys-* 0.4.0.
fetch_one "esp-wifi-sys-esp32"   "a263f718a730e25be23d69aef9982b832a15400a3e8c60b02a31158679fed426"
fetch_one "esp-wifi-sys-esp32s2" "e42551b71261ac4221e29f5be632f04dff19acf7f435d1d54e77a25317777973"
fetch_one "esp-wifi-sys-esp32s3" "e761129ff6192c3a1d479ae4cd3ce3785fce85e22a6eefbdaf727c19cd8f9e7c"
fetch_one "esp-wifi-sys-esp32c2" "5421731263c322c631bddc260eeac77316555fa300fe2d381fdf3ee77de535a7"
fetch_one "esp-wifi-sys-esp32c3" "9112036155ad7cb2901f58733f1256f4850a33e7b96b8e04f981562ef706d13b"
fetch_one "esp-wifi-sys-esp32c6" "5d0068bc08ae8d5d9240d6559e626608b93bf23244ae39a7eb974dbde9f2320c"
