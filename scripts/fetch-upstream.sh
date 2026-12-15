#!/usr/bin/env bash
# Provision upstream esp-wifi-sys-* 0.3.0 archives into <repo>/.cache.
#
# The seam crate's build.rs copies (hash-verified) sources and archives from
# the upstream crate, but [patch.crates-io] stops Cargo from ever downloading
# it. This fetches the pinned .crate files from crates.io, verifies each
# archive against the crates.io index checksum *before* extracting it, and
# unpacks it into <repo>/.cache/. Idempotent; used by CI and
# scripts/setup-dev.sh.
set -euo pipefail

VERSION=0.3.0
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

# crates.io index "cksum" values for esp-wifi-sys-* 0.3.0.
fetch_one "esp-wifi-sys-esp32"   "c4644d49bde1bdeb3cd20fcc8c08be09f8f67af4b80123e54f665fdebd9a3358"
fetch_one "esp-wifi-sys-esp32s2" "2f79fe19c5ce6b1eafa6ce7f022e5cd0aca8e6d01c9d1e29b4c9ad62b1f5f82a"
fetch_one "esp-wifi-sys-esp32s3" "b1e227f3f97c28c6f52bd28758ddb544854fe52d48b3219a5194846ec982fcfb"
fetch_one "esp-wifi-sys-esp32c2" "57b97263761d6fc207eeffa1f4330b7b80dbf78e5ebe201aa32bf9d37d2ee5cc"
fetch_one "esp-wifi-sys-esp32c3" "c1345555a7856033077e8ca26572e4739a1b43f8d52daaa0fdf6a1497fe88845"
fetch_one "esp-wifi-sys-esp32c6" "5bb01c06a3dbd75121146f619513ee610505b2d80ce3c421ed0c840a19e12f67"
