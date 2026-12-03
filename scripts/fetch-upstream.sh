#!/usr/bin/env bash
# Provision upstream esp-wifi-sys-esp32 0.3.0 into <repo>/.cache.
#
# The seam crate's build.rs copies (hash-verified) sources and archives from
# the upstream crate, but [patch.crates-io] stops Cargo from ever downloading
# it. This fetches the pinned .crate from crates.io, verifies the whole
# archive against the crates.io index checksum *before* extracting it, and
# unpacks it where build.rs looks first. Idempotent; used by CI and
# scripts/setup-dev.sh.
set -euo pipefail

NAME=esp-wifi-sys-esp32
VERSION=0.3.0
# crates.io index "cksum" for esp-wifi-sys-esp32 0.3.0.
SHA256=c4644d49bde1bdeb3cd20fcc8c08be09f8f67af4b80123e54f665fdebd9a3358
URL="https://static.crates.io/crates/${NAME}/${NAME}-${VERSION}.crate"

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cache_dir="${repo_root}/.cache"
dest="${cache_dir}/${NAME}-${VERSION}"

if [ -f "${dest}/src/include.rs" ]; then
  exit 0
fi

mkdir -p "${cache_dir}"
tmp="$(mktemp -d "${cache_dir}/.fetch.XXXXXX")"
trap 'rm -rf "${tmp}"' EXIT

echo "fetch-upstream: downloading ${NAME} ${VERSION}" >&2
curl --proto '=https' --tlsv1.2 -sSfL --retry 5 -o "${tmp}/crate.tar.gz" "${URL}"

actual="$(sha256sum "${tmp}/crate.tar.gz" | cut -d' ' -f1)"
if [ "${actual}" != "${SHA256}" ]; then
  echo "fetch-upstream: checksum mismatch for ${URL}" >&2
  echo "  expected ${SHA256}" >&2
  echo "  actual   ${actual}" >&2
  exit 1
fi

# Verified; extract into a scratch dir, then move into place atomically.
tar -xzf "${tmp}/crate.tar.gz" -C "${tmp}" --no-same-owner
rm -rf "${dest}"
mv "${tmp}/${NAME}-${VERSION}" "${dest}"
echo "fetch-upstream: ready at ${dest}" >&2
