#!/usr/bin/env bash
# Download pinned Syft and GUAC release binaries into .tools/ and verify
# them against the checksums each project publishes. Linux x86-64 only.
#
# Usage: scripts/install-tools.sh
set -euo pipefail

SYFT_VERSION=1.57.2
GUAC_VERSION=1.1.0

TOOLS="$(cd "$(dirname "$0")/.." && pwd)/.tools"
mkdir -p "$TOOLS"
cd "$TOOLS"

# Resumes partial downloads and retries: the GUAC binaries are 100-150 MB each.
fetch() { curl -sSfL --retry 8 --retry-all-errors --retry-delay 3 -C - -o "$2" "$1"; }

# Syft: makes the SBOMs
syft_base="https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}"
syft_tar="syft_${SYFT_VERSION}_linux_amd64.tar.gz"
fetch "$syft_base/$syft_tar" "$syft_tar"
fetch "$syft_base/syft_${SYFT_VERSION}_checksums.txt" syft_checksums.txt
grep " ${syft_tar}\$" syft_checksums.txt | sha256sum -c -
tar -xzf "$syft_tar" syft
rm "$syft_tar"

# GUAC: guacgql is the graph database server, guacone the ingest/query CLI
guac_base="https://github.com/guacsec/guac/releases/download/v${GUAC_VERSION}"
fetch "$guac_base/guac_checksums.txt" guac_checksums.txt
for bin in guacone guacgql; do
  fetch "$guac_base/${bin}-linux-amd64" "${bin}-linux-amd64"
  grep " ${bin}-linux-amd64\$" guac_checksums.txt | sha256sum -c -
  mv "${bin}-linux-amd64" "$bin"
  chmod +x "$bin"
done

./syft version | grep -E '^Version'
./guacone --help >/dev/null && echo "guacone OK"
./guacgql --help >/dev/null && echo "guacgql OK"
