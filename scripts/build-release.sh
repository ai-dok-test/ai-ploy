#!/usr/bin/env bash
# Builds a release directory with binaries (amd64/arm64), checksums and installers.
#
# Usage: scripts/build-release.sh [version]
# Result: dist-release/ with
#   aiployd-amd64, aiployd-arm64, aiploy-amd64, aiploy-arm64 (jeweils + .sha256)
#   install-host.sh, install-agent.sh, firewall.sh, aiploy-firewall.service/.timer
#   aiploy-state-backup.sh, aiploy-state-backup.service/.timer
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="${1:-0.1.0}"
OUT="$ROOT/dist-release"
export CGO_ENABLED=0

if command -v go >/dev/null 2>&1; then
  GO=go
elif [ -x /tmp/opencode/go/bin/go ]; then
  GO=/tmp/opencode/go/bin/go
else
  echo "go not found (PATH or /tmp/opencode/go/bin/go)" >&2
  exit 2
fi

rm -rf "$OUT"
mkdir -p "$OUT"
cd "$ROOT"
for arch in amd64 arm64; do
  echo "== linux/$arch"
  GOOS=linux GOARCH="$arch" "$GO" build -trimpath -ldflags "-s -w" -o "$OUT/aiployd-$arch" ./cmd/aiployd
  GOOS=linux GOARCH="$arch" "$GO" build -trimpath -ldflags "-s -w" -o "$OUT/aiploy-$arch" ./cmd/aiploy
done
cp install/install-host.sh install/install-agent.sh install/firewall.sh \
   install/aiploy-firewall.service install/aiploy-firewall.timer \
   install/aiploy-state-backup.sh install/aiploy-state-backup.service \
   install/aiploy-state-backup.timer "$OUT/"
cp install/agents-snippet.md "$OUT/agents-snippet.md"
cp install/skills/aiploy/SKILL.md "$OUT/aiploy-skill.md"
cp install/orchestrator-append.md "$OUT/orchestrator-append.md"
(cd "$OUT" && sha256sum aiployd-amd64 aiployd-arm64 aiploy-amd64 aiploy-arm64 > SHA256SUMS)
for f in aiployd-amd64 aiployd-arm64 aiploy-amd64 aiploy-arm64; do
  (cd "$OUT" && sha256sum "$f" > "$f.sha256")
done
echo
echo "Release $VERSION built to $OUT:"
ls -la "$OUT"
