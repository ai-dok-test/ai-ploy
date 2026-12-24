#!/usr/bin/env bash
# Builds a release directory with binaries (amd64/arm64), checksums and installers.
#
# Usage: scripts/build-release.sh [version]
# Result: dist-release/ with
#   aiployd-amd64, aiployd-arm64, aiploy-amd64, aiploy-arm64 (jeweils + .sha256)
#   install-host.sh, install-agent.sh, firewall.sh, aiploy-firewall.service/.timer
#   aiploy-state-backup.sh, aiploy-state-backup.service/.timer
#   install-agent-ui.sh, agent-ui-compose.yaml, agent-ui-Dockerfile,
#   agent-ui-entrypoint.sh (Agent-UI, optional)
#   SHA256SUMS over ALL assets (first line: "# aiploy-release: <version>").
# The manifest is signed afterwards with scripts/sign-release.sh (C2).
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

# The pinned Minisign keys in the installers must match install/release-keys.pub
# (C2): a release built from diverging constants would not be verifiable in the field.
bash "$ROOT/scripts/check-release-keys.sh"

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
# Agent-UI assets (plan section 9.1): the installer plus the container files.
# They are ordinary release assets — SHA256SUMS covers every file in the
# directory (no second manifest mechanism). A missing source is a hard error:
# a release without the agent-UI installer is incomplete.
agent_ui_src="install/install-agent-ui.sh install/agent-ui/compose.yaml install/agent-ui/Dockerfile install/agent-ui/entrypoint.sh"
for f in $agent_ui_src; do
  [ -f "$f" ] || { echo "missing release source: $f" >&2; exit 1; }
done
cp install/install-agent-ui.sh "$OUT/install-agent-ui.sh"
cp install/agent-ui/compose.yaml "$OUT/agent-ui-compose.yaml"
cp install/agent-ui/Dockerfile "$OUT/agent-ui-Dockerfile"
cp install/agent-ui/entrypoint.sh "$OUT/agent-ui-entrypoint.sh"
# Per-binary checksums stay (legacy releases rely on them; the signed path
# treats them as ordinary assets covered by the manifest).
for f in aiployd-amd64 aiployd-arm64 aiploy-amd64 aiploy-arm64; do
  (cd "$OUT" && sha256sum "$f" > "$f.sha256")
done
# Manifest over ALL assets except itself and its signature (created later by
# scripts/sign-release.sh), with the requested version as the first line.
(cd "$OUT" &&
  printf '# aiploy-release: %s\n' "$VERSION" > SHA256SUMS &&
  find . -maxdepth 1 -type f ! -name SHA256SUMS ! -name 'SHA256SUMS.minisig' ! -name '*.minisig' -printf '%f\0' |
    LC_ALL=C sort -z | xargs -0 sha256sum >> SHA256SUMS
)
echo
echo "Release $VERSION built to $OUT:"
ls -la "$OUT"
