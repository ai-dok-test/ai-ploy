#!/usr/bin/env bash
# Release verification drill (C2 / SEC-13): builds a release, signs it with a
# THROWAWAY Minisign key pair (temp dir, never committed), serves it over HTTP
# on a high loopback port and runs both UNMODIFIED installers with
# --verify-only against good and tampered releases.
#
# Cases (expected exit code):
#   1. signed release, matching version                          -> 0
#   2. one byte changed in aiployd-amd64                         -> non-zero
#   3. signature removed (SHA256SUMS.minisig missing)            -> non-zero
#   4. side asset (firewall.sh) served with content that differs
#      from the manifest (checksum mismatch)                     -> non-zero
#   5. manifest version does not match the requested tag         -> non-zero
#   6. unsigned legacy layout without flags                      -> non-zero
#   7. unsigned legacy layout with --allow-unsigned
#      --release-version <tag>                                   -> 0 + warning
#   8. --release URL without a v… segment and without
#      --release-version                                         -> non-zero
#   9. asset listed in the manifest but missing on the server    -> non-zero
#  10. unsafe manifest entry (../evil): refused, and nothing is
#      written outside the installer's private temp dir          -> non-zero
#  11. wrong AIPLOY_TEST_MINISIGN_PUBKEY (other valid key)       -> non-zero
#  12. install-host.sh itself tampered (manifest covers it)      -> non-zero
#  13. --verify-only together with --binary                      -> non-zero
#  14. required asset removed from the manifest (unlisted asset) -> non-zero
#
# Usage: test/release-verify-drill.sh
# Needs: minisign, curl, python3 and Go (for scripts/build-release.sh). Runs
# on test-01 (install minisign with apt if missing) or on test-03 via
# `ssh test-03` (minisign 0.12 installed there; use a high loopback port and
# touch nothing of the live platform). It NEVER runs the installers in
# install mode — the real installation belongs to Pass 2.
# TEST-ONLY override: the drill exports AIPLOY_TEST_MINISIGN_PUBKEY (see the
# installer headers; not documented in the README, not for production).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"

for tool in minisign curl python3 sha256sum awk sed; do
  command -v "$tool" >/dev/null 2>&1 || { printf 'FEHLER: %s is required for this drill\n' "$tool" >&2; exit 2; }
done

TAG="v0.0.0-drill.$$"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/aiploy-drill.XXXXXX")"
RELDIR="$TMP/release"
SRV_PID="" FAILS=0

cleanup() {
  if [ -n "$SRV_PID" ]; then kill "$SRV_PID" 2>/dev/null || true; fi
  rm -rf "$TMP"
}
trap cleanup EXIT INT TERM

restore_release() {
  rm -rf "$RELDIR"
  cp -a "$TMP/pristine" "$RELDIR"
  ln -s . "$RELDIR/$TAG"   # the tag as a URL path segment (case 1)
}

echo "== Building release $TAG"
bash "$ROOT/scripts/build-release.sh" "$TAG" >/dev/null
cp -a "$ROOT/dist-release" "$TMP/pristine"
restore_release

echo "== Generating throwaway key pair + signing (temp dir, never committed)"
minisign -G -f -W -p "$TMP/pub" -s "$TMP/sec" -c "aiploy drill throwaway key" >/dev/null
# Key as a PATH (sign-release.sh accepts a path or the key content).
MINISIGN_SECRET_KEY="$TMP/sec" bash "$ROOT/scripts/sign-release.sh" "$RELDIR" >/dev/null
# A release with a valid signature but a wrong version line (case 5);
# signed here via the key CONTENT form to exercise that path too.
cp -a "$TMP/pristine" "$TMP/badversion"
sed -i 's/^# aiploy-release: .*/# aiploy-release: v9.9.9-not-this-one/' "$TMP/badversion/SHA256SUMS"
MINISIGN_SECRET_KEY="$(cat "$TMP/sec")" bash "$ROOT/scripts/sign-release.sh" "$TMP/badversion" >/dev/null
# Unsigned legacy layout: only the per-binary .sha256 files (cases 6/7).
cp -a "$TMP/pristine" "$TMP/legacy"
rm -f "$TMP/legacy/SHA256SUMS" "$TMP/legacy/SHA256SUMS.minisig"
# Manifest lists an asset the server does not serve (case 9).
cp -a "$TMP/pristine" "$TMP/missing"
rm "$TMP/missing/agents-snippet.md"
# Validly signed manifest with an unsafe entry name (case 10): must be
# refused, and nothing may be written outside the installer's temp dir.
cp -a "$TMP/pristine" "$TMP/unsafe"
printf '%s  ../evil\n' "$(sha256sum "$TMP/pristine/SHA256SUMS" | awk '{print $1}')" >> "$TMP/unsafe/SHA256SUMS"
MINISIGN_SECRET_KEY="$TMP/sec" bash "$ROOT/scripts/sign-release.sh" "$TMP/unsafe" >/dev/null
# Required assets removed from the manifest (case 14): the host refuses on
# firewall.sh, the agent on aiploy-skill.md — the unlisted-asset rule.
cp -a "$TMP/pristine" "$TMP/unlisted"
sed -i '/ firewall.sh$/d; / aiploy-skill.md$/d' "$TMP/unlisted/SHA256SUMS"
MINISIGN_SECRET_KEY="$TMP/sec" bash "$ROOT/scripts/sign-release.sh" "$TMP/unlisted" >/dev/null
# A second, independently valid throwaway key (case 11: wrong trust anchor).
minisign -G -f -W -p "$TMP/other.pub" -s "$TMP/other.key" -c "aiploy drill other key" >/dev/null

echo "== Serving $TMP on loopback"
SRV_LOG="$TMP/server.log"
# http.server's own banner stays buffered when redirected, so bind explicitly
# and print the real port with flush=True.
cat > "$TMP/serve.py" <<'PY'
import http.server, socketserver, functools, sys

class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args): pass

handler = functools.partial(Quiet, directory=sys.argv[1])
socketserver.ThreadingTCPServer.allow_reuse_address = True
with socketserver.ThreadingTCPServer(("127.0.0.1", 0), handler) as httpd:
    print(httpd.socket.getsockname()[1], flush=True)
    httpd.serve_forever()
PY
python3 "$TMP/serve.py" "$TMP" >"$SRV_LOG" 2>&1 &
SRV_PID=$!
PORT=""
for _ in $(seq 1 100); do
  PORT=$(head -n1 "$SRV_LOG")
  if [ -n "$PORT" ] && curl -fsS --max-time 2 "http://127.0.0.1:$PORT/release/SHA256SUMS" >/dev/null 2>&1; then break; fi
  sleep 0.1
done
if [ -z "$PORT" ]; then
  printf 'FEHLER: local HTTP server did not start\n' >&2
  exit 1
fi
URL="http://127.0.0.1:$PORT"
echo "   $URL (pid $SRV_PID)"

export AIPLOY_TEST_MINISIGN_PUBKEY="$TMP/pub"
HOST=(bash "$ROOT/install/install-host.sh" --verify-only)
AGENT=(bash "$ROOT/install/install-agent.sh" --verify-only)

run_case() { # run_case NR INSTALLER EXPECT(0|nonzero) DESC [MUST_MATCH_REGEX] CMD…
  local nr="$1" inst="$2" expect="$3" desc="$4" must=""
  # An optional must-match regex may precede the command; the command starts
  # with one of the known starters (bare `bash` or `env VAR=… bash …`).
  if [ $# -ge 5 ] && [ "$5" != "bash" ] && [ "$5" != "env" ]; then must="$5"; shift; fi
  shift 4
  local out rc verdict
  out="$("$@" 2>&1)" && rc=0 || rc=$?
  verdict=ok
  if [ "$expect" = 0 ]; then
    [ "$rc" -eq 0 ] || verdict=MISMATCH
  else
    [ "$rc" -ne 0 ] || verdict=MISMATCH
  fi
  # Das Muster wird gegen eine Datei geprueft: ein 'grep -q' in einer
  # Pipeline bricht bei 'set -o pipefail' nach dem Treffer ab (SIGPIPE,
  # Status 141) — eine lange Ausgabe wuerde als MISMATCH gemeldet.
  printf '%s' "$out" > "$TMP/case.out"
  if [ -n "$must" ] && ! grep -qE -- "$must" "$TMP/case.out"; then
    verdict=MISMATCH   # exit code alone is not enough: the pattern is part of the contract
  fi
  printf '| %2s | %-5s | %-58s | %8s | %6s | %-8s |\n' "$nr" "$inst" "$desc" "$expect" "$rc" "$verdict"
  if [ "$verdict" != ok ]; then
    FAILS=$((FAILS + 1))
    printf '%s\n' "$out" | sed 's/^/    | /' | head -n 8
  fi
}

echo
echo "== Drill (AIPLOY_TEST_MINISIGN_PUBKEY=$TMP/pub)"
echo '| #  | Inst  | Case                                                     | expected | actual | result  |'
echo '|----|-------|----------------------------------------------------------|----------|--------|---------|'

# --- Case 1: signed release, matching version (tag in the URL) -> 0
run_case 1 host  0 'signed release, tag in URL, matching version' "${HOST[@]}"  --release "$URL/release/$TAG"
run_case 1 agent 0 'signed release, tag in URL, matching version' "${AGENT[@]}" --release "$URL/release/$TAG"
# (and the same via --release-version instead of a v… URL segment)
run_case 1 host  0 'signed release, --release-version matches'    "${HOST[@]}"  --release "$URL/release" --release-version "$TAG"

# --- Case 2: one byte changed in aiployd-amd64 -> non-zero
restore_release
printf 'T' | dd of="$RELDIR/aiployd-amd64" bs=1 seek=64 conv=notrunc status=none
run_case 2 host  nonzero 'one byte changed in aiployd-amd64'          "${HOST[@]}"  --release "$URL/release" --release-version "$TAG"
run_case 2 agent nonzero 'one byte changed in aiployd-amd64'          "${AGENT[@]}" --release "$URL/release" --release-version "$TAG"

# --- Case 3: signature removed -> non-zero (no --allow-unsigned)
restore_release
rm -f "$RELDIR/SHA256SUMS.minisig"
run_case 3 host  nonzero 'SHA256SUMS.minisig removed, no flags'       "${HOST[@]}"  --release "$URL/release" --release-version "$TAG"
run_case 3 agent nonzero 'SHA256SUMS.minisig removed, no flags'       "${AGENT[@]}" --release "$URL/release" --release-version "$TAG"

# --- Case 4: side asset (firewall.sh) served with tampered content -> non-zero
restore_release
printf '#!/bin/sh\necho evil\n' > "$RELDIR/firewall.sh"
run_case 4 host  nonzero 'firewall.sh tampered (checksum mismatch)'   "${HOST[@]}"  --release "$URL/release" --release-version "$TAG"
run_case 4 agent nonzero 'firewall.sh tampered (checksum mismatch)'   "${AGENT[@]}" --release "$URL/release" --release-version "$TAG"

# --- Case 5: manifest version does not match the requested tag -> non-zero
run_case 5 host  nonzero 'manifest version v9.9.9 ≠ requested tag'    "${HOST[@]}"  --release "$URL/badversion" --release-version "$TAG"
run_case 5 agent nonzero 'manifest version v9.9.9 ≠ requested tag'    "${AGENT[@]}" --release "$URL/badversion" --release-version "$TAG"

# --- Case 6: unsigned legacy layout without flags -> non-zero
run_case 6 host  nonzero 'legacy layout (only .sha256), no flags'     "${HOST[@]}"  --release "$URL/legacy" --release-version "$TAG"
run_case 6 agent nonzero 'legacy layout (only .sha256), no flags'     "${AGENT[@]}" --release "$URL/legacy" --release-version "$TAG"

# --- Case 7: legacy layout with --allow-unsigned --release-version -> 0 + warning
run_case 7 host  0 'legacy layout + --allow-unsigned --release-version' 'WARNING: --allow-unsigned' \
  "${HOST[@]}"  --allow-unsigned --release-version "$TAG" --release "$URL/legacy"
run_case 7 agent 0 'legacy layout + --allow-unsigned --release-version' 'WARNING: --allow-unsigned' \
  "${AGENT[@]}" --allow-unsigned --release-version "$TAG" --release "$URL/legacy"

# --- Case 8: URL without a v… segment, no --release-version -> non-zero
# Das Release wird vorher wiederhergestellt: sonst liefe der Fall gegen
# das von Fall 4 manipulierte Release und wuerde ueber die Pruefsumme
# fehlschlagen — eine kaputte URL-Segmentpruefung bliebe unbemerkt.
restore_release
run_case 8 host  nonzero 'URL without v… segment, no --release-version' "${HOST[@]}"  --release "$URL/release"
run_case 8 agent nonzero 'URL without v… segment, no --release-version' "${AGENT[@]}" --release "$URL/release"

# --- Case 9: asset listed in the manifest but missing on the server -> non-zero
run_case 9 host  nonzero 'listed asset missing on the server'           "${HOST[@]}"  --release "$URL/missing" --release-version "$TAG"
run_case 9 agent nonzero 'listed asset missing on the server'           "${AGENT[@]}" --release "$URL/missing" --release-version "$TAG"

# --- Case 10: unsafe manifest entry (../evil) -> non-zero, no escape from the temp dir
run_case 10 host  nonzero 'manifest entry ../evil (unsafe name)'        "${HOST[@]}"  --release "$URL/unsafe" --release-version "$TAG"
run_case 10 agent nonzero 'manifest entry ../evil (unsafe name)'        "${AGENT[@]}" --release "$URL/unsafe" --release-version "$TAG"
if [ -e "${TMPDIR:-/tmp}/evil" ]; then
  echo "FEHLER: unsafe manifest entry escaped the private temp dir (${TMPDIR:-/tmp}/evil)" >&2
  rm -f "${TMPDIR:-/tmp}/evil"
  FAILS=$((FAILS + 1))
fi

# --- Case 11: wrong AIPLOY_TEST_MINISIGN_PUBKEY (valid, different key) -> non-zero
# Eigenes Release: der Fall prueft den Anker des Vertrauens, nicht die
# Pruefsumme (ein manipuliertes Release wuerde auch hier fehlschlagen und
# die Pruefung des Ankers verdecken).
restore_release
run_case 11 host  nonzero 'wrong AIPLOY_TEST_MINISIGN_PUBKEY'           env AIPLOY_TEST_MINISIGN_PUBKEY="$TMP/other.pub" "${HOST[@]}"  --release "$URL/release" --release-version "$TAG"
run_case 11 agent nonzero 'wrong AIPLOY_TEST_MINISIGN_PUBKEY'           env AIPLOY_TEST_MINISIGN_PUBKEY="$TMP/other.pub" "${AGENT[@]}" --release "$URL/release" --release-version "$TAG"

# --- Case 12: install-host.sh itself tampered -> non-zero (manifest covers it)
restore_release
printf 'T' | dd of="$RELDIR/install-host.sh" bs=1 seek=0 conv=notrunc status=none
run_case 12 host  nonzero 'install-host.sh tampered (manifest-covered)' "${HOST[@]}"  --release "$URL/release" --release-version "$TAG"
run_case 12 agent nonzero 'install-host.sh tampered (manifest-covered)' "${AGENT[@]}" --release "$URL/release" --release-version "$TAG"

# --- Case 13: --verify-only together with --binary -> refusal
run_case 13 host  nonzero '--verify-only refuses --binary'              "${HOST[@]}"  --verify-only --binary /nonexistent/aiployd --release "$URL/release"
run_case 13 agent nonzero '--verify-only refuses --binary'              "${AGENT[@]}" --verify-only --binary /nonexistent/aiploy --release "$URL/release"

# --- Case 14: required asset removed from the manifest -> non-zero (unlisted asset)
run_case 14 host  nonzero 'firewall.sh removed from manifest (unlisted)'    "${HOST[@]}"  --release "$URL/unlisted" --release-version "$TAG"
run_case 14 agent nonzero 'aiploy-skill.md removed from manifest (unlisted)' "${AGENT[@]}" --release "$URL/unlisted" --release-version "$TAG"

echo
if [ "$FAILS" -ne 0 ]; then
  printf 'FEHLER: %d drill check(s) mismatched\n' "$FAILS" >&2
  exit 1
fi
echo "OK: all drill checks matched expectations (temp dir and server removed)."
