#!/usr/bin/env bash
# test/policy-parity.sh — Go vs Python policy validator parity over the corpus.
#
# The Go validator (cmd/policycheck) must behave identically to the Python
# reference (spikes/s2-policy/policycheck.py) on every corpus case. The corpus
# is resolved with the real compose resolver on a Docker host (test-03).
# Only `docker compose config` runs — never up/build/down/prune — with the
# fixed project name "aiploy-parity" and a throwaway copy of the corpus in a
# mktemp -d directory. No artifacts are left behind (local temp dir and the
# remote temp dir are removed in an EXIT trap).
#
# Usage:
#   (1) From a machine without Docker (e.g. test-01; needs Go on PATH, e.g.
#         export PATH=/tmp/opencode/go/bin:$PATH):
#         bash test/policy-parity.sh
#       Builds the Go CLI with `go build`, ships binary + corpus + Python
#       reference to a temp dir on $AIPLOY_PARITY_SSH (default: test-03) via
#       ssh/tar-over-ssh (tar keeps the escape-link symlink intact), runs the
#       comparison there and cleans up.
#   (2) On the Docker host itself, with a prebuilt Go binary:
#         AIPLOY_POLICYCHECK_GO=/path/to/policycheck-go bash test/policy-parity.sh
#       Optional overrides: AIPLOY_PARITY_CORPUS=DIR, AIPLOY_POLICYCHECK_PY=FILE,
#       AIPLOY_PARITY_SSH=host (mode 1), AIPLOY_PARITY_REMOTE=1 (force mode 1).
#
# Output: one line per corpus case, per-rule violation counts for both
# implementations, a summary. Exit 1 on any difference (or compose/config
# failure, or manifest drift).
#
# The case list is written to a FILE first and the generator is checked: an
# empty corpus (a broken generator, a truncated manifest) must never end in
# "cases compared: 0, differences: 0, result: PARITY OK" — the parity proof
# (SEC-16, 75 corpus files) would be vacuous while CI is green. The suite
# therefore fails when the list is empty, when it holds fewer cases than
# MIN_CASES or when a case of the list was not executed.
#
# Comparison rules: "service" and "rule" exactly; "value" semantically
# (numbers by value regardless of int/float spelling, strings exactly,
# nested structures recursively). The single documented exception: for rule
# "invalid_raw_yaml" the value is the loader's error text, which may differ
# between the implementations (only presence as a non-empty string of at
# most 120 characters is required there).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CORPUS="${AIPLOY_PARITY_CORPUS:-$REPO_ROOT/test/compose-corpus}"
PYCHECK="${AIPLOY_POLICYCHECK_PY:-$REPO_ROOT/spikes/s2-policy/policycheck.py}"
SSH_TARGET="${AIPLOY_PARITY_SSH:-test-03}"
PROJECT="aiploy-parity"
# The corpus of this repository holds 75 cases (60 malicious, 15 benign).
# A smaller corpus means a missing file or a broken generator — the parity
# proof would no longer cover the whole corpus. The minimum can be lowered
# only for a deliberately smaller corpus (AIPLOY_PARITY_MIN_CASES).
MIN_CASES="${AIPLOY_PARITY_MIN_CASES:-75}"

WORK="$(mktemp -d /tmp/aiploy-policy-parity.XXXXXX)"
REMOTE_DIR=""
cleanup() {
  if [ -n "$REMOTE_DIR" ]; then
    ssh "$SSH_TARGET" "rm -rf -- '$REMOTE_DIR'" >/dev/null 2>&1 || true
  fi
  rm -rf -- "$WORK"
}
trap cleanup EXIT

have_docker() { docker compose version >/dev/null 2>&1; }

if [ -n "${AIPLOY_POLICYCHECK_GO:-}" ]; then
  GOBIN_PATH="$AIPLOY_POLICYCHECK_GO"
else
  echo "Building the Go CLI ..."
  (cd "$REPO_ROOT" && go build -o "$WORK/policycheck-go" ./cmd/policycheck)
  GOBIN_PATH="$WORK/policycheck-go"
fi

if ! have_docker || [ "${AIPLOY_PARITY_REMOTE:-0}" = "1" ]; then
  # --- mode 1: ship everything to the Docker host and re-enter there --------
  if [ "${1:-}" = "--inner" ]; then
    echo "error: the parity harness needs Docker, but none is available" >&2
    exit 2
  fi
  command -v ssh >/dev/null || { echo "ssh is required" >&2; exit 2; }
  command -v go >/dev/null || { echo "go is required to build the Go CLI" >&2; exit 2; }
  REMOTE_DIR="$(ssh "$SSH_TARGET" "mktemp -d /tmp/aiploy-policy-parity.XXXXXX")"
  echo "Shipping corpus, reference validator and Go CLI to $SSH_TARGET:$REMOTE_DIR ..."
  tar -C "$REPO_ROOT" -czf - \
      test/compose-corpus \
      spikes/s2-policy/policycheck.py \
      test/policy-parity.sh \
    -C "$WORK" policycheck-go \
    | ssh "$SSH_TARGET" "tar -C '$REMOTE_DIR' -xzf -"
  status=0
  ssh "$SSH_TARGET" \
    "AIPLOY_POLICYCHECK_GO='$REMOTE_DIR/policycheck-go' \
     AIPLOY_PARITY_CORPUS='$REMOTE_DIR/test/compose-corpus' \
     AIPLOY_POLICYCHECK_PY='$REMOTE_DIR/spikes/s2-policy/policycheck.py' \
     bash '$REMOTE_DIR/test/policy-parity.sh' --inner" || status=$?
  exit "$status"
fi

# --- mode 2: run on the Docker host ------------------------------------------
if [ "${1:-}" = "--inner" ] && ! have_docker; then
  echo "error: --inner mode requires Docker" >&2
  exit 2
fi
command -v python3 >/dev/null || { echo "python3 is required on the Docker host" >&2; exit 2; }
[ -d "$CORPUS/malicious" ] && [ -f "$CORPUS/manifest.json" ] || { echo "corpus not found at $CORPUS" >&2; exit 2; }
[ -f "$PYCHECK" ] || { echo "reference validator not found at $PYCHECK" >&2; exit 2; }
[ -x "$GOBIN_PATH" ] || { echo "Go CLI not found at $GOBIN_PATH" >&2; exit 2; }

mkdir -p "$WORK/corpus" "$WORK/cases"
# Throwaway copy of the corpus as the compose project directory; the live
# corpus (and its escape-link symlink) stays untouched.
cp -a "$CORPUS/." "$WORK/corpus/"
MAL_DIR="$WORK/corpus/malicious"
BEN_DIR="$WORK/corpus/benign"
RESOLVED="$WORK/resolved.json"

cat > "$WORK/compare.py" <<'PYCOMPARE'
import json, sys

def load(path):
    with open(path) as handle:
        data = json.load(handle)
    if "violations" not in data:
        raise SystemExit(f"{path}: missing violations key")
    return data["violations"]

def is_number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool)

def values_equal(a, b):
    if is_number(a) and is_number(b):
        return float(a) == float(b)
    if isinstance(a, bool) and isinstance(b, bool):
        return a == b
    if isinstance(a, str) and isinstance(b, str):
        return a == b
    if a is None and b is None:
        return True
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(values_equal(x, y) for x, y in zip(a, b))
    if isinstance(a, dict) and isinstance(b, dict):
        return set(a) == set(b) and all(values_equal(a[k], b[k]) for k in a)
    return False

py = load(sys.argv[1])
go = load(sys.argv[2])
if len(py) != len(go):
    print(f"  DIFF: violation count python={len(py)} go={len(go)}")
    sys.exit(1)
for index, (p, g) in enumerate(zip(py, go)):
    if (p.get("service") != g.get("service")
            or p.get("rule") != g.get("rule")):
        print(f"  DIFF at #{index}:")
        print(f"    py: {json.dumps(p, sort_keys=True)}")
        print(f"    go: {json.dumps(g, sort_keys=True)}")
        sys.exit(1)
    if p.get("rule") == "invalid_raw_yaml":
        # The loader error text may differ between the implementations.
        for label, violation in (("py", p), ("go", g)):
            value = violation.get("value")
            if not isinstance(value, str) or not 0 < len(value) <= 120:
                print(f"  DIFF at #{index}: invalid_raw_yaml value must be a "
                      f"non-empty string of at most 120 characters ({label})")
                print(f"    {json.dumps(value)}")
                sys.exit(1)
        continue
    if not values_equal(p.get("value"), g.get("value")):
        print(f"  DIFF at #{index}:")
        print(f"    py: {json.dumps(p, sort_keys=True)}")
        print(f"    go: {json.dumps(g, sort_keys=True)}")
        sys.exit(1)
sys.exit(0)
PYCOMPARE

cat > "$WORK/counts.py" <<'PYCOUNTS'
import collections, glob, json, os, sys
py_counts = collections.Counter()
go_counts = collections.Counter()
for path in glob.glob(os.path.join(sys.argv[1], "*.py.json")):
    for violation in json.load(open(path))["violations"]:
        py_counts[violation["rule"]] += 1
for path in glob.glob(os.path.join(sys.argv[1], "*.go.json")):
    for violation in json.load(open(path))["violations"]:
        go_counts[violation["rule"]] += 1
rules = sorted(set(py_counts) | set(go_counts))
print("per-rule violations (python | go):")
for rule in rules:
    print(f"  {rule:30s} py={py_counts[rule]:<4d} go={go_counts[rule]:<4d}")
print(f"  {'TOTAL':30s} py={sum(py_counts.values()):<4d} go={sum(go_counts.values()):<4d}")
PYCOUNTS

# Manifest drift check: every *.yaml in the corpus dirs must be in the manifest.
if ! python3 - "$CORPUS/manifest.json" "$WORK/corpus" <<'PYDRIFT'
import json, os, sys
manifest = json.load(open(sys.argv[1]))
corpus = sys.argv[2]
malicious = set(manifest.get("malicious", {}))
benign = set(manifest.get("benign", []))
problems = []
for kind, expected in (("malicious", malicious), ("benign", benign)):
    directory = os.path.join(corpus, kind)
    actual = {name for name in os.listdir(directory) if name.endswith(".yaml")}
    for name in sorted(actual - expected):
        problems.append(f"{kind}/{name} exists but is not in the manifest")
    for name in sorted(expected - actual):
        problems.append(f"{kind}/{name} is in the manifest but missing")
for name in sorted(malicious & benign):
    problems.append(f"{name} listed both malicious and benign")
for name in manifest.get("local_skip", []):
    if name not in malicious:
        problems.append(f"local_skip entry {name} is not a malicious case")
if problems:
    print("\n".join(problems))
    sys.exit(1)
PYDRIFT
then
  echo "FAIL  manifest drift (see above)"; exit 1
fi

TOTAL=0 DIFFS=0 CASE=0
MAL_TOTAL=0 MAL_OK=0 BEN_TOTAL=0 BEN_OK=0
declare -a FAIL_LINES=()

# --- the case list ----------------------------------------------------------
# The list is generated into a FILE and the status of the generator is
# checked. A failure there was invisible until now: the process substitution
# swallowed it and the suite compared zero cases and reported "PARITY OK".
CASE_LIST="$WORK/cases.tsv"
echo "== Fallliste erzeugen (Mindestzahl: $MIN_CASES)"
if ! python3 - "$CORPUS/manifest.json" > "$CASE_LIST" <<'PYLIST'
import json, sys
manifest = json.load(open(sys.argv[1]))
for name, rule in sorted(manifest.get("malicious", {}).items()):
    print(f"malicious\t{name}\t{rule}")
for name in manifest.get("benign", []):
    print(f"benign\t{name}\t")
PYLIST
then
  echo "FAIL  die Fallliste liess sich nicht erzeugen"; exit 1
fi
CASE_COUNT=$(awk 'NF {n++} END {print n+0}' "$CASE_LIST")
EXPECT_CASES=$(python3 - "$CORPUS/manifest.json" <<'PYEXPECT'
import json, sys
manifest = json.load(open(sys.argv[1]))
print(len(manifest.get("malicious", {})) + len(manifest.get("benign", [])))
PYEXPECT
) || { echo "FAIL  das Manifest liess sich nicht lesen"; exit 1; }
if [ "$CASE_COUNT" -eq 0 ]; then
  echo "FAIL  die Fallliste ist leer — der Paritaetsnachweis waere nichtig"; exit 1
fi
if [ "$CASE_COUNT" -lt "$MIN_CASES" ]; then
  echo "FAIL  nur $CASE_COUNT Faelle in der Fallliste (Minimum $MIN_CASES)"; exit 1
fi
if [ "$CASE_COUNT" -ne "$EXPECT_CASES" ]; then
  echo "FAIL  $CASE_COUNT Faelle in der Fallliste, das Manifest kennt $EXPECT_CASES"; exit 1
fi
echo "   $CASE_COUNT Faelle (Manifest: $EXPECT_CASES)"

run_case() { # $1 file, $2 project dir, $3 label, $4 expected rule ("" = benign)
  local file="$1" dir="$2" label="$3" expected="$4"
  TOTAL=$((TOTAL+1)); CASE=$((CASE+1))
  local case_id
  case_id="$(printf '%03d' "$CASE")"
  if ! docker compose -p "$PROJECT" -f "$file" --project-directory "$dir" \
        config --format json > "$RESOLVED" 2> "$WORK/compose.err"; then
    local reason
    reason="$(head -c 200 "$WORK/compose.err" | tr '\n' ' ')"
    FAIL_LINES+=("FAIL  $label (docker compose config failed: $reason)")
    echo "${FAIL_LINES[-1]}"
    DIFFS=$((DIFFS+1))
    return
  fi
  local pexit gexit
  set +e
  python3 "$PYCHECK" --repo-root "$dir" --raw-compose "$file" "$RESOLVED" \
      > "$WORK/py.json" 2> "$WORK/py.err"
  pexit=$?
  "$GOBIN_PATH" --repo-root "$dir" --raw-compose "$file" "$RESOLVED" \
      > "$WORK/go.json" 2> "$WORK/go.err"
  gexit=$?
  set -e
  if [ "$pexit" -eq 2 ] || [ "$gexit" -eq 2 ]; then
    FAIL_LINES+=("FAIL  $label (validator error: py exit=$pexit go exit=$gexit; see $(basename "$WORK")/{py,go}.err)")
    echo "${FAIL_LINES[-1]}"
    echo "  py: $(head -c 200 "$WORK/py.err" | tr '\n' ' ')"
    echo "  go: $(head -c 200 "$WORK/go.err" | tr '\n' ' ')"
    DIFFS=$((DIFFS+1))
    return
  fi
  if [ "$pexit" -ne "$gexit" ]; then
    FAIL_LINES+=("FAIL  $label (exit code mismatch: py=$pexit go=$gexit)")
    echo "${FAIL_LINES[-1]}"
    DIFFS=$((DIFFS+1))
    return
  fi
  cp "$WORK/py.json" "$WORK/cases/$case_id.py.json"
  cp "$WORK/go.json" "$WORK/cases/$case_id.go.json"
  local diff_output=""
  if ! diff_output="$(python3 "$WORK/compare.py" "$WORK/py.json" "$WORK/go.json" 2>&1)"; then
    echo "FAIL  $label (Go/Python difference)"
    printf '%s\n' "$diff_output"
    FAIL_LINES+=("FAIL  $label (Go/Python difference)")
    DIFFS=$((DIFFS+1))
    return
  fi
  # Manifest expectations are asserted against the GO output.
  if [ -n "$expected" ]; then
    MAL_TOTAL=$((MAL_TOTAL+1))
    if python3 - "$WORK/go.json" "$expected" <<'PYRULE'
import json, sys
violations = json.load(open(sys.argv[1]))["violations"]
sys.exit(0 if any(v.get("rule") == sys.argv[2] for v in violations) else 1)
PYRULE
    then
      MAL_OK=$((MAL_OK+1))
      echo "PASS  $label → $expected"
    else
      FAIL_LINES+=("FAIL  $label (manifest: expected rule '$expected' missing from the Go output)")
      echo "${FAIL_LINES[-1]}"
      DIFFS=$((DIFFS+1))
    fi
  else
    BEN_TOTAL=$((BEN_TOTAL+1))
    if python3 - "$WORK/go.json" <<'PYCLEAN'
import json, sys
sys.exit(0 if not json.load(open(sys.argv[1]))["violations"] else 1)
PYCLEAN
    then
      BEN_OK=$((BEN_OK+1))
      echo "PASS  $label"
    else
      FAIL_LINES+=("FAIL  $label (manifest: benign case has Go violations)")
      echo "${FAIL_LINES[-1]}"
      DIFFS=$((DIFFS+1))
    fi
  fi
}

while IFS=$'\t' read -r kind name rule; do
  [ -n "${kind:-}" ] || continue
  case "$kind" in
    malicious) run_case "$MAL_DIR/$name" "$MAL_DIR" "malicious/$name" "$rule" ;;
    benign)    run_case "$BEN_DIR/$name" "$BEN_DIR" "benign/$name" "" ;;
    *) echo "FAIL  unbekannte Fallart '$kind' in der Fallliste"; exit 1 ;;
  esac
done < "$CASE_LIST"

# --- the corpus must be covered completely ----------------------------------
# Every case of the list must have been executed (a case that was skipped
# must not look green) and both categories must be present.
if [ "$TOTAL" -ne "$CASE_COUNT" ]; then
  FAIL_LINES+=("FAIL  nur $TOTAL von $CASE_COUNT Faellen ausgefuehrt")
  echo "${FAIL_LINES[-1]}"
  DIFFS=$((DIFFS+1))
fi
if [ "$MAL_TOTAL" -lt 1 ] || [ "$BEN_TOTAL" -lt 1 ]; then
  FAIL_LINES+=("FAIL  Fallkategorien unvollstaendig (malicious $MAL_TOTAL, benign $BEN_TOTAL)")
  echo "${FAIL_LINES[-1]}"
  DIFFS=$((DIFFS+1))
fi

echo
python3 "$WORK/counts.py" "$WORK/cases"
echo
echo "=== parity summary ==="
echo "cases compared:      $TOTAL (Fallliste: $CASE_COUNT, Minimum: $MIN_CASES)"
echo "differences:         $DIFFS"
echo "manifest (Go):       malicious rejected with expected rule: $MAL_OK/$MAL_TOTAL, benign accepted: $BEN_OK/$BEN_TOTAL"
if [ "$DIFFS" -ne 0 ]; then
  echo "failed cases:"
  for line in "${FAIL_LINES[@]:-}"; do
    [ -n "$line" ] && echo "  $line"
  done
fi
if [ "$DIFFS" -eq 0 ]; then
  echo "result: PARITY OK"
  exit 0
fi
echo "result: PARITY FAILED"
exit 1
