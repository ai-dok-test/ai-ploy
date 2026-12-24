#!/usr/bin/env bash
# Hermetic test of the agent-UI firewall exception (plan section 12.1).
#
# The firewall of the machine running this test is never touched: the test
# puts a fake "iptables" in front of the PATH. The shim records every call
# and keeps the rule set in a directory of files; install/firewall.sh runs
# against the shim and the assertions read the recorded rule set. No root
# and no real iptables are needed.
#
# Result: PASS/FAIL lines + summary counter, exit != 0 on FAIL.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
FW="$ROOT/install/firewall.sh"
DNS_ADDR="10.10.10.31"   # makes the DNS accepts visible in AIPLOY-INPUT

PASS=0; FAIL=0
ok(){ echo "PASS  $*"; PASS=$((PASS+1)); }
info(){ echo "   $*"; }
bad(){ echo "FAIL  $*"; FAIL=$((FAIL+1)); }

TMP="$(mktemp -d "${TMPDIR:-/tmp}/firewall-agent-ui.XXXXXX")"
cleanup(){ rm -rf "$TMP"; }
trap cleanup EXIT
BIN="$TMP/bin"; STATE="$TMP/state"; LOG="$TMP/iptables.log"
mkdir -p "$BIN" "$STATE/chains"

# --- the iptables shim -----------------------------------------------------
# Enough of iptables for install/firewall.sh: -N, -F, -X, -A, -I, -D, -C, -L.
# The rule set lives in $STATE/chains/<chain> (one rule per line); a chain
# exists as long as its file exists.
cat > "$BIN/iptables" <<'SHIM'
#!/usr/bin/env bash
# Fake iptables for the hermetic agent-UI firewall test.
set -u
LOG="${FAKE_IPTABLES_LOG:-/dev/null}"
STATE="${FAKE_IPTABLES_STATE:-/tmp/fake-iptables}"
mkdir -p "$STATE/chains"
printf '%s\n' "$*" >> "$LOG"

# The aiploy firewall script calls "iptables -w ..." — drop the wait option.
while [ $# -gt 0 ]; do
  case "$1" in
    -w|-w[0-9]*) shift ;;
    *) break ;;
  esac
done

op="${1:-}"
[ $# -gt 0 ] && shift || true

chain_file(){ printf '%s/chains/%s' "$STATE" "$1"; }
has_rule(){ [ -f "$(chain_file "$1")" ] && grep -qxF -- "$2" "$(chain_file "$1")"; }
insert_rule(){ # $1 file $2 position (1-based) $3 rule
  local f="$1" pos="$2" rule="$3" i=1 out=""
  while IFS= read -r line; do
    [ "$i" -eq "$pos" ] && out="$out$rule"$'\n'
    out="$out$line"$'\n'
    i=$((i+1))
  done < "$f"
  [ "$i" -le "$pos" ] && out="$out$rule"$'\n'
  printf '%s' "$out" > "$f"
}
# valid_source CIDR -> 0 when CIDR is a well-formed IPv4 network (four
# octets 0-255). The real iptables rejects everything else with
# "Invalid source address" (exit 1).
valid_source(){
  local s="$1" addr="${1%%/*}" p
  case "$s" in *[!0-9./]*) return 1;; esac
  local -a o
  IFS='.' read -ra o <<< "$addr"
  [ "${#o[@]}" -eq 4 ] || return 1
  for p in "${o[@]}"; do
    case "$p" in ''|*[!0-9]*) return 1;; esac
    [ "$p" -le 255 ] 2>/dev/null || return 1
  done
  return 0
}
# rule_ok RULE -> 0 when the rule is acceptable. A rule with an invalid
# source network is rejected (like the real iptables). FAKE_IPTABLES_REJECT
# rejects every rule containing the given text — the hook that exercises
# the fail-closed path of install/firewall.sh.
rule_ok(){
  local r="$1" prev="" a src=""
  for a in $r; do
    [ "$prev" = "-s" ] && src="$a"
    prev="$a"
  done
  if [ -n "$src" ] && ! valid_source "$src"; then
    echo "iptables: Invalid source address." >&2
    return 1
  fi
  if [ -n "${FAKE_IPTABLES_REJECT:-}" ]; then
    case "$r" in
      *"$FAKE_IPTABLES_REJECT"*)
        echo "iptables: Invalid source address." >&2
        return 1
        ;;
    esac
  fi
  return 0
}

case "$op" in
  -N)
    c="${1:-}"
    if [ -f "$(chain_file "$c")" ]; then
      echo "iptables: Chain already exists." >&2
      exit 1
    fi
    : > "$(chain_file "$c")"
    exit 0
    ;;
  -F)
    c="${1:-}"
    if [ ! -f "$(chain_file "$c")" ]; then
      echo "iptables: No chain/target/match by that name." >&2
      exit 1
    fi
    : > "$(chain_file "$c")"
    exit 0
    ;;
  -X)
    c="${1:-}"
    if [ ! -f "$(chain_file "$c")" ]; then
      echo "iptables: No chain/target/match by that name." >&2
      exit 1
    fi
    rm -f "$(chain_file "$c")"
    exit 0
    ;;
  -A)
    c="${1:-}"; shift
    rule="$*"
    rule_ok "$rule" || exit 1
    [ -f "$(chain_file "$c")" ] || : > "$(chain_file "$c")"   # the builtin chains always exist
    printf '%s\n' "$rule" >> "$(chain_file "$c")"
    exit 0
    ;;
  -I)
    c="${1:-}"; shift
    pos=1
    case "${1:-}" in
      [0-9]*) pos="$1"; shift ;;
    esac
    rule_ok "$*" || exit 1
    [ -f "$(chain_file "$c")" ] || : > "$(chain_file "$c")"
    insert_rule "$(chain_file "$c")" "$pos" "$*"
    exit 0
    ;;
  -D)
    c="${1:-}"; shift
    if has_rule "$c" "$*"; then
      grep -vxF -- "$*" "$(chain_file "$c")" > "$(chain_file "$c").tmp"
      mv "$(chain_file "$c").tmp" "$(chain_file "$c")"
      exit 0
    fi
    echo "iptables: Bad rule (does a matching rule exist?)." >&2
    exit 1
    ;;
  -C)
    c="${1:-}"; shift
    if has_rule "$c" "$*"; then exit 0; fi
    exit 1
    ;;
  -L)
    if [ $# -ge 1 ] && [ -n "${1:-}" ]; then
      [ -f "$(chain_file "$1")" ] && cat "$(chain_file "$1")"
      exit 0
    fi
    for f in "$STATE"/chains/*; do
      [ -f "$f" ] || continue
      printf '%s:\n' "$(basename "$f")"
      cat "$f"
    done
    exit 0
    ;;
  *)
    echo "iptables: unsupported fake operation: $op" >&2
    exit 1
    ;;
esac
SHIM
chmod +x "$BIN/iptables"

# --- helpers ---------------------------------------------------------------
FW_RC=0; FW_OUT=""
RULES=()

# run_firewall MARKER [keep] [reject] — runs install/firewall.sh against the
# shim. "keep" leaves the recorded rule set from the previous run untouched;
# "reject" is the text the stub refuses to accept (fail-closed hook).
run_firewall(){
  local marker="$1" keep="${2:-}" reject="${3:-}"
  if [ "$keep" != "keep" ]; then
    rm -rf "$STATE"; mkdir -p "$STATE/chains"
  fi
  : > "$LOG"
  FAKE_IPTABLES_REJECT="$reject" FAKE_IPTABLES_LOG="$LOG" FAKE_IPTABLES_STATE="$STATE" \
  PATH="$BIN:$PATH" AIPLOY_AGENT_UI_CONF="$marker" AIPLOY_DNS_ADDR="$DNS_ADDR" \
    sh "$FW" > "$TMP/fw.out" 2>&1
  FW_RC=$?
  FW_OUT="$(cat "$TMP/fw.out")"
  return 0
}
chain_exists(){ [ -f "$STATE/chains/$1" ]; }
chain_rules(){ [ -f "$STATE/chains/$1" ] && cat "$STATE/chains/$1"; return 0; }
count_in_chain(){ chain_rules "$1" | grep -c -F -- "$2"; }
count_in_log(){ grep -c -F -- "$1" "$LOG"; }
read_rules(){ # $1 chain -> RULES
  RULES=()
  local line
  [ -f "$STATE/chains/$1" ] || return 0
  while IFS= read -r line; do
    [ -n "$line" ] && RULES+=("$line")
  done < "$STATE/chains/$1"
  return 0
}
copy_rules(){ # RULES -> RULES_AGENT
  RULES_AGENT=()
  [ ${#RULES[@]} -gt 0 ] && RULES_AGENT=("${RULES[@]}")
  return 0
}
index_of(){ # $1 needle, rest: haystack lines -> index or -1
  local needle="$1"; shift
  local i=0 line
  for line in "$@"; do
    if [ "$line" = "$needle" ]; then echo "$i"; return 0; fi
    i=$((i+1))
  done
  echo -1
}
any_rule_with(){ # $1 needle -> count over all recorded chains
  local n=0 f
  for f in "$STATE"/chains/*; do
    [ -f "$f" ] || continue
    n=$((n + $(grep -c -F -- "$1" "$f")))
  done
  echo "$n"
}
# other_chains -> rule set of every chain except AIPLOY-INPUT/AIPLOY-AGENT
# (the protection part of the firewall: INPUT, DOCKER-USER, AIPLOY-FWD,
# AIPLOY-ENV). It must be identical for every run of the script.
other_chains(){
  local f out=""
  for f in "$STATE"/chains/*; do
    [ -f "$f" ] || continue
    case "$(basename "$f")" in
      AIPLOY-INPUT|AIPLOY-AGENT) continue ;;
    esac
    out="$out$(basename "$f"): $(tr '\n' '|' < "$f")"$'\n'
  done
  printf '%s' "$out"
}
last_rule(){ # $1 chain -> last rule of the chain ("" when empty)
  read_rules "$1"
  [ ${#RULES[@]} -eq 0 ] && return 0
  printf '%s' "${RULES[$(( ${#RULES[@]} - 1 ))]}"
}

[ -f "$FW" ] || { echo "FEHLER: $FW fehlt" >&2; exit 2; }

echo "== Agent-UI aus: Marker-Datei fehlt"
rm -f "$TMP/absent.conf"
run_firewall "$TMP/absent.conf"
if [ "$FW_RC" -eq 0 ]; then
  ok "firewall.sh laeuft ohne Marker-Datei (rc=0)"
else
  bad "firewall.sh ohne Marker-Datei: rc=$FW_RC $FW_OUT"
fi
if [ "$(count_in_chain AIPLOY-INPUT '-j AIPLOY-AGENT')" -eq 0 ]; then
  ok "kein Sprung nach AIPLOY-AGENT in AIPLOY-INPUT"
else
  bad "Sprung nach AIPLOY-AGENT vorhanden: $(chain_rules AIPLOY-INPUT | tr '\n' '|')"
fi
if [ "$(any_rule_with '10.99.0.0/24')" -eq 0 ] && [ "$(count_in_log '10.99.0.0/24')" -eq 0 ]; then
  ok "keine Regel fuer 10.99.0.0/24 (weder Kette noch Aufruf)"
else
  bad "Regel fuer 10.99.0.0/24 gefunden: $(chain_rules AIPLOY-AGENT 2>/dev/null | tr '\n' '|')"
fi
if [ "$(any_rule_with '-j AIPLOY-AGENT')" -eq 0 ]; then
  ok "keine Kette verweist auf AIPLOY-AGENT"
else
  bad "Verweis auf AIPLOY-AGENT gefunden"
fi
if ! chain_exists AIPLOY-AGENT || [ -z "$(chain_rules AIPLOY-AGENT)" ]; then
  ok "AIPLOY-AGENT fehlt oder ist leer"
else
  bad "AIPLOY-AGENT enthaelt Regeln: $(chain_rules AIPLOY-AGENT | tr '\n' '|')"
fi

echo "== Agent-UI aus: Marker-Datei leer"
: > "$TMP/empty.conf"
run_firewall "$TMP/empty.conf"
if [ "$FW_RC" -eq 0 ] && [ "$(count_in_chain AIPLOY-INPUT '-j AIPLOY-AGENT')" -eq 0 ] \
   && [ "$(any_rule_with '10.99.0.0/24')" -eq 0 ]; then
  ok "leere Marker-Datei aktiviert die Ausnahme nicht"
else
  bad "leere Marker-Datei: rc=$FW_RC $(chain_rules AIPLOY-INPUT | tr '\n' '|')"
fi

echo "== Agent-UI an: Marker-Datei vorhanden"
MARKER="$TMP/agent-ui.conf"
printf 'enabled=1\nsubnet=10.99.0.0/24\n' > "$MARKER"
run_firewall "$MARKER"
if [ "$FW_RC" -eq 0 ]; then
  ok "firewall.sh laeuft mit Marker-Datei (rc=0)"
else
  bad "firewall.sh mit Marker-Datei: rc=$FW_RC $FW_OUT"
fi
if chain_exists AIPLOY-AGENT; then
  ok "Kette AIPLOY-AGENT existiert"
else
  bad "Kette AIPLOY-AGENT fehlt"
fi
read_rules AIPLOY-AGENT
copy_rules
if [ "${#RULES_AGENT[@]}" -eq 1 ]; then
  ok "AIPLOY-AGENT hat genau eine Regel"
else
  bad "AIPLOY-AGENT hat ${#RULES_AGENT[@]} Regeln: ${RULES_AGENT[*]:-}"
fi
if [ "${RULES_AGENT[0]:-}" = "-s 10.99.0.0/24 -p tcp --dport 443 -j ACCEPT" ]; then
  ok "AIPLOY-AGENT Regel: -s 10.99.0.0/24 -p tcp --dport 443 -j ACCEPT"
else
  bad "AIPLOY-AGENT Regel falsch: ${RULES_AGENT[0]:-}"
fi

echo "== Reihenfolge in AIPLOY-INPUT"
read_rules AIPLOY-INPUT
I_CONN=$(index_of "-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT" "${RULES[@]}")
I_DNSU=$(index_of "-d $DNS_ADDR -p udp --dport 53 -j ACCEPT" "${RULES[@]}")
I_DNST=$(index_of "-d $DNS_ADDR -p tcp --dport 53 -j ACCEPT" "${RULES[@]}")
I_AGENT=$(index_of "-j AIPLOY-AGENT" "${RULES[@]}")
I_DROP=$(index_of "-j DROP" "${RULES[@]}")
info "AIPLOY-INPUT: ${RULES[*]:-}"
if [ "$I_CONN" -ge 0 ] && [ "$I_DNSU" -gt "$I_CONN" ] && [ "$I_DNST" -gt "$I_DNSU" ] \
   && [ "$I_AGENT" -gt "$I_DNST" ] && [ "$I_DROP" -gt "$I_AGENT" ]; then
  ok "Reihenfolge conntrack-ACCEPT -> DNS-ACCEPT -> AGENT-ACCEPT -> DROP"
else
  bad "Reihenfolge falsch (conn=$I_CONN dnsudp=$I_DNSU dnstcp=$I_DNST agent=$I_AGENT drop=$I_DROP)"
fi
if [ "$I_AGENT" -ge 0 ] && [ "$I_DROP" -ge 0 ] && [ "$I_AGENT" -lt "$I_DROP" ]; then
  ok "AGENT-ACCEPT steht vor dem DROP"
else
  bad "AGENT-ACCEPT steht nicht vor dem DROP"
fi
if [ "$(count_in_chain AIPLOY-INPUT '-j AIPLOY-AGENT')" -eq 1 ]; then
  ok "genau ein Sprung nach AIPLOY-AGENT in AIPLOY-INPUT"
else
  bad "Sprung nach AIPLOY-AGENT: $(count_in_chain AIPLOY-INPUT '-j AIPLOY-AGENT')"
fi

echo "== Idempotenz: zweiter Lauf auf demselben Zustand"
run_firewall "$MARKER" keep
if [ "$FW_RC" -eq 0 ]; then
  ok "zweiter Lauf ok (rc=0)"
else
  bad "zweiter Lauf: rc=$FW_RC $FW_OUT"
fi
read_rules AIPLOY-AGENT
copy_rules
if [ "${#RULES_AGENT[@]}" -eq 1 ] && [ "${RULES_AGENT[0]:-}" = "-s 10.99.0.0/24 -p tcp --dport 443 -j ACCEPT" ]; then
  ok "AIPLOY-AGENT weiterhin genau eine Regel"
else
  bad "AIPLOY-AGENT nach zweitem Lauf: ${RULES_AGENT[*]:-}"
fi
if [ "$(count_in_chain AIPLOY-INPUT '-j AIPLOY-AGENT')" -eq 1 ]; then
  ok "weiterhin genau ein Sprung nach AIPLOY-AGENT"
else
  bad "Sprung nach AIPLOY-AGENT: $(count_in_chain AIPLOY-INPUT '-j AIPLOY-AGENT')"
fi
if [ "$(count_in_log '-A AIPLOY-AGENT')" -eq 1 ]; then
  ok "zweiter Lauf haengt genau eine Regel an"
else
  bad "zweiter Lauf haengt $(count_in_log '-A AIPLOY-AGENT') Regeln an"
fi
if [ "$(count_in_log '-A AIPLOY-INPUT -j AIPLOY-AGENT')" -eq 1 ]; then
  ok "zweiter Lauf schreibt genau einen Sprung"
else
  bad "zweiter Lauf schreibt $(count_in_log '-A AIPLOY-INPUT -j AIPLOY-AGENT') Spruenge"
fi

echo "== Subnetz aus der Marker-Datei"
printf 'enabled=1\nsubnet=10.98.0.0/24\n' > "$TMP/other.conf"
run_firewall "$TMP/other.conf"
read_rules AIPLOY-AGENT
copy_rules
if [ "${RULES_AGENT[0]:-}" = "-s 10.98.0.0/24 -p tcp --dport 443 -j ACCEPT" ]; then
  ok "subnet= aus der Marker-Datei wird uebernommen"
else
  bad "Subnetz aus der Marker-Datei falsch: ${RULES_AGENT[0]:-}"
fi

echo "== Regression: ungueltige CIDR in der Marker-Datei"
# Verhalten (dokumentiert in install/firewall.sh): ein unbrauchbarer Wert
# behaelt das Standardnetz 10.99.0.0/24 — die Ausnahme bleibt genau die
# dokumentierte, der ungueltige Wert erreicht iptables nie. Das Skript darf
# nicht abbrechen: der DROP und die Schutzjumps werden immer geschrieben.
run_firewall "$MARKER"
SNAP_VALID="$(other_chains)"
for bad_subnet in "10.999.0.0/24" "not-a-cidr"; do
  printf 'enabled=1\nsubnet=%s\n' "$bad_subnet" > "$TMP/bad.conf"
  run_firewall "$TMP/bad.conf"
  if [ "$FW_RC" -eq 0 ]; then
    ok "firewall.sh laeuft mit ungueltigem subnet=$bad_subnet (rc=0)"
  else
    bad "firewall.sh bricht ab bei subnet=$bad_subnet: rc=$FW_RC $FW_OUT"
  fi
  if [ "$(any_rule_with "$bad_subnet")" -eq 0 ] && [ "$(count_in_log "$bad_subnet")" -eq 0 ]; then
    ok "ungueltiges subnet=$bad_subnet erscheint in keiner Regel"
  else
    bad "ungueltiges subnet=$bad_subnet erscheint in einer Regel: $(chain_rules AIPLOY-AGENT | tr '\n' '|')"
  fi
  if [ "$(last_rule AIPLOY-INPUT)" = "-j DROP" ]; then
    ok "DROP ist weiterhin die letzte Regel von AIPLOY-INPUT (subnet=$bad_subnet)"
  else
    bad "DROP ist nicht die letzte Regel von AIPLOY-INPUT: $(chain_rules AIPLOY-INPUT | tr '\n' '|')"
  fi
  if [ "$(count_in_chain INPUT '-j AIPLOY-INPUT')" -eq 3 ]; then
    ok "Schutzjumps nach AIPLOY-INPUT vorhanden (subnet=$bad_subnet)"
  else
    bad "Schutzjumps nach AIPLOY-INPUT fehlen: $(count_in_chain INPUT '-j AIPLOY-INPUT')"
  fi
  read_rules AIPLOY-AGENT
  copy_rules
  if [ "${#RULES_AGENT[@]}" -eq 1 ] && [ "${RULES_AGENT[0]:-}" = "-s 10.99.0.0/24 -p tcp --dport 443 -j ACCEPT" ]; then
    ok "Ausnahme faellt auf das Standardnetz zurueck (subnet=$bad_subnet)"
  else
    bad "Ausnahme nach ungueltigem subnet=$bad_subnet: ${RULES_AGENT[*]:-}"
  fi
  if [ "$(count_in_chain AIPLOY-INPUT '-j AIPLOY-AGENT')" -eq 1 ]; then
    ok "Sprung nach AIPLOY-AGENT vorhanden (subnet=$bad_subnet)"
  else
    bad "Sprung nach AIPLOY-AGENT fehlt (subnet=$bad_subnet)"
  fi
  if [ "$(other_chains)" = "$SNAP_VALID" ]; then
    ok "Regelsatz der anderen Ketten unveraendert (subnet=$bad_subnet)"
  else
    bad "Regelsatz der anderen Ketten veraendert (subnet=$bad_subnet)"
  fi
done

echo "== Der Stub weist ungueltige Regeln zurueck"
mkdir -p "$TMP/direct/chains"
if FAKE_IPTABLES_STATE="$TMP/direct" FAKE_IPTABLES_LOG="$TMP/direct.log" \
   "$BIN/iptables" -w -A TEST -s 10.999.0.0/24 -j ACCEPT >/dev/null 2>&1; then
  bad "Stub akzeptiert die ungueltige Quellnetz-Adresse 10.999.0.0/24"
else
  ok "Stub weist 10.999.0.0/24 zurueck (exit 1)"
fi
if [ ! -s "$TMP/direct/chains/TEST" ]; then
  ok "abgelehnte Regel landet nicht in der Kette"
else
  bad "abgelehnte Regel steht in der Kette: $(cat "$TMP/direct/chains/TEST")"
fi

echo "== Fail-closed: Regel von iptables abgelehnt"
# Der Stub lehnt die Regel ab (FAKE_IPTABLES_REJECT). Das Skript darf nicht
# abbrechen: kein Sprung nach AIPLOY-AGENT, aber DROP und Schutzjumps.
printf 'enabled=1\nsubnet=10.98.0.0/24\n' > "$TMP/reject.conf"
run_firewall "$TMP/reject.conf" "" "10.98.0.0/24"
if [ "$FW_RC" -eq 0 ]; then
  ok "firewall.sh laeuft bei abgelehnter Regel (rc=0)"
else
  bad "firewall.sh bricht bei abgelehnter Regel ab: rc=$FW_RC $FW_OUT"
fi
read_rules AIPLOY-AGENT
copy_rules
if [ "${#RULES_AGENT[@]}" -eq 0 ]; then
  ok "AIPLOY-AGENT ohne Regel (Ausnahme bleibt aus)"
else
  bad "AIPLOY-AGENT hat trotz Ablehnung Regeln: ${RULES_AGENT[*]:-}"
fi
if [ "$(count_in_chain AIPLOY-INPUT '-j AIPLOY-AGENT')" -eq 0 ]; then
  ok "kein Sprung in die leere Kette AIPLOY-AGENT"
else
  bad "Sprung nach AIPLOY-AGENT trotz abgelehnter Regel"
fi
if [ "$(last_rule AIPLOY-INPUT)" = "-j DROP" ]; then
  ok "DROP ist die letzte Regel von AIPLOY-INPUT"
else
  bad "DROP fehlt: $(chain_rules AIPLOY-INPUT | tr '\n' '|')"
fi
if [ "$(count_in_chain INPUT '-j AIPLOY-INPUT')" -eq 3 ]; then
  ok "Schutzjumps nach AIPLOY-INPUT vorhanden"
else
  bad "Schutzjumps nach AIPLOY-INPUT fehlen: $(count_in_chain INPUT '-j AIPLOY-INPUT')"
fi
if [ "$(any_rule_with '10.98.0.0/24')" -eq 0 ]; then
  ok "abgelehntes Subnetz erscheint in keiner Regel"
else
  bad "abgelehntes Subnetz erscheint in einer Regel"
fi

echo
echo "FIREWALL-AGENT-UI: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
