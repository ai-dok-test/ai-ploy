#!/usr/bin/env bash
# Hermetic test of the DNS resolver handling of install/firewall.sh.
#
# The firewall of the machine running this test is never touched: the test
# puts a fake "iptables" in front of the PATH. The shim records every call
# and keeps the rule set in a directory of files; install/firewall.sh runs
# against the shim and the assertions read the recorded rule set. No root
# and no real iptables are needed.
#
# Covered:
#   * an IPv6 resolver (AIPLOY_DNS_ADDR=fe80::1) does not abort the script,
#     is warned about and never reaches iptables — the "-j DROP" in
#     AIPLOY-INPUT and the DROPs of the protected ranges in AIPLOY-FWD are
#     written anyway (no fail-open state)
#   * a valid IPv4 resolver produces the DNS exceptions and exactly one
#     "-j DROP" (last rule)
#   * two runs in a row change nothing (idempotent)
#   * a rule that iptables rejects does not leave the chain open — the exit
#     trap closes it
#
# Result: PASS/FAIL lines + summary counter, exit != 0 on FAIL.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
FW="$ROOT/install/firewall.sh"

PASS=0; FAIL=0
ok(){ echo "PASS  $*"; PASS=$((PASS+1)); }
info(){ echo "   $*"; }
bad(){ echo "FAIL  $*"; FAIL=$((FAIL+1)); }

TMP="$(mktemp -d "${TMPDIR:-/tmp}/firewall-dns.XXXXXX")"
cleanup(){ rm -rf "$TMP"; }
trap cleanup EXIT
BIN="$TMP/bin"; STATE="$TMP/state"; LOG="$TMP/iptables.log"
mkdir -p "$BIN" "$STATE/chains"

# --- the iptables shim -----------------------------------------------------
# Enough of iptables for install/firewall.sh: -N, -F, -X, -A, -I, -D, -C, -L.
# The rule set lives in $STATE/chains/<chain> (one rule per line); a chain
# exists as long as its file exists.
#
# The shim rejects a rule whose source/destination is not an IPv4 literal or
# an IPv4 network — exactly like the real iptables in an IPv4 table, which
# answers an IPv6 address with "Invalid argument" (exit 1). FAKE_IPTABLES_REJECT
# rejects every rule containing the given text (the hook that exercises the
# fail-closed paths of install/firewall.sh).
cat > "$BIN/iptables" <<'SHIM'
#!/usr/bin/env bash
# Fake iptables for the hermetic firewall DNS test.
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
# valid_ip ADDR -> 0 when ADDR is an IPv4 literal or an IPv4 network.
valid_ip(){
  local a="$1" addr p
  case "$a" in */*) addr="${a%%/*}";; *) addr="$a";; esac
  case "$addr" in ''|*[!0-9.]*) return 1;; esac
  local -a o
  IFS='.' read -ra o <<< "$addr"
  [ "${#o[@]}" -eq 4 ] || return 1
  for p in "${o[@]}"; do
    case "$p" in ''|*[!0-9]*) return 1;; esac
    [ "$p" -le 255 ] 2>/dev/null || return 1
  done
  return 0
}
# rule_ok RULE -> 0 when the rule is acceptable. An address that is not IPv4
# is rejected (like the real iptables in an IPv4 table).
rule_ok(){
  local r="$1" prev="" a
  for a in $r; do
    case "$prev" in
      -d|-s) if ! valid_ip "$a"; then
              echo "iptables: Invalid argument." >&2
              return 1
            fi ;;
    esac
    prev="$a"
  done
  if [ -n "${FAKE_IPTABLES_REJECT:-}" ]; then
    case "$r" in
      *"$FAKE_IPTABLES_REJECT"*)
        echo "iptables: Invalid argument." >&2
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
FW_RC=0; FW_OUT=""; FW_ERR=""
RULES=()

# run_firewall DNS [REJECT] [keep] — runs install/firewall.sh against the shim.
# REJECT is the text the shim refuses to accept (fail-closed hook), "keep"
# leaves the recorded rule set of the previous run untouched.
run_firewall(){
  local dns="$1" reject="${2:-}" keep="${3:-}"
  if [ "$keep" != "keep" ]; then
    rm -rf "$STATE"; mkdir -p "$STATE/chains"
  fi
  : > "$LOG"
  FAKE_IPTABLES_REJECT="$reject" FAKE_IPTABLES_LOG="$LOG" FAKE_IPTABLES_STATE="$STATE" \
  PATH="$BIN:$PATH" AIPLOY_DNS_ADDR="$dns" AIPLOY_AGENT_UI_CONF="$TMP/absent.conf" \
    sh "$FW" > "$TMP/fw.out" 2> "$TMP/fw.err"
  FW_RC=$?
  FW_OUT="$(cat "$TMP/fw.out")"
  FW_ERR="$(cat "$TMP/fw.err")"
  return 0
}
chain_exists(){ [ -f "$STATE/chains/$1" ]; }
chain_rules(){ [ -f "$STATE/chains/$1" ] && cat "$STATE/chains/$1"; return 0; }
# count_exact CHAIN RULE -> number of rules of the chain that are exactly RULE
count_exact(){ chain_rules "$1" | grep -cxF -- "$2"; }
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
last_rule(){ # $1 chain -> last rule of the chain ("" when empty)
  read_rules "$1"
  [ ${#RULES[@]} -eq 0 ] && return 0
  printf '%s' "${RULES[$(( ${#RULES[@]} - 1 ))]}"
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

# The protected ranges: every one of them must be dropped in AIPLOY-FWD.
LAN_NETS="10.0.0.0/8 100.64.0.0/10 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16"

[ -f "$FW" ] || { echo "FEHLER: $FW fehlt" >&2; exit 2; }

echo "== IPv6-Resolver (fe80::1): kein Fail-open"
run_firewall "fe80::1"
if [ "$FW_RC" -eq 0 ]; then
  ok "firewall.sh laeuft mit einem IPv6-Resolver (rc=0)"
else
  bad "firewall.sh bricht mit einem IPv6-Resolver ab: rc=$FW_RC $FW_ERR"
fi
if printf '%s' "$FW_ERR" | grep -q "fe80::1"; then
  ok "der ungueltige Resolver wird gemeldet: $(printf '%s' "$FW_ERR" | head -1)"
else
  bad "keine Warnung zum ungueltigen Resolver: $FW_ERR"
fi
if [ "$(count_in_log 'fe80::1')" -eq 0 ]; then
  ok "der IPv6-Resolver erreicht iptables nie"
else
  bad "der IPv6-Resolver steht in einem iptables-Aufruf: $(grep -F 'fe80::1' "$LOG" | tr '\n' '|')"
fi
if [ "$(count_exact AIPLOY-INPUT '-j DROP')" -eq 1 ]; then
  ok "AIPLOY-INPUT traegt genau ein -j DROP"
else
  bad "AIPLOY-INPUT traegt $(count_exact AIPLOY-INPUT '-j DROP') DROPs: $(chain_rules AIPLOY-INPUT | tr '\n' '|')"
fi
if chain_exists AIPLOY-INPUT && chain_exists AIPLOY-FWD; then
  ok "die Ketten AIPLOY-INPUT und AIPLOY-FWD existieren"
else
  bad "eine der Ketten fehlt: $(ls "$STATE/chains" | tr '\n' ' ')"
fi
if [ "$(last_rule AIPLOY-INPUT)" = "-j DROP" ]; then
  ok "der DROP ist die letzte Regel von AIPLOY-INPUT"
else
  bad "der DROP ist nicht die letzte Regel von AIPLOY-INPUT: $(chain_rules AIPLOY-INPUT | tr '\n' '|')"
fi
for net in $LAN_NETS; do
  if [ "$(count_exact AIPLOY-FWD "-d $net -j DROP")" -eq 1 ]; then
    ok "AIPLOY-FWD dropt $net"
  else
    bad "AIPLOY-FWD dropt $net nicht: $(chain_rules AIPLOY-FWD | tr '\n' '|')"
  fi
done
if [ "$(count_in_chain INPUT '-j AIPLOY-INPUT')" -eq 3 ]; then
  ok "die Schutzjumps nach AIPLOY-INPUT sind geschrieben"
else
  bad "die Schutzjumps nach AIPLOY-INPUT fehlen: $(chain_rules INPUT | tr '\n' '|')"
fi

echo "== IPv4-Resolver (1.1.1.1): DNS-Ausnahme und DROP"
run_firewall "1.1.1.1"
if [ "$FW_RC" -eq 0 ]; then
  ok "firewall.sh laeuft mit einem IPv4-Resolver (rc=0)"
else
  bad "firewall.sh bricht mit einem IPv4-Resolver ab: rc=$FW_RC $FW_ERR"
fi
read_rules AIPLOY-INPUT
I_CONN=$(index_of "-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT" "${RULES[@]}")
I_DNSU=$(index_of "-d 1.1.1.1 -p udp --dport 53 -j ACCEPT" "${RULES[@]}")
I_DNST=$(index_of "-d 1.1.1.1 -p tcp --dport 53 -j ACCEPT" "${RULES[@]}")
I_DROP=$(index_of "-j DROP" "${RULES[@]}")
info "AIPLOY-INPUT: ${RULES[*]:-}"
if [ "$I_DNSU" -ge 0 ] && [ "$I_DNST" -ge 0 ]; then
  ok "die DNS-Ausnahmen (udp/tcp 53) stehen in AIPLOY-INPUT"
else
  bad "die DNS-Ausnahmen fehlen in AIPLOY-INPUT: ${RULES[*]:-}"
fi
if [ "$I_CONN" -ge 0 ] && [ "$I_DNSU" -gt "$I_CONN" ] && [ "$I_DNST" -gt "$I_DNSU" ] \
   && [ "$I_DROP" -gt "$I_DNST" ]; then
  ok "Reihenfolge conntrack-ACCEPT -> DNS-ACCEPT -> DROP (erster Treffer zaehlt)"
else
  bad "Reihenfolge falsch (conn=$I_CONN dnsudp=$I_DNSU dnstcp=$I_DNST drop=$I_DROP)"
fi
if [ "$(count_exact AIPLOY-INPUT '-j DROP')" -eq 1 ]; then
  ok "AIPLOY-INPUT traegt genau ein -j DROP"
else
  bad "AIPLOY-INPUT traegt $(count_exact AIPLOY-INPUT '-j DROP') DROPs: $(chain_rules AIPLOY-INPUT | tr '\n' '|')"
fi
if [ "$(count_exact AIPLOY-FWD '-d 1.1.1.1 -p udp --dport 53 -j ACCEPT')" -eq 1 ] \
   && [ "$(count_exact AIPLOY-FWD '-d 1.1.1.1 -p tcp --dport 53 -j ACCEPT')" -eq 1 ]; then
  ok "die DNS-Ausnahmen stehen auch in AIPLOY-FWD"
else
  bad "die DNS-Ausnahmen fehlen in AIPLOY-FWD: $(chain_rules AIPLOY-FWD | tr '\n' '|')"
fi
for net in $LAN_NETS; do
  if [ "$(count_exact AIPLOY-FWD "-d $net -j DROP")" -eq 1 ]; then
    ok "AIPLOY-FWD dropt $net"
  else
    bad "AIPLOY-FWD dropt $net nicht: $(chain_rules AIPLOY-FWD | tr '\n' '|')"
  fi
done

echo "== Idempotenz: zweiter Lauf auf demselben Zustand"
run_firewall "1.1.1.1" "" keep
if [ "$FW_RC" -eq 0 ]; then
  ok "zweiter Lauf ok (rc=0)"
else
  bad "zweiter Lauf: rc=$FW_RC $FW_ERR"
fi
if [ "$(count_exact AIPLOY-INPUT '-j DROP')" -eq 1 ]; then
  ok "weiterhin genau ein -j DROP in AIPLOY-INPUT"
else
  bad "zweiter Lauf: $(count_exact AIPLOY-INPUT '-j DROP') DROPs in AIPLOY-INPUT"
fi
if [ "$(count_exact AIPLOY-INPUT '-d 1.1.1.1 -p udp --dport 53 -j ACCEPT')" -eq 1 ]; then
  ok "weiterhin genau eine DNS-Ausnahme (udp)"
else
  bad "zweiter Lauf: $(count_exact AIPLOY-INPUT '-d 1.1.1.1 -p udp --dport 53 -j ACCEPT') DNS-Ausnahmen (udp)"
fi
if [ "$(count_exact AIPLOY-FWD '-d 10.0.0.0/8 -j DROP')" -eq 1 ]; then
  ok "weiterhin genau ein DROP fuer 10.0.0.0/8 in AIPLOY-FWD"
else
  bad "zweiter Lauf: $(count_exact AIPLOY-FWD '-d 10.0.0.0/8 -j DROP') DROPs fuer 10.0.0.0/8"
fi
if [ "$(count_in_chain INPUT '-j AIPLOY-INPUT')" -eq 3 ]; then
  ok "weiterhin genau drei Schutzjumps nach AIPLOY-INPUT"
else
  bad "zweiter Lauf: $(count_in_chain INPUT '-j AIPLOY-INPUT') Schutzjumps nach AIPLOY-INPUT"
fi
if [ "$(count_in_log '-F AIPLOY-INPUT')" -eq 1 ]; then
  ok "die Kette wird neu angelegt und geflusht, nicht dupliziert"
else
  bad "unerwartete Zahl von -F AIPLOY-INPUT: $(count_in_log '-F AIPLOY-INPUT')"
fi
if [ "$(count_in_log '-A AIPLOY-INPUT -j DROP')" -eq 1 ]; then
  ok "der DROP wird genau einmal angehaengt (die Exit-Falle fuegt keinen zweiten an)"
else
  bad "der DROP wurde $(count_in_log '-A AIPLOY-INPUT -j DROP')-mal angehaengt"
fi
if [ "$(count_in_log '-C AIPLOY-INPUT -j DROP')" -eq 1 ]; then
  ok "die Exit-Falle prueft den DROP (idempotent)"
else
  bad "die Exit-Falle prueft den DROP $(count_in_log '-C AIPLOY-INPUT -j DROP')-mal"
fi

echo "== Fail-closed: iptables weist eine Regel zurueck"
# Der Shim lehnt die conntrack-Regel ab: das Skript bricht ab, aber die
# Kette darf nicht offen bleiben — die Exit-Falle schliesst sie.
run_firewall "1.1.1.1" "--ctstate"
if [ "$FW_RC" -ne 0 ]; then
  ok "firewall.sh meldet den Fehler (rc=$FW_RC)"
else
  bad "firewall.sh verbirgt den Fehler (rc=0)"
fi
if [ "$(count_exact AIPLOY-INPUT '-j DROP')" -eq 1 ]; then
  ok "AIPLOY-INPUT traegt trotz des Abbruchs ein -j DROP"
else
  bad "AIPLOY-INPUT traegt keinen DROP: $(chain_rules AIPLOY-INPUT | tr '\n' '|')"
fi
if [ "$(last_rule AIPLOY-INPUT)" = "-j DROP" ]; then
  ok "der DROP ist auch nach dem Abbruch die letzte Regel"
else
  bad "der DROP ist nicht die letzte Regel: $(chain_rules AIPLOY-INPUT | tr '\n' '|')"
fi

echo "== Fail-closed: iptables weist die DNS-Regel zurueck"
# Der Shim lehnt die DNS-Regel ab: das Skript darf NICHT abbrechen (die
# Ausnahme ist optional), der DROP muss trotzdem stehen.
run_firewall "1.1.1.1" "-d 1.1.1.1"
if [ "$FW_RC" -eq 0 ]; then
  ok "firewall.sh laeuft bei abgelehnter DNS-Regel weiter (rc=0)"
else
  bad "firewall.sh bricht bei abgelehnter DNS-Regel ab: rc=$FW_RC $FW_ERR"
fi
if printf '%s' "$FW_ERR" | grep -qi "DNS"; then
  ok "die abgelehnte DNS-Regel wird gemeldet: $(printf '%s' "$FW_ERR" | head -1)"
else
  bad "keine Warnung zur abgelehnsten DNS-Regel: $FW_ERR"
fi
if [ "$(count_exact AIPLOY-INPUT '-j DROP')" -eq 1 ]; then
  ok "AIPLOY-INPUT traegt trotzdem genau ein -j DROP"
else
  bad "AIPLOY-INPUT traegt $(count_exact AIPLOY-INPUT '-j DROP') DROPs: $(chain_rules AIPLOY-INPUT | tr '\n' '|')"
fi
if [ "$(count_exact AIPLOY-INPUT '-d 1.1.1.1 -p udp --dport 53 -j ACCEPT')" -eq 0 ]; then
  ok "die abgelehnte DNS-Regel steht nicht in der Kette"
else
  bad "die abgelehnte DNS-Regel steht in der Kette: $(chain_rules AIPLOY-INPUT | tr '\n' '|')"
fi

echo "== Fail-closed: iptables weist eine LAN-Regel zurueck"
# Der Shim lehnt eine der DROPs der geschuetzten Bereiche ab: die
# restlichen DROPs der Kette AIPLOY-FWD muessen trotzdem geschrieben
# werden (die Exit-Falle ergaenzt die fehlenden).
run_firewall "1.1.1.1" "100.64.0.0/10"
if [ "$FW_RC" -ne 0 ]; then
  ok "firewall.sh meldet den Fehler (rc=$FW_RC)"
else
  bad "firewall.sh verbirgt den Fehler (rc=0)"
fi
for net in 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16; do
  if [ "$(count_exact AIPLOY-FWD "-d $net -j DROP")" -eq 1 ]; then
    ok "AIPLOY-FWD dropt $net trotz des Abbruchs"
  else
    bad "AIPLOY-FWD dropt $net nicht: $(chain_rules AIPLOY-FWD | tr '\n' '|')"
  fi
done

echo "== Der Shim weist eine IPv6-Adresse zurueck"
mkdir -p "$TMP/direct/chains"
if FAKE_IPTABLES_STATE="$TMP/direct" FAKE_IPTABLES_LOG="$TMP/direct.log" \
   "$BIN/iptables" -w -A TEST -d fe80::1 -j ACCEPT >/dev/null 2>&1; then
  bad "Stub akzeptiert die IPv6-Adresse fe80::1"
else
  ok "Stub weist fe80::1 zurueck (exit 1)"
fi
if [ ! -s "$TMP/direct/chains/TEST" ]; then
  ok "die abgelehnte Regel landet nicht in der Kette"
else
  bad "die abgelehnte Regel steht in der Kette: $(cat "$TMP/direct/chains/TEST")"
fi

echo
echo "FIREWALL-DNS: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
