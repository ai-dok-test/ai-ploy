#!/usr/bin/env bash
# Phase D spikes S-D2 and S-D4 (docs/plan/phaseD.md, §1), run on test-03 as root.
#
#   S-D2  cost and output of `docker stats --no-stream --format '{{json .}}'`
#         for about 30 containers (one call, timed, three times)
#   S-D4  `journalctl -u aiployd …` output format and speed; the secret
#         markers of SEC-08 must not appear
#
# Throwaway: the twelve spike containers are removed at the end, nothing
# else on the host is changed.
set -uo pipefail
N_EXTRA=${N_EXTRA:-12}
KEEP=${KEEP:-0}
TAG=aiploy-spike-sd2

cleanup() {
  docker ps -aq --filter "label=$TAG" | while read -r id; do docker rm -f "$id" >/dev/null 2>&1; done
}
trap cleanup EXIT
cleanup

before=$(docker ps -q | wc -l)
echo "## S-D2"
echo "containers before: $before"
# Three of the spike containers burn CPU so that the CPU percent column is
# not zero everywhere; the rest only sleep (as most platform containers do).
for i in $(seq 1 "$N_EXTRA"); do
  if [ "$i" -le 3 ]; then
    docker run -d --label "$TAG=1" --name "sd2-$i" alpine:3 sh -c 'while :; do :; done' >/dev/null
  else
    docker run -d --label "$TAG=1" --name "sd2-$i" alpine:3 sleep 3600 >/dev/null
  fi
done
sleep 3
after=$(docker ps -q | wc -l)
echo "containers during the measurement: $after"
echo
for run in 1 2 3; do
  start=$(date +%s.%N)
  docker stats --no-stream --format '{{json .}}' > "/tmp/sd2-$run.jsonl"
  rc=$?
  end=$(date +%s.%N)
  echo "run $run: exit $rc, $(python3 -c "print(round($end-$start,2))") s, $(wc -l < "/tmp/sd2-$run.jsonl") lines"
done
echo
echo "first lines of run 3:"
head -n 4 /tmp/sd2-3.jsonl
echo
echo "keys of one record:"
head -n 1 /tmp/sd2-3.jsonl | python3 -c 'import json,sys; print(sorted(json.loads(sys.stdin.read()).keys()))'
echo
echo "records whose name carries no compose project (unassigned case):"
grep -c '"sd2-' /tmp/sd2-3.jsonl
echo
echo "## S-D4"
for i in 1 2 3; do
  start=$(date +%s.%N)
  journalctl -u aiployd --since -24h -n 500 --no-pager -o short-iso > "/tmp/sd4-$i.log" 2>&1
  rc=$?
  end=$(date +%s.%N)
  echo "run $i: exit $rc, $(python3 -c "print(round($end-$start,3))") s, $(wc -l < /tmp/sd4-$i.log) lines, $(wc -c < /tmp/sd4-$i.log) bytes"
done
echo
echo "first three lines (short-iso):"
head -n 3 /tmp/sd4-1.log | cut -c1-200
echo
echo "last three lines:"
tail -n 3 /tmp/sd4-1.log | cut -c1-200
echo
echo "message identifier field of the unit:"
journalctl -u aiployd -n 1 -o json --no-pager | python3 -c 'import json,sys; d=json.loads(sys.stdin.read()); print({k:d.get(k) for k in ("_SYSTEMD_UNIT","SYSLOG_IDENTIFIER","_COMM","_PID")})'
echo
echo "secret markers of SEC-08 in the aiployd journal of the last 24 h (must be 0):"
echo "  geheim-wert-123: $(grep -c 'geheim-wert-123' /tmp/sd4-1.log)"
echo "  operator-wert:   $(grep -c 'operator-wert' /tmp/sd4-1.log)"
echo "  'Authorization: Bearer': $(grep -c 'Authorization: Bearer' /tmp/sd4-1.log)"
echo
echo "other sources of §4.4 (units present, line counts of the last 24 h):"
for u in caddy aiploy-firewall; do
  if systemctl cat "$u.service" >/dev/null 2>&1; then
    echo "  $u: $(journalctl -u "$u" --since -24h --no-pager -o short-iso | wc -l) lines"
  else
    echo "  $u: no such unit"
  fi
done
echo "  aiploy-state-backup: $(systemctl list-timers --all --no-legend 2>/dev/null | grep -c aiploy-state-backup) timer(s)"
[ "$KEEP" = 1 ] && echo "spike containers kept" || true
exit 0
