#!/usr/bin/env bash
# Fixture of spike S-D2 for the metrics parser (phase D, lane E): one
# `docker stats --no-stream` output plus the matching `docker ps --no-trunc`
# output that carries the compose project label. `docker stats --format
# '{{json .}}'` has no label field (finding of S-D2), so the assignment to an
# environment needs this second call, joined over the container ID.
#
# Run on test-03 as root; the spike containers are removed at the end.
set -uo pipefail
TAG=aiploy-spike-sd2
OUT=${OUT:-/tmp/sd2-fixture}
cleanup() {
  docker ps -aq --filter "label=$TAG" | while read -r id; do docker rm -f "$id" >/dev/null 2>&1; done
}
trap cleanup EXIT
cleanup
for i in 1 2 3; do
  docker run -d --label "$TAG=1" --name "sd2-$i" alpine:3 sh -c 'while :; do :; done' >/dev/null
done
# Spike containers that carry a compose-like label of a platform environment
# (base project, slot project), so that the fixture contains the assignment
# case without a deployed stack.
docker run -d --label "$TAG=1" --label 'com.docker.compose.project=aiploy-sd2fix-preview' --name sd2-compose-base alpine:3 sleep 3600 >/dev/null
docker run -d --label "$TAG=1" --label 'com.docker.compose.project=aiploy-sd2fix-dev-feature-x-b' --name sd2-compose-slot alpine:3 sleep 3600 >/dev/null
sleep 3
mkdir -p "$OUT"
docker stats --no-stream --format '{{json .}}' > "$OUT/docker-stats.jsonl"
docker ps --no-trunc --format '{{.ID}}\t{{.Names}}\t{{.Label "com.docker.compose.project"}}' > "$OUT/docker-ps.tsv"
echo "stats: $(wc -l < "$OUT/docker-stats.jsonl") lines; ps: $(wc -l < "$OUT/docker-ps.tsv") lines"
