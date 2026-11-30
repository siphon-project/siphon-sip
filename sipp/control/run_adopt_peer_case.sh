#!/usr/bin/env bash
# Run the `control-adopt-peer` interop case against one media engine.
#
#   bash sipp/control/run_adopt_peer_case.sh siphon-rtp|rtpengine|rtpproxy
#
# The phones (sipp/control/adopt_peer_phones.py) exit non-zero on any wire or
# audio check; the control application prints one CONTROL-VERDICT for the
# rail. Both must pass. With NO_BUILD=1 the sipp-siphon image must already be
# present (pulled and tagged), and nothing is built.
set -euo pipefail

engine="${1:?engine: siphon-rtp, rtpengine or rtpproxy}"
case "$engine" in
  siphon-rtp|rtpengine|rtpproxy) ;;
  *) echo "unknown engine: $engine" >&2; exit 2 ;;
esac
export ADOPT_PEER_ENGINE="$engine"

compose=(docker compose -f "$(dirname "$0")/../docker-compose.yaml" --profile control-adopt-peer)
app="sipp-control-adopt-peer-app"
build=()
[ "${NO_BUILD:-0}" = "1" ] && build=(--no-build)

"${compose[@]}" down --remove-orphans >/dev/null 2>&1 || true
started="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
"${compose[@]}" up -d "${build[@]}" --force-recreate siphon-control-adopt-peer control-adopt-peer-app

status=0
if ! "${compose[@]}" run --rm control-adopt-peer-phones; then
  echo "$engine: the phones' checks failed"
  status=1
fi

verdict=""
for _ in $(seq 1 30); do
  verdict="$(docker logs --since "$started" "$app" 2>&1 \
    | grep 'CONTROL-VERDICT' | grep '"case": "adopt-peer"' | tail -1 || true)"
  [ -n "$verdict" ] && break
  sleep 1
done
if [ -z "$verdict" ]; then
  echo "$engine: no CONTROL-VERDICT, the control application never completed the case"
  docker logs --since "$started" "$app" 2>&1 | tail -40
  status=1
elif grep -q '"pass": false' <<<"$verdict"; then
  echo "$engine: the control application's checks failed:"
  echo "$verdict"
  status=1
else
  echo "$engine: $verdict"
fi

if [ "$status" != "0" ]; then
  docker logs --since "$started" sipp-siphon-control-adopt-peer 2>&1 | tail -80
fi
"${compose[@]}" down --remove-orphans >/dev/null 2>&1 || true
exit "$status"
