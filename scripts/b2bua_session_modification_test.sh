#!/usr/bin/env bash
# Barred session modification SIPp test (no docker).
#
# Runs siphon (B2BUA) + a callee on 127.0.0.2, a member of a gateway group
# with `session_modification: barred`, + a caller. The callee answers 488 to
# any re-INVITE or UPDATE and fails the run on either. The caller asks for a
# 90 s session timer, holds, and keeps the call up past the point an unbarred
# callee would be refreshed. The callee's INVITE must carry no session timer,
# the hold must be answered by siphon (recvonly), and the callee must see
# nothing but the INVITE, ACK and BYE.
#
# Requires: sipp on PATH, a built siphon binary (SIPHON_BIN=... or
# target/debug/siphon), python3, 127.0.0.2 routed to loopback (Linux default).
set -u

cd "$(dirname "$0")/.." || exit 2
ROOT="$(pwd)"
SIPHON="${SIPHON_BIN:-$ROOT/target/debug/siphon}"
PY="${PYO3_PYTHON:-python3}"
PORT="${SIPHON_PORT:-5060}"
log="$(mktemp -d)"
echo "logs in $log"
# The checked-in config, on PORT when 5060 is taken on this host.
CONFIG="$log/siphon.yaml"
sed "s/127.0.0.1:5060/127.0.0.1:$PORT/" sipp/configs/siphon.session-modification-test.yaml > "$CONFIG"

pids=()
cleanup() {
  for p in "${pids[@]:-}"; do kill "$p" 2>/dev/null; done
  wait 2>/dev/null
}
trap cleanup EXIT

PYO3_PYTHON="$PY" "$SIPHON" -c "$CONFIG" > "$log/siphon.log" 2>&1 & pids+=($!)
sleep 3

sipp -sf sipp/b2bua_session_modification_uas.xml -i 127.0.0.2 -p 5074 -m 1 \
  -timeout 90s -timeout_error \
  -trace_err -error_file "$log/uas.err" -message_file "$log/uas.msg" -trace_msg \
  > "$log/uas.log" 2>&1 & pids+=($!)
uas_pid=$!
sleep 1

sipp "127.0.0.1:$PORT" -sf sipp/b2bua_session_modification_uac.xml -i 127.0.0.1 -p 5092 -m 1 \
  -timeout 90s -timeout_error \
  -trace_err -error_file "$log/uac.err" -message_file "$log/uac.msg" -trace_msg \
  > "$log/uac.log" 2>&1
uac_rc=$?
wait "$uas_pid" 2>/dev/null; uas_rc=$?

# Belt and braces: the callee's message log names no INVITE or UPDATE after
# the first.
modifications=0
if [ -f "$log/uas.msg" ]; then
  invites=$(grep -c "^INVITE " "$log/uas.msg")
  updates=$(grep -c "^UPDATE " "$log/uas.msg")
  modifications=$((invites - 1 + updates))
fi

echo "UAC exit=$uac_rc  UAS exit=$uas_rc  modifications-toward-callee=$modifications"
if [ "$uac_rc" -eq 0 ] && [ "$uas_rc" -eq 0 ] && [ "$modifications" -eq 0 ]; then
  echo "PASS: no session modification reached the barred callee"
  exit 0
fi
echo "FAIL. siphon log tail:"; tail -60 "$log/siphon.log"
echo "UAC err:"; cat "$log/uac.err" 2>/dev/null
echo "UAS err:"; cat "$log/uas.err" 2>/dev/null
exit 1
