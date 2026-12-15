#!/usr/bin/env bash
# TS 29.273 clauses 7–9: independently dissect every fixture and script wire.
set -euo pipefail
cd "$(dirname "$0")/.."
for tool in tshark text2pcap; do
  command -v "$tool" >/dev/null || { echo "$tool is required" >&2; exit 1; }
done
WORK=$(mktemp -d "${TMPDIR:-/tmp}/diameter-non3gpp.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
SIPHON_NON3GPP_HEX_DIR="$WORK" PYO3_PYTHON="${PYO3_PYTHON:-python3}" \
  cargo test --lib non3gpp >"$WORK/tests.log" 2>&1 || { cat "$WORK/tests.log"; exit 1; }
count=0
for hex in "$WORK"/*.hex; do
  text2pcap -q -T 3868,3868 "$hex" "$WORK/message.pcapng" 2>/dev/null
  tshark -r "$WORK/message.pcapng" -V >"$WORK/dissection" 2>/dev/null
  if grep -Ei '\[Malformed|Unknown AVP|Unknown Attribute|AVP: Unknown|AVP Code: Unknown' "$WORK/dissection"; then
    echo "dissection failed: $(basename "$hex")" >&2
    exit 1
  fi
  fields=$(tshark -r "$WORK/message.pcapng" -Y diameter -T fields -e diameter.cmd.code -e diameter.applicationId 2>/dev/null)
  [[ -n "$fields" ]] || { echo "no Diameter decoded: $hex" >&2; exit 1; }
  case "$(basename "$hex")" in
    cer.hex|cea.hex)
      ids=$(tshark -r "$WORK/message.pcapng" -T fields -e diameter.Auth-Application-Id 2>/dev/null)
      ids=$(printf '%s\n' "$ids" | tr ',' '\n' | sort -nu | paste -sd, -)
      [[ "$ids" == '16777264,16777265,16777272' ]] || { echo "wrong capabilities: $ids" >&2; exit 1; };;
    *swx*) [[ "$fields" == *16777265 ]] || exit 1;;
    *swm*) [[ "$fields" == *16777264 ]] || exit 1;;
    *s6b*) [[ "$fields" == *16777272 ]] || exit 1;;
  esac
  count=$((count + 1))
done
[[ $count -ge 39 ]] || { echo "missing wire samples: $count" >&2; exit 1; }
echo "$count Diameter messages decoded without malformed or unknown AVPs"
