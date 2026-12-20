# pcap spool end-to-end rig

Proves siphon's per-call pcap spool files are true by comparing them, packet by packet, with an
independent kernel capture (dumpcap on `lo`) of the same run. Native processes only: siphon, the
siphon-rtp engine on its userspace UDP datapath, SIPp, dumpcap. No docker, no root.

## Run

    # siphon from this repo; a siphon-rtp release build with the pcap spool
    PYO3_PYTHON=python3 cargo build --release
    export PCAP_E2E_SIPHON=target/release/siphon        # default: <repo>/target/release/siphon
    export PCAP_E2E_ENGINE=/path/to/siphon-rtp          # default: siphon-rtp on PATH
    export PCAP_E2E_RUNS=/path/to/runs                  # default: <repo>/target/pcap-e2e-runs

    python3 -I tests/pcap_e2e/run.py --list
    python3 -I tests/pcap_e2e/run.py                       # everything
    python3 -I tests/pcap_e2e/run.py --case sip_b2bua_tcp_default_sip --case "media_*"

Exit code is non-zero on any FAIL. Every run lives in
`$PCAP_E2E_RUNS/<UTC stamp>/<case>/` (configs, process logs, SIPp traces,
`wire.pcap`, the spool and engine spool) and `results.json`. The two binaries are copied into
`<run>/bin/` first, so a concurrent build cannot swap them.

Requirements: the user is in the `wireshark` group (dumpcap is started through `sg wireshark -c`),
loopback aliases 127.0.0.2 / 127.0.0.3 (kernel default), `sipp`, `tshark`, `openssl`.
tshark is AppArmor-confined and cannot read the run directory, so the independent decode copies
each spool file to a temp dir.

## What is the oracle

* SIP: every spool message must be on the wire with the same transport, src/dst IP:port, IP
  version and byte-identical text; timestamps within 50 ms; per-file order per direction equal;
  every wire SIP message of the run must be in some spool file (nothing missing, nothing extra).
  UDP and TCP (stream reassembly) and plaintext WS (frames decoded from the capture) are compared
  against the wire. TLS is ciphertext on the wire: ports, flow existence, ciphertext-only and
  timing are checked on the wire, the text against SIPp's `-trace_msg` log. Every file is also
  decoded by tshark (count, Call-IDs, no malformed).
* Media: every RTP/RTCP packet in the spool (merged file or engine file) must be matched on the
  wire by 5-tuple + SSRC + seq + timestamp + PT (RTCP: whole bytes); marker, IP/UDP lengths,
  orig_len == wire length; header_only => incl_len == 14+20+8+RTP header (CSRC and extension
  included), captured bytes == wire prefix, no payload; full / DTMF / T.140 / RTCP => bytes
  identical; the UDP checksum must be the one over the FULL wire payload; every packet the engine
  received on the wire must be in the file. The UAs log every datagram they send, and the case
  asserts the wire capture holds all of them (so a dumpcap loss cannot hide a spool defect).
* `oracle_selftest` injects faults (dropped packet, wrong seq, payload kept, orig_len lie, wrong
  port, bad checksum, shifted timestamp, changed byte, wrong address) and requires the oracles to
  flag each one.

* Per-leg model (B2BUA): one pcap per leg, each holding only its own Call-ID's SIP and only that
  party's media, ingress (party to engine) and egress (engine to party). Every pcap needs a
  `.json` sidecar (mode 0600, no sidecar without its pcap): `sip_call_id`, `file`, `packets`,
  `dropped`, `started`/`ended`, `media` outcome, `media_packets`; the A-leg sidecar's `legs[]`
  must list exactly the files on disk. Files are checked 0600 and directories 0700.
* Fork cases check that a losing branch has its own file and that it is closed early (its
  `ended` well before the A-leg's). Sequential failover uses a 503 from the first target (a 486
  is forwarded as definitive by siphon's failover logic, so it does not fail over).
* When a b2bua media file fails the strict per-leg check, a diagnostic check compares it again
  expecting both parties, to separate "packets are wrong" from "files are split wrongly".

## Files

`run.py` runner and summary; `cases.py` SIP matrix; `media_cases.py` media matrix; `harness.py`
configs and verification; `rig.py` processes, ports, dumpcap; `oracle_sip.py`, `oracle_media.py`;
`pcapio.py` libpcap, L2-L4, SIP/WS stream and RTP parsing; `pyua.py` media UA (RTP with CSRC and
header extension, RFC 4733 digit, RFC 4103 text, RTCP muxed and on its own port); `wsua.py` WS
caller; `sipp_gen.py` SIPp scenarios; `scripts/` the test proxy and B2BUA scripts.

## Not covered, and why

* WSS: no TLS WebSocket client in a stdlib-only rig (ws:// is covered, TLS with SIPp).
* SIPp as media source: `pcap_play` needs a raw socket (root) and this SIPp build has no
  `rtp_stream`; media comes from `pyua.py`.
* Engine file unreadable from siphon's host: needs a second uid.
* REFER transfer (UAs do not do REFER/NOTIFY) and SDES/DTLS-SRTP plaintext (no AES in stdlib).
* Gateway-group inbound limit (only `b2bua.inbound_limit` is exercised).
