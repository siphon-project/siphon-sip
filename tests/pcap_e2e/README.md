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
  against the wire. TLS and WSS are ciphertext on the wire: ports, flow existence, ciphertext-only
  and timing are checked on the wire, the text against the client's own log (SIPp's `-trace_msg`
  for TLS, `wsua.py`'s frame log for WSS, whose certificate check is against the rig's CA). Every
  file is also decoded by tshark (count, Call-IDs, no malformed).
* Media: every RTP/RTCP packet in the spool (merged file or engine file) must be matched on the
  wire by 5-tuple + SSRC + seq + timestamp + PT (RTCP: whole bytes); marker, IP/UDP lengths,
  orig_len == wire length; header_only => incl_len == 14+20+8+RTP header (CSRC and extension
  included), captured bytes == wire prefix, no payload; full / DTMF / T.140 / RTCP => bytes
  identical; the UDP checksum must be the one over the FULL wire payload; every packet the engine
  received on the wire must be in the file. The UAs log every datagram they send, and the case
  asserts the wire capture holds all of them (so a dumpcap loss cannot hide a spool defect).
* SDES-SRTP: the caller offers RTP/SAVP with an `AES_CM_128_HMAC_SHA1_80` key (RTCP on its own
  port, so SRTCP too), the callee is plain RTP (`srtp_to_rtp`). The oracle decrypts the caller's
  hop of the wire with both keys from the SDP, verifying every tag, and compares the spool against
  that decrypted wire with the same per-packet rules (payload bytes, plaintext lengths, checksum).
  It also asserts the caller's hop is ciphertext and that no ciphertext reached the spool.
  `srtp.py` is a stdlib-only AES-128 + SRTP held to FIPS-197, RFC 3711 B.2/B.3 and
  `openssl enc -aes-128-ctr`.
* `oracle_selftest` injects faults (dropped packet, wrong seq, payload kept, orig_len lie, wrong
  port, bad checksum, shifted timestamp, changed byte, wrong address, SRTP under the wrong key, a
  tampered SRTP tag) and requires the oracles to flag each one; it also runs the SRTP known answers.

* Per-leg model (B2BUA): one pcap per leg, each holding only its own Call-ID's SIP and only that
  party's media, ingress (party to engine) and egress (engine to party). Every pcap needs a
  `.json` sidecar (mode 0600, no sidecar without its pcap): `sip_call_id`, `file`, `packets`,
  `dropped`, `started`/`ended`, `media` outcome, `media_packets`; the A-leg sidecar's `legs[]`
  must list exactly the files on disk. Files are checked 0600 and directories 0700.
* Fork cases check that a losing branch has its own file and that it is closed early (its
  `ended` well before the A-leg's). Sequential failover uses a 503 from the first target (a 486
  is forwarded as definitive by siphon's failover logic, so it does not fail over).
* Diameter and SBI (`media_b2bua_diameter_and_sbi`): `diameter_peer.py`, a stdlib PCRF/OCS/CDF on the
  IANA port 3868, answers siphon's CER, the call's Ro CCRs (`call.ro_authorize()`), an Rx AAR
  naming the A-leg (`call_id=call.call_id`) and one naming the B-leg at answer
  (`call_id=reply.call_id`), the automatic Rf ACRs, and starts an RAR of its own on each Rx
  session. It logs every message it reads and writes. `oracle_diameter.py` requires each leg's
  file to hold every message of the sessions bound to that leg byte for byte as the peer logged
  it, in order per direction, within 50 ms, on the wire's addresses, and nothing else. tshark
  decodes both files with no Decode As. `sbi_peer.rs` (`cargo build --release --example
  pcap_e2e_sbi_peer`, or `PCAP_E2E_SBI_PEER`) is an HTTP/2 PCF and BSF: the script looks up the
  binding, creates an app session for the A-leg (`sip_call_id=`), updates it at answer and deletes
  it at BYE, and the peer posts an event notification back to siphon's callback listener. The
  A-leg file must hold those exchanges as the peer logged them and as tshark reads them on the
  wire, decoded with no Decode As; the B-leg file none.
* When a b2bua media file fails the strict per-leg check, a diagnostic check compares it again
  expecting both parties, to separate "packets are wrong" from "files are split wrongly".

## Files

`run.py` runner and summary; `cases.py` SIP matrix; `media_cases.py` media matrix; `harness.py`
configs and verification; `rig.py` processes, ports, dumpcap; `oracle_sip.py`, `oracle_media.py`;
`pcapio.py` libpcap, L2-L4, SIP/WS stream and RTP parsing; `pyua.py` media UA (RTP with CSRC and
header extension, RFC 4733 digit, RFC 4103 text, RTCP muxed and on its own port, SDES-SRTP);
`srtp.py` AES-128 and SRTP/SRTCP; `wsua.py` WS/WSS caller; `diameter_peer.py` and
`oracle_diameter.py` the Diameter peer and oracle; `sbi_peer.rs` the PCF/BSF; `sipp_gen.py` SIPp scenarios; `scripts/` the test proxy and B2BUA scripts.

## Not covered, and why

* SIPp as media source: `pcap_play` needs a raw socket (root) and this SIPp build has no
  `rtp_stream`; media comes from `pyua.py`.
* Engine file unreadable from siphon's host: needs a second uid.
* REFER transfer (UAs do not do REFER/NOTIFY).
* DTLS-SRTP: the rig's UA has no DTLS handshake (SDES-SRTP is covered).
* Gateway-group inbound limit (only `b2bua.inbound_limit` is exercised).
