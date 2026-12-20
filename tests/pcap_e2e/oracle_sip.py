"""SIP oracle: compare spool files with the independent wire capture."""
import re
from collections import defaultdict

import pcapio

TOLERANCE_SECONDS = 0.050  # spool timestamp vs wire timestamp of the same message


def _norm(raw):
    return raw.replace(b"\r\n", b"\n")


def read_spool_messages(path, media_range=None):
    """(frames, messages, problems) for one siphon spool file; every non-media frame must be a SIP message."""
    problems = []
    frames = pcapio.read_frames(path)
    if media_range:
        frames = [f for f in frames if not (f.proto == "udp" and (media_range[0] <= f.sport <= media_range[1]
                                                                    or media_range[0] <= f.dport <= media_range[1]))]
    messages = pcapio.sip_messages(frames)
    data_frames = [frame for frame in frames if frame.payload]
    udp_data = [frame for frame in data_frames if frame.proto == "udp"]
    tcp_data = [frame for frame in data_frames if frame.proto == "tcp"]
    udp_msgs = [message for message in messages if message.proto == "udp"]
    if len(udp_data) != len(udp_msgs):
        problems.append(f"{len(udp_data) - len(udp_msgs)} UDP frame(s) in {path} carry no SIP message")
    for frame in frames:
        if frame.proto == "other":
            problems.append(f"frame {frame.index}: neither UDP nor TCP")
        if frame.incl_len != frame.orig_len:
            problems.append(f"frame {frame.index}: incl_len {frame.incl_len} != orig_len {frame.orig_len}")
        if frame.ipver == 4 and frame.ip_total_len != frame.incl_len - 14:
            problems.append(f"frame {frame.index}: IPv4 total length {frame.ip_total_len} != frame length - 14 ({frame.incl_len - 14})")
        if frame.proto == "udp" and frame.udp_len != len(frame.payload) + 8:
            problems.append(f"frame {frame.index}: UDP length {frame.udp_len} != payload+8")
    stamps = [frame.ts for frame in frames]
    if stamps != sorted(stamps):
        problems.append("timestamps not non-decreasing in file order")
    return frames, messages, problems


def wire_messages(wire_frames, tls_ports=(), ws_ports=()):
    plain = pcapio.sip_messages(wire_frames, skip_ports=set(tls_ports) | set(ws_ports))
    ws = pcapio.ws_messages(wire_frames, set(ws_ports)) if ws_ports else []
    combined = plain + ws
    combined.sort(key=lambda message: (message.ts, message.frame))
    return combined


def compare(label, spool_messages, wire_msgs, encrypted_ports=(), tolerance=TOLERANCE_SECONDS, window=None,
            groups=None, allow_missing=None, window_tolerance=None):
    """Compare a set of spool messages against wire messages.

    spool_messages: messages from one or more spool files.
    wire_msgs: messages from the wire (plaintext flows only).
    encrypted_ports: messages touching these ports are not wire-comparable here.
    window: (t0, t1) restrict wire messages considered "should be there" (mid-call capture).
    Returns (failures[list of str], stats dict).
    """
    failures = []
    enc = set(encrypted_ports)
    comparable = [m for m in spool_messages if m.sport not in enc and m.dport not in enc]
    skipped_enc = len(spool_messages) - len(comparable)
    wire_by_key = defaultdict(list)
    for message in wire_msgs:
        wire_by_key[message.key()].append(message)
    used = set()
    exceptions = []
    max_delta = 0.0
    matched = 0
    for message in comparable:
        candidates = [w for w in wire_by_key.get(message.key(), []) if id(w) not in used]
        if not candidates:
            failures.append(
                f"{label}: spool frame {message.frame} ({message.proto} {message.src}:{message.sport} -> "
                f"{message.dst}:{message.dport}) {message.start!r} has no identical message on the wire "
                f"(same 5-tuple + bytes)")
            _explain_near_miss(failures, message, wire_msgs)
            continue
        best = min(candidates, key=lambda w: abs(w.ts - message.ts))
        used.add(id(best))
        delta = message.ts - best.ts
        max_delta = max(max_delta, abs(delta))
        matched += 1
        if abs(delta) > tolerance:
            failures.append(f"{label}: spool frame {message.frame} {message.start!r} timestamp off by "
                            f"{delta * 1000:.1f} ms vs wire frame {best.frame} (tolerance {tolerance * 1000:.0f} ms)")
    # reverse: wire messages missing from the spool
    for message in wire_msgs:
        if id(message) in used:
            continue
        if message.sport in enc or message.dport in enc:
            continue
        wtol = tolerance if window_tolerance is None else window_tolerance
        if window and not (window[0] - wtol <= message.ts <= window[1] + wtol):
            continue
        if allow_missing and allow_missing(message):
            exceptions.append(message)
            continue
        failures.append(f"{label}: wire frame {message.frame} ({message.proto} {message.src}:{message.sport} -> "
                        f"{message.dst}:{message.dport}) {message.start!r} is missing from the spool")
    # per-flow order, file by file (the wire interleaves calls; one file is one call)
    for group in (groups or [comparable]):
        group = [m for m in group if m in comparable]
        spool_order = defaultdict(list)
        for message in group:
            spool_order[message.flow].append(message.raw)
        wire_order = defaultdict(list)
        for message in wire_msgs:
            if message.flow in spool_order:
                wire_order[message.flow].append(message.raw)
        for flow, sequence in spool_order.items():
            members = set(sequence)
            wire_sequence = [raw for raw in wire_order.get(flow, []) if raw in members]
            if wire_sequence != sequence and not any("missing" in f or "no identical" in f for f in failures):
                failures.append(f"{label}: order differs on flow {flow}: spool has {len(sequence)} message(s), "
                                f"wire order differs")
    return failures, {"matched": matched, "spool": len(spool_messages), "wire": len(wire_msgs),
                      "encrypted_not_wire_compared": skipped_enc, "max_timestamp_delta_ms": round(max_delta * 1000, 2),
                      "documented_exceptions": [f"wire frame {m.frame} {m.start!r}" for m in exceptions]}


def _explain_near_miss(failures, message, wire_msgs):
    """Say what differs from the closest wire message with the same Call-ID, CSeq and start line."""
    for wire in wire_msgs:
        if wire.call_id == message.call_id and wire.cseq == message.cseq and wire.start == message.start:
            diffs = []
            if wire.proto != message.proto:
                diffs.append(f"transport spool={message.proto} wire={wire.proto}")
            if (wire.src, wire.sport) != (message.src, message.sport):
                diffs.append(f"src spool={message.src}:{message.sport} wire={wire.src}:{wire.sport}")
            if (wire.dst, wire.dport) != (message.dst, message.dport):
                diffs.append(f"dst spool={message.dst}:{message.dport} wire={wire.dst}:{wire.dport}")
            if wire.raw != message.raw:
                diffs.append(f"bytes differ (spool {len(message.raw)} B, wire {len(wire.raw)} B)")
            if diffs:
                failures.append("    nearest wire frame %d differs in: %s" % (wire.frame, "; ".join(diffs)))
                return


# ---------------------------------------------------------------- SIPp trace (for TLS)

def sipp_trace_messages(path):
    """Parse a SIPp -trace_msg log into [(direction 'sent'|'received', bytes)]."""
    with open(path, "rb") as handle:
        text = handle.read().decode("latin-1")
    out = []
    pattern = re.compile(r"(?m)^(?:TCP|UDP|TLS|SCTP|WS|WSS) message (sent|received) \[(\d+)\] bytes:\s*\n\n")
    for mark in pattern.finditer(text):
        length = int(mark.group(2))
        out.append((mark.group(1), text[mark.end() : mark.end() + length].encode("latin-1")))
    return out
