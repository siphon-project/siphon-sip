"""Diameter oracle: a call's spool file against the peer's own log and the wire.

The rig's Diameter peer (diameter_peer.py) logs every message it reads and
writes, byte for byte. A message of a session bound to the call must be in the
call's file with the same bytes (no key material flows in the rig's Rx/Ro/Rf,
so masking changes nothing), on the connection's real ports, in the right
direction, at the time the peer saw it; nothing of another session, and
nothing the wire does not hold.
"""
import json

import pcapio

# Capabilities exchange, watchdog, disconnect: no session, no call.
CONNECTION_COMMANDS = {257, 280, 282}


def split_messages(buffer):
    """Whole Diameter messages in `buffer` (RFC 6733 §3 length), and the rest."""
    messages = []
    while len(buffer) >= 4:
        length = int.from_bytes(buffer[1:4], "big")
        if length < 20 or len(buffer) < length:
            break
        messages.append(bytes(buffer[:length]))
        buffer = buffer[length:]
    return messages, buffer


def command(message):
    return int.from_bytes(message[5:8], "big"), bool(message[4] & 0x80)


def session_id(message):
    offset = 20
    while offset + 8 <= len(message):
        code = int.from_bytes(message[offset:offset + 4], "big")
        flags = message[offset + 4]
        length = int.from_bytes(message[offset + 5:offset + 8], "big")
        start = offset + (12 if flags & 0x80 else 8)
        if code == 263 and not flags & 0x80:
            return message[start:offset + length].decode("utf-8", "replace")
        if length < 8:
            return None
        offset += (length + 3) // 4 * 4
    return None


def file_messages(frames, port):
    """[(time, outbound, src, sport, dst, dport, bytes)] of the Diameter on `port`,
    each direction of each connection reassembled in frame order."""
    streams = {}
    out = []
    for frame in frames:
        if frame.proto != "tcp" or port not in (frame.sport, frame.dport) or not frame.payload:
            continue
        key = (frame.src, frame.sport, frame.dst, frame.dport)
        buffer = streams.get(key, b"") + frame.payload
        messages, rest = split_messages(buffer)
        streams[key] = rest
        for message in messages:
            out.append((frame.ts, frame.dport == port, frame.src, frame.sport, frame.dst, frame.dport, message))
    return out


def peer_log(path):
    entries = []
    with open(path, encoding="utf-8") as log:
        for line in log:
            entry = json.loads(line)
            entries.append((entry["time"], entry["direction"] == "in", bytes.fromhex(entry["hex"])))
    return entries


def compare(spool_path, wire_path, log_path, port, sessions):
    """Failures and stats for the spool file `spool_path`, whose call is bound
    to the Session-Ids `sessions`."""
    failures = []
    spool = file_messages(pcapio.read_frames(spool_path), port)
    wire = file_messages(pcapio.read_frames(wire_path), port)
    logged = [entry for entry in peer_log(log_path) if command(entry[2])[0] not in CONNECTION_COMMANDS]
    expected = [entry for entry in logged if session_id(entry[2]) in sessions]
    wire_bytes = [message for *_, message in wire]

    for _, _, src, sport, dst, dport, message in spool:
        if session_id(message) not in sessions:
            failures.append(f"spool has a message of another session: {session_id(message)} {command(message)}")
        if message not in wire_bytes:
            failures.append(f"spool message not on the wire: {command(message)} {session_id(message)}")
    for direction in (True, False):
        want = [message for _, outbound, message in expected if outbound == direction]
        got = [message for _, outbound, *_rest, message in spool if outbound == direction]
        if want != got:
            failures.append(f"{'outbound' if direction else 'inbound'}: the file's messages differ from what the peer "
                            f"logged ({[command(m) for m in got]} vs {[command(m) for m in want]})")
    for (stamp, outbound, *_rest, message) in spool:
        match = [entry for entry in expected if entry[2] == message and entry[1] == outbound]
        if match and abs(match[0][0] - stamp) > 0.05:
            failures.append(f"{command(message)} stamped {stamp - match[0][0]:+.3f}s from the peer's time")
    for (_, outbound, src, sport, dst, dport, message) in spool:
        if (dport if outbound else sport) != port:
            failures.append(f"{command(message)}: the peer's port is not {port} ({src}:{sport} -> {dst}:{dport})")
        on_wire = [w for w in wire if w[6] == message]
        if on_wire and on_wire[0][2:6] != (src, sport, dst, dport):
            failures.append(f"{command(message)}: addresses {src}:{sport}->{dst}:{dport} differ from the wire's "
                            f"{on_wire[0][2]}:{on_wire[0][3]}->{on_wire[0][4]}:{on_wire[0][5]}")
    stats = {
        "spool": len(spool),
        "expected": len(expected),
        "wire_session_messages": sum(1 for message in wire_bytes if command(message)[0] not in CONNECTION_COMMANDS),
        "commands": sorted({(command(message)[0], command(message)[1]) for *_, message in spool}),
    }
    return failures, stats
