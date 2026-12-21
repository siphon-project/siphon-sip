"""Media oracle: compare RTP/RTCP packets in a spool (merged or engine-only) file with the wire capture."""
import struct
from collections import Counter, defaultdict

import dataclasses

import gen_media
import pcapio
import srtp

TOLERANCE_SECONDS = 0.050
ENGINE_IP = "127.0.0.1"


def is_media_frame(frame, port_range):
    return (frame.proto == "udp" and port_range[0] <= frame.dport <= port_range[1]) or \
           (frame.proto == "udp" and port_range[0] <= frame.sport <= port_range[1])


def classify(payload):
    """Return (kind, RtpInfo|None). kind: audio | dtmf | text | rtcp | other."""
    if pcapio.is_rtcp(payload):
        return "rtcp", None
    info = pcapio.parse_rtp(payload)
    if info is None:
        return "other", None
    if info.payload_type == gen_media.TELEPHONE_EVENT:
        return "dtmf", info
    if info.payload_type == gen_media.T140:
        return "text", info
    return "audio", info


def media_key(frame, kind, info):
    base = (frame.src, frame.sport, frame.dst, frame.dport)
    if kind == "rtcp" or info is None:
        return base + ("rtcp", frame.payload)
    return base + ("rtp", info.ssrc, info.seq, info.timestamp, info.payload_type)


def udp_checksum(src, dst, sport, dport, payload):
    src_b = bytes(int(x) for x in src.split("."))
    dst_b = bytes(int(x) for x in dst.split("."))
    length = 8 + len(payload)
    pseudo = src_b + dst_b + struct.pack("!BBH", 0, 17, length)
    udp = struct.pack("!HHHH", sport, dport, length, 0) + payload
    value = gen_media.checksum(pseudo + udp)
    return value or 0xFFFF


def spool_checksum(frame):
    raw = frame.header_bytes
    return struct.unpack("!H", raw[-2:])[0]


def wire_ingress(wire_frames, port_range, engine_ip=ENGINE_IP):
    """Media datagrams the engine received: UDP to an engine port from a peer."""
    out = []
    for frame in wire_frames:
        if frame.proto == "udp" and frame.dst == engine_ip and port_range[0] <= frame.dport <= port_range[1]:
            out.append(frame)
    return out


def wire_egress(wire_frames, port_range, engine_ip=ENGINE_IP):
    return [f for f in wire_frames if f.proto == "udp" and f.src == engine_ip and port_range[0] <= f.sport <= port_range[1]]


def spool_media_frames(path, port_range):
    frames = pcapio.read_frames(path, tolerate_truncated=False)
    return [f for f in frames if is_media_frame(f, port_range)], frames


def compare(spool_path, wire_frames, port_range, policy, tolerance=TOLERANCE_SECONDS, party_ip=None):
    """Return (failures, stats).

    policy: {"audio": "full"|"header_only", "dtmf": "full", "text": "full"}; RTCP is always whole.
    party_ip: the leg's party; the file must hold exactly that party's ingress (party -> engine) and the engine's
    egress to it (engine -> party), and nothing of the other leg. None = every engine packet (proxied call).
    """
    failures = []
    spool, all_frames = spool_media_frames(spool_path, port_range)
    ingress = wire_ingress(wire_frames, port_range)
    egress = wire_egress(wire_frames, port_range)
    wire_by_key = defaultdict(list)
    for frame in ingress + egress:
        kind, info = classify(frame.payload)
        wire_by_key[media_key(frame, kind, info)].append((frame, kind, info))
    used = set()
    kinds = Counter()
    from_egress = 0
    max_delta = 0.0
    matched = 0
    for frame in spool:
        # the spool frame's payload is truncated under header_only, so classify from what is there
        kind, info = classify(frame.payload)
        if kind == "other" and frame.payload and info is None:
            failures.append(f"spool frame {frame.index}: payload {frame.payload[:12].hex()} is neither RTP nor RTCP")
            continue
        key = media_key(frame, kind, info)
        candidates = [c for c in wire_by_key.get(key, []) if id(c[0]) not in used]
        if not candidates:
            failures.append(f"spool frame {frame.index} ({frame.src}:{frame.sport} -> {frame.dst}:{frame.dport} {kind}"
                            f"{'' if info is None else f' ssrc={info.ssrc:#x} seq={info.seq} pt={info.payload_type}'}) "
                            f"has no packet with the same 5-tuple / SSRC / seq / timestamp / PT on the wire")
            continue
        wire, wkind, winfo = min(candidates, key=lambda c: abs(c[0].ts - frame.ts))
        if party_ip and party_ip not in (wire.src, wire.dst):
            failures.append(f"spool frame {frame.index} belongs to the other leg ({wire.src}:{wire.sport} -> {wire.dst}:{wire.dport})")
        used.add(id(wire))
        matched += 1
        kinds[wkind] += 1
        if wire.src == ENGINE_IP:
            from_egress += 1
        delta = frame.ts - wire.ts
        max_delta = max(max_delta, abs(delta))
        if abs(delta) > tolerance:
            failures.append(f"spool frame {frame.index} {wkind} seq={getattr(winfo, 'seq', '-')} timestamp off by "
                            f"{delta * 1000:.1f} ms vs wire frame {wire.index}")
        failures += check_packet(frame, wire, wkind, winfo, policy)
    expected = [f for f in ingress + egress if party_ip is None or party_ip in (f.src, f.dst)]
    for frame in expected:
        if id(frame) not in used:
            kind, info = classify(frame.payload)
            failures.append(f"wire frame {frame.index} ({'egress' if frame.src == ENGINE_IP else 'ingress'} {frame.src}:{frame.sport} -> "
                            f"{frame.dst}:{frame.dport} {kind}"
                            f"{'' if info is None else f' seq={info.seq} pt={info.payload_type}'}) is missing from the spool")
    stamps = [f.ts for f in all_frames]
    worst = max([earlier - later for earlier, later in zip(stamps, stamps[1:])], default=0.0)
    if worst > 0.001:
        failures.append(f"spool timestamps go backwards in file order by up to {worst * 1000:.2f} ms")
    stats = {"spool_media_frames": len(spool), "wire_ingress": len(ingress), "wire_egress": len(egress),
             "matched": matched, "of_which_engine_egress": from_egress, "by_kind": dict(kinds),
             "max_timestamp_delta_ms": round(max_delta * 1000, 2),
             "max_backwards_step_us": round(worst * 1e6, 1)}
    return failures, stats


def check_packet(frame, wire, kind, info, policy):
    problems = []
    tag = f"frame {frame.index} ({kind} seq={getattr(info, 'seq', '-')})"
    if frame.ipver != 4:
        problems.append(f"{tag}: expected IPv4")
    if frame.orig_len != wire.orig_len:
        problems.append(f"{tag}: orig_len {frame.orig_len} != wire length {wire.orig_len}")
    if frame.ip_total_len != wire.ip_total_len:
        problems.append(f"{tag}: IP total length {frame.ip_total_len} != wire {wire.ip_total_len}")
    if frame.udp_len != wire.udp_len:
        problems.append(f"{tag}: UDP length {frame.udp_len} != wire {wire.udp_len}")
    mode = "full" if kind in ("rtcp", "dtmf", "text") else policy.get("audio", "header_only")
    if kind in ("dtmf", "text"):
        mode = policy.get(kind, "full")
    if mode == "full":
        if frame.incl_len != frame.orig_len:
            problems.append(f"{tag}: full policy but incl_len {frame.incl_len} != orig_len {frame.orig_len}")
        if frame.payload != wire.payload:
            problems.append(f"{tag}: payload bytes differ from the wire ({len(frame.payload)} vs {len(wire.payload)} B)")
    else:
        header = info.header_len if info else -1
        want = 14 + 20 + 8 + header
        if frame.incl_len != want:
            problems.append(f"{tag}: header_only incl_len {frame.incl_len} != Ethernet+IP+UDP+RTP header {want} "
                            f"(RTP header {header} B, CC={info.csrc_count}, ext={info.extension})")
        if frame.payload != wire.payload[:header]:
            problems.append(f"{tag}: captured bytes are not the wire's RTP header prefix")
        if len(frame.payload) > header:
            problems.append(f"{tag}: payload bytes present under header_only ({len(frame.payload) - header} extra)")
        if frame.incl_len >= frame.orig_len:
            problems.append(f"{tag}: header_only but incl_len {frame.incl_len} >= orig_len {frame.orig_len}")
    # UDP checksum must be the one over the FULL wire payload, with the spool's own addresses
    expected_sum = udp_checksum(frame.src, frame.dst, frame.sport, frame.dport, wire.payload)
    stored = spool_checksum(frame)
    if stored != expected_sum:
        problems.append(f"{tag}: UDP checksum {stored:#06x} != checksum over the full wire payload {expected_sum:#06x}")
    return problems


def decrypt_wire(wire_frames, port_range, party_ip, party_inline, engine_inline):
    """The wire as a plaintext capture would show it, for an SDES-SRTP party.

    Datagrams from party_ip to an engine port are decrypted with the party's own key, datagrams from an
    engine port to party_ip with the key the engine answered with. Every tag is verified first, so a
    datagram that is not genuine SRTP under that key is a failure, not a silent pass. Lengths shrink by
    what SRTP added (the 10-byte tag, plus the 4-byte E||index for SRTCP); other frames are unchanged.
    Returns (frames, failures, decrypted_count).
    """
    party = srtp.Context.from_inline(party_inline)
    engine = srtp.Context.from_inline(engine_inline)
    out, failures, count = [], [], 0
    for frame in wire_frames:
        from_party = frame.src == party_ip and frame.proto == "udp" and port_range[0] <= frame.dport <= port_range[1]
        to_party = frame.dst == party_ip and frame.proto == "udp" and port_range[0] <= frame.sport <= port_range[1]
        if not (from_party or to_party):
            out.append(frame)
            continue
        context = party if from_party else engine
        try:
            plain = context.unprotect_rtcp(frame.payload) if srtp.is_rtcp(frame.payload) else context.unprotect(frame.payload)
        except (ValueError, IndexError, struct.error) as error:
            failures.append(f"wire frame {frame.index} {frame.src}:{frame.sport} -> {frame.dst}:{frame.dport}: "
                            f"not SRTP under the {'party' if from_party else 'engine'} key ({error})")
            out.append(frame)
            continue
        shrink = len(frame.payload) - len(plain)
        out.append(dataclasses.replace(frame, payload=plain, incl_len=frame.incl_len - shrink, orig_len=frame.orig_len - shrink,
                                       ip_total_len=frame.ip_total_len - shrink, udp_len=frame.udp_len - shrink))
        count += 1
    return out, failures, count
