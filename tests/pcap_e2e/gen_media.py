"""Stdlib generators for the media pcaps SIPp plays (pcap_play) and for the Python text sender.

Only loopback / RFC 5737 addresses. Packets are Ethernet + IPv4 + UDP with correct checksums,
RTP (RFC 3550), RFC 4733 telephone-event and RFC 4103 T.140, plus RTCP SR/SDES.
"""
import struct

import pcapio

PCMU = 0
TELEPHONE_EVENT = 101
T140 = 98


def checksum(data):
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def udp_frame(src_ip, dst_ip, sport, dport, payload, ident=1):
    src = bytes(int(x) for x in src_ip.split("."))
    dst = bytes(int(x) for x in dst_ip.split("."))
    udp_len = 8 + len(payload)
    pseudo = src + dst + struct.pack("!BBH", 0, 17, udp_len)
    udp = struct.pack("!HHHH", sport, dport, udp_len, 0) + payload
    cksum = checksum(pseudo + udp) or 0xFFFF
    udp = udp[:6] + struct.pack("!H", cksum) + udp[8:]
    total = 20 + udp_len
    header = struct.pack("!BBHHHBBH", 0x45, 0, total, ident, 0, 64, 17, 0) + src + dst
    header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
    return b"\x00\x00\x00\x00\x00\x02\x00\x00\x00\x00\x00\x01\x08\x00" + header + udp


def rtp_packet(seq, timestamp, ssrc, payload_type, payload, marker=False, csrc=(), extension=None):
    first = 0x80 | len(csrc) | (0x10 if extension is not None else 0)
    head = struct.pack("!BBHII", first, (0x80 if marker else 0) | payload_type, seq & 0xFFFF, timestamp & 0xFFFFFFFF, ssrc)
    head += b"".join(struct.pack("!I", c) for c in csrc)
    if extension is not None:
        profile, words = extension
        head += struct.pack("!HH", profile, len(words)) + b"".join(struct.pack("!I", w) for w in words)
    return head + payload


def telephone_event(event, end, volume, duration):
    return struct.pack("!BBH", event, (0x80 if end else 0) | (volume & 0x3F), duration)


def rtcp_sender_report(ssrc, ntp_seconds, rtp_timestamp, packets, octets):
    body = struct.pack("!IIIIII", ssrc, ntp_seconds, 0, rtp_timestamp, packets, octets)
    return struct.pack("!BBH", 0x80, 200, len(body) // 4) + body


def rtcp_sdes(ssrc, cname=b"e2e@invalid"):
    item = struct.pack("!IBB", ssrc, 1, len(cname)) + cname + b"\x00"
    while len(item) % 4:
        item += b"\x00"
    return struct.pack("!BBH", 0x81, 202, len(item) // 4) + item


def audio_payload(index, size=160):
    return bytes(((index * 7 + j * 13) & 0xFF) or 1 for j in range(size))


def build_audio_pcap(path, src_ip, dst_ip, base_port, ssrc, seq0, rtcp="none", count=60, tag=0):
    """RTP PCMU stream with CSRC / header-extension variants, one RFC 4733 digit, and RTCP.

    rtcp: "none" | "mux" (RTCP to the RTP port) | "separate" (to RTP port + 1).
    Returns the list of (kind, seq or None) in send order for reference.
    """
    frames = []
    plan = []
    now = 1.0
    ts = 160 * 1000 + tag
    seq = seq0
    for index in range(count):
        csrc, ext = (), None
        if 10 <= index < 15:
            csrc = (0x11111111, 0x22222222)
        elif 15 <= index < 20:
            ext = (0xBEDE, (0x10000001,))
        elif 20 <= index < 25:
            csrc, ext = (0x33333333,), (0x1234, (0xAABBCCDD, 0x01020304))
        packet = rtp_packet(seq, ts, ssrc, PCMU, audio_payload(index), marker=(index == 0), csrc=csrc, extension=ext)
        frames.append((now, udp_frame(src_ip, dst_ip, base_port, base_port, packet)))
        plan.append(("audio", seq))
        seq += 1
        ts += 160
        now += 0.02
        if index == 30:
            event_ts = ts
            for step, (end, duration) in enumerate(((False, 160), (False, 320), (False, 480), (True, 640), (True, 640), (True, 640))):
                packet = rtp_packet(seq, event_ts, ssrc, TELEPHONE_EVENT, telephone_event(5, end, 10, duration),
                                    marker=(step == 0))
                frames.append((now, udp_frame(src_ip, dst_ip, base_port, base_port, packet)))
                plan.append(("dtmf", seq))
                seq += 1
                now += 0.02
            ts = event_ts + 800
        if rtcp != "none" and index in (5, 40):
            port = base_port if rtcp == "mux" else base_port + 1
            report = rtcp_sender_report(ssrc, 3900000000, ts, index, index * 160) + rtcp_sdes(ssrc)
            frames.append((now, udp_frame(src_ip, dst_ip, port, port, report)))
            plan.append(("rtcp", None))
            now += 0.002
    pcapio.write_pcap(path, frames)
    return plan


def t140_payloads(words):
    return [w.encode("utf-8") for w in words]
