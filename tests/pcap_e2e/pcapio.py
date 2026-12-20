"""Stdlib libpcap reader/writer and Ethernet/IP/UDP/TCP + SIP/WS stream parsing.

Used for both the independent wire capture (dumpcap, `-F pcap`) and the spool
files siphon / siphon-rtp write, so both sides are parsed by the same code and
a parser bug cannot hide a spool bug (the wire side is additionally checked
against tshark where it matters).
"""
import re
import struct
from dataclasses import dataclass, field


class PcapError(Exception):
    pass


@dataclass
class Packet:
    ts: float
    incl_len: int
    orig_len: int
    data: bytes
    index: int = 0  # 1-based frame number in the file


def read_pcap(path, tolerate_truncated=False):
    """Return (linktype, [Packet]). Classic libpcap only (usec or nsec)."""
    with open(path, "rb") as handle:
        blob = handle.read()
    if len(blob) < 24:
        raise PcapError(f"{path}: shorter than a pcap header ({len(blob)} bytes)")
    magic = blob[:4]
    table = {
        b"\xd4\xc3\xb2\xa1": ("<", 1e-6),
        b"\xa1\xb2\xc3\xd4": (">", 1e-6),
        b"\x4d\x3c\xb2\xa1": ("<", 1e-9),
        b"\xa1\xb2\x3c\x4d": (">", 1e-9),
    }
    if magic not in table:
        raise PcapError(f"{path}: not classic libpcap (magic {magic.hex()})")
    endian, scale = table[magic]
    linktype = struct.unpack(endian + "I", blob[20:24])[0]
    packets = []
    offset = 24
    index = 0
    while offset < len(blob):
        if offset + 16 > len(blob):
            if tolerate_truncated:
                break
            raise PcapError(f"{path}: truncated record header at {offset}")
        seconds, fraction, incl_len, orig_len = struct.unpack(endian + "IIII", blob[offset : offset + 16])
        offset += 16
        if offset + incl_len > len(blob):
            if tolerate_truncated:
                break
            raise PcapError(f"{path}: truncated record body at {offset}")
        index += 1
        packets.append(Packet(seconds + fraction * scale, incl_len, orig_len, blob[offset : offset + incl_len], index))
        offset += incl_len
    return linktype, packets


def write_pcap(path, packets, linktype=1):
    """packets: iterable of (ts, bytes[, orig_len])."""
    with open(path, "wb") as handle:
        handle.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, linktype))
        for item in packets:
            ts, data = item[0], item[1]
            orig = item[2] if len(item) > 2 else len(data)
            seconds = int(ts)
            micros = int(round((ts - seconds) * 1e6))
            if micros >= 1000000:
                seconds, micros = seconds + 1, micros - 1000000
            handle.write(struct.pack("<IIII", seconds, micros, len(data), orig))
            handle.write(data)


# ---------------------------------------------------------------- L2/L3/L4

@dataclass
class Frame:
    ts: float
    index: int
    ipver: int
    proto: str  # "udp" | "tcp" | "other"
    src: str
    sport: int
    dst: str
    dport: int
    payload: bytes
    incl_len: int
    orig_len: int
    ip_total_len: int = 0  # IP total length (v4) / payload length + 40 (v6)
    udp_len: int = 0
    seq: int = 0
    flags: int = 0
    header_bytes: bytes = b""  # everything before the UDP/TCP payload (eth+ip+l4)


def _ipv4_text(raw):
    return ".".join(str(b) for b in raw)


def _ipv6_text(raw):
    import ipaddress

    return str(ipaddress.IPv6Address(raw))


def parse_frame(packet, linktype=1):
    data = packet.data
    if linktype == 1:
        if len(data) < 14:
            return None
        ethertype = struct.unpack("!H", data[12:14])[0]
        offset = 14
        while ethertype in (0x8100, 0x88A8) and len(data) >= offset + 4:
            ethertype = struct.unpack("!H", data[offset + 2 : offset + 4])[0]
            offset += 4
    elif linktype == 101:
        ethertype = 0x0800 if data[:1] and data[0] >> 4 == 4 else 0x86DD
        offset = 0
    else:
        return None
    if ethertype == 0x0800:
        if len(data) < offset + 20:
            return None
        ihl = (data[offset] & 0x0F) * 4
        total = struct.unpack("!H", data[offset + 2 : offset + 4])[0]
        protocol = data[offset + 9]
        src = _ipv4_text(data[offset + 12 : offset + 16])
        dst = _ipv4_text(data[offset + 16 : offset + 20])
        l4 = offset + ihl
        ipver = 4
        frag = struct.unpack("!H", data[offset + 6 : offset + 8])[0] & 0x3FFF
        if frag:
            return Frame(packet.ts, packet.index, 4, "other", src, 0, dst, 0, b"", packet.incl_len, packet.orig_len, total)
        l4_end = offset + total
    elif ethertype == 0x86DD:
        if len(data) < offset + 40:
            return None
        plen = struct.unpack("!H", data[offset + 4 : offset + 6])[0]
        protocol = data[offset + 6]
        src = _ipv6_text(data[offset + 8 : offset + 24])
        dst = _ipv6_text(data[offset + 24 : offset + 40])
        l4 = offset + 40
        total = plen + 40
        ipver = 6
        l4_end = l4 + plen
    else:
        return None
    if protocol == 17:
        if len(data) < l4 + 8:
            return None
        sport, dport, ulen = struct.unpack("!HHH", data[l4 : l4 + 6])
        payload = data[l4 + 8 : min(l4_end, len(data))]
        return Frame(packet.ts, packet.index, ipver, "udp", src, sport, dst, dport, payload,
                     packet.incl_len, packet.orig_len, total, ulen, header_bytes=data[: l4 + 8])
    if protocol == 6:
        if len(data) < l4 + 20:
            return None
        sport, dport, seq, _ack, offres, flags = struct.unpack("!HHIIBB", data[l4 : l4 + 14])
        doff = (offres >> 4) * 4
        payload = data[l4 + doff : min(l4_end, len(data))]
        return Frame(packet.ts, packet.index, ipver, "tcp", src, sport, dst, dport, payload,
                     packet.incl_len, packet.orig_len, total, 0, seq, flags, data[: l4 + doff])
    return Frame(packet.ts, packet.index, ipver, "other", src, 0, dst, 0, b"", packet.incl_len, packet.orig_len, total)


def read_frames(path, tolerate_truncated=False):
    linktype, packets = read_pcap(path, tolerate_truncated)
    frames = []
    for packet in packets:
        frame = parse_frame(packet, linktype)
        if frame is not None:
            frames.append(frame)
    return frames


# ---------------------------------------------------------------- SIP

@dataclass
class SipMessage:
    ts: float
    frame: int  # frame number carrying the first byte
    proto: str  # udp | tcp
    ipver: int
    src: str
    sport: int
    dst: str
    dport: int
    raw: bytes
    call_id: str = ""
    cseq: str = ""  # "1 INVITE"
    start: str = ""  # request line or status line
    kind: str = ""  # "INVITE" or "200"
    extra: dict = field(default_factory=dict)

    @property
    def flow(self):
        return (self.proto, self.src, self.sport, self.dst, self.dport)

    def key(self):
        return (self.proto, self.src, self.sport, self.dst, self.dport, self.raw)


_HEADER_SPLIT = re.compile(rb"\r\n\r\n")


def header_value(raw, name):
    head = raw.split(b"\r\n\r\n", 1)[0]
    lowered = name.lower().encode()
    compact = {"call-id": b"i", "content-length": b"l"}.get(name.lower())
    for line in head.split(b"\r\n")[1:]:
        if b":" not in line:
            continue
        key, value = line.split(b":", 1)
        key = key.strip().lower()
        if key == lowered or (compact and key == compact):
            return value.strip().decode("latin-1")
    return ""


def annotate(message):
    raw = message.raw
    first = raw.split(b"\r\n", 1)[0].decode("latin-1")
    message.start = first
    if first.startswith("SIP/2.0 "):
        message.kind = first.split(" ")[1]
    else:
        message.kind = first.split(" ")[0]
    message.call_id = header_value(raw, "Call-ID")
    message.cseq = header_value(raw, "CSeq")
    return message


def looks_like_sip(payload):
    head = payload[:16]
    return head.startswith(b"SIP/2.0 ") or bool(re.match(rb"^[A-Z]+ \S+ SIP/2\.0\r\n", payload[:200] + b"\r\n")) or bool(
        re.match(rb"^[A-Z]+ ", head) and b" SIP/2.0\r\n" in payload[:400]
    )


def split_stream(buffer):
    """Split a TCP byte stream into (message_bytes, start_offset); returns (messages, rest)."""
    messages = []
    pos = 0
    while True:
        # SIPp / UAs may send keepalive CRLFs between messages
        while buffer[pos : pos + 2] == b"\r\n":
            pos += 2
        end = buffer.find(b"\r\n\r\n", pos)
        if end < 0:
            break
        head = buffer[pos : end + 4]
        length = 0
        for line in head.split(b"\r\n")[1:]:
            if b":" in line:
                key, value = line.split(b":", 1)
                if key.strip().lower() in (b"content-length", b"l"):
                    try:
                        length = int(value.strip())
                    except ValueError:
                        length = 0
        if len(buffer) < end + 4 + length:
            break
        messages.append((buffer[pos : end + 4 + length], pos))
        pos = end + 4 + length
    return messages, buffer[pos:]


def sip_messages(frames, sip_ports=None, skip_ports=()):
    """Extract SIP messages from frames.

    UDP: one message per datagram carrying SIP.
    TCP: per-direction stream reassembly (by sequence number, retransmits dropped).
    tcp_mode: "sip" parse the stream as SIP, "ws" decode WebSocket frames
    (used for ws listener ports; client frames are unmasked).
    skip_ports: ports whose payload is not plaintext (TLS) are not parsed.
    sip_ports: when given only those ports (either end) are considered.
    """
    out = []
    streams = {}
    for frame in frames:
        if frame.proto not in ("udp", "tcp"):
            continue
        if sip_ports is not None and frame.sport not in sip_ports and frame.dport not in sip_ports:
            continue
        if frame.sport in skip_ports or frame.dport in skip_ports:
            continue
        if frame.proto == "udp":
            if frame.payload and looks_like_sip(frame.payload):
                out.append(annotate(SipMessage(frame.ts, frame.index, "udp", frame.ipver, frame.src, frame.sport,
                                               frame.dst, frame.dport, frame.payload)))
        else:
            key = (frame.src, frame.sport, frame.dst, frame.dport)
            stream = streams.setdefault(key, {"segments": {}, "ipver": frame.ipver, "syn": None})
            if frame.flags & 0x02:
                stream["syn"] = frame.seq
            if frame.payload:
                stream["segments"].setdefault(frame.seq, (frame.payload, frame.ts, frame.index))
    for key, stream in streams.items():
        src, sport, dst, dport = key
        buffer = b""
        origins = []  # (offset, ts, frame)
        expected = None
        for seq in sorted(stream["segments"], key=lambda value: (value - min(stream["segments"])) % (1 << 32)):
            payload, ts, index = stream["segments"][seq]
            if expected is not None and seq < expected:  # overlap / retransmit with new tail
                overlap = expected - seq
                if overlap >= len(payload):
                    continue
                payload = payload[overlap:]
                seq = expected
            origins.append((len(buffer), ts, index))
            buffer += payload
            expected = seq + len(payload)
        if not looks_like_sip(buffer[:400]):
            continue
        messages, _rest = split_stream(buffer)
        for raw, offset in messages:
            ts, index = origins[0][1], origins[0][2]
            for start, seg_ts, seg_index in origins:
                if start <= offset:
                    ts, index = seg_ts, seg_index
            out.append(annotate(SipMessage(ts, index, "tcp", stream["ipver"], src, sport, dst, dport, raw)))
    out.sort(key=lambda message: (message.ts, message.frame))
    return out


def ws_payloads(buffer, from_client):
    """Decode RFC 6455 frames from a byte stream (after the HTTP upgrade); return [(payload, offset)]."""
    out = []
    pos = 0
    # skip HTTP header (request or 101 response)
    head_end = buffer.find(b"\r\n\r\n")
    if head_end >= 0 and (buffer.startswith(b"GET ") or buffer.startswith(b"HTTP/1.1 ")):
        pos = head_end + 4
    message = b""
    start = pos
    while pos + 2 <= len(buffer):
        first, second = buffer[pos], buffer[pos + 1]
        fin = first & 0x80
        opcode = first & 0x0F
        masked = second & 0x80
        length = second & 0x7F
        cursor = pos + 2
        if length == 126:
            if cursor + 2 > len(buffer):
                break
            length = struct.unpack("!H", buffer[cursor : cursor + 2])[0]
            cursor += 2
        elif length == 127:
            if cursor + 8 > len(buffer):
                break
            length = struct.unpack("!Q", buffer[cursor : cursor + 8])[0]
            cursor += 8
        mask = b""
        if masked:
            mask = buffer[cursor : cursor + 4]
            cursor += 4
        if cursor + length > len(buffer):
            break
        body = buffer[cursor : cursor + length]
        if masked:
            body = bytes(byte ^ mask[i % 4] for i, byte in enumerate(body))
        pos = cursor + length
        if opcode in (1, 0, 2):
            if not message:
                start = cursor
            message += body
            if fin:
                out.append((message, start))
                message = b""
    return out


def ws_messages(frames, ws_ports):
    """SIP messages carried as WebSocket text frames on TCP ports in ws_ports (plaintext ws://)."""
    streams = {}
    for frame in frames:
        if frame.proto != "tcp" or not frame.payload:
            continue
        if frame.sport not in ws_ports and frame.dport not in ws_ports:
            continue
        key = (frame.src, frame.sport, frame.dst, frame.dport)
        streams.setdefault(key, {"segments": {}, "ipver": frame.ipver})["segments"].setdefault(
            frame.seq, (frame.payload, frame.ts, frame.index))
    out = []
    for (src, sport, dst, dport), stream in streams.items():
        buffer = b""
        origins = []
        expected = None
        base = min(stream["segments"])
        for seq in sorted(stream["segments"], key=lambda value: (value - base) % (1 << 32)):
            payload, ts, index = stream["segments"][seq]
            if expected is not None and seq < expected:
                overlap = expected - seq
                if overlap >= len(payload):
                    continue
                payload = payload[overlap:]
                seq = expected
            origins.append((len(buffer), ts, index))
            buffer += payload
            expected = seq + len(payload)
        for payload, offset in ws_payloads(buffer, from_client=sport not in ws_ports):
            ts, index = origins[0][1], origins[0][2]
            for start, seg_ts, seg_index in origins:
                if start <= offset:
                    ts, index = seg_ts, seg_index
            if looks_like_sip(payload):
                out.append(annotate(SipMessage(ts, index, "tcp", stream["ipver"], src, sport, dst, dport, payload)))
    out.sort(key=lambda message: (message.ts, message.frame))
    return out


# ---------------------------------------------------------------- RTP / RTCP

@dataclass
class RtpInfo:
    version: int
    padding: bool
    extension: bool
    csrc_count: int
    marker: bool
    payload_type: int
    seq: int
    timestamp: int
    ssrc: int
    header_len: int  # fixed + CSRC + extension block


def parse_rtp(payload):
    if len(payload) < 12 or payload[0] >> 6 != 2:
        return None
    first, second, seq, timestamp, ssrc = struct.unpack("!BBHII", payload[:12])
    csrc = first & 0x0F
    length = 12 + 4 * csrc
    extension = bool(first & 0x10)
    if extension:
        if len(payload) < length + 4:
            return RtpInfo(2, bool(first & 0x20), True, csrc, bool(second >> 7), second & 0x7F, seq, timestamp, ssrc, -1)
        words = struct.unpack("!H", payload[length + 2 : length + 4])[0]
        length += 4 + 4 * words
    return RtpInfo(2, bool(first & 0x20), extension, csrc, bool(second >> 7), second & 0x7F, seq, timestamp, ssrc, length)


def is_rtcp(payload):
    return len(payload) >= 8 and payload[0] >> 6 == 2 and 192 <= payload[1] <= 223
