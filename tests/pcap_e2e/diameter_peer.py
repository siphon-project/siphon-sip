"""A stdlib Diameter peer for the rig: PCRF, OCS and CDF in one (RFC 6733).

Usage: python3 -I diameter_peer.py <ip> <port> <log.jsonl>

Accepts TCP connections and answers what siphon sends: CER (CEA 2001), DWR,
DPR, an Rx AAR (AAA 2001, then a Re-Auth-Request of its own on the same
session, so a message the peer starts is in the run too), STR, an Ro CCR (CCA
2001 granting 60 s), an Rf ACR. Every message read or written is logged, one
JSON line each, `{"direction": "in"|"out", "time", "hex"}`: the rig's oracle
holds the spool's Diameter against this log and the wire.
"""
import json
import socket
import struct
import sys
import threading
import time

ORIGIN_HOST = b"pcrf.rig.test"
ORIGIN_REALM = b"rig.test"
TGPP = 10415

RX, RO, RF = 16777236, 4, 3
CER, DWR, DPR, AAR, STR, CCR, ACR, RAR = 257, 280, 282, 265, 275, 272, 271, 258

FLAG_REQUEST, FLAG_PROXIABLE = 0x80, 0x40


def avp(code, value, vendor=None, mandatory=True):
    flags = (0x80 if vendor else 0) | (0x40 if mandatory else 0)
    header = 12 if vendor else 8
    length = header + len(value)
    out = struct.pack(">IB", code, flags) + length.to_bytes(3, "big")
    if vendor:
        out += struct.pack(">I", vendor)
    out += value
    return out + b"\0" * ((4 - len(value) % 4) % 4)


def u32(code, value, vendor=None):
    return avp(code, struct.pack(">I", value), vendor)


def message(flags, command, application, hop_by_hop, end_to_end, avps):
    body = b"".join(avps)
    length = 20 + len(body)
    return (bytes([1]) + length.to_bytes(3, "big") + bytes([flags]) + command.to_bytes(3, "big")
            + struct.pack(">III", application, hop_by_hop, end_to_end) + body)


def parse(data):
    """(flags, command, application, hop_by_hop, end_to_end, {(code, vendor): [value]})."""
    flags = data[4]
    command = int.from_bytes(data[5:8], "big")
    application, hop_by_hop, end_to_end = struct.unpack(">III", data[8:20])
    avps = {}
    offset = 20
    while offset + 8 <= len(data):
        code, avp_flags = struct.unpack(">IB", data[offset:offset + 5])
        length = int.from_bytes(data[offset + 5:offset + 8], "big")
        start = offset + 8
        vendor = 0
        if avp_flags & 0x80:
            vendor = struct.unpack(">I", data[start:start + 4])[0]
            start += 4
        avps.setdefault((code, vendor), []).append(data[start:offset + length])
        offset += (length + 3) // 4 * 4
    return flags, command, application, hop_by_hop, end_to_end, avps


def identity():
    return [avp(264, ORIGIN_HOST), avp(296, ORIGIN_REALM)]


class Peer:
    def __init__(self, log_path):
        self.log = open(log_path, "a", encoding="utf-8")
        self.lock = threading.Lock()
        self.next_hop = 0x5000

    def record(self, direction, data):
        with self.lock:
            self.log.write(json.dumps({"direction": direction, "time": time.time(), "hex": data.hex()}) + "\n")
            self.log.flush()

    def send(self, connection, data):
        self.record("out", data)
        with self.lock:
            connection.sendall(data)

    def answer(self, request, extra):
        _, command, application, hop_by_hop, end_to_end, avps = request
        session = avps.get((263, 0))
        head = [avp(263, session[0])] if session else []
        body = head + [u32(268, 2001)] + identity() + extra
        return message(FLAG_PROXIABLE, command, application, hop_by_hop, end_to_end, body)

    def reauth(self, connection, session, origin_host, origin_realm):
        """A PCRF-initiated RAR on `session` (TS 29.214 §4.4.6), Specific-Action
        INDICATION_OF_SUCCESSFUL_RESOURCES_ALLOCATION."""
        time.sleep(0.2)
        self.next_hop += 1
        body = [avp(263, session)] + identity() + [
            avp(283, origin_realm), avp(293, origin_host), u32(258, RX), u32(285, 0), u32(513, 8, TGPP)]
        try:
            self.send(connection, message(FLAG_REQUEST | FLAG_PROXIABLE, RAR, RX, self.next_hop, self.next_hop, body))
        except OSError:
            pass

    def handle(self, connection, data):
        request = parse(data)
        flags, command, application, _, _, avps = request
        if not flags & FLAG_REQUEST:
            return
        first = lambda code, vendor=0: avps.get((code, vendor), [b""])[0]  # noqa: E731
        if command == CER:
            extra = [avp(257, b"\x00\x01" + socket.inet_aton("127.0.0.1")), u32(266, 0), avp(269, b"rig-peer"),
                     u32(258, RX), u32(258, RO), u32(259, RF)]
            self.send(connection, self.answer(request, extra))
        elif command in (DWR, DPR):
            self.send(connection, self.answer(request, []))
        elif command == AAR:
            self.send(connection, self.answer(request, [u32(258, RX)]))
            threading.Thread(target=self.reauth, args=(connection, first(263), first(264), first(296)),
                             daemon=True).start()
        elif command == STR:
            self.send(connection, self.answer(request, [u32(258, RX)]))
        elif command == CCR:
            granted = avp(431, u32(420, 60))
            mscc = avp(456, granted + u32(432, 100) + u32(268, 2001))
            extra = [u32(258, RO), avp(416, first(416)), avp(415, first(415)), granted, mscc]
            self.send(connection, self.answer(request, extra))
        elif command == ACR:
            extra = [avp(480, first(480)), avp(485, first(485)), u32(259, RF), u32(85, 0)]
            self.send(connection, self.answer(request, extra))
        elif application:
            self.send(connection, self.answer(request, []))

    def serve(self, connection):
        buffer = b""
        with connection:
            while True:
                try:
                    chunk = connection.recv(65536)
                except OSError:
                    return
                if not chunk:
                    return
                buffer += chunk
                while len(buffer) >= 4:
                    length = int.from_bytes(buffer[1:4], "big")
                    if len(buffer) < length:
                        break
                    data, buffer = buffer[:length], buffer[length:]
                    self.record("in", data)
                    self.handle(connection, data)


def main():
    ip, port, log_path = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    peer = Peer(log_path)
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((ip, port))
    listener.listen(8)
    print(f"diameter peer listening on {ip}:{port}", flush=True)
    while True:
        connection, _ = listener.accept()
        threading.Thread(target=peer.serve, args=(connection,), daemon=True).start()


if __name__ == "__main__":
    main()
