#!/usr/bin/env python3
"""Minimal SIP-over-WebSocket (RFC 7118, ws:// or wss://) caller for the pcap e2e rig.

Places one call (INVITE, ACK, optional INFOs, BYE) through a siphon WS listener and
logs every text frame it sends or receives to a JSON file, so the frame payloads are a
second reference next to the wire capture.

usage: wsua.py <local_ip> <local_port> <siphon_ip> <siphon_port> <target_uri> <log.json> [hold_seconds]

WSUA_TLS_CA=<cacert.pem> makes it wss://: TLS first, the server certificate verified against that CA
(chain only; the rig's self-signed cert names no IP), and Via transport WSS.
"""
import base64
import json
import os
import socket
import ssl
import struct
import sys
import time


def frame(payload):
    mask = os.urandom(4)
    length = len(payload)
    head = bytes([0x81])
    if length < 126:
        head += bytes([0x80 | length])
    elif length < 65536:
        head += bytes([0x80 | 126]) + struct.pack("!H", length)
    else:
        head += bytes([0x80 | 127]) + struct.pack("!Q", length)
    return head + mask + bytes(byte ^ mask[i % 4] for i, byte in enumerate(payload))


class Reader:
    def __init__(self, sock):
        self.sock, self.buffer = sock, b""

    def need(self, count, deadline):
        while len(self.buffer) < count:
            self.sock.settimeout(max(0.05, deadline - time.time()))
            try:
                chunk = self.sock.recv(65536)
            except socket.timeout:
                raise TimeoutError("ws read timeout")
            if not chunk:
                raise ConnectionError("closed")
            self.buffer += chunk

    def message(self, timeout):
        deadline = time.time() + timeout
        self.need(2, deadline)
        second = self.buffer[1] & 0x7F
        header = 2
        if second == 126:
            self.need(4, deadline)
            length = struct.unpack("!H", self.buffer[2:4])[0]
            header = 4
        elif second == 127:
            self.need(10, deadline)
            length = struct.unpack("!Q", self.buffer[2:10])[0]
            header = 10
        else:
            length = second
        self.need(header + length, deadline)
        opcode = self.buffer[0] & 0x0F
        body = self.buffer[header : header + length]
        self.buffer = self.buffer[header + length :]
        return opcode, body


def header(message, name):
    for line in message.split("\r\n")[1:]:
        if line.lower().startswith(name.lower() + ":"):
            return line.split(":", 1)[1].strip()
    return ""


def main():
    local_ip, local_port, siphon_ip, siphon_port, target, log_path = sys.argv[1:7]
    hold = float(sys.argv[7]) if len(sys.argv) > 7 else 0.8
    infos = sys.argv[8:]  # INFO bodies to send after the ACK
    local_port, siphon_port = int(local_port), int(siphon_port)
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((local_ip, local_port))
    sock.connect((siphon_ip, siphon_port))
    tls_ca = os.environ.get("WSUA_TLS_CA")
    if tls_ca:
        context = ssl.create_default_context(cafile=tls_ca)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_REQUIRED
        sock = context.wrap_socket(sock)
    via = "WSS" if tls_ca else "WS"
    key = base64.b64encode(os.urandom(16)).decode()
    sock.sendall((f"GET / HTTP/1.1\r\nHost: {siphon_ip}:{siphon_port}\r\nUpgrade: websocket\r\n"
                  f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n"
                  f"Sec-WebSocket-Protocol: sip\r\nOrigin: http://{siphon_ip}\r\n\r\n").encode())
    handshake = b""
    while b"\r\n\r\n" not in handshake:
        handshake += sock.recv(4096)
    head, _, rest = handshake.partition(b"\r\n\r\n")
    if b" 101 " not in head.split(b"\r\n")[0]:
        print("handshake failed:", head, file=sys.stderr)
        return 2
    reader = Reader(sock)
    reader.buffer = rest
    log = []

    def send(text):
        sock.sendall(frame(text.encode()))
        log.append({"dir": "sent", "ts": time.time(), "text": text})

    def receive(timeout=5):
        while True:
            opcode, body = reader.message(timeout)
            if opcode in (1, 2):
                text = body.decode("latin-1")
                log.append({"dir": "received", "ts": time.time(), "text": text})
                return text
            if opcode == 8:
                raise ConnectionError("close frame")

    call_id = f"wsua-{os.getpid()}@{local_ip}"
    branch = f"z9hG4bK{os.getpid()}a"
    contact = f"<sip:alice@{local_ip}:{local_port};transport=ws>"
    sdp = (f"v=0\r\no=alice 1 1 IN IP4 {local_ip}\r\ns=-\r\nc=IN IP4 {local_ip}\r\nt=0 0\r\n"
           f"m=audio 6000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n")
    invite = (f"INVITE {target} SIP/2.0\r\nVia: SIP/2.0/{via} {local_ip}:{local_port};branch={branch};rport\r\n"
              f"From: <sip:alice@{local_ip}>;tag=wsua{os.getpid()}\r\nTo: <{target}>\r\nCall-ID: {call_id}\r\n"
              f"CSeq: 1 INVITE\r\nContact: {contact}\r\nMax-Forwards: 70\r\nContent-Type: application/sdp\r\n"
              f"Content-Length: {len(sdp)}\r\n\r\n{sdp}")
    send(invite)
    final = None
    while final is None:
        message = receive()
        status = message.split(" ", 2)[1] if message.startswith("SIP/2.0") else ""
        if status.startswith("2"):
            final = message
        elif status and int(status) >= 300:
            final = message
    if not final.split(" ", 2)[1].startswith("2"):
        return 3
    to_header = header(final, "To")
    remote = header(final, "Contact").strip("<>").split(";")[0] if header(final, "Contact") else target
    routes = [v.strip() for line in final.split("\r\n") if line.lower().startswith("record-route:")
              for v in line.split(":", 1)[1].split(",")]
    route_lines = "".join(f"Route: {r}\r\n" for r in reversed(routes))

    def in_dialog(method, cseq, body="", ctype=""):
        extra = f"Content-Type: {ctype}\r\n" if body else ""
        return (f"{method} {remote} SIP/2.0\r\nVia: SIP/2.0/{via} {local_ip}:{local_port};branch=z9hG4bK{os.getpid()}{method[:2].lower()}{cseq};rport\r\n"
                f"From: <sip:alice@{local_ip}>;tag=wsua{os.getpid()}\r\nTo: {to_header}\r\nCall-ID: {call_id}\r\n"
                f"CSeq: {cseq} {method}\r\n{route_lines}Max-Forwards: 70\r\n{extra}Content-Length: {len(body)}\r\n\r\n{body}")

    send(in_dialog("ACK", 1))
    cseq = 2
    for body in infos:
        time.sleep(0.4)
        send(in_dialog("INFO", cseq, body, "text/plain"))
        receive()
        cseq += 1
    time.sleep(hold)
    send(in_dialog("BYE", cseq))
    receive()
    time.sleep(0.3)
    sock.close()
    with open(log_path, "w") as handle:
        json.dump(log, handle)
    return 0


if __name__ == "__main__":
    try:
        code = main()
    except Exception as error:  # noqa: BLE001
        print("wsua error:", repr(error), file=sys.stderr)
        code = 1
    sys.exit(code)
