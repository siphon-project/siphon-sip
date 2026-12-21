#!/usr/bin/env python3
"""Python SIP UA (UDP) with RTP / RTCP / RFC 4733 / RFC 4103 media, for the pcap e2e rig.

SIPp's pcap_play needs a raw socket (root) and cannot send text, so the media cases use this
UA. It logs every media datagram it sends and receives (the sender's own ground truth, a
second reference next to the wire capture).

usage: pyua.py <spec.json>
spec: {role, local_ip, sip_port, siphon: [ip, port], target_uri, log, hold_s, start_delay_s,
       streams: {audio: {port, mux, srtp, send: {...}}, text: {port, send: {...}}}, answer_delay_s}
srtp: true offers/answers RTP/SAVP with an AES_CM_128_HMAC_SHA1_80 a=crypto key (RFC 4568); RTP and
RTCP are protected on send and authenticated + decrypted on receive (srtp.py). The log keeps the wire
bytes in "hex", the plaintext in "plain" and both keys in "srtp", so the oracle can decrypt the wire.
send: {ssrc, seq0, count, interval_ms, variants, dtmf, rtcp: none|mux|separate, text: [..]}
"""
import json
import os
import select
import socket
import struct
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gen_media  # noqa: E402
import srtp  # noqa: E402


class Media:
    def __init__(self, spec):
        self.spec = spec
        self.ip = spec["local_ip"]
        self.sockets = {}  # port -> socket
        self.sent, self.received = [], []
        self.stop = threading.Event()
        self.threads = []
        self.remote = {}  # kind -> dict(ip, rtp, rtcp, mux)
        # SRTP: kind -> our sending context, and kind -> the peer's (from its a=crypto)
        self.local_srtp = {kind: srtp.Context(os.urandom(16), os.urandom(14))
                           for kind, stream in spec["streams"].items() if stream.get("srtp")}
        self.remote_srtp = {}
        self.port_kind = {}
        for kind, stream in spec["streams"].items():
            self.port_kind[stream["port"]] = kind
            self.port_kind[stream["port"] + 1] = kind

    def bind(self, port):
        if port not in self.sockets:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((self.ip, port))
            self.sockets[port] = sock
            thread = threading.Thread(target=self.listen, args=(sock, port), daemon=True)
            thread.start()
            self.threads.append(thread)

    def listen(self, sock, port):
        while not self.stop.is_set():
            ready, _, _ = select.select([sock], [], [], 0.1)
            if ready:
                try:
                    data, addr = sock.recvfrom(65535)
                except OSError:
                    return
                entry = {"ts": time.time(), "local_port": port, "src": list(addr), "hex": data.hex()}
                peer = self.remote_srtp.get(self.port_kind.get(port))
                if peer is not None:
                    try:
                        plain = peer.unprotect_rtcp(data) if srtp.is_rtcp(data) else peer.unprotect(data)
                        entry["plain"], entry["auth"] = plain.hex(), "ok"
                    except (ValueError, IndexError, struct.error) as error:
                        entry["auth"] = f"failed: {error}"
                self.received.append(entry)

    def send(self, local_port, remote, data):
        context = self.local_srtp.get(self.port_kind.get(local_port))
        wire = data
        if context is not None:
            wire = context.protect_rtcp(data) if srtp.is_rtcp(data) else context.protect(data)
        self.sockets[local_port].sendto(wire, remote)
        entry = {"ts": time.time(), "local_port": local_port, "dst": list(remote), "hex": wire.hex()}
        if context is not None:
            entry["plain"] = data.hex()
        self.sent.append(entry)

    def srtp_keys(self):
        return {kind: {"local": context.inline(),
                       "remote": self.remote_srtp[kind].inline() if kind in self.remote_srtp else None}
                for kind, context in self.local_srtp.items()}

    def ports_for(self, kind):
        stream = self.spec["streams"][kind]
        return stream["port"], stream["port"] + 1

    def bind_all(self):
        for kind, stream in self.spec["streams"].items():
            rtp, rtcp = self.ports_for(kind)
            self.bind(rtp)
            if not stream.get("mux"):
                self.bind(rtcp)

    def sdp(self, mux_for=None):
        lines = ["v=0", f"o=pyua 1 1 IN IP4 {self.ip}", "s=-", f"c=IN IP4 {self.ip}", "t=0 0"]
        streams = self.spec["streams"]
        if "audio" in streams:
            profile = "RTP/SAVP" if streams["audio"].get("srtp") else "RTP/AVP"
            lines += [f"m=audio {streams['audio']['port']} {profile} 0 101", "a=rtpmap:0 PCMU/8000",
                      "a=rtpmap:101 telephone-event/8000", "a=fmtp:101 0-15", "a=ptime:20"]
            if "audio" in self.local_srtp:
                lines.append(self.local_srtp["audio"].crypto_attribute())
            if streams["audio"].get("mux"):
                lines.append("a=rtcp-mux")
        if "text" in streams:
            lines += [f"m=text {streams['text']['port']} RTP/AVP 98", "a=rtpmap:98 t140/1000"]
            if streams["text"].get("mux"):
                lines.append("a=rtcp-mux")
        return "\r\n".join(lines) + "\r\n"

    def learn_remote(self, sdp):
        kind, current = None, None
        session_ip = None
        for line in sdp.replace("\r\n", "\n").split("\n"):
            if line.startswith("c=IN IP4 ") and kind is None:
                session_ip = line.split()[-1]
            if line.startswith("m="):
                parts = line[2:].split()
                kind = parts[0]
                current = {"ip": session_ip, "rtp": int(parts[1]), "rtcp": int(parts[1]) + 1, "mux": False,
                           "proto": parts[2] if len(parts) > 2 else ""}
                self.remote[kind] = current
            elif current is not None:
                if line.startswith("c=IN IP4 "):
                    current["ip"] = line.split()[-1]
                elif line.startswith("a=rtcp-mux"):
                    current["mux"] = True
                elif line.startswith("a=rtcp:"):
                    current["rtcp"] = int(line.split(":")[1].split()[0])
                elif line.startswith("a=crypto:") and kind not in self.remote_srtp:
                    context = srtp.parse_crypto(line)
                    if context is not None:
                        self.remote_srtp[kind] = context
        for item in self.remote.values():
            if item["ip"] is None:
                item["ip"] = session_ip

    def play(self):
        threads = []
        for kind, stream in self.spec["streams"].items():
            send = stream.get("send")
            if not send or kind not in self.remote:
                continue
            thread = threading.Thread(target=self.play_stream, args=(kind, stream, send))
            thread.start()
            threads.append(thread)
        for thread in threads:
            thread.join()

    def play_stream(self, kind, stream, send):
        remote = self.remote[kind]
        rtp_port = stream["port"]
        rtcp_port = rtp_port if remote["mux"] and stream.get("mux") else rtp_port + 1
        rtcp_dest_port = remote["rtp"] if (remote["mux"] and stream.get("mux")) else remote["rtcp"]
        ssrc, seq, ts = send["ssrc"], send["seq0"], 160 * 1000 + send.get("ts_tag", 0)
        interval = send.get("interval_ms", 20) / 1000.0
        dest = (remote["ip"], remote["rtp"])
        if kind == "text":
            for index, chunk in enumerate(send["text"]):
                packet = gen_media.rtp_packet(seq, ts, ssrc, gen_media.T140, chunk.encode("utf-8"), marker=(index == 0))
                self.send(rtp_port, dest, packet)
                seq += 1
                ts += int(interval * 1000)
                time.sleep(interval)
            return
        for index in range(send["count"]):
            csrc, ext = (), None
            if send.get("variants"):
                if 10 <= index < 15:
                    csrc = (0x11111111, 0x22222222)
                elif 15 <= index < 20:
                    ext = (0xBEDE, (0x10000001,))
                elif 20 <= index < 25:
                    csrc, ext = (0x33333333,), (0x1234, (0xAABBCCDD, 0x01020304))
            payload = gen_media.audio_payload(index, send.get("payload_size", 160))
            self.send(rtp_port, dest, gen_media.rtp_packet(seq, ts, ssrc, gen_media.PCMU, payload, marker=(index == 0),
                                                           csrc=csrc, extension=ext))
            seq += 1
            ts += 160
            if send.get("dtmf") and index == 30:
                event_ts = ts
                for step, (end, duration) in enumerate(((False, 160), (False, 320), (False, 480), (True, 640), (True, 640), (True, 640))):
                    packet = gen_media.rtp_packet(seq, event_ts, ssrc, gen_media.TELEPHONE_EVENT,
                                                  gen_media.telephone_event(5, end, 10, duration), marker=(step == 0))
                    self.send(rtp_port, dest, packet)
                    seq += 1
                    time.sleep(interval)
                ts = event_ts + 800
            if send.get("rtcp", "none") != "none" and index in (5, 40):
                report = gen_media.rtcp_sender_report(ssrc, 3900000000, ts, index, index * 160) + gen_media.rtcp_sdes(ssrc)
                self.send(rtcp_port, (remote["ip"], rtcp_dest_port), report)
            time.sleep(interval)


def header(message, name):
    for line in message.split("\r\n")[1:]:
        if line.lower().startswith(name.lower() + ":"):
            return line.split(":", 1)[1].strip()
    return ""


def headers(message, name):
    return [line.split(":", 1)[1].strip() for line in message.split("\r\n")[1:] if line.lower().startswith(name.lower() + ":")]


def body_of(message):
    return message.split("\r\n\r\n", 1)[1] if "\r\n\r\n" in message else ""


class Ua:
    def __init__(self, spec):
        self.spec = spec
        self.ip = spec["local_ip"]
        self.media = Media(spec)
        self.sip = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sip.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sip.bind((self.ip, spec["sip_port"]))
        self.siphon = tuple(spec["siphon"])
        self.log = []

    def sip_send(self, text, dest):
        self.sip.sendto(text.encode(), dest)
        self.log.append({"dir": "sent", "ts": time.time(), "text": text})

    def sip_recv(self, timeout):
        self.sip.settimeout(timeout)
        data, addr = self.sip.recvfrom(65535)
        text = data.decode("latin-1")
        self.log.append({"dir": "received", "ts": time.time(), "text": text})
        return text, addr

    def finish(self):
        time.sleep(0.5)
        self.media.stop.set()
        time.sleep(0.2)
        with open(self.spec["log"], "w") as handle:
            json.dump({"sip": self.log, "sent": self.media.sent, "received": self.media.received,
                       "srtp": self.media.srtp_keys()}, handle)

    # ------------------------------------------------------------------ UAC
    def run_uac(self):
        spec, ip, port = self.spec, self.ip, self.spec["sip_port"]
        self.media.bind_all()
        call_id = f"pyua-{os.getpid()}@{ip}"
        tag = f"pyua{os.getpid()}"
        target = spec["target_uri"]
        sdp = self.media.sdp()
        branch = f"z9hG4bK{os.getpid()}inv"
        invite = (f"INVITE {target} SIP/2.0\r\nVia: SIP/2.0/UDP {ip}:{port};branch={branch}\r\nFrom: <sip:alice@{ip}>;tag={tag}\r\n"
                  f"To: <{target}>\r\nCall-ID: {call_id}\r\nCSeq: 1 INVITE\r\nContact: <sip:alice@{ip}:{port}>\r\nMax-Forwards: 70\r\n"
                  f"Content-Type: application/sdp\r\nContent-Length: {len(sdp)}\r\n\r\n{sdp}")
        self.sip_send(invite, self.siphon)
        final = None
        deadline = time.time() + 20
        while final is None and time.time() < deadline:
            text, _ = self.sip_recv(max(0.1, deadline - time.time()))
            if text.startswith("SIP/2.0 "):
                code = int(text.split(" ", 2)[1])
                if code >= 200:
                    final = text
        if final is None or not final.startswith("SIP/2.0 2"):
            raise RuntimeError(f"call not answered: {final and final.splitlines()[0]}")
        self.media.learn_remote(body_of(final))
        to_header = header(final, "To")
        remote = header(final, "Contact").strip("<>").split(";")[0]
        routes = []
        for value in headers(final, "Record-Route"):
            routes += [v.strip() for v in value.split(",")]
        route_lines = "".join(f"Route: {r}\r\n" for r in reversed(routes))

        def in_dialog(method, cseq, extra=""):
            return (f"{method} {remote} SIP/2.0\r\nVia: SIP/2.0/UDP {ip}:{port};branch=z9hG4bK{os.getpid()}{method.lower()}{cseq}\r\n"
                    f"From: <sip:alice@{ip}>;tag={tag}\r\nTo: {to_header}\r\nCall-ID: {call_id}\r\nCSeq: {cseq} {method}\r\n"
                    f"{route_lines}Max-Forwards: 70\r\n{extra}Content-Length: 0\r\n\r\n")
        self.sip_send(in_dialog("ACK", 1), self.siphon)
        infos = spec.get("infos", [])

        def send_infos():
            started = time.time()
            for number, (delay, body) in enumerate(infos):
                time.sleep(max(0, started + delay - time.time()))
                text = in_dialog("INFO", 2 + number, f"Content-Type: text/plain\r\n").replace(
                    "Content-Length: 0\r\n\r\n", f"Content-Length: {len(body)}\r\n\r\n{body}")
                self.sip_send(text, self.siphon)
        timer = threading.Thread(target=send_infos)
        timer.start()
        time.sleep(spec.get("start_delay_s", 0.3))
        self.media.play()
        time.sleep(spec.get("hold_s", 0.5))
        timer.join()
        self.sip_send(in_dialog("BYE", 2 + len(infos)), self.siphon)
        deadline = time.time() + 5
        while time.time() < deadline:
            try:
                text, _ = self.sip_recv(max(0.1, deadline - time.time()))
            except socket.timeout:
                break
            if "BYE" in header(text, "CSeq"):
                break

    # ------------------------------------------------------------------ UAS
    def run_uas(self):
        spec, ip, port = self.spec, self.ip, self.spec["sip_port"]
        self.media.bind_all()
        invite, peer = self.sip_recv(40)
        while not invite.startswith("INVITE"):
            invite, peer = self.sip_recv(40)
        self.media.learn_remote(body_of(invite))
        tag = f"pyuas{os.getpid()}"
        common = (f"{''.join('Via: ' + v + chr(13) + chr(10) for v in headers(invite, 'Via'))}"
                  f"{''.join('Record-Route: ' + v + chr(13) + chr(10) for v in headers(invite, 'Record-Route'))}"
                  f"From: {header(invite, 'From')}\r\nTo: {header(invite, 'To')};tag={tag}\r\nCall-ID: {header(invite, 'Call-ID')}\r\n"
                  f"CSeq: {header(invite, 'CSeq')}\r\n")
        contact = f"Contact: <sip:bob@{ip}:{port}>\r\n"
        self.sip_send(f"SIP/2.0 180 Ringing\r\n{common}{contact}Content-Length: 0\r\n\r\n", peer)
        time.sleep(spec.get("answer_delay_s", 0.3))
        # answer with rtcp-mux only for a stream whose offer had it
        for kind, stream in spec["streams"].items():
            stream["mux"] = bool(stream.get("mux")) and self.media.remote.get(kind, {}).get("mux", False)
        sdp = self.media.sdp()
        self.sip_send(f"SIP/2.0 200 OK\r\n{common}{contact}Content-Type: application/sdp\r\nContent-Length: {len(sdp)}\r\n\r\n{sdp}", peer)
        sender = None
        while True:
            text, addr = self.sip_recv(40)
            if text.startswith("ACK") and sender is None:
                time.sleep(spec.get("start_delay_s", 0.3))
                sender = threading.Thread(target=self.media.play)
                sender.start()
            elif text.startswith("BYE"):
                reply = (f"SIP/2.0 200 OK\r\n{''.join('Via: ' + v + chr(13) + chr(10) for v in headers(text, 'Via'))}"
                         f"From: {header(text, 'From')}\r\nTo: {header(text, 'To')}\r\nCall-ID: {header(text, 'Call-ID')}\r\n"
                         f"CSeq: {header(text, 'CSeq')}\r\nContent-Length: 0\r\n\r\n")
                self.sip_send(reply, addr)
                break
        if sender:
            sender.join()


def main():
    with open(sys.argv[1]) as handle:
        spec = json.load(handle)
    ua = Ua(spec)
    code = 0
    try:
        ua.run_uac() if spec["role"] == "uac" else ua.run_uas()
    except Exception as error:  # noqa: BLE001
        print("pyua error:", repr(error), file=sys.stderr)
        code = 1
    finally:
        ua.finish()
    return code


if __name__ == "__main__":
    sys.exit(main())
