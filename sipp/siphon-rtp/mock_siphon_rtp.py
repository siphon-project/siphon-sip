#!/usr/bin/env python3
"""Mock siphon-rtp native control server for functional testing.

Speaks the native JSON-over-TCP control protocol (a 4-byte big-endian length
prefix followed by a JSON body) so a SIPp scenario can exercise siphon's
media-anchoring path without building or running the real engine — the CI
analogue of sipp/rtpengine/mock_rtpengine.py, which does the same job for the
rtpengine NG/bencode protocol.

What it proves is the *composition*: that siphon identifies the carrier, issues
the right control verb with the right profile, and answers the call with the SDP
the engine handed back. It deliberately does not move audio.

The real engine covers the other half, and both halves are kept: this mock can
report what siphon *sent* (see the stdout echo below), which a real engine
cannot, while the real engine can reject what siphon sent and can move audio,
which this cannot. See the siphon-rtp-native / siphon-rtp-ng / voice-ai-real
compose profiles, which run the published engine image, and
sipp/siphon-rtp/mock_ai_ws.py, which asserts audio actually crosses the
WebSocket bridge.

For offer / answer / answer_local it returns SDP with the c-line rewritten to
MOCK_MEDIA_IP and the audio port to the one allocated for that call, simulating
anchoring.

Port allocation models the real engine's distinction between the two ways an SDP
offer can arrive on a live call, which is the whole reason `reoffer` exists:

  * `offer` on a NEW call-id allocates a port.
  * `offer` on a LIVE call-id is a REPLACEMENT — the old call is freed and a
    NEW port allocated, so a caller is handed an address it was never told
    about and everything attached to the old ports is gone.
  * `reoffer` on a live call-id renegotiates in place and returns the SAME
    port. On an unknown call-id it is an error, never an implicit create.

A test therefore sees a regression twice over: in the verb the mock logs, and in
the media port the caller is answered with.

Every command received is echoed to stdout as one JSON line, so a scenario can
assert on what siphon actually sent — in particular that `profile.ws_uri` is
present and expanded.
"""

import json
import os
import re
import socket
import socketserver
import struct
import sys
import threading
import time

LISTEN_HOST = os.environ.get("SIPHON_RTP_HOST", "0.0.0.0")
LISTEN_PORT = int(os.environ.get("SIPHON_RTP_PORT", "8080"))
MOCK_MEDIA_IP = os.environ.get("MOCK_MEDIA_IP", "203.0.113.1")
MOCK_MEDIA_PORT = os.environ.get("MOCK_MEDIA_PORT", "30000")

HEADER = struct.Struct("!I")


def rewrite_sdp(sdp: str, port: int) -> str:
    """Point the SDP at the mock's media address and this call's allocated port.

    A UDPTL `m=image` stream is anchored too, on the port after the audio one:
    the real engine relays T.38 on an endpoint of its own per leg and never
    passes the peer's address through.
    """
    sdp = re.sub(r"c=IN IP4 [\d.]+", f"c=IN IP4 {MOCK_MEDIA_IP}", sdp)
    # A declined stream (port 0, RFC 3264 §8.2) stays declined.
    sdp = re.sub(r"m=audio [1-9]\d*", f"m=audio {port}", sdp)
    sdp = re.sub(r"m=image [1-9]\d* udptl", f"m=image {port + 2} udptl", sdp)
    return sdp


def is_t38_switchover(sdp: str) -> bool:
    """The T.30 switchover shape: an `m=image udptl t38` stream and no live audio.

    The real engine takes it on a live relayed call with no control surface (it
    is not a codec change), so the mock must not refuse it as one.
    """
    if not re.search(r"m=image [1-9]\d* udptl t38", sdp):
        return False
    return not re.search(r"m=audio [1-9]\d*", sdp)


def answer_sdp_for(offer: str, port: int) -> str:
    """Synthesise a single-codec answer, the way answer_local does.

    RFC 3264 §6.1: the answer selects from the offered formats. Take the first
    offered payload type so the answer is consistent with the offer rather than
    inventing a codec the caller never proposed.
    """
    match = re.search(r"m=audio \d+ RTP/AVP ([\d ]+)", offer)
    payload = match.group(1).split()[0] if match else "0"
    rtpmap = re.search(rf"a=rtpmap:{payload} (\S+)", offer)
    codec = rtpmap.group(1) if rtpmap else "PCMU/8000"
    return (
        "v=0\r\n"
        f"o=- 1 1 IN IP4 {MOCK_MEDIA_IP}\r\n"
        "s=-\r\n"
        f"c=IN IP4 {MOCK_MEDIA_IP}\r\n"
        "t=0 0\r\n"
        f"m=audio {port} RTP/AVP {payload}\r\n"
        f"a=rtpmap:{payload} {codec}\r\n"
        "a=ptime:20\r\n"
    )


def local_offer_sdp(port: int) -> str:
    """The engine's own offer for `offer_local`: G.711 plus DTMF, on its port."""
    return (
        "v=0\r\n"
        f"o=- 1 1 IN IP4 {MOCK_MEDIA_IP}\r\n"
        "s=-\r\n"
        f"c=IN IP4 {MOCK_MEDIA_IP}\r\n"
        "t=0 0\r\n"
        f"m=audio {port} RTP/AVP 0 101\r\n"
        "a=rtpmap:0 PCMU/8000\r\n"
        "a=rtpmap:101 telephone-event/8000\r\n"
        "a=sendrecv\r\n"
    )


# call-id -> {"port": int, "codec": str}. Guarded by `CALLS_LOCK` because the
# server is threaded (one thread per control connection).
CALLS: dict = {}
CALLS_LOCK = threading.Lock()
NEXT_PORT = [int(MOCK_MEDIA_PORT)]
# Starts at 1: a play_id of 0 is a real handle in the contract, so a test that
# saw 0 could not tell it from a field the mock forgot to set.
NEXT_PLAY_ID = [1]
NEXT_RECORDING_ID = [1]


def allocate_port() -> int:
    """Hand out the next even media port, as an engine allocating a pair does."""
    port = NEXT_PORT[0]
    NEXT_PORT[0] += 2
    return port


def next_recording_id() -> str:
    """Hand out the next recording handle, as the engine's start_recording does."""
    with CALLS_LOCK:
        recording_id = NEXT_RECORDING_ID[0]
        NEXT_RECORDING_ID[0] += 1
    return f"rec-{recording_id}"


def next_play_id() -> int:
    """Hand out the next playback handle, as the engine's play_media accept does."""
    with CALLS_LOCK:
        play_id = NEXT_PLAY_ID[0]
        NEXT_PLAY_ID[0] += 1
    return play_id


def primary_codec(sdp: str) -> str:
    """The first codec name in the offer, for the codec-change refusal below."""
    match = re.search(r"m=audio \d+ RTP/AVP ([\d ]+)", sdp)
    payload = match.group(1).split()[0] if match else "0"
    rtpmap = re.search(rf"a=rtpmap:{payload} ([^/\s]+)", sdp)
    return rtpmap.group(1).upper() if rtpmap else f"PT{payload}"


# What the mock says it can do in `node_info`. siphon asks only before a verb
# that needs a capability an older engine lacks, so listing one here is what
# lets that verb through; a verb whose feature is missing is refused by siphon
# before the wire, the way it is against an older engine.
FEATURES = ["relay", "record_live_sources", "offer_local"]


def node_info() -> dict:
    return {
        "result": "node_info",
        "node": {
            "node_id": "mock-siphon-rtp",
            "version": "1.4.0",
            "media_addresses": [MOCK_MEDIA_IP],
            "codecs": ["PCMU", "PCMA"],
            "features": FEATURES,
            "max_sessions": 0,
            "draining": False,
        },
    }


def find_recording(recording_id: str):
    """The call holding `recording_id` and its record. Caller holds CALLS_LOCK."""
    for owner_call_id, call in CALLS.items():
        record = (call.get("recordings") or {}).get(recording_id)
        if record is not None:
            return owner_call_id, record
    return None, None


# The controller identity the last `authenticate` presented, if any. The real
# engine keys call ownership on it so a reconnecting controller reaches the
# calls its previous connection created; the mock only records it, which is
# enough for a scenario to assert that siphon presents one at all.
CONTROLLER_ID = None


def handle_command(command: dict, connection) -> dict:
    verb = command.get("command")
    call_id = command.get("call_id", "")
    if verb == "ping":
        return {"result": "pong"}
    if verb == "node_info":
        return node_info()
    if verb == "authenticate":
        # Mirrors the real engine with no secret configured: any token is
        # accepted (there is none to check against), and a controller_id is an
        # identity claim honoured on top of it. This mock configures no secret,
        # so the token is not inspected.
        global CONTROLLER_ID
        CONTROLLER_ID = command.get("controller_id")
        return {"result": "ok"}
    if verb == "offer_local":
        # The engine's own offer for an INVITE siphon sends with SDP and no
        # party to offer from. The call stays pending until `answer` completes
        # it; anything else on it is refused, as the real engine does.
        with CALLS_LOCK:
            port = allocate_port()
            CALLS[call_id] = {"port": port, "codec": "PCMU", "pending": True}
        return {"result": "ok", "sdp": local_offer_sdp(port)}
    with CALLS_LOCK:
        pending = (CALLS.get(call_id) or {}).get("pending", False)
    if pending and verb not in ("answer", "delete", "query", "offer_local"):
        return {
            "result": "error",
            "reason": "offer-local-pending: the call waits for the answer to its offer_local",
        }
    if verb == "answer" and pending:
        if not command.get("sdp", "").strip():
            return {"result": "error", "reason": "answer: answer-sdp-invalid: no SDP"}
        with CALLS_LOCK:
            call = CALLS[call_id]
            call["pending"] = False
            port = call["port"]
        return {"result": "ok", "sdp": local_offer_sdp(port)}
    if verb == "offer":
        sdp = command.get("sdp", "")
        with CALLS_LOCK:
            # A repeat offer on a live call-id is a replacement: fresh ports, and
            # whatever was attached to the old ones is gone.
            port = allocate_port()
            CALLS[call_id] = {"port": port, "codec": primary_codec(sdp)}
        return {"result": "ok", "sdp": rewrite_sdp(sdp, port)}
    if verb == "reoffer":
        sdp = command.get("sdp", "")
        with CALLS_LOCK:
            call = CALLS.get(call_id)
            if call is None:
                # Never an implicit create — that would hide the very bug a
                # re-offer addressed to the wrong call-id causes.
                return {"result": "error", "reason": f"unknown call-id {call_id!r}"}
            offered = primary_codec(sdp)
            if offered != call["codec"] and not is_t38_switchover(sdp):
                # The real engine refuses this: changing the negotiated codec
                # needs a pipeline rebuild it will not do on a live call.
                return {
                    "result": "error",
                    "reason": (
                        f"re-offer changes the negotiated codec ({call['codec']} -> {offered}); "
                        "not supported on a live call - replace it with a fresh offer instead"
                    ),
                }
            port = call["port"]
        return {"result": "ok", "sdp": rewrite_sdp(sdp, port)}
    if verb == "answer":
        with CALLS_LOCK:
            call = CALLS.get(call_id)
            port = call["port"] if call else allocate_port()
        return {"result": "ok", "sdp": rewrite_sdp(command.get("sdp", ""), port)}
    if verb == "answer_local":
        with CALLS_LOCK:
            port = allocate_port()
            CALLS[call_id] = {"port": port, "codec": primary_codec(command.get("sdp", ""))}
        return {"result": "ok", "sdp": answer_sdp_for(command.get("sdp", ""), port)}
    if verb == "delete":
        with CALLS_LOCK:
            CALLS.pop(call_id, None)
            # A source's call ending takes it off every recording it fed; the
            # recordings go on. Each says so on its own call's connection.
            ended = []
            for owner_call_id, call in CALLS.items():
                for recording_id, record in (call.get("recordings") or {}).items():
                    sources = record.setdefault("sources", {})
                    if call_id in sources:
                        source = {**sources.pop(call_id), "call_id": call_id}
                        ended.append((owner_call_id, recording_id, record, source))
        for owner_call_id, recording_id, record, source in ended:
            schedule_source_removed(owner_call_id, recording_id, record, source, "source_ended")
        return {"result": "ok"}
    if verb == "add_recording_source":
        # Every refusal the real engine makes that a scenario can reach: an
        # unknown recording, a source it does not hold, a duplicate, nothing to
        # record. A mock that accepted these would hide siphon sending them.
        source = command.get("source") or {}
        with CALLS_LOCK:
            owner_call_id, record = find_recording(command.get("recording_id", ""))
            if record is None or owner_call_id != call_id:
                return {"result": "error", "reason": "no such running recording on this call"}
            if source.get("call_id") not in CALLS:
                return {"result": "error", "reason": f"unknown call-id {source.get('call_id')!r}"}
            if not command.get("ingress") and not command.get("egress"):
                return {"result": "error", "reason": "a source must feed ingress or egress"}
            # As the engine does: muting what the call is sent needs it on a
            # channel of its own, apart from the party's voice.
            if command.get("owner_egress") == "mute" and not (
                record["direction"] == "egress"
                or (record["direction"] == "both" and record["channels"] == "stereo")
            ):
                return {
                    "result": "error",
                    "reason": "owner_egress mute: the recording does not carry what its call "
                    "is sent on a channel of its own",
                }
            sources = record.setdefault("sources", {})
            if source["call_id"] in sources:
                return {"result": "error", "reason": "that call is already a source of this recording"}
            sources[source["call_id"]] = {
                "from_tag": source.get("from_tag", ""),
                "label": command.get("label"),
            }
        return {"result": "ok"}
    if verb == "remove_recording_source":
        source = command.get("source") or {}
        with CALLS_LOCK:
            owner_call_id, record = find_recording(command.get("recording_id", ""))
            sources = (record or {}).get("sources") or {}
            if record is None or source.get("call_id") not in sources:
                return {"result": "error", "reason": "that call is not a source of this recording"}
            removed = sources.pop(source["call_id"])
        schedule_source_removed(
            owner_call_id, command["recording_id"], record,
            {**removed, "call_id": source["call_id"]}, "requested",
        )
        return {"result": "ok"}
    if verb == "play_media":
        # The contract answers play_media accept-on-start with a `play_id` — the
        # handle a targeted stop / a gain change addresses, and the value a
        # completion correlates against. A mock that omitted it would let siphon
        # ship a play whose accept carries no handle without anything noticing.
        return {"result": "ok", "play_id": next_play_id(), "duration_ms": 1500}
    if verb == "start_recording":
        # The accept carries the id every later stop and the finished event key
        # on. A mock that omitted it would let siphon ship an accept with no
        # handle without anything noticing.
        recording_id = next_recording_id()
        with CALLS_LOCK:
            call = CALLS.get(call_id)
            if call is None:
                return {"result": "error", "reason": f"unknown call-id {call_id!r}"}
            call.setdefault("recordings", {})[recording_id] = {
                "from_tag": command.get("from_tag", ""),
                "path": command.get("path") or f"/var/spool/siphon/{recording_id}.wav",
                # The layout an added source is checked against.
                "direction": command.get("direction") or "ingress",
                "channels": command.get("channels") or "mono",
                # The connection that asked, so the finished event goes back to
                # it. Not "the newest connection": the container healthcheck
                # opens one of its own every few seconds, and an event pushed
                # onto that lands on a socket that is already closing.
                "connection": connection,
            }
        return {"result": "ok", "recording_id": recording_id}
    if verb == "stop_recording":
        # The real engine finalises the file *after* accepting the stop, and
        # only then emits RecordingFinished. Modelling that ordering is the
        # point: an app that acted on the stop reply would race a half-written
        # file, and a mock that emitted the event synchronously would hide it.
        with CALLS_LOCK:
            call = CALLS.get(call_id)
            if call is None:
                return {"result": "error", "reason": f"unknown call-id {call_id!r}"}
            recordings = call.get("recordings") or {}
            wanted = command.get("recording_id")
            if wanted is None:
                # No id stops every recording on the call, which is what the NG
                # front-end (which has no id) means by "stop recording".
                stopping = dict(recordings)
            elif wanted in recordings:
                stopping = {wanted: recordings[wanted]}
            else:
                # Deliberately an error rather than falling back to stop-all: a
                # mock that stopped everything when handed an id it never issued
                # would hide siphon mangling or dropping the handle, and the
                # call would still look like it recorded correctly.
                return {
                    "result": "error",
                    "reason": f"unknown recording-id {wanted!r} on call {call_id!r}",
                }
            for key in stopping:
                recordings.pop(key, None)
        for recording_id, record in stopping.items():
            schedule_recording_finished(call_id, recording_id, record)
        return {"result": "ok"}
    if verb in ("attach_ws_tee", "detach_ws_tee", "stop_media"):
        return {"result": "ok"}
    if verb == "attach_ws_bridge":
        # A takeover, not a copy: the WS server becomes the leg's far side.
        # Attaching to a call that already has one is a *re-point*, and it is
        # explicitly not an error — that is the whole reason the verb exists,
        # since the alternative (detach, then attach) is a gap the other party
        # hears.
        with CALLS_LOCK:
            call = CALLS.get(call_id)
            if call is None:
                return {"result": "error", "reason": f"unknown call-id {call_id!r}"}
            call["ws_bridge"] = command.get("ws_uri", "")
        return {"result": "ok"}
    if verb == "detach_ws_bridge":
        # Deliberately NOT idempotent, unlike detach_ws_tee. The real engine
        # refuses a detach where there is no relay to hand the call back to, so
        # a mock that answered ok here would hide siphon detaching a bridge it
        # never attached — which on a real engine leaves a live call with no
        # audio path at all.
        with CALLS_LOCK:
            call = CALLS.get(call_id)
            if call is None:
                return {"result": "error", "reason": f"unknown call-id {call_id!r}"}
            if not call.get("ws_bridge"):
                return {
                    "result": "error",
                    "reason": (
                        "no takeover bridge on this call - nothing to hand the "
                        "media path back to"
                    ),
                }
            call["ws_bridge"] = None
        return {"result": "ok"}
    # Unknown verbs are an explicit error, never a silent ok — a mock that
    # answers ok to everything hides exactly the bugs this exists to catch.
    return {"result": "error", "reason": f"mock: unsupported verb {verb!r}"}


# Every frame write goes through this. An event is pushed from a timer thread
# while the connection thread may be answering a command, and two interleaved
# sendall()s on one socket splice into a frame neither side can parse.
SEND_LOCK = threading.Lock()


def send_frame(connection, frame: dict) -> bool:
    """Write one length-prefixed JSON frame. False when the peer is gone."""
    payload = json.dumps(frame).encode()
    with SEND_LOCK:
        try:
            connection.sendall(HEADER.pack(len(payload)) + payload)
        except OSError:
            return False
    return True


def push_event(connection, event: dict) -> None:
    """Send an unsolicited event frame, the way the engine does."""
    if connection is None:
        return
    if send_frame(connection, event):
        print(json.dumps({"pushed": event.get("event"), **event}), flush=True)


def schedule_recording_finished(call_id: str, recording_id: str, record: dict) -> None:
    """Emit RecordingFinished shortly after the stop is accepted, not with it."""

    def emit() -> None:
        time.sleep(0.2)
        push_event(
            record.get("connection"),
            {
                "event": "recording_finished",
                "call_id": call_id,
                "from_tag": record["from_tag"],
                "recording_id": recording_id,
                "path": record["path"],
                "duration_ms": 1200,
                "reason": "stopped",
            },
        )

    threading.Thread(target=emit, daemon=True).start()


def schedule_source_removed(
    call_id: str, recording_id: str, record: dict, source: dict, reason: str
) -> None:
    """Emit recording_source_removed after the accept, as the engine does."""
    source_call_id = source.get("call_id")

    def emit() -> None:
        time.sleep(0.1)
        event = {
            "event": "recording_source_removed",
            "call_id": call_id,
            "from_tag": record["from_tag"],
            "recording_id": recording_id,
            "source": {"call_id": source_call_id, "from_tag": source.get("from_tag", "")},
            "reason": reason,
        }
        if source.get("label") is not None:
            event["label"] = source["label"]
        push_event(record.get("connection"), event)

    threading.Thread(target=emit, daemon=True).start()


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        buffer = b""
        while True:
            try:
                chunk = self.request.recv(65536)
            except OSError:
                return
            if not chunk:
                return
            buffer += chunk
            while len(buffer) >= HEADER.size:
                (length,) = HEADER.unpack(buffer[: HEADER.size])
                if len(buffer) < HEADER.size + length:
                    break
                body = buffer[HEADER.size : HEADER.size + length]
                buffer = buffer[HEADER.size + length :]
                try:
                    command = json.loads(body)
                except ValueError:
                    continue
                print(json.dumps(command), flush=True)
                response = handle_command(command, self.request)
                # Refusals are echoed too. Without this a scenario can only
                # assert on what siphon *sent*, never on whether the engine
                # accepted it — and a command the real engine would reject
                # looks identical to a working one from SIPp's side.
                if response.get("result") == "error":
                    print(json.dumps({"refused": command.get("command"), **response}),
                          flush=True)
                response["id"] = command.get("id", 0)
                if not send_frame(self.request, response):
                    return


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main() -> int:
    with Server((LISTEN_HOST, LISTEN_PORT), Handler) as server:
        print(
            f"mock siphon-rtp control listening on {LISTEN_HOST}:{LISTEN_PORT} "
            f"(media {MOCK_MEDIA_IP}:{MOCK_MEDIA_PORT})",
            flush=True,
        )
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
