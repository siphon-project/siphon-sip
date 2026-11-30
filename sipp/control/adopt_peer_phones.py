#!/usr/bin/env python3
"""The three parties of the `control-adopt-peer` interop case, with real RTP.

An office attended transfer, end to end against a real media engine:

  1. Alice calls `adopt-peer`; the control application connects Bob's desk
     phone with a `dial` (call X, anchored).
  2. Bob holds Alice (re-INVITE, `a=sendonly`) and calls `adopt-peer-consult`;
     the application connects Carol with a second `dial` (call Y).
  3. Bob REFERs on X, `Refer-To: carol?Replaces=<his own dialog on Y>`. The
     application accepts it in mode `controller`, runs `adopt_peer`, reports
     `complete_refer 200` and hangs up Y's channel.
  4. Bob BYEs X after the final NOTIFY (RFC 5589 §7.3) and is answered 200.
  5. Alice and Carol now hear each other: each socket receives the other's
     marked packets through the engine, and Bob's X socket hears Alice no more.

SIPp asserts what one dialog sees; this case needs one party (Bob) on two
dialogs from the same socket, which is what makes him the referrer RFC 3891 §3
expects, and an oracle on the audio itself rather than on engine counters. So
the parties are a small UDP user agent here: just enough RFC 3261 for this
flow (retransmission to a final response, ACK of every 2xx, our own 2xx
retransmitted until its ACK, answers repeated for request retransmissions).

Every check prints one `ADOPT-PEER-CHECK` line; the process exits non-zero on
the first failure or on any timeout. The engine under test is whatever the
siphon it talks to is configured with: the case is the same for all three.
"""

from __future__ import annotations

import asyncio
import json
import os
import random
import re
import struct
import sys
import time

SIPHON = (os.environ.get("ADOPT_PEER_SIPHON", "172.20.0.240"), 5060)
LOCAL_IP = os.environ.get("ADOPT_PEER_LOCAL_IP", "172.20.0.242")
STEP_TIMEOUT = float(os.environ.get("ADOPT_PEER_STEP_TIMEOUT", "20"))
# Packets every 20 ms; a two-second window carries 100. Half of that is the
# bar: an engine still latching for the first few hundred milliseconds passes,
# a call that is not connected does not.
WINDOW_SECS = 2.0
MINIMUM_PACKETS = 50

T1 = 0.5
T2 = 4.0

failures = 0


def check(name: str, passed: bool, detail: str = "") -> None:
    global failures
    print(
        "ADOPT-PEER-CHECK " + json.dumps({"check": name, "pass": bool(passed), "detail": detail}),
        flush=True,
    )
    if not passed:
        failures += 1
        raise SystemExit(f"check failed: {name}: {detail}")


def log(message: str) -> None:
    print(f"adopt-peer-phones: {message}", flush=True)


def token() -> str:
    return f"{random.getrandbits(48):012x}"


# ── SIP messages ────────────────────────────────────────────────────────────


class Message:
    """A parsed SIP message: the start line, headers in order, the body."""

    def __init__(self, start: str, headers: list[tuple[str, str]], body: str) -> None:
        self.start = start
        self.headers = headers
        self.body = body

    @property
    def is_request(self) -> bool:
        return not self.start.startswith("SIP/2.0")

    @property
    def method(self) -> str:
        if self.is_request:
            return self.start.split(" ", 1)[0]
        return self.header("CSeq").split()[-1]

    @property
    def status(self) -> int:
        return int(self.start.split()[1])

    @property
    def cseq(self) -> int:
        return int(self.header("CSeq").split()[0])

    def header(self, name: str) -> str:
        for key, value in self.headers:
            if key.lower() == name.lower():
                return value
        return ""

    def all(self, name: str) -> list[str]:
        return [value for key, value in self.headers if key.lower() == name.lower()]

    def branch(self) -> str:
        match = re.search(r";branch=([^;,\s]+)", self.header("Via"))
        return match.group(1) if match else ""

    def tag(self, name: str) -> str:
        match = re.search(r";tag=([^;>\s]+)", self.header(name))
        return match.group(1) if match else ""


COMPACT = {"v": "Via", "f": "From", "t": "To", "i": "Call-ID", "m": "Contact", "l": "Content-Length",
           "c": "Content-Type", "o": "Event", "r": "Refer-To", "b": "Referred-By"}


def parse(data: bytes) -> Message:
    text = data.decode("utf-8", "replace")
    head, _, body = text.partition("\r\n\r\n")
    lines = head.split("\r\n")
    headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        if line[:1] in (" ", "\t") and headers:
            key, value = headers[-1]
            headers[-1] = (key, value + " " + line.strip())
            continue
        key, _, value = line.partition(":")
        key = key.strip()
        headers.append((COMPACT.get(key.lower(), key), value.strip()))
    return Message(lines[0], headers, body)


def serialise(start: str, headers: list[tuple[str, str]], body: str = "") -> bytes:
    lines = [start] + [f"{key}: {value}" for key, value in headers]
    lines.append(f"Content-Length: {len(body.encode())}")
    return ("\r\n".join(lines) + "\r\n\r\n" + body).encode()


def sdp(port: int, direction: str = "sendrecv", version: int = 1) -> str:
    return (
        "v=0\r\n"
        f"o=- 4242 {version} IN IP4 {LOCAL_IP}\r\n"
        "s=-\r\n"
        f"c=IN IP4 {LOCAL_IP}\r\n"
        "t=0 0\r\n"
        f"m=audio {port} RTP/AVP 0\r\n"
        "a=rtpmap:0 PCMU/8000\r\n"
        "a=ptime:20\r\n"
        f"a={direction}\r\n"
    )


def media_of(body: str) -> tuple[tuple[str, int] | None, str]:
    """The address an SDP asks for audio at, and its direction."""
    address = re.search(r"^c=IN IP4 (\S+)", body, re.M)
    port = re.search(r"^m=audio (\d+)", body, re.M)
    direction = "sendrecv"
    for candidate in ("sendonly", "recvonly", "inactive", "sendrecv"):
        if re.search(rf"^a={candidate}\s*$", body, re.M):
            direction = candidate
            break
    if not address or not port:
        return None, direction
    return (address.group(1), int(port.group(1))), direction


# ── RTP ─────────────────────────────────────────────────────────────────────


class Media:
    """One RTP socket: sends marked PCMU every 20 ms, counts what it hears.

    The marker is the first eight payload bytes. The engines under test relay
    PCMU to PCMU without decoding it, so the marker arrives as it was sent and
    names the party that sent it.
    """

    def __init__(self, marker: str, port: int) -> None:
        self.marker = marker.encode().ljust(8, b"\0")[:8]
        self.port = port
        self.remote: tuple[str, int] | None = None
        self.sending = True
        self.heard: list[tuple[float, bytes]] = []
        self.transport = None
        self.ssrc = random.getrandbits(32)
        self.sequence = random.getrandbits(16)
        self.timestamp = random.getrandbits(32)

    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        media = self

        class Protocol(asyncio.DatagramProtocol):
            def datagram_received(self, data, address):
                if len(data) >= 20:
                    media.heard.append((time.monotonic(), data[12:20]))

        self.transport, _ = await loop.create_datagram_endpoint(
            Protocol, local_addr=(LOCAL_IP, self.port)
        )
        asyncio.create_task(self.send_forever())

    async def send_forever(self) -> None:
        while True:
            await asyncio.sleep(0.02)
            if self.remote is None or not self.sending:
                continue
            self.sequence = (self.sequence + 1) & 0xFFFF
            self.timestamp = (self.timestamp + 160) & 0xFFFFFFFF
            header = struct.pack("!BBHII", 0x80, 0, self.sequence, self.timestamp, self.ssrc)
            payload = self.marker + bytes([0xFF]) * 152
            self.transport.sendto(header + payload, self.remote)

    def count_from(self, marker: str, since: float) -> int:
        wanted = marker.encode().ljust(8, b"\0")[:8]
        return sum(1 for at, seen in self.heard if at >= since and seen == wanted)


# ── the user agent ──────────────────────────────────────────────────────────


class Dialog:
    def __init__(self, call_id: str, local_tag: str, local_uri: str) -> None:
        self.call_id = call_id
        self.local_tag = local_tag
        self.local_uri = local_uri
        self.remote_tag = ""
        self.remote_uri = ""
        self.remote_target = ""
        self.local_cseq = 1
        self.media: Media | None = None


class Agent:
    """One SIP socket, its dialogs and the transactions on it."""

    def __init__(self, name: str, user: str, port: int) -> None:
        self.name = name
        self.user = user
        self.port = port
        self.contact = f"<sip:{user}@{LOCAL_IP}:{port}>"
        self.dialogs: dict[str, Dialog] = {}
        self.transport = None
        self.client: dict[str, asyncio.Queue] = {}
        self.completed: dict[str, Dialog] = {}
        self.answered: dict[tuple[str, str, int], bytes] = {}
        self.unacked: dict[tuple[str, int], asyncio.Event] = {}
        self.requests: asyncio.Queue = asyncio.Queue()
        self.on_request = None  # async (agent, message) -> (code, reason, body)

    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        agent = self

        class Protocol(asyncio.DatagramProtocol):
            def datagram_received(self, data, address):
                if data.strip():
                    asyncio.create_task(agent.received(parse(data)))

        self.transport, _ = await loop.create_datagram_endpoint(
            Protocol, local_addr=(LOCAL_IP, self.port)
        )

    def send(self, data: bytes) -> None:
        self.transport.sendto(data, SIPHON)

    # ── client side ──

    def build(self, method: str, dialog: Dialog, ruri: str, extra: list, body: str,
              branch: str, cseq: int | None = None) -> bytes:
        to = f"<{dialog.remote_uri}>" + (f";tag={dialog.remote_tag}" if dialog.remote_tag else "")
        headers = [
            ("Via", f"SIP/2.0/UDP {LOCAL_IP}:{self.port};branch={branch};rport"),
            ("Max-Forwards", "70"),
            ("From", f"<{dialog.local_uri}>;tag={dialog.local_tag}"),
            ("To", to),
            ("Call-ID", dialog.call_id),
            ("CSeq", f"{cseq if cseq is not None else dialog.local_cseq} {method}"),
            ("Contact", self.contact),
        ] + extra
        if body:
            headers.append(("Content-Type", "application/sdp"))
        return serialise(f"{method} {ruri} SIP/2.0", headers, body)

    async def request(self, method: str, dialog: Dialog, extra: list | None = None,
                      body: str = "", ruri: str | None = None) -> Message:
        """Send a request and return its final response; ACK a 2xx to an INVITE."""
        if method != "ACK":
            dialog.local_cseq += 1
        branch = "z9hG4bK" + token()
        target = ruri or dialog.remote_target or dialog.remote_uri
        data = self.build(method, dialog, target, extra or [], body, branch)
        queue: asyncio.Queue = asyncio.Queue()
        self.client[branch] = queue
        deadline = time.monotonic() + STEP_TIMEOUT
        interval = T1
        provisional = False
        self.send(data)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"{self.name}: no final response to {method} on {dialog.call_id}")
            try:
                response = await asyncio.wait_for(queue.get(), min(interval, remaining))
            except asyncio.TimeoutError:
                # An INVITE that drew a provisional stops retransmitting (§17.1.1.2).
                if not provisional:
                    self.send(data)
                interval = min(interval * 2, T2)
                continue
            if response.status < 200:
                provisional = True
                continue
            if method == "INVITE":
                if 200 <= response.status < 300:
                    if not dialog.remote_tag:
                        dialog.remote_tag = response.tag("To")
                    contact = re.search(r"<([^>]+)>", response.header("Contact"))
                    if contact:
                        dialog.remote_target = contact.group(1)
                    self.ack(dialog, response)
                    # A retransmitted 2xx is ACKed again for as long as the
                    # server may send one (64*T1).
                    self.completed[branch] = dialog
                    asyncio.get_running_loop().call_later(
                        64 * T1, lambda: self.completed.pop(branch, None)
                    )
            self.client.pop(branch, None)
            return response

    def ack(self, dialog: Dialog, response: Message) -> None:
        data = self.build("ACK", dialog, dialog.remote_target or dialog.remote_uri, [], "",
                          "z9hG4bK" + token(), cseq=response.cseq)
        self.send(data)

    # ── server side ──

    def respond(self, message: Message, code: int, reason: str, body: str = "",
                dialog: Dialog | None = None) -> bytes:
        to = message.header("To")
        if dialog is not None and ";tag=" not in to:
            to = f"{to};tag={dialog.local_tag}"
        headers = [(key, value) for key, value in message.headers if key.lower() == "via"]
        headers += [
            ("From", message.header("From")),
            ("To", to),
            ("Call-ID", message.header("Call-ID")),
            ("CSeq", message.header("CSeq")),
        ]
        if message.method in ("INVITE", "SUBSCRIBE", "REFER") and code < 300:
            headers.append(("Contact", self.contact))
        if body:
            headers.append(("Content-Type", "application/sdp"))
        return serialise(f"SIP/2.0 {code} {reason}", headers, body)

    async def received(self, message: Message) -> None:
        if not message.is_request:
            completed = self.completed.get(message.branch())
            if completed is not None:
                if message.method == "INVITE" and 200 <= message.status < 300:
                    self.ack(completed, message)
                return
            queue = self.client.get(message.branch())
            if queue is not None:
                queue.put_nowait(message)
            return
        call_id = message.header("Call-ID")
        if message.method == "ACK":
            event = self.unacked.pop((call_id, message.cseq), None)
            if event is not None:
                event.set()
            return
        key = (call_id, message.branch(), message.cseq)
        if key in self.answered:
            self.send(self.answered[key])
            return
        self.requests.put_nowait(message)
        code, reason, body = await self.on_request(self, message)
        dialog = self.dialogs.get(call_id)
        data = self.respond(message, code, reason, body, dialog)
        self.answered[key] = data
        self.send(data)
        if message.method == "INVITE" and 200 <= code < 300:
            asyncio.create_task(self.until_acked(call_id, message.cseq, data))

    async def until_acked(self, call_id: str, cseq: int, data: bytes) -> None:
        event = asyncio.Event()
        self.unacked[(call_id, cseq)] = event
        interval = T1
        deadline = time.monotonic() + 32
        while time.monotonic() < deadline:
            try:
                await asyncio.wait_for(event.wait(), interval)
                return
            except asyncio.TimeoutError:
                self.send(data)
                interval = min(interval * 2, T2)
        log(f"{self.name}: no ACK for the 2xx to INVITE {cseq} on {call_id}")

    async def wait_request(self, predicate, what: str) -> Message:
        deadline = time.monotonic() + STEP_TIMEOUT
        held: list[Message] = []
        try:
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError(f"{self.name}: no {what} within {STEP_TIMEOUT}s")
                message = await asyncio.wait_for(self.requests.get(), remaining)
                if predicate(message):
                    return message
                held.append(message)
        finally:
            for message in held:
                self.requests.put_nowait(message)

    def accept_dialog(self, message: Message, media: Media) -> Dialog:
        """The UAS half of a new dialog, from its INVITE."""
        dialog = Dialog(message.header("Call-ID"), token(),
                        re.search(r"<([^>]+)>", message.header("To")).group(1))
        dialog.remote_uri = re.search(r"<([^>]+)>", message.header("From")).group(1)
        dialog.remote_tag = message.tag("From")
        contact = re.search(r"<([^>]+)>", message.header("Contact"))
        dialog.remote_target = contact.group(1) if contact else ""
        dialog.media = media
        self.dialogs[dialog.call_id] = dialog
        return dialog


def follow_offer(dialog: Dialog, message: Message) -> str:
    """Point the dialog's RTP where an offer asks, and answer it."""
    address, direction = media_of(message.body)
    media = dialog.media
    if address is not None:
        media.remote = address
    media.sending = direction in ("sendrecv", "recvonly")
    answer = {"sendonly": "recvonly", "recvonly": "sendonly", "inactive": "inactive"}.get(
        direction, "sendrecv"
    )
    return sdp(media.port, answer, version=message.cseq + 1)


async def window(*pairs: tuple[Media, str]) -> list[int]:
    since = time.monotonic()
    await asyncio.sleep(WINDOW_SECS)
    return [media.count_from(marker, since) for media, marker in pairs]


async def run() -> None:
    alice = Agent("alice", "alice", 5071)
    bob = Agent("bob", "bob", 5072)
    carol = Agent("carol", "carol", 5073)
    alice_rtp = Media("ALICE", 40000)
    bob_x_rtp = Media("BOB-X", 40002)
    bob_y_rtp = Media("BOB-Y", 40004)
    carol_rtp = Media("CAROL", 40006)
    for party in (alice, bob, carol, alice_rtp, bob_x_rtp, bob_y_rtp, carol_rtp):
        await party.start()

    seen: dict[str, list[str]] = {"alice": [], "bob": [], "carol": []}

    async def answer(agent: Agent, message: Message):
        seen[agent.name].append(f"{message.method} {message.header('Call-ID')}")
        dialog = agent.dialogs.get(message.header("Call-ID"))
        if message.method == "INVITE":
            if dialog is None:
                media = {"bob": bob_x_rtp, "carol": carol_rtp}.get(agent.name)
                if media is None:
                    return 486, "Busy Here", ""
                dialog = agent.accept_dialog(message, media)
            return 200, "OK", follow_offer(dialog, message)
        if dialog is None:
            return 481, "Call/Transaction Does Not Exist", ""
        if message.method == "BYE":
            if dialog.media is not None:
                dialog.media.remote = None
            return 200, "OK", ""
        if message.method in ("NOTIFY", "INFO", "UPDATE", "OPTIONS"):
            return 200, "OK", ""
        return 405, "Method Not Allowed", ""

    for agent in (alice, bob, carol):
        agent.on_request = answer

    siphon_host = SIPHON[0]

    # 1. Alice calls; Bob's desk phone is connected (call X).
    x_alice = Dialog(f"x-{token()}@{LOCAL_IP}", token(), f"sip:alice@{LOCAL_IP}")
    x_alice.remote_uri = f"sip:adopt-peer@{siphon_host}"
    x_alice.media = alice_rtp
    alice.dialogs[x_alice.call_id] = x_alice
    response = await alice.request("INVITE", x_alice, body=sdp(alice_rtp.port))
    check("alice_answered", response.status == 200, response.start)
    address, _ = media_of(response.body)
    check("alice_answer_names_the_engine", address is not None and address[0] != LOCAL_IP,
          response.body)
    alice_rtp.remote = address
    x_bob = next(iter(bob.dialogs.values()))
    alice_from_bob, bob_from_alice = await window((alice_rtp, "BOB-X"), (bob_x_rtp, "ALICE"))
    check("x_audio_both_ways_before", alice_from_bob >= MINIMUM_PACKETS
          and bob_from_alice >= MINIMUM_PACKETS,
          f"alice heard bob {alice_from_bob}, bob heard alice {bob_from_alice}")

    # 2. Bob holds Alice, then calls the consultation number (call Y).
    response = await bob.request("INVITE", x_bob, body=sdp(bob_x_rtp.port, "sendonly", 2))
    check("hold_answered", response.status == 200, response.start)
    _, direction = media_of(response.body)
    check("hold_answer_is_recvonly", direction in ("recvonly", "inactive"), response.body)
    bob_x_rtp.sending = False

    y_bob = Dialog(f"y-{token()}@{LOCAL_IP}", token(), f"sip:bob@{LOCAL_IP}")
    y_bob.remote_uri = f"sip:adopt-peer-consult@{siphon_host}"
    y_bob.media = bob_y_rtp
    bob.dialogs[y_bob.call_id] = y_bob
    response = await bob.request("INVITE", y_bob, body=sdp(bob_y_rtp.port))
    check("consultation_answered", response.status == 200, response.start)
    bob_y_rtp.remote, _ = media_of(response.body)
    y_carol = next(iter(carol.dialogs.values()))
    bob_from_carol, carol_from_bob = await window((bob_y_rtp, "CAROL"), (carol_rtp, "BOB-Y"))
    check("y_audio_both_ways_before", bob_from_carol >= MINIMUM_PACKETS
          and carol_from_bob >= MINIMUM_PACKETS,
          f"bob heard carol {bob_from_carol}, carol heard bob {carol_from_bob}")

    # 3. Bob REFERs Alice to Carol, replacing his own dialog on Y.
    replaces = (f"{y_bob.call_id}%3Bto-tag%3D{y_bob.remote_tag}"
                f"%3Bfrom-tag%3D{y_bob.local_tag}")
    refer_to = f"<sip:carol@{LOCAL_IP}:{carol.port}?Replaces={replaces}>"
    response = await bob.request("REFER", x_bob, extra=[
        ("Refer-To", refer_to),
        ("Referred-By", f"<sip:bob@{LOCAL_IP}>"),
    ])
    check("refer_accepted", response.status == 202, response.start)

    def final_notify(message: Message) -> bool:
        return (message.method == "NOTIFY" and message.header("Call-ID") == x_bob.call_id
                and "terminated" in message.header("Subscription-State").lower())

    notify = await bob.wait_request(final_notify, "final NOTIFY on X")
    check("final_notify_reports_200", "SIP/2.0 200" in notify.body, notify.body)

    # Carol was re-INVITEd onto the held call's media before that NOTIFY.
    carol_invites = [entry for entry in seen["carol"] if entry == f"INVITE {y_carol.call_id}"]
    check("carol_reinvited_on_her_own_dialog", len(carol_invites) >= 2, json.dumps(seen["carol"]))

    # 4. Bob ends his dialog on X himself; siphon answers it 200.
    response = await bob.request("BYE", x_bob)
    check("parked_referrer_bye_answered_200", response.status == 200, response.start)
    bob_x_rtp.remote = None

    # The application hangs up the consultation channel: Bob's Y leg ends.
    await bob.wait_request(
        lambda message: message.method == "BYE" and message.header("Call-ID") == y_bob.call_id,
        "BYE on the consultation call",
    )
    check("consultation_leg_ended", True)

    # 5. Alice and Carol hear each other through the engine; Bob hears nothing.
    await asyncio.sleep(0.5)
    alice_from_carol, carol_from_alice, bob_from_alice = await window(
        (alice_rtp, "CAROL"), (carol_rtp, "ALICE"), (bob_x_rtp, "ALICE")
    )
    check("alice_hears_carol", alice_from_carol >= MINIMUM_PACKETS, f"{alice_from_carol} packets")
    check("carol_hears_alice", carol_from_alice >= MINIMUM_PACKETS, f"{carol_from_alice} packets")
    check("bob_hears_alice_no_more", bob_from_alice == 0, f"{bob_from_alice} packets")
    stray = [entry for entry in seen["alice"] if not entry.startswith(("INVITE", "BYE"))]
    check("alice_saw_only_reinvites", not stray, json.dumps(seen["alice"]))

    # The transferred call ends normally from Alice's side.
    response = await alice.request("BYE", x_alice)
    check("alice_bye_answered", response.status == 200, response.start)
    await carol.wait_request(
        lambda message: message.method == "BYE" and message.header("Call-ID") == y_carol.call_id,
        "BYE for Carol after Alice hung up",
    )
    check("carol_released_with_alice", True)


def main() -> int:
    try:
        asyncio.run(asyncio.wait_for(run(), 180))
    except SystemExit as stop:
        log(str(stop))
        return 1
    except Exception as error:  # noqa: BLE001 — the exit code is the report
        log(f"case did not complete: {error!r}")
        return 1
    log("all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
