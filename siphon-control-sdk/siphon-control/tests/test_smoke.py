"""Smoke tests for the ``siphon_control`` PyO3 bindings.

Drives the real extension module against an in-process ``websockets`` stub that
speaks the ``siphon-control.v1`` handshake, echoes correlated replies, and can
push events. Covers BOTH connection modes:

* **Inbound-persistent** (``ControlClient``) — the app dials the stub: build a
  client, connect + hello, a command round-trip, a typed ``ControlError`` on an
  error reply, and the ``@client.on_call`` async dispatch.
* **Per-call-connect** (``ControlServer``) — the stub (playing siphon) dials the
  app: the app listens, siphon connects and pushes ``StasisStart``, the
  ``@server.on_call`` handler fires and a ``Call`` verb round-trips.

Run: ``python -m pytest tests/`` (needs ``websockets`` installed).
"""

import asyncio
import contextlib
import json
import time

import pytest
import websockets

from siphon_control import (
    Call,
    ControlClient,
    ControlError,
    ControlServer,
    is_transfer_final,
    transfer_outcome,
)

APP = "ivr-app"
TOKEN = "s3cr3t"
SUBPROTOCOL = "siphon-control.v1"


async def _reply_ok(websocket, frame_id, result):
    await websocket.send(
        json.dumps({"id": frame_id, "type": "reply", "status": "ok", "result": result})
    )


async def _reply_error(websocket, frame_id, code, message, details=None):
    error = {"code": code, "message": message}
    if details is not None:
        error["details"] = details
    await websocket.send(
        json.dumps(
            {
                "id": frame_id,
                "type": "reply",
                "status": "error",
                "error": error,
            }
        )
    )


async def _stub_handler(websocket):
    """A minimal stand-in for siphon's control listener."""
    auth = websocket.request.headers.get("Authorization", "")
    if auth != f"Bearer {TOKEN}":
        await websocket.close(code=1008, reason="unauthorized")
        return

    said_hello = False
    async for message in websocket:
        frame = json.loads(message)
        frame_id = frame.get("id")
        verb = frame.get("verb")

        if not said_hello:
            assert verb == "hello", "first frame must be hello"
            await _reply_ok(
                websocket,
                frame_id,
                {"app": APP, "protocol": 1, "subprotocol": SUBPROTOCOL},
            )
            said_hello = True
            continue

        if verb == "describe":
            await _reply_ok(
                websocket,
                frame_id,
                {"adapters": [{"module": "sip", "verbs": [], "events": []}]},
            )
        elif verb == "boom":
            await _reply_error(websocket, frame_id, "not_found", "no such channel")
        elif verb == "refuse_with_details":
            await _reply_error(
                websocket,
                frame_id,
                "invalid_state",
                "the engine refused the takeover",
                {
                    "verb": "stream_start",
                    "token": "ws-takeover-party-mismatch",
                    "argument": "party",
                },
            )
        elif verb in ("stream_start", "stream_stop"):
            await _reply_error(
                websocket,
                frame_id,
                "unsupported_verb",
                "ws_tee is only supported by the siphon-rtp backend",
            )
        elif verb in ("get_header", "get_var"):
            await _reply_ok(websocket, frame_id, {"value": "203.0.113.7"})
        elif verb == "test_push_stasis":
            await websocket.send(
                json.dumps(
                    {
                        "type": "event",
                        "event": "StasisStart",
                        "channel": "ch1",
                        "app": APP,
                        "call_id": "call-uuid",
                        "sip_call_id": "sipcid@host",
                        "payload": {"source_ip": "203.0.113.7"},
                    }
                )
            )
            await _reply_ok(websocket, frame_id, {})
        elif verb == "registrations" and not (frame.get("args") or {}).get("after"):
            # Two pages: the first names the second by `next`.
            await _reply_ok(
                websocket,
                frame_id,
                {
                    "seq": 41,
                    "instance_epoch": "boot-1",
                    "next": "sip:200@example.com",
                    "registrations": [{"aor": "sip:200@example.com", "contacts": []}],
                },
            )
        elif verb == "registrations":
            assert frame["args"]["after"] == "sip:200@example.com"
            await _reply_ok(
                websocket,
                frame_id,
                {
                    "seq": 45,
                    "next": None,
                    "registrations": [
                        {
                            "aor": "sip:201@example.com",
                            "contacts": [
                                {
                                    "uri": "sip:201@203.0.113.40",
                                    "expires": 600,
                                    "q": 1.0,
                                    "received": "sip:192.0.2.50:41000;transport=tcp",
                                    "transport": "tcp",
                                    "instance": None,
                                    "reg_id": None,
                                    "path": [],
                                    "call_id": "reg-1",
                                    "cseq": 3,
                                    "flow": "none",
                                    "push": {"provider": "fcm", "prid": "ab", "param": None},
                                }
                            ],
                        }
                    ],
                },
            )
        elif verb == "outbound_registrations":
            await _reply_ok(
                websocket,
                frame_id,
                {
                    "seq": 7,
                    "registrations": [
                        {
                            "aor": "sip:trunk@example.net",
                            "registrar": "sip:registrar.example.net",
                            "state": "failed",
                            "expires_in": 0,
                            "failure_count": 2,
                            "status_code": 503,
                        }
                    ],
                },
            )
        elif verb == "test_push_app_event":
            # Application-level: no channel, no call ids.
            await websocket.send(
                json.dumps(
                    {
                        "type": "event",
                        "event": "DialogStateChanged",
                        "app": APP,
                        "payload": {
                            "aor": "sip:201@example.com",
                            "state": "early",
                            "direction": "recipient",
                            "leg_id": "leg-1",
                            "call_id": "b1@host",
                            "local_tag": "phone-tag",
                            "remote_tag": "server-tag",
                            "remote_identity": {
                                "uri": "sip:15550100042@example.com",
                                "display_name": None,
                            },
                        },
                    }
                )
            )
            await _reply_ok(websocket, frame_id, {})
        else:
            await _reply_ok(websocket, frame_id, {"state": "answered"})


@contextlib.asynccontextmanager
async def _serve_stub():
    async with websockets.serve(
        _stub_handler, "127.0.0.1", 0, subprotocols=[SUBPROTOCOL]
    ) as server:
        port = server.sockets[0].getsockname()[1]
        yield f"ws://127.0.0.1:{port}/control/ws"


def test_module_surface():
    assert hasattr(ControlClient, "on_call")
    assert hasattr(ControlClient, "on_app_event")
    assert hasattr(ControlClient, "on_reconnect")
    assert hasattr(ControlServer, "on_call")
    assert hasattr(ControlServer, "serve")
    assert hasattr(ControlServer, "run")
    assert hasattr(Call, "answer")
    assert hasattr(Call, "route")
    # The media / header / REFER verbs that shipped server-side.
    for verb in (
        "play",
        "stop",
        "dtmf",
        "hold",
        "unhold",
        "stream_start",
        "stream_stop",
        "remove_header",
        "accept_refer",
        "reject_refer",
        "complete_refer",
        "bridge",
        "unbridge",
        "answer_anchored",
        "dial",
        "record_start",
        "record_stop",
        "record_add_source",
        "record_remove_source",
        "drop",
        "cancel_dial",
        "fax_receive",
        "fax_send",
        "fax_stop",
    ):
        assert hasattr(Call, verb), f"Call is missing {verb}"
    assert issubclass(ControlError, Exception)


def test_registration_state_verbs():
    assert hasattr(ControlClient, "registrations")
    assert hasattr(ControlClient, "outbound_registrations")

    async def scenario():
        async with _serve_stub() as url:
            client = ControlClient(app=APP, token=TOKEN, url=url)
            await client.connect()

            registrations = await client.registrations()
            assert registrations["seq"] == 41, "the first page's seq is kept"
            assert registrations["instance_epoch"] == "boot-1"
            assert len(registrations["registrations"]) == 2, "both pages are merged"
            assert registrations["next"] is None
            contact = registrations["registrations"][1]["contacts"][0]
            assert contact["received"] == "sip:192.0.2.50:41000;transport=tcp"
            assert contact["cseq"] == 3
            assert contact["flow"] == "none", "an RFC 8599 push binding asleep"
            assert contact["push"] == {"provider": "fcm", "prid": "ab", "param": None}

            outbound = await client.outbound_registrations()
            assert outbound["seq"] == 7
            assert outbound["registrations"][0]["status_code"] == 503

            client.shutdown()

    asyncio.run(scenario())


def test_command_roundtrip_and_typed_error():
    async def scenario():
        async with _serve_stub() as url:
            client = ControlClient(app=APP, token=TOKEN, url=url)
            await client.connect()

            schema = await client.describe()
            assert schema["adapters"][0]["module"] == "sip"

            with pytest.raises(ControlError) as excinfo:
                await client.command("boom", module="sip", target={"channel": "ch1"})
            assert excinfo.value.code == "not_found"

            client.shutdown()

    asyncio.run(scenario())


def test_typed_error_carries_details_token_and_argument():
    async def scenario():
        async with _serve_stub() as url:
            client = ControlClient(app=APP, token=TOKEN, url=url)
            await client.connect()

            with pytest.raises(ControlError) as excinfo:
                await client.command(
                    "refuse_with_details", module="sip", target={"channel": "ch1"}
                )
            error = excinfo.value
            assert error.code == "invalid_state"
            assert error.details == {
                "verb": "stream_start",
                "token": "ws-takeover-party-mismatch",
                "argument": "party",
            }
            assert error.token == "ws-takeover-party-mismatch"
            assert error.argument == "party"

            # A refusal without details carries None in all three.
            with pytest.raises(ControlError) as excinfo:
                await client.command("boom", module="sip", target={"channel": "ch1"})
            assert excinfo.value.details is None
            assert excinfo.value.token is None
            assert excinfo.value.argument is None

            client.shutdown()

    asyncio.run(scenario())


def test_on_call_async_dispatch():
    async def scenario():
        async with _serve_stub() as url:
            client = ControlClient(app=APP, token=TOKEN, url=url)
            fired = asyncio.get_event_loop().create_future()

            @client.on_call
            async def handle(call):
                await call.answer()
                header = await call.get_header("P-Asserted-Identity")
                if not fired.done():
                    fired.set_result((call.channel_id, call.is_reattached, header))

            await client.connect()
            run_task = asyncio.ensure_future(client.run())
            # Let run() install the Python handler bridge before triggering.
            await asyncio.sleep(0.3)
            await client.command("test_push_stasis")

            channel, reattached, header = await asyncio.wait_for(fired, timeout=5)
            assert channel == "ch1"
            assert reattached is False
            assert header == "203.0.113.7"

            client.shutdown()
            with contextlib.suppress(asyncio.CancelledError, asyncio.TimeoutError):
                await asyncio.wait_for(run_task, timeout=5)

    asyncio.run(scenario())


def test_on_app_event_dispatch():
    """An application-level event (no channel) reaches `@client.on_app_event`."""

    async def scenario():
        async with _serve_stub() as url:
            client = ControlClient(app=APP, token=TOKEN, url=url)
            fired = asyncio.get_event_loop().create_future()

            @client.on_app_event
            async def handle(event, payload):
                if not fired.done():
                    fired.set_result((event, payload))

            await client.connect()
            run_task = asyncio.ensure_future(client.run())
            await asyncio.sleep(0.3)
            await client.command("test_push_app_event")

            event, payload = await asyncio.wait_for(fired, timeout=5)
            assert event == "DialogStateChanged"
            assert payload["aor"] == "sip:201@example.com"
            assert payload["state"] == "early"
            assert payload["remote_identity"]["display_name"] is None

            client.shutdown()
            with contextlib.suppress(asyncio.CancelledError, asyncio.TimeoutError):
                await asyncio.wait_for(run_task, timeout=5)

    asyncio.run(scenario())


def test_on_reconnect_names_the_new_boot_epoch():
    """A reconnect reaches `@client.on_reconnect` with the server's boot epoch,
    and `client.instance_epoch` follows the last `hello`."""

    async def scenario():
        connections = 0

        async def handler(websocket):
            nonlocal connections
            connections += 1
            index = connections
            async for message in websocket:
                frame = json.loads(message)
                if frame.get("verb") == "hello":
                    await _reply_ok(
                        websocket,
                        frame["id"],
                        {
                            "app": APP,
                            "protocol": 1,
                            "subprotocol": SUBPROTOCOL,
                            "instance_epoch": f"boot-{index}",
                        },
                    )
                elif frame.get("verb") == "test_drop":
                    await _reply_ok(websocket, frame["id"], {})
                    await websocket.close()
                    return
                else:
                    await _reply_ok(websocket, frame["id"], {})

        async with websockets.serve(
            handler, "127.0.0.1", 0, subprotocols=[SUBPROTOCOL]
        ) as server:
            port = server.sockets[0].getsockname()[1]
            client = ControlClient(
                app=APP,
                token=TOKEN,
                url=f"ws://127.0.0.1:{port}/control/ws",
                reconnect_backoff_ms=50,
            )
            fired = asyncio.get_event_loop().create_future()

            @client.on_reconnect
            async def reconnected(instance_epoch):
                if not fired.done():
                    fired.set_result(instance_epoch)

            await client.connect()
            assert client.instance_epoch == "boot-1"
            run_task = asyncio.ensure_future(client.run())
            await asyncio.sleep(0.3)
            assert not fired.done(), "the first connection is not a reconnect"
            await client.command("test_drop")

            assert await asyncio.wait_for(fired, timeout=5) == "boot-2"
            assert client.instance_epoch == "boot-2"

            client.shutdown()
            with contextlib.suppress(asyncio.CancelledError, asyncio.TimeoutError):
                await asyncio.wait_for(run_task, timeout=5)

    asyncio.run(scenario())


def test_route_verb_roundtrip():
    """`call.route(...)` emits the `route` command and returns the routing result."""

    async def scenario():
        recorded = {}

        async def route_stub(websocket):
            auth = websocket.request.headers.get("Authorization", "")
            if auth != f"Bearer {TOKEN}":
                await websocket.close(code=1008, reason="unauthorized")
                return
            said_hello = False
            async for message in websocket:
                frame = json.loads(message)
                frame_id = frame.get("id")
                verb = frame.get("verb")
                if not said_hello:
                    assert verb == "hello", "first frame must be hello"
                    await _reply_ok(
                        websocket,
                        frame_id,
                        {"app": APP, "protocol": 1, "subprotocol": SUBPROTOCOL},
                    )
                    said_hello = True
                elif verb == "test_push_stasis":
                    await websocket.send(
                        json.dumps(
                            {
                                "type": "event",
                                "event": "StasisStart",
                                "channel": "ch1",
                                "app": APP,
                                "call_id": "call-uuid",
                                "sip_call_id": "sipcid@host",
                                "payload": {},
                            }
                        )
                    )
                    await _reply_ok(websocket, frame_id, {})
                elif verb == "route":
                    recorded["frame"] = frame
                    await _reply_ok(
                        websocket,
                        frame_id,
                        {"channel": "ch1", "state": "routing", "targets": 2},
                    )
                else:
                    await _reply_ok(websocket, frame_id, {"state": "answered"})

        async with websockets.serve(
            route_stub, "127.0.0.1", 0, subprotocols=[SUBPROTOCOL]
        ) as server:
            port = server.sockets[0].getsockname()[1]
            url = f"ws://127.0.0.1:{port}/control/ws"
            client = ControlClient(app=APP, token=TOKEN, url=url)
            done = asyncio.get_event_loop().create_future()

            @client.on_call
            async def handle(call):
                result = await call.route(
                    [
                        "sip:carrier1@gw1",
                        {
                            "uri": "sip:carrier2@gw2",
                            "next_hop": "sip:1.2.3.4:5060",
                            "headers": {"X-Foo": "bar"},
                            "timeout": 30,
                        },
                        {
                            "uri": "sip:carrier3@gw3",
                            "timeout": 6,
                            "reroute_after_progress": True,
                        },
                        {"uri": "sip:carrier4@gw4", "reroute_after_progress": False},
                    ],
                    strategy="sequential",
                    headers={"X-Trace": "abc"},
                )
                # A policy flag that is not a bool is refused before anything
                # is sent, as the server refuses it.
                try:
                    call.route(
                        [{"uri": "sip:carrier5@gw5", "reroute_after_progress": "yes"}]
                    )
                except TypeError as error:
                    recorded["refused"] = str(error)
                if not done.done():
                    done.set_result(result)

            await client.connect()
            run_task = asyncio.ensure_future(client.run())
            await asyncio.sleep(0.3)
            await client.command("test_push_stasis")

            result = await asyncio.wait_for(done, timeout=5)
            assert result == {"channel": "ch1", "state": "routing", "targets": 2}

            frame = recorded["frame"]
            assert frame["module"] == "sip"
            assert frame["verb"] == "route"
            assert frame["target"]["channel"] == "ch1"
            assert frame["args"] == {
                "targets": [
                    "sip:carrier1@gw1",
                    {
                        "uri": "sip:carrier2@gw2",
                        "next_hop": "sip:1.2.3.4:5060",
                        "headers": {"X-Foo": "bar"},
                        "timeout": 30,
                    },
                    {
                        "uri": "sip:carrier3@gw3",
                        "timeout": 6,
                        "reroute_after_progress": True,
                    },
                    # Off is the server's default and stays off the wire, so a
                    # target with nothing else set goes out as a bare URI.
                    "sip:carrier4@gw4",
                ],
                "strategy": "sequential",
                "headers": {"X-Trace": "abc"},
            }
            assert "reroute_after_progress" in recorded.get("refused", ""), recorded

            client.shutdown()
            with contextlib.suppress(asyncio.CancelledError, asyncio.TimeoutError):
                await asyncio.wait_for(run_task, timeout=5)

    asyncio.run(scenario())


def test_media_header_refer_verbs_roundtrip():
    """The media / header / REFER / bridge verbs emit the exact server-side frames."""

    async def scenario():
        recorded = []

        async def verb_stub(websocket):
            auth = websocket.request.headers.get("Authorization", "")
            if auth != f"Bearer {TOKEN}":
                await websocket.close(code=1008, reason="unauthorized")
                return
            said_hello = False
            async for message in websocket:
                frame = json.loads(message)
                frame_id = frame.get("id")
                verb = frame.get("verb")
                if not said_hello:
                    await _reply_ok(
                        websocket,
                        frame_id,
                        {"app": APP, "protocol": 1, "subprotocol": SUBPROTOCOL},
                    )
                    said_hello = True
                elif verb == "test_push_stasis":
                    await websocket.send(
                        json.dumps(
                            {
                                "type": "event",
                                "event": "StasisStart",
                                "channel": "ch1",
                                "app": APP,
                                "call_id": "call-uuid",
                                "sip_call_id": "sipcid@host",
                                "payload": {},
                            }
                        )
                    )
                    await _reply_ok(websocket, frame_id, {})
                else:
                    recorded.append(frame)
                    await _reply_ok(websocket, frame_id, {"channel": "ch1"})

        async with websockets.serve(
            verb_stub, "127.0.0.1", 0, subprotocols=[SUBPROTOCOL]
        ) as server:
            port = server.sockets[0].getsockname()[1]
            url = f"ws://127.0.0.1:{port}/control/ws"
            client = ControlClient(app=APP, token=TOKEN, url=url)
            done = asyncio.get_event_loop().create_future()

            @client.on_call
            async def handle(call):
                await call.play(file="/prompts/welcome.wav", repeat=2)
                await call.play(blob=b"hi", duration_ms=5000)
                # Until stopped: the one non-integer `repeat` the server takes.
                # Anything else is refused locally, before the call is touched.
                await call.play(file="/prompts/hold.wav", repeat="inf")
                with pytest.raises(ValueError):
                    await call.play(file="/prompts/hold.wav", repeat="forever")
                await call.stop()
                await call.dtmf("123#", duration_ms=100, volume_dbm0=-8)
                await call.hold()
                await call.unhold()
                await call.remove_header("X-Foo")
                # The silent teardown: its own verb, with the reason only for
                # the log and the CDR — nothing about it reaches the wire.
                await call.drop()
                await call.drop("no flow claims this number")
                # `ban` goes on the wire only when asked for, as a boolean.
                await call.drop("scanner", ban=True)
                await call.accept_refer(
                    target="sip:c@pbx", next_hop="sip:sbc", mode="terminate"
                )
                await call.reject_refer(603, "Decline")
                # `with` is a Python keyword, so the wire's `with` is passed as
                # `with_channel`; an unset policy is omitted so the server's
                # "hangup" default applies.
                await call.bridge("ch2", on_peer_hangup="hold")
                await call.bridge("ch3")
                await call.unbridge("supervisor took over")
                await call.unbridge()
                # replace_peer: every optional argument reaches the wire
                # under its wire name, and omitted ones stay off it so the
                # server's defaults apply rather than being nulled out.
                await call.replace_peer(
                    "sip:operator@pbx",
                    next_hop="sip:sbc",
                    replace_a_leg=True,
                    profile="ims_to_trunk",
                    timeout=45,
                )
                await call.replace_peer("sip:agent@pbx")
                # The new leg's Contact host and user, on both transfer verbs.
                await call.replace_peer(
                    "sip:colleague@pbx",
                    contact_host="tenant-a.example.com",
                    contact_user="trunk-7",
                )
                await call.accept_refer(contact_host="tenant-a.example.com")
                # adopt_peer: the dialog is named by the `replaces["local"]`
                # TransferRequested reported, by call and leg only; one that
                # lacks either is refused locally, before the server is asked.
                await call.adopt_peer(
                    {"call_actor_id": "call-7", "channel": "ch7", "leg": "b"}
                )
                with pytest.raises(ValueError):
                    await call.adopt_peer({"call_actor_id": "call-7"})
                with pytest.raises(ValueError):
                    await call.adopt_peer({"call_actor_id": "call-7", "leg": "c"})
                # answer_anchored: `anchor` is always on the wire, so calling
                # it with no arguments still means "answer through the media
                # engine on its default profile" rather than a plain answer.
                await call.answer_anchored()
                await call.answer_anchored(
                    profile="voice_ai", ws_uri="wss://ai.test/{call_id}"
                )
                await call.answer_anchored(
                    profile="voice_ai", media_flags={"ws_vad_min_speech_ms": 100}
                )
                # A policy the server would refuse is refused locally instead,
                # before anything touches the two live calls.
                with pytest.raises(ValueError):
                    await call.bridge("ch2", on_peer_hangup="park")
                if not done.done():
                    done.set_result(True)

            await client.connect()
            run_task = asyncio.ensure_future(client.run())
            await asyncio.sleep(0.3)
            await client.command("test_push_stasis")

            await asyncio.wait_for(done, timeout=5)

            by_verb = {frame["verb"]: frame["args"] for frame in recorded}
            assert by_verb["play"] in (
                {"file": "/prompts/welcome.wav", "repeat": 2},
                {"blob": "aGk=", "duration_ms": 5000},
                {"file": "/prompts/hold.wav", "repeat": "inf"},
            )
            # Both play frames were sent (file first, blob second).
            play_args = [frame["args"] for frame in recorded if frame["verb"] == "play"]
            assert play_args[0] == {"file": "/prompts/welcome.wav", "repeat": 2}
            assert play_args[1] == {"blob": "aGk=", "duration_ms": 5000}
            assert play_args[2] == {"file": "/prompts/hold.wav", "repeat": "inf"}
            assert len(play_args) == 3, "the refused repeat never reached the wire"
            assert by_verb["stop"] == {}
            assert by_verb["dtmf"] == {
                "digits": "123#",
                "duration_ms": 100,
                "volume_dbm0": -8,
            }
            assert by_verb["hold"] == {}
            assert by_verb["unhold"] == {}
            assert by_verb["remove_header"] == {"name": "X-Foo"}
            drop_args = [f["args"] for f in recorded if f["verb"] == "drop"]
            assert drop_args[0] == {}
            assert drop_args[1] == {"reason": "no flow claims this number"}
            assert drop_args[2] == {"reason": "scanner", "ban": True}
            first_accept = next(
                f["args"] for f in recorded if f["verb"] == "accept_refer"
            )
            assert first_accept == {
                "target": "sip:c@pbx",
                "next_hop": "sip:sbc",
                "mode": "terminate",
            }
            assert by_verb["reject_refer"] == {"code": 603, "reason": "Decline"}
            bridge_args = [f["args"] for f in recorded if f["verb"] == "bridge"]
            assert bridge_args[0] == {"with": "ch2", "on_peer_hangup": "hold"}
            assert bridge_args[1] == {"with": "ch3"}
            unbridge_args = [f["args"] for f in recorded if f["verb"] == "unbridge"]
            assert unbridge_args[0] == {"reason": "supervisor took over"}
            assert unbridge_args[1] == {}
            replace_args = [
                f["args"] for f in recorded if f["verb"] == "replace_peer"
            ]
            assert replace_args[0] == {
                "target": "sip:operator@pbx",
                "next_hop": "sip:sbc",
                "replace_a_leg": True,
                "profile": "ims_to_trunk",
                "timeout": 45,
            }
            assert replace_args[1] == {"target": "sip:agent@pbx"}
            assert replace_args[2] == {
                "target": "sip:colleague@pbx",
                "contact_host": "tenant-a.example.com",
                "contact_user": "trunk-7",
            }
            accept_args = [
                f["args"] for f in recorded if f["verb"] == "accept_refer"
            ]
            assert accept_args[1] == {"contact_host": "tenant-a.example.com"}
            adopt_args = [f["args"] for f in recorded if f["verb"] == "adopt_peer"]
            assert adopt_args == [{"from": {"call_actor_id": "call-7", "leg": "b"}}]
            answer_args = [f["args"] for f in recorded if f["verb"] == "answer"]
            assert answer_args[0] == {"anchor": True}
            assert answer_args[1] == {
                "anchor": True,
                "profile": "voice_ai",
                "ws_uri": "wss://ai.test/{call_id}",
            }
            assert answer_args[2] == {
                "anchor": True,
                "profile": "voice_ai",
                "media_flags": {"ws_vad_min_speech_ms": 100},
            }
            for frame in recorded:
                assert frame["module"] == "sip"
                assert frame["target"]["channel"] == "ch1"

            client.shutdown()
            with contextlib.suppress(asyncio.CancelledError, asyncio.TimeoutError):
                await asyncio.wait_for(run_task, timeout=5)

    asyncio.run(scenario())


def test_dtmf_event_delivered_to_call():
    """A pushed ChannelDtmfReceived event surfaces via `call.next_event()`."""

    async def scenario():
        async def dtmf_stub(websocket):
            auth = websocket.request.headers.get("Authorization", "")
            if auth != f"Bearer {TOKEN}":
                await websocket.close(code=1008, reason="unauthorized")
                return
            said_hello = False
            async for message in websocket:
                frame = json.loads(message)
                frame_id = frame.get("id")
                verb = frame.get("verb")
                if not said_hello:
                    await _reply_ok(
                        websocket,
                        frame_id,
                        {"app": APP, "protocol": 1, "subprotocol": SUBPROTOCOL},
                    )
                    said_hello = True
                elif verb == "test_push_stasis":
                    await websocket.send(
                        json.dumps(
                            {
                                "type": "event",
                                "event": "StasisStart",
                                "channel": "ch1",
                                "app": APP,
                                "call_id": "call-uuid",
                                "sip_call_id": "sipcid@host",
                                "payload": {},
                            }
                        )
                    )
                    # Immediately follow with a DTMF event for the same channel.
                    await websocket.send(
                        json.dumps(
                            {
                                "type": "event",
                                "event": "ChannelDtmfReceived",
                                "channel": "ch1",
                                "app": APP,
                                "call_id": "call-uuid",
                                "sip_call_id": "sipcid@host",
                                "payload": {
                                    "digit": "5",
                                    "duration_ms": 100,
                                    "volume": -8,
                                    "from_tag": "alice-tag",
                                },
                            }
                        )
                    )
                    await _reply_ok(websocket, frame_id, {})
                else:
                    await _reply_ok(websocket, frame_id, {})

        async with websockets.serve(
            dtmf_stub, "127.0.0.1", 0, subprotocols=[SUBPROTOCOL]
        ) as server:
            port = server.sockets[0].getsockname()[1]
            url = f"ws://127.0.0.1:{port}/control/ws"
            client = ControlClient(app=APP, token=TOKEN, url=url)
            got = asyncio.get_event_loop().create_future()

            @client.on_call
            async def handle(call):
                event = await call.next_event()
                if not got.done():
                    got.set_result(event)

            await client.connect()
            run_task = asyncio.ensure_future(client.run())
            await asyncio.sleep(0.3)
            await client.command("test_push_stasis")

            event = await asyncio.wait_for(got, timeout=5)
            assert event["kind"] == "ChannelDtmfReceived"
            assert event["payload"] == {
                "digit": "5",
                "duration_ms": 100,
                "volume": -8,
                "from_tag": "alice-tag",
            }

            client.shutdown()
            with contextlib.suppress(asyncio.CancelledError, asyncio.TimeoutError):
                await asyncio.wait_for(run_task, timeout=5)

    asyncio.run(scenario())


# ---------------------------------------------------------------------------
# Per-call-connect mode (ControlServer) — siphon dials the app.
# ---------------------------------------------------------------------------


async def _push_stasis(siphon):
    """Push the ownership-conferring StasisStart as siphon's first frame."""
    await siphon.send(
        json.dumps(
            {
                "type": "event",
                "event": "StasisStart",
                "channel": "ch-out",
                "app": APP,
                "call_id": "call-uuid",
                "sip_call_id": "sipcid@out",
                "payload": {"from": "sip:alice@example.com"},
            }
        )
    )


def test_server_mode_on_call_dispatch_and_verb_roundtrip():
    async def scenario():
        server = ControlServer(app=APP, token=TOKEN, bind="127.0.0.1:0")
        # Bind first so the ephemeral port is known before siphon dials in.
        addr = await server.bind()
        assert addr == server.local_addr
        assert addr.startswith("127.0.0.1:")

        fired = asyncio.get_event_loop().create_future()

        @server.on_call
        async def handle(call):
            await call.answer()  # sends a command; resolves on the stub's reply
            if not fired.done():
                fired.set_result((call.channel_id, call.sip_call_id, call.is_reattached))

        serve_task = asyncio.ensure_future(server.serve())
        # Let serve() install the handler bridge and reach the accept loop.
        await asyncio.sleep(0.3)

        # The stub plays siphon: dial the app, present the token + subprotocol.
        uri = f"ws://{addr}/siphon"
        async with websockets.connect(
            uri,
            additional_headers={"Authorization": f"Bearer {TOKEN}"},
            subprotocols=[SUBPROTOCOL],
        ) as siphon:
            await _push_stasis(siphon)

            # The handler's call.answer() sends a command over THIS connection.
            command = json.loads(await asyncio.wait_for(siphon.recv(), timeout=5))
            assert command["type"] == "command"
            assert command["verb"] == "answer"
            assert command["module"] == "sip"
            assert command["target"]["channel"] == "ch-out"
            await siphon.send(
                json.dumps(
                    {
                        "id": command["id"],
                        "type": "reply",
                        "status": "ok",
                        "result": {"state": "answered"},
                    }
                )
            )

            channel, sip_call_id, reattached = await asyncio.wait_for(fired, timeout=5)
            assert channel == "ch-out"
            assert sip_call_id == "sipcid@out"
            assert reattached is False

        serve_task.cancel()
        with contextlib.suppress(asyncio.CancelledError, asyncio.TimeoutError):
            await asyncio.wait_for(serve_task, timeout=5)

    asyncio.run(scenario())


def test_server_mode_rejects_bad_token():
    async def scenario():
        server = ControlServer(app=APP, token=TOKEN, bind="127.0.0.1:0")
        addr = await server.bind()
        serve_task = asyncio.ensure_future(server.serve())
        await asyncio.sleep(0.3)

        uri = f"ws://{addr}/siphon"
        with pytest.raises(websockets.exceptions.InvalidStatus) as excinfo:
            async with websockets.connect(
                uri,
                additional_headers={"Authorization": "Bearer wrong"},
                subprotocols=[SUBPROTOCOL],
            ):
                pass
        assert excinfo.value.response.status_code == 401

        serve_task.cancel()
        with contextlib.suppress(asyncio.CancelledError, asyncio.TimeoutError):
            await asyncio.wait_for(serve_task, timeout=5)

    asyncio.run(scenario())


# ---------------------------------------------------------------------------
# Shutdown behaviour
# ---------------------------------------------------------------------------
#
# The Rust side drives Python from detached tokio tasks that nothing joins: a
# handover is dispatched with `tokio::spawn`, and every awaitable is resolved
# through the asyncio loop captured when `run()` was called. The runtime
# outlives both the loop and the interpreter, so a task waking after the app has
# finished used to re-enter a Python that was no longer there -- as a
# `tokio-rt-worker` panic telling the reader to call `Python::initialize()`,
# printed after the app's own clean exit and easily read as its cause.


def test_module_exposes_close_and_async_context_manager():
    """The deterministic teardown path exists on both connection modes."""
    for cls in (ControlClient, ControlServer):
        assert hasattr(cls, "close"), cls
        assert hasattr(cls, "__aenter__"), cls
        assert hasattr(cls, "__aexit__"), cls


def test_close_stops_dispatching_into_python():
    """After close(), a handover already on the wire is not handed to the handler.

    This is what makes teardown deterministic: an app that closes has nothing in
    flight for the interpreter/loop guards to decline later. The stub keeps
    pushing handovers on a timer, so the events keep arriving after close() —
    the client has to be the thing that stops, not the sender.
    """
    async def scenario():
        pushing = asyncio.Event()

        async def pushing_stub(websocket):
            said_hello = False
            sequence = 0

            async def push_forever():
                nonlocal sequence
                while True:
                    sequence += 1
                    try:
                        await websocket.send(json.dumps({
                            "type": "event", "event": "StasisStart",
                            "channel": f"ch{sequence}", "app": APP,
                            "call_id": f"call-{sequence}",
                            "sip_call_id": f"sip{sequence}@host", "payload": {},
                        }))
                    except Exception:
                        return
                    await asyncio.sleep(0.02)

            async for message in websocket:
                frame = json.loads(message)
                if not said_hello:
                    await _reply_ok(websocket, frame.get("id"), {
                        "app": APP, "protocol": 1, "subprotocol": SUBPROTOCOL,
                    })
                    said_hello = True
                    asyncio.ensure_future(push_forever())
                    pushing.set()
                    continue
                await _reply_ok(websocket, frame.get("id"), {"state": "answered"})

        async with websockets.serve(
            pushing_stub, "127.0.0.1", 0, subprotocols=[SUBPROTOCOL]
        ) as server:
            url = f"ws://127.0.0.1:{server.sockets[0].getsockname()[1]}/control/ws"
            client = ControlClient(app=APP, token=TOKEN, url=url)
            calls = []

            @client.on_call
            async def handle(call):
                calls.append(call.channel_id)

            await client.connect()
            run_task = asyncio.ensure_future(client.run())
            await asyncio.wait_for(pushing.wait(), timeout=5)
            await asyncio.sleep(0.3)
            assert calls, "handler must run while the client is open"

            client.close()
            settled = len(calls)
            await asyncio.sleep(0.3)
            assert len(calls) == settled, "close() must stop dispatching into Python"

            with contextlib.suppress(asyncio.CancelledError, asyncio.TimeoutError):
                await asyncio.wait_for(run_task, timeout=5)

    asyncio.run(scenario())


def test_server_close_stops_dispatching_into_python():
    """After `close()`, a call siphon dials in with is not handed to the
    handler, although `serve()` is still accepting. One dialled in before the
    close is, which is what shows the handler was reachable at all."""

    async def scenario():
        server = ControlServer(app=APP, token=TOKEN, bind="127.0.0.1:0")
        addr = await server.bind()
        calls = []
        first = asyncio.get_event_loop().create_future()

        @server.on_call
        async def handle(call):
            calls.append(call.channel_id)
            if not first.done():
                first.set_result(None)

        serve_task = asyncio.ensure_future(server.serve())
        await asyncio.sleep(0.3)

        async def dial_in():
            return await websockets.connect(
                f"ws://{addr}/siphon",
                additional_headers={"Authorization": f"Bearer {TOKEN}"},
                subprotocols=[SUBPROTOCOL],
            )

        before = await dial_in()
        await _push_stasis(before)
        await asyncio.wait_for(first, timeout=5)
        assert calls == ["ch-out"]

        server.close()
        after = await dial_in()
        await _push_stasis(after)
        await asyncio.sleep(0.3)
        assert calls == ["ch-out"], "close() must stop dispatching into Python"

        await before.close()
        await after.close()
        serve_task.cancel()
        with contextlib.suppress(asyncio.CancelledError, asyncio.TimeoutError):
            await asyncio.wait_for(serve_task, timeout=5)

    asyncio.run(scenario())


def test_async_context_manager_closes_on_exit():
    """`async with` closes on the way out, including when the body raises."""
    async def scenario():
        async with _serve_stub() as url:
            client = ControlClient(app=APP, token=TOKEN, url=url)

            @client.on_call
            async def handle(call):
                pass

            with contextlib.suppress(RuntimeError):
                async with client as entered:
                    assert entered is client
                    await client.connect()
                    run_task = asyncio.ensure_future(client.run())
                    await asyncio.sleep(0.3)
                    raise RuntimeError("the app blew up")

            # __aexit__ closed the client despite the exception, so the
            # connection is gone and a further command has nowhere to go.
            with pytest.raises(ControlError) as excinfo:
                await client.command("test_push_stasis")
            assert "closed" in str(excinfo.value)

            run_task.cancel()
            with contextlib.suppress(asyncio.CancelledError, asyncio.TimeoutError):
                await asyncio.wait_for(run_task, timeout=5)

    asyncio.run(scenario())


def test_shutdown_teardown_is_quiet(capfd):
    """A finished app exits without a traceback, closed or not.

    Handlers still in flight are cancelled when the loop closes; a cancelled
    handler is teardown, not a failure, and printing one traceback per in-flight
    call is the same "the exit reason is buried" problem as the panic. Handovers
    that arrive after the loop is gone are dropped rather than dispatched onto a
    closed loop, which the dependency would report as `RuntimeError: Event loop
    is closed`.
    """
    async def scenario():
        async with _serve_stub() as url:
            client = ControlClient(app=APP, token=TOKEN, url=url)
            entered = asyncio.get_event_loop().create_future()

            @client.on_call
            async def handle(call):
                if not entered.done():
                    entered.set_result(True)
                await asyncio.sleep(60)   # still in flight at teardown

            await client.connect()
            asyncio.ensure_future(client.run())
            await asyncio.sleep(0.3)
            await client.command("test_push_stasis")
            await asyncio.wait_for(entered, timeout=5)

    asyncio.run(scenario())
    # asyncio.run has now cancelled the in-flight handler and closed the loop,
    # but the reaction to that lands on a tokio worker, not on this thread —
    # give it time to print whatever it is going to print. Without this wait the
    # assertions below race past the noise and pass even on the unfixed build.
    time.sleep(1.0)
    err = capfd.readouterr().err
    assert "CancelledError" not in err, err
    assert "Event loop is closed" not in err, err
    assert "panicked" not in err, err


def test_transfer_outcome_helpers():
    """The module-level twins of the Rust client's `CallEvent` helpers.

    `next_event()` hands back a plain dict, so there is no event object to hang
    methods off — but an application still should not have to hardcode the wire
    strings, which is exactly what rots in silence when the event set grows.
    """
    # Exactly one terminal verdict arrives per refer (RFC 3515 §2.4.4), so this
    # is the signal to stop waiting; a 2xx to the REFER is only "accepted for
    # processing" and reaches the app as TransferProgress.
    assert is_transfer_final("TransferCompleted") is True
    assert is_transfer_final("TransferFailed") is True
    assert is_transfer_final("TransferProgress") is False
    assert is_transfer_final("TransferRequested") is False
    assert is_transfer_final("StasisEnd") is False

    completed = transfer_outcome(
        {
            "kind": "TransferCompleted",
            "payload": {"stage": "transferred", "code": 200, "reason": "OK"},
        }
    )
    assert completed == {"stage": "transferred", "code": 200, "reason": "OK"}
    assert transfer_outcome({"kind": "TransferProgress", "payload": {"stage": "accepted"}}) == {
        "stage": "accepted"
    }

    # TransferRequested is an *inbound* REFER somebody else asked for, not a
    # verdict on one of ours — reading it as an outcome would report a transfer
    # this app never started.
    assert transfer_outcome({"kind": "TransferRequested", "payload": {}}) is None
    assert transfer_outcome({"kind": "StasisEnd", "payload": {}}) is None
    assert transfer_outcome({"kind": "TransferFailed"}) is None

    # TransferTimedOut ends a transfer this app *accepted* in mode "controller"
    # and did not report on in time. It is not a verdict on a `refer()`, so
    # neither helper claims it: an app reads its payload off the event itself.
    timed_out = {
        "kind": "TransferTimedOut",
        "payload": {"reason": "timeout", "code": 503, "referrer_leg": "a"},
    }
    assert is_transfer_final(timed_out["kind"]) is False
    assert transfer_outcome(timed_out) is None


def test_originate_verb_roundtrip():
    """`client.originate(...)` emits the module-level `originate` command with the
    exact args the server parses, the session timer among them, and refuses what
    the server would refuse before anything is sent."""

    async def scenario():
        frames = []

        async def originate_stub(websocket):
            auth = websocket.request.headers.get("Authorization", "")
            if auth != f"Bearer {TOKEN}":
                await websocket.close(code=1008, reason="unauthorized")
                return
            said_hello = False
            async for message in websocket:
                frame = json.loads(message)
                frame_id = frame.get("id")
                if not said_hello:
                    assert frame.get("verb") == "hello", "first frame must be hello"
                    await _reply_ok(
                        websocket,
                        frame_id,
                        {"app": APP, "protocol": 1, "subprotocol": SUBPROTOCOL},
                    )
                    said_hello = True
                    continue
                frames.append(frame)
                await _reply_ok(
                    websocket,
                    frame_id,
                    {
                        "channel": frame["args"]["channel"],
                        "call_id": "call-uuid",
                        "sip_call_id": "sipcid@host",
                        "state": "calling",
                    },
                )

        async with websockets.serve(
            originate_stub, "127.0.0.1", 0, subprotocols=[SUBPROTOCOL]
        ) as server:
            port = server.sockets[0].getsockname()[1]
            client = ControlClient(
                app=APP, token=TOKEN, url=f"ws://127.0.0.1:{port}/control/ws"
            )
            await client.connect()

            placed = await client.originate(
                "out-1",
                "sip:1001@pbx.example",
                media=True,
                from_uri="sip:alarm@pbx.example",
                timeout=20,
                session_timer={"expires": 90, "refresher": "UAC"},
            )
            assert placed.channel_id == "out-1"
            assert placed.call_id == "call-uuid"
            assert placed.sip_call_id == "sipcid@host"
            assert placed.payload["state"] == "calling"
            await client.originate(
                "out-2", "sip:1001@pbx.example", sdp="v=0\r\n"
            )
            # Per-call media flags ride an anchored originate as `media_flags`.
            await client.originate(
                "out-6",
                "sip:1001@pbx.example",
                media=True,
                profile="voice_ai",
                media_flags={"echo_cancellation": False, "ws_vad_engine": "Neural"},
            )
            # A key the server does not take, a None, an int for a bool and an
            # offer plan are refused before a frame goes out.
            for media_flags, error in (
                ({"ws_uri": "wss://x.invalid"}, ValueError),
                ({"echo_cancellation": None}, ValueError),
                ({"echo_cancellation": 0}, TypeError),
                ({"ws_vad_engine": "webrtc"}, ValueError),
            ):
                with pytest.raises(error, match="media_flags"):
                    await client.originate(
                        "out-7",
                        "sip:1001@pbx.example",
                        media=True,
                        media_flags=media_flags,
                    )
            with pytest.raises(ValueError, match="media_flags"):
                await client.originate(
                    "out-8",
                    "sip:1001@pbx.example",
                    sdp="v=0\r\n",
                    media_flags={"ws_vad": True},
                )
            # The engine's own offer in the INVITE rides an anchored originate.
            await client.originate(
                "out-9", "sip:1001@pbx.example", media=True, offer="early"
            )
            # An early offer is the engine's: refused beside an offer of your
            # own, and an unknown mode is refused, before a frame goes out.
            with pytest.raises(ValueError, match="offer"):
                await client.originate(
                    "out-10", "sip:1001@pbx.example", sdp="v=0\r\n", offer="early"
                )
            with pytest.raises(ValueError, match="offer"):
                await client.originate(
                    "out-11", "sip:1001@pbx.example", media=True, offer="late"
                )

            # What the server would refuse is refused here, before a frame goes
            # out: a timer siphon cannot run, and a media plan that is not
            # exactly one.
            for session_timer in ({"refresher": "sometimes"}, {"interval": 90}):
                with pytest.raises(ValueError, match="session_timer|refresher"):
                    await client.originate(
                        "out-3",
                        "sip:1001@pbx.example",
                        media=True,
                        session_timer=session_timer,
                    )
            with pytest.raises(ValueError, match="media"):
                await client.originate("out-4", "sip:1001@pbx.example")
            with pytest.raises(ValueError, match="media"):
                await client.originate(
                    "out-5", "sip:1001@pbx.example", media=True, sdp="v=0\r\n"
                )

            assert [frame["args"]["channel"] for frame in frames] == [
                "out-1",
                "out-2",
                "out-6",
                "out-9",
            ]
            assert frames[3]["args"] == {
                "channel": "out-9",
                "to": "sip:1001@pbx.example",
                "media": True,
                "offer": "early",
            }
            assert frames[2]["args"]["media_flags"] == {
                "echo_cancellation": False,
                "ws_vad_engine": "neural",
            }
            first = frames[0]
            assert first["module"] == "sip"
            assert first["verb"] == "originate"
            assert first.get("target") is None
            assert first["args"] == {
                "channel": "out-1",
                "to": "sip:1001@pbx.example",
                "media": True,
                "from": "sip:alarm@pbx.example",
                "timeout": 20,
                "session_timer": {"expires": 90, "refresher": "uac"},
            }
            # No timer asked for: nothing sent, so the configured one runs.
            assert frames[1]["args"] == {
                "channel": "out-2",
                "to": "sip:1001@pbx.example",
                "sdp": "v=0\r\n",
            }

            client.close()

    asyncio.run(scenario())


def test_a_placed_call_hears_its_own_outcome():
    """`client.originate(...)` hands back the `Call` it placed, and that call
    hears every event on its channel: siphon sends no `StasisStart` for a call
    its controller created, so these used to have nowhere to go. The 180 is sent
    ahead of the reply, since a fast one can overtake it."""

    def event(name, payload):
        return json.dumps(
            {
                "type": "event",
                "event": name,
                "channel": "out-1",
                "app": APP,
                "call_id": "call-uuid",
                "sip_call_id": "sipcid@host",
                "payload": payload,
            }
        )

    async def scenario():
        async def originate_stub(websocket):
            said_hello = False
            originates = 0
            async for message in websocket:
                frame = json.loads(message)
                frame_id = frame.get("id")
                if not said_hello:
                    await _reply_ok(
                        websocket,
                        frame_id,
                        {"app": APP, "protocol": 1, "subprotocol": SUBPROTOCOL},
                    )
                    said_hello = True
                elif frame.get("verb") == "originate" and originates > 0:
                    # Later calls ring on: their channels stay live.
                    originates += 1
                    await _reply_ok(websocket, frame_id, {"channel": "out-1"})
                elif frame.get("verb") == "originate":
                    originates += 1
                    await websocket.send(
                        event("ChannelStateChange", {"state": "ringing", "code": 180})
                    )
                    await _reply_ok(
                        websocket,
                        frame_id,
                        {
                            "channel": "out-1",
                            "call_id": "call-uuid",
                            "sip_call_id": "sipcid@host",
                            "state": "calling",
                        },
                    )
                    await websocket.send(
                        event("ChannelStateChange", {"state": "answered", "code": 200})
                    )
                    await websocket.send(event("StasisEnd", {"reason": "bye"}))
                else:
                    await _reply_ok(websocket, frame_id, {})

        async with websockets.serve(
            originate_stub, "127.0.0.1", 0, subprotocols=[SUBPROTOCOL]
        ) as server:
            port = server.sockets[0].getsockname()[1]
            client = ControlClient(
                app=APP, token=TOKEN, url=f"ws://127.0.0.1:{port}/control/ws"
            )
            await client.connect()
            run_task = asyncio.ensure_future(client.run())

            call = await client.originate("out-1", "sip:1001@pbx.example", media=True)
            kinds = []
            while (received := await asyncio.wait_for(call.next_event(), 5)) is not None:
                kinds.append((received["kind"], received["payload"].get("state")))
            assert kinds == [
                ("ChannelStateChange", "ringing"),
                ("ChannelStateChange", "answered"),
                ("StasisEnd", None),
            ]

            # The id is free again once the call ends, and only then.
            again = await client.originate("out-1", "sip:1001@pbx.example", media=True)
            with pytest.raises(ControlError) as raised:
                await client.originate("out-1", "sip:1002@pbx.example", media=True)
            assert raised.value.code == "conflict"
            assert again.channel_id == "out-1"

            client.close()
            run_task.cancel()

    asyncio.run(scenario())


def _verb_stub(verb_names, replies, frames):
    """A stub that records every frame for `verb_names` and answers from `replies`.

    `replies` is called with the recorded frame and returns the reply result.
    """

    async def stub(websocket):
        auth = websocket.request.headers.get("Authorization", "")
        if auth != f"Bearer {TOKEN}":
            await websocket.close(code=1008, reason="unauthorized")
            return
        said_hello = False
        async for message in websocket:
            frame = json.loads(message)
            frame_id = frame.get("id")
            verb = frame.get("verb")
            if not said_hello:
                assert verb == "hello", "first frame must be hello"
                await _reply_ok(
                    websocket,
                    frame_id,
                    {"app": APP, "protocol": 1, "subprotocol": SUBPROTOCOL},
                )
                said_hello = True
            elif verb == "test_push_stasis":
                await websocket.send(
                    json.dumps(
                        {
                            "type": "event",
                            "event": "StasisStart",
                            "channel": "ch1",
                            "app": APP,
                            "call_id": "call-uuid",
                            "sip_call_id": "sipcid@host",
                            "payload": {},
                        }
                    )
                )
                await _reply_ok(websocket, frame_id, {})
            elif verb in verb_names:
                frames.append(frame)
                await _reply_ok(websocket, frame_id, replies(frame))
            else:
                await _reply_ok(websocket, frame_id, {"state": "answered"})

    return stub


def test_dial_verb_roundtrip():
    """`call.dial(...)` emits the `dial` command with the exact target shapes the
    server parses, and refuses an ambiguous target before anything is sent."""

    async def scenario():
        frames = []
        refused = []

        def reply(_frame):
            return {
                "channel": "ch1",
                "state": "dialing",
                "targets": 3,
                "strategy": "sequential",
                "timeout": 20,
            }

        stub = _verb_stub({"dial"}, reply, frames)
        async with websockets.serve(
            stub, "127.0.0.1", 0, subprotocols=[SUBPROTOCOL]
        ) as server:
            port = server.sockets[0].getsockname()[1]
            url = f"ws://127.0.0.1:{port}/control/ws"
            client = ControlClient(app=APP, token=TOKEN, url=url)
            done = asyncio.get_event_loop().create_future()

            @client.on_call
            async def handle(call):
                result = await call.dial(
                    [
                        {"aor": "sip:204@pbx.example"},
                        {
                            "uri": "sip:+15550177@trunk.example",
                            "next_hop": "sip:192.0.2.9:5060",
                            "headers": {"X-Carrier": "a"},
                            "to": "sip:+15550177@trunk.example",
                        },
                    ],
                    strategy="sequential",
                    timeout=20,
                    headers={"X-Trace": "abc"},
                )
                # Nothing else asked for: the server's own parallel / 30 s
                # defaults apply rather than a copy of them pinned here.
                await call.dial([{"uri": "sip:1001@pbx.example"}])
                # Each of these would place a different call than the one that
                # was written down, so each is refused before a frame goes out.
                for bad in (
                    # Ambiguous: the server reads a bare string as a URI, which
                    # reaches none of an AoR's registered contacts.
                    "sip:204@pbx.example",
                    # The server reads `aor` first and ignores the `uri`.
                    {"uri": "sip:1001@pbx.example", "aor": "sip:204@pbx.example"},
                    {"next_hop": "sip:192.0.2.9:5060"},
                    # An AoR branch routes over each contact's captured flow, so
                    # a next_hop beside it is silently dropped server-side.
                    {"aor": "sip:204@pbx.example", "next_hop": "sip:192.0.2.9:5060"},
                ):
                    try:
                        call.dial([bad])
                    except ValueError as error:
                        refused.append(str(error))
                try:
                    call.dial([{"aor": "sip:204@pbx.example"}], strategy="hunt")
                except ValueError as error:
                    refused.append(str(error))
                if not done.done():
                    done.set_result(result)

            await client.connect()
            run_task = asyncio.ensure_future(client.run())
            await asyncio.sleep(0.3)
            await client.command("test_push_stasis")

            result = await asyncio.wait_for(done, timeout=5)
            assert result == {
                "channel": "ch1",
                "targets": 3,
                "strategy": "sequential",
                "timeout": 20,
            }

            first = frames[0]
            assert first["module"] == "sip"
            assert first["verb"] == "dial"
            assert first["target"]["channel"] == "ch1"
            assert first["args"] == {
                "targets": [
                    {"aor": "sip:204@pbx.example"},
                    {
                        "uri": "sip:+15550177@trunk.example",
                        "next_hop": "sip:192.0.2.9:5060",
                        "headers": {"X-Carrier": "a"},
                        "to": "sip:+15550177@trunk.example",
                    },
                ],
                "strategy": "sequential",
                "timeout": 20,
                "headers": {"X-Trace": "abc"},
            }
            # A bare URI target with no overrides goes out as a plain string.
            assert frames[1]["args"] == {"targets": ["sip:1001@pbx.example"]}
            assert len(refused) == 5, refused
            assert "aor" in refused[0] and "uri" in refused[0], refused[0]
            assert "strategy" in refused[4], refused[4]

            client.shutdown()
            with contextlib.suppress(asyncio.CancelledError, asyncio.TimeoutError):
                await asyncio.wait_for(run_task, timeout=5)

    asyncio.run(scenario())


def test_target_route_set_roundtrip():
    """A `dial` or `route` target's `route` goes out as the list it was given,
    topmost first, and the shapes the server would refuse never leave."""

    async def scenario():
        frames = []
        refused = []

        def reply(frame):
            return {"channel": "ch1", "state": frame["verb"], "targets": 1}

        stub = _verb_stub({"dial", "route"}, reply, frames)
        async with websockets.serve(
            stub, "127.0.0.1", 0, subprotocols=[SUBPROTOCOL]
        ) as server:
            port = server.sockets[0].getsockname()[1]
            url = f"ws://127.0.0.1:{port}/control/ws"
            client = ControlClient(app=APP, token=TOKEN, url=url)
            done = asyncio.get_event_loop().create_future()

            @client.on_call
            async def handle(call):
                await call.dial(
                    [
                        {
                            "uri": "sip:+15550100@ims.example.test",
                            "route": [
                                "<sip:term@scscf.example.test;lr;odi=4f1c>",
                                "<sip:edge.example.test;lr>",
                            ],
                        },
                        {
                            "uri": "sip:alice@ims.example.test",
                            "next_hop": "sip:192.0.2.10:5060",
                            "route": ["<sip:scscf.example.test;lr>"],
                        },
                        # An empty route set is no route set.
                        {"uri": "sip:1001@pbx.example", "route": []},
                    ]
                )
                await call.route(
                    [
                        {
                            "uri": "sip:+15550100@ims.example.test",
                            "route": ["<sip:orig@scscf.example.test;lr>"],
                        }
                    ]
                )
                for bad in (
                    # An AoR's branches follow their own binding's Path.
                    {"aor": "sip:204@pbx.example", "route": ["<sip:p.example;lr>"]},
                    # A lone string is not read as a one-entry list.
                    {"uri": "sip:1001@pbx.example", "route": "<sip:p.example;lr>"},
                    {"uri": "sip:1001@pbx.example", "route": [7]},
                ):
                    try:
                        call.dial([bad])
                    except (TypeError, ValueError) as error:
                        refused.append(str(error))
                try:
                    call.route([{"uri": "sip:gw", "route": "<sip:p.example;lr>"}])
                except TypeError as error:
                    refused.append(str(error))
                if not done.done():
                    done.set_result(True)

            await client.connect()
            run_task = asyncio.ensure_future(client.run())
            await asyncio.sleep(0.3)
            await client.command("test_push_stasis")
            await asyncio.wait_for(done, timeout=5)

            assert frames[0]["verb"] == "dial"
            assert frames[0]["args"] == {
                "targets": [
                    {
                        "uri": "sip:+15550100@ims.example.test",
                        "route": [
                            "<sip:term@scscf.example.test;lr;odi=4f1c>",
                            "<sip:edge.example.test;lr>",
                        ],
                    },
                    {
                        "uri": "sip:alice@ims.example.test",
                        "next_hop": "sip:192.0.2.10:5060",
                        "route": ["<sip:scscf.example.test;lr>"],
                    },
                    "sip:1001@pbx.example",
                ]
            }
            assert frames[1]["verb"] == "route"
            assert frames[1]["args"] == {
                "targets": [
                    {
                        "uri": "sip:+15550100@ims.example.test",
                        "route": ["<sip:orig@scscf.example.test;lr>"],
                    }
                ],
                "strategy": "sequential",
            }
            assert len(frames) == 2, frames
            assert len(refused) == 4, refused
            assert "aor" in refused[0] and "route" in refused[0], refused[0]

            client.shutdown()
            with contextlib.suppress(asyncio.CancelledError, asyncio.TimeoutError):
                await asyncio.wait_for(run_task, timeout=5)

    asyncio.run(scenario())


INSTANCE = "<urn:uuid:f81d4fae-7dec-11d0-a765-00a0c91e6bf6>"


def test_binding_selector_roundtrip():
    """`instance` and `reg_id` narrow an `aor` to one registered device on a
    `dial` target and on both transfer verbs, and leave the wire only when
    given; without an `aor`, or a `reg_id` without an `instance`, they are
    refused locally."""

    async def scenario():
        frames = []
        refused = []

        def reply(frame):
            return {"channel": "ch1", "state": frame["verb"], "targets": 1}

        stub = _verb_stub({"dial", "accept_refer", "replace_peer"}, reply, frames)
        async with websockets.serve(
            stub, "127.0.0.1", 0, subprotocols=[SUBPROTOCOL]
        ) as server:
            port = server.sockets[0].getsockname()[1]
            url = f"ws://127.0.0.1:{port}/control/ws"
            client = ControlClient(app=APP, token=TOKEN, url=url)
            done = asyncio.get_event_loop().create_future()

            @client.on_call
            async def handle(call):
                await call.dial(
                    [
                        {"aor": "sip:204@pbx.example", "instance": INSTANCE, "reg_id": 2},
                        {"aor": "sip:205@pbx.example", "instance": INSTANCE},
                    ]
                )
                await call.accept_refer(aor="sip:204@pbx.example", instance=INSTANCE, reg_id=1)
                await call.replace_peer(aor="sip:204@pbx.example", instance=INSTANCE)
                for bad in (
                    {"uri": "sip:204@pbx.example", "instance": INSTANCE},
                    {"aor": "sip:204@pbx.example", "reg_id": 1},
                    {"aor": "sip:204@pbx.example", "instance": INSTANCE, "reg_id": -1},
                ):
                    try:
                        call.dial([bad])
                    except (TypeError, ValueError) as error:
                        refused.append(str(error))
                for verb, kwargs in (
                    ("accept_refer", {"target": "sip:c@pbx", "instance": INSTANCE}),
                    ("replace_peer", {"aor": "sip:204@pbx.example", "reg_id": 1}),
                    ("accept_refer", {"mode": "controller", "instance": INSTANCE}),
                ):
                    try:
                        await getattr(call, verb)(**kwargs)
                    except ValueError as error:
                        refused.append(str(error))
                if not done.done():
                    done.set_result(True)

            await client.connect()
            run_task = asyncio.ensure_future(client.run())
            await asyncio.sleep(0.3)
            await client.command("test_push_stasis")
            await asyncio.wait_for(done, timeout=5)

            assert [frame["verb"] for frame in frames] == [
                "dial",
                "accept_refer",
                "replace_peer",
            ], frames
            assert frames[0]["args"] == {
                "targets": [
                    {"aor": "sip:204@pbx.example", "instance": INSTANCE, "reg_id": 2},
                    {"aor": "sip:205@pbx.example", "instance": INSTANCE},
                ]
            }
            assert frames[1]["args"]["target"] == {
                "aor": "sip:204@pbx.example",
                "instance": INSTANCE,
                "reg_id": 1,
            }
            assert frames[2]["args"]["target"] == {
                "aor": "sip:204@pbx.example",
                "instance": INSTANCE,
            }
            assert len(refused) == 6, refused
            assert all("instance" in message or "reg_id" in message for message in refused[:5]), refused

            client.shutdown()
            with contextlib.suppress(asyncio.CancelledError, asyncio.TimeoutError):
                await asyncio.wait_for(run_task, timeout=5)

    asyncio.run(scenario())


def test_record_verbs_roundtrip():
    """`call.record_start(...)` / `call.record_stop(...)` emit the exact args the
    server parses, and the start's reply carries the id a stop addresses."""

    async def scenario():
        frames = []
        refused = []

        def reply(frame):
            if frame["verb"] == "record_start":
                return {
                    "channel": "ch1",
                    "state": "recording",
                    "recording_id": "rec-1",
                }
            return {
                "channel": "ch1",
                "state": "stopping",
                "recording_id": frame["args"].get("recording_id"),
            }

        stub = _verb_stub({"record_start", "record_stop"}, reply, frames)
        async with websockets.serve(
            stub, "127.0.0.1", 0, subprotocols=[SUBPROTOCOL]
        ) as server:
            port = server.sockets[0].getsockname()[1]
            url = f"ws://127.0.0.1:{port}/control/ws"
            client = ControlClient(app=APP, token=TOKEN, url=url)
            done = asyncio.get_event_loop().create_future()

            @client.on_call
            async def handle(call):
                started = await call.record_start(
                    direction="both",
                    channels="stereo",
                    max_duration_ms=60_000,
                    silence_ms=4_000,
                    path="/var/spool/siphon/greeting.ogg",
                    format="ogg_opus",
                    bitrate_bps=24_000,
                )
                await call.record_stop(recording_id=started["recording_id"])
                await call.record_start()
                await call.record_stop()
                for kwargs in (
                    {"direction": "inbound"},
                    {"channels": "quad"},
                    {"format": "mp3"},
                ):
                    try:
                        call.record_start(**kwargs)
                    except ValueError as error:
                        refused.append(str(error))
                if not done.done():
                    done.set_result(started)

            await client.connect()
            run_task = asyncio.ensure_future(client.run())
            await asyncio.sleep(0.3)
            await client.command("test_push_stasis")

            started = await asyncio.wait_for(done, timeout=5)
            assert started == {"channel": "ch1", "recording_id": "rec-1"}

            assert frames[0]["module"] == "sip"
            assert frames[0]["verb"] == "record_start"
            assert frames[0]["target"]["channel"] == "ch1"
            assert frames[0]["args"] == {
                "direction": "both",
                "channels": "stereo",
                "max_duration_ms": 60_000,
                "silence_ms": 4_000,
                "path": "/var/spool/siphon/greeting.ogg",
                "format": "ogg_opus",
                "bitrate_bps": 24_000,
            }
            assert frames[1]["verb"] == "record_stop"
            assert frames[1]["args"] == {"recording_id": "rec-1"}
            # ingress + mono are the server's defaults, so an unshaped start
            # sends neither and keeps tracking the server it talks to.
            assert frames[2]["args"] == {}
            # Absent, not null — which is what makes the server stop every
            # recording on the call rather than one named `null`.
            assert frames[3]["args"] == {}
            assert len(refused) == 3, refused
            assert "ogg_opus" in refused[2], refused

            client.shutdown()
            with contextlib.suppress(asyncio.CancelledError, asyncio.TimeoutError):
                await asyncio.wait_for(run_task, timeout=5)

    asyncio.run(scenario())


def test_fax_verbs_roundtrip():
    """`call.fax_receive(...)` / `fax_send` / `fax_stop` emit the args the server
    parses, the arm's reply names the fax, and a bad t38 policy is refused locally."""

    async def scenario():
        frames = []
        refused = []

        def reply(frame):
            if frame["verb"] == "fax_stop":
                return {"channel": "ch1", "state": "stopping"}
            return {"channel": "ch1", "fax_id": "fax-1"}

        stub = _verb_stub({"fax_receive", "fax_send", "fax_stop"}, reply, frames)
        async with websockets.serve(
            stub, "127.0.0.1", 0, subprotocols=[SUBPROTOCOL]
        ) as server:
            port = server.sockets[0].getsockname()[1]
            url = f"ws://127.0.0.1:{port}/control/ws"
            client = ControlClient(app=APP, token=TOKEN, url=url)
            done = asyncio.get_event_loop().create_future()

            @client.on_call
            async def handle(call):
                armed = await call.fax_receive(
                    "/var/spool/siphon/fax/in.tif",
                    t38="never",
                    station_id="+00 1 555 0100",
                    ecm=False,
                    max_rate=9600,
                )
                await call.fax_send("/var/spool/siphon/fax/out.tif")
                await call.fax_stop(fax_id=armed["fax_id"])
                await call.fax_stop()
                try:
                    call.fax_receive("/tmp/x.tif", t38="always")
                except ValueError as error:
                    refused.append(str(error))
                if not done.done():
                    done.set_result(armed)

            await client.connect()
            run_task = asyncio.ensure_future(client.run())
            await asyncio.sleep(0.3)
            await client.command("test_push_stasis")

            armed = await asyncio.wait_for(done, timeout=5)
            assert armed == {"channel": "ch1", "fax_id": "fax-1"}

            assert frames[0]["verb"] == "fax_receive"
            assert frames[0]["target"]["channel"] == "ch1"
            assert frames[0]["args"] == {
                "path": "/var/spool/siphon/fax/in.tif",
                "t38": "never",
                "station_id": "+00 1 555 0100",
                "ecm": False,
                "max_rate": 9600,
            }
            # The defaults (t38 prefer, ecm on, no rate cap) stay the server's.
            assert frames[1]["verb"] == "fax_send"
            assert frames[1]["args"] == {"path": "/var/spool/siphon/fax/out.tif"}
            assert frames[2]["verb"] == "fax_stop"
            assert frames[2]["args"] == {"fax_id": "fax-1"}
            assert frames[3]["args"] == {}
            assert len(refused) == 1, refused
            assert "prefer" in refused[0], refused

            client.shutdown()
            with contextlib.suppress(asyncio.CancelledError, asyncio.TimeoutError):
                await asyncio.wait_for(run_task, timeout=5)

    asyncio.run(scenario())


def test_record_source_verbs_roundtrip():
    """`call.record_add_source(...)` / `call.record_remove_source(...)` emit the
    exact args the server parses, and an unknown direction is refused locally."""

    async def scenario():
        frames = []
        refused = []

        def reply(frame):
            state = "added" if frame["verb"] == "record_add_source" else "removing"
            return {"channel": "ch1", "state": state, **frame["args"]}

        stub = _verb_stub({"record_add_source", "record_remove_source"}, reply, frames)
        async with websockets.serve(
            stub, "127.0.0.1", 0, subprotocols=[SUBPROTOCOL]
        ) as server:
            port = server.sockets[0].getsockname()[1]
            url = f"ws://127.0.0.1:{port}/control/ws"
            client = ControlClient(app=APP, token=TOKEN, url=url)
            done = asyncio.get_event_loop().create_future()

            @client.on_call
            async def handle(call):
                await call.record_add_source(
                    "rec-1", "consult", ingress="right", egress="left", owner_egress="mute"
                )
                await call.record_add_source("rec-1", "consult", ingress="left")
                await call.record_remove_source("rec-1", "consult")
                for kwargs in (
                    {"ingress": "both"},
                    {"egress": "centre"},
                    {"ingress": "left", "owner_egress": "drop"},
                ):
                    try:
                        call.record_add_source("rec-1", "consult", **kwargs)
                    except ValueError as error:
                        refused.append(str(error))
                if not done.done():
                    done.set_result(True)

            await client.connect()
            run_task = asyncio.ensure_future(client.run())
            await asyncio.sleep(0.3)
            await client.command("test_push_stasis")
            await asyncio.wait_for(done, timeout=5)

            assert frames[0]["module"] == "sip"
            assert frames[0]["verb"] == "record_add_source"
            assert frames[0]["target"]["channel"] == "ch1"
            assert frames[0]["args"] == {
                "recording_id": "rec-1",
                "source_channel": "consult",
                "ingress": "right",
                "egress": "left",
                "owner_egress": "mute",
            }
            # An unrecorded direction and the default owner egress stay absent.
            assert frames[1]["args"] == {
                "recording_id": "rec-1",
                "source_channel": "consult",
                "ingress": "left",
            }
            assert frames[2]["verb"] == "record_remove_source"
            assert frames[2]["args"] == {"recording_id": "rec-1", "source_channel": "consult"}
            assert len(frames) == 3, frames
            assert len(refused) == 3, refused
            assert "owner_egress" in refused[2], refused

            client.shutdown()
            with contextlib.suppress(asyncio.CancelledError, asyncio.TimeoutError):
                await asyncio.wait_for(run_task, timeout=5)

    asyncio.run(scenario())


def test_bridge_dial_roundtrip():
    """`call.dial(on_answer="bridge", ringback=...)` sends both under the server's
    names, returns the group the server placed, and refuses a ringback on a
    connecting dial before anything is sent."""

    async def scenario():
        frames = []
        refused = []

        def reply(frame):
            if frame["args"].get("on_answer") != "bridge":
                return {"channel": "ch1", "state": "dialing", "targets": 1,
                        "strategy": "parallel", "timeout": 30}
            return {
                "channel": "ch1",
                "state": "dialing",
                "on_answer": "bridge",
                "group_id": "originate-group-1",
                "targets": 1,
                "strategy": "parallel",
                "timeout": 20,
                "total_timeout": 20,
                "ringback": frame["args"].get("ringback", "ringback_eu"),
                "branches": [{
                    "leg_id": "leg-1",
                    "leg_sip_call_id": "b1@host",
                    "target": "sip:204@203.0.113.7:5060",
                    "aor": "sip:204@pbx.example",
                }],
            }

        stub = _verb_stub({"dial"}, reply, frames)
        async with websockets.serve(
            stub, "127.0.0.1", 0, subprotocols=[SUBPROTOCOL]
        ) as server:
            port = server.sockets[0].getsockname()[1]
            url = f"ws://127.0.0.1:{port}/control/ws"
            client = ControlClient(app=APP, token=TOKEN, url=url)
            done = asyncio.get_event_loop().create_future()

            @client.on_call
            async def handle(call):
                result = await call.dial(
                    [{"aor": "sip:204@pbx.example"}],
                    timeout=20,
                    on_answer="bridge",
                    ringback="425/1000,0/4000*inf",
                )
                await call.dial([{"aor": "sip:204@pbx.example"}], on_answer="bridge")
                await call.dial(
                    [{"aor": "sip:204@pbx.example"}], on_answer="bridge", ringback=False
                )
                plain = await call.dial([{"aor": "sip:204@pbx.example"}])
                for kwargs in (
                    {"ringback": True},
                    {"on_answer": "connect", "ringback": "ringback_eu"},
                    {"on_answer": "hunt"},
                ):
                    try:
                        call.dial([{"aor": "sip:204@pbx.example"}], **kwargs)
                    except ValueError as error:
                        refused.append(str(error))
                for ringback in ("", 3):
                    try:
                        call.dial(
                            [{"aor": "sip:204@pbx.example"}],
                            on_answer="bridge",
                            ringback=ringback,
                        )
                    except TypeError as error:
                        refused.append(str(error))
                if not done.done():
                    done.set_result((result, plain))

            await client.connect()
            run_task = asyncio.ensure_future(client.run())
            await asyncio.sleep(0.3)
            await client.command("test_push_stasis")

            result, plain = await asyncio.wait_for(done, timeout=5)
            assert result == {
                "channel": "ch1",
                "targets": 1,
                "strategy": "parallel",
                "timeout": 20,
                "on_answer": "bridge",
                "group_id": "originate-group-1",
                "total_timeout": 20,
                "ringback": "425/1000,0/4000*inf",
                "branches": [{
                    "leg_id": "leg-1",
                    "leg_sip_call_id": "b1@host",
                    "target": "sip:204@203.0.113.7:5060",
                    "aor": "sip:204@pbx.example",
                }],
            }
            # A connecting dial's dict keeps the keys it always had.
            assert plain == {"channel": "ch1", "targets": 1,
                             "strategy": "parallel", "timeout": 30}

            assert frames[0]["args"] == {
                "targets": [{"aor": "sip:204@pbx.example"}],
                "timeout": 20,
                "on_answer": "bridge",
                "ringback": "425/1000,0/4000*inf",
            }
            # No ringback asked for: the server's default tone plays.
            assert frames[1]["args"] == {
                "targets": [{"aor": "sip:204@pbx.example"}],
                "on_answer": "bridge",
            }
            assert frames[2]["args"]["ringback"] is False
            assert "on_answer" not in frames[3]["args"]
            assert len(frames) == 4
            assert len(refused) == 5, refused
            assert "bridge" in refused[0], refused[0]
            assert "on_answer" in refused[2], refused[2]

            client.shutdown()
            with contextlib.suppress(asyncio.CancelledError, asyncio.TimeoutError):
                await asyncio.wait_for(run_task, timeout=5)

    asyncio.run(scenario())


def test_originate_aor_roundtrip():
    """`client.originate(channel, aor=...)` sends `aor` in place of `to` with its
    ring options, resolves to the placed call, and refuses what the server would."""

    async def scenario():
        frames = []

        def reply(frame):
            return {
                "channel": frame["args"]["channel"],
                "group_id": "originate-group-1",
                "aor": "sip:201@example.com",
                "strategy": "sequential",
                "total_timeout": 50,
                "state": "calling",
                "branches": [{
                    "leg_id": "leg-1",
                    "leg_sip_call_id": "b1@host",
                    "target": "sip:201@203.0.113.7:5060",
                    "aor": "sip:201@example.com",
                }],
            }

        stub = _verb_stub({"originate"}, reply, frames)
        async with websockets.serve(
            stub, "127.0.0.1", 0, subprotocols=[SUBPROTOCOL]
        ) as server:
            port = server.sockets[0].getsockname()[1]
            client = ControlClient(
                app=APP, token=TOKEN, url=f"ws://127.0.0.1:{port}/control/ws"
            )
            await client.connect()

            group = await client.originate(
                "wake-201",
                aor="sip:201@example.com",
                media=True,
                from_uri="sip:reception@example.com",
                timeout=25,
                strategy="sequential",
                total_timeout=50,
            )
            # The placed call, bound to the group until a phone answers; the
            # group itself is the reply, as its payload.
            assert group.channel_id == "wake-201"
            assert group.call_id == "originate-group-1"
            assert group.payload == {
                "channel": "wake-201",
                "group_id": "originate-group-1",
                "aor": "sip:201@example.com",
                "strategy": "sequential",
                "total_timeout": 50,
                "state": "calling",
                "branches": [{
                    "leg_id": "leg-1",
                    "leg_sip_call_id": "b1@host",
                    "target": "sip:201@203.0.113.7:5060",
                    "aor": "sip:201@example.com",
                }],
            }

            for kwargs in (
                {"to": "sip:201@example.com", "aor": "sip:201@example.com"},
                {},
                {"to": "sip:201@example.com", "strategy": "parallel"},
                {"to": "sip:201@example.com", "total_timeout": 10},
                {"aor": "sip:201@example.com", "strategy": "hunt"},
            ):
                with pytest.raises(ValueError):
                    await client.originate("wake-202", media=True, **kwargs)

            assert len(frames) == 1
            frame = frames[0]
            assert frame["verb"] == "originate"
            assert frame.get("target") is None
            assert frame["args"] == {
                "channel": "wake-201",
                "aor": "sip:201@example.com",
                "media": True,
                "from": "sip:reception@example.com",
                "timeout": 25,
                "strategy": "sequential",
                "total_timeout": 50,
            }

            client.close()

    asyncio.run(scenario())


def test_stream_verbs_roundtrip():
    """`call.stream_start(...)` / `call.stream_stop(...)` always name the mode on
    the wire, carry a tee's sample rate, and ask for a bridge only when told."""

    async def scenario():
        frames = []
        refused = []

        def reply(frame):
            return {"channel": "ch1", "state": "streaming"}

        stub = _verb_stub({"stream_start", "stream_stop"}, reply, frames)
        async with websockets.serve(
            stub, "127.0.0.1", 0, subprotocols=[SUBPROTOCOL]
        ) as server:
            port = server.sockets[0].getsockname()[1]
            url = f"ws://127.0.0.1:{port}/control/ws"
            client = ControlClient(app=APP, token=TOKEN, url=url)
            done = asyncio.get_event_loop().create_future()

            @client.on_call
            async def handle(call):
                await call.stream_start("wss://ai.example/stream")
                await call.stream_start(
                    "wss://ai.example/stream",
                    direction="caller",
                    channels=1,
                    mode="tee",
                    sample_rate=16_000,
                )
                await call.stream_start("wss://ai.example/agent", mode="bridge")
                await call.stream_start(
                    "wss://ai.example/agent", mode="bridge", profile="voice_ai"
                )
                await call.stream_start(
                    "wss://ai.example/agent",
                    mode="bridge",
                    profile="voice_ai",
                    media_flags={"echo_cancellation": False},
                )
                await call.stream_start(
                    "wss://translate.example/call",
                    mode="split",
                    sample_rate=24_000,
                    offerer_profile="denoise",
                    answerer_profile="denoise",
                )
                await call.stream_start(
                    "wss://ai.example/agent",
                    mode="bridge",
                    metadata={"reason": "breakout", "queue": "q1"},
                )
                await call.stream_stop()
                await call.stream_stop(mode="bridge")
                await call.stream_stop(mode="split")
                await call.stream_start(
                    "wss://asr.example/t", direction="caller", stream_id="transcript"
                )
                await call.stream_stop(stream_id="transcript")
                for kwargs in (
                    {"mode": "takeover"},
                    {"direction": "inbound"},
                    {"channels": 3},
                    # Not an object, and over the 4096-byte bound.
                    {"mode": "bridge", "metadata": ["breakout"]},
                    {"mode": "bridge", "metadata": {"note": "x" * 5000}},
                ):
                    try:
                        call.stream_start("wss://ai.example/stream", **kwargs)
                    except ValueError as error:
                        refused.append(str(error))
                try:
                    call.stream_stop(mode="takeover")
                except ValueError as error:
                    refused.append(str(error))
                try:
                    call.stream_stop(mode="bridge", stream_id="transcript")
                except ValueError as error:
                    refused.append(str(error))
                if not done.done():
                    done.set_result(True)

            await client.connect()
            run_task = asyncio.ensure_future(client.run())
            await asyncio.sleep(0.3)
            await client.command("test_push_stasis")
            await asyncio.wait_for(done, timeout=5)

            for frame in frames:
                assert frame["module"] == "sip"
                assert frame["target"]["channel"] == "ch1"
            assert [frame["verb"] for frame in frames] == [
                "stream_start",
                "stream_start",
                "stream_start",
                "stream_start",
                "stream_start",
                "stream_start",
                "stream_start",
                "stream_stop",
                "stream_stop",
                "stream_stop",
                "stream_start",
                "stream_stop",
            ]
            # A tee and a bridge are opposites, so the plain call names the tee
            # rather than leaning on whatever the server defaults to.
            assert frames[0]["args"] == {
                "ws_uri": "wss://ai.example/stream",
                "mode": "tee",
            }
            assert frames[1]["args"] == {
                "ws_uri": "wss://ai.example/stream",
                "mode": "tee",
                "direction": "caller",
                "channels": 1,
                "sample_rate": 16_000,
            }
            assert frames[2]["args"] == {
                "ws_uri": "wss://ai.example/agent",
                "mode": "bridge",
            }
            assert frames[3]["args"] == {
                "ws_uri": "wss://ai.example/agent",
                "mode": "bridge",
                "profile": "voice_ai",
            }
            assert frames[4]["args"] == {
                "ws_uri": "wss://ai.example/agent",
                "mode": "bridge",
                "profile": "voice_ai",
                "media_flags": {"echo_cancellation": False},
            }
            assert frames[5]["args"] == {
                "ws_uri": "wss://translate.example/call",
                "mode": "split",
                "sample_rate": 24_000,
                "offerer_profile": "denoise",
                "answerer_profile": "denoise",
            }
            # A bridge's metadata goes out as the object itself.
            assert frames[6]["args"] == {
                "ws_uri": "wss://ai.example/agent",
                "mode": "bridge",
                "metadata": {"reason": "breakout", "queue": "q1"},
            }
            assert frames[7]["args"] == {"mode": "tee"}
            assert frames[8]["args"] == {"mode": "bridge"}
            assert frames[9]["args"] == {"mode": "split"}
            # A named tee carries its stream_id on start and on its own stop.
            assert frames[10]["args"] == {
                "ws_uri": "wss://asr.example/t",
                "mode": "tee",
                "direction": "caller",
                "stream_id": "transcript",
            }
            assert frames[11]["args"] == {"mode": "tee", "stream_id": "transcript"}
            # Refused before a frame goes out: nothing past the frames above.
            assert len(refused) == 7, refused
            # The refusal names its size, never the content.
            assert "x" * 50 not in refused[4], refused[4]
            assert "stream_id" in refused[6], refused

            client.shutdown()
            with contextlib.suppress(asyncio.CancelledError, asyncio.TimeoutError):
                await asyncio.wait_for(run_task, timeout=5)

    asyncio.run(scenario())


def test_bridge_party_join_and_prompt_party_roundtrip():
    """`stream_start(party=..., whisper_to=...)`, `mode="join"` and `party=` on
    `play` / `dtmf` / `stop` reach the wire under their own names; a party that
    is not `offerer` or `answerer` raises `ValueError` before a frame goes out."""

    async def scenario():
        frames = []
        refused = []

        def reply(frame):
            return {"channel": "ch1", "state": "bridged"}

        stub = _verb_stub(
            {"stream_start", "stream_stop", "play", "dtmf", "stop"}, reply, frames
        )
        async with websockets.serve(
            stub, "127.0.0.1", 0, subprotocols=[SUBPROTOCOL]
        ) as server:
            port = server.sockets[0].getsockname()[1]
            url = f"ws://127.0.0.1:{port}/control/ws"
            client = ControlClient(app=APP, token=TOKEN, url=url)
            done = asyncio.get_event_loop().create_future()

            @client.on_call
            async def handle(call):
                await call.stream_start(
                    "wss://bot.example.com/s", mode="bridge", party="answerer"
                )
                await call.stream_start("wss://bot.example.com/s", mode="join")
                await call.stream_start(
                    "wss://bot.example.com/s", mode="join", whisper_to="offerer"
                )
                await call.stream_stop(mode="join")
                await call.play(tone="ringback", party="offerer")
                await call.dtmf("5", party="offerer")
                await call.stop(party="offerer")
                await call.stop()
                for name, invoke in (
                    ("party", lambda: call.stream_start("wss://x.invalid/s", mode="bridge", party="callee")),
                    ("whisper_to", lambda: call.stream_start("wss://x.invalid/s", mode="join", whisper_to="both")),
                    ("party", lambda: call.play(tone="ringback", party="caller")),
                    ("party", lambda: call.dtmf("1", party="")),
                    ("party", lambda: call.stop(party="nobody")),
                ):
                    try:
                        invoke()
                    except ValueError as error:
                        refused.append((name, str(error)))
                if not done.done():
                    done.set_result(True)

            await client.connect()
            run_task = asyncio.ensure_future(client.run())
            await asyncio.sleep(0.3)
            await client.command("test_push_stasis")
            await asyncio.wait_for(done, timeout=5)

            assert [frame["verb"] for frame in frames] == [
                "stream_start",
                "stream_start",
                "stream_start",
                "stream_stop",
                "play",
                "dtmf",
                "stop",
                "stop",
            ]
            assert frames[0]["args"] == {
                "ws_uri": "wss://bot.example.com/s",
                "mode": "bridge",
                "party": "answerer",
            }
            assert frames[1]["args"] == {"ws_uri": "wss://bot.example.com/s", "mode": "join"}
            assert frames[2]["args"] == {
                "ws_uri": "wss://bot.example.com/s",
                "mode": "join",
                "whisper_to": "offerer",
            }
            assert frames[3]["args"] == {"mode": "join"}
            assert frames[4]["args"] == {"tone": "ringback", "party": "offerer"}
            assert frames[5]["args"] == {"digits": "5", "party": "offerer"}
            assert frames[6]["args"] == {"party": "offerer"}
            assert frames[7]["args"] == {}
            assert len(refused) == 5, refused
            for name, message in refused:
                assert message.startswith(name), (name, message)

            client.shutdown()
            with contextlib.suppress(asyncio.CancelledError, asyncio.TimeoutError):
                await asyncio.wait_for(run_task, timeout=5)

    asyncio.run(scenario())


# The identity a transfer's new leg presents, as the keyword arguments name it
# and as the wire names it: `from` is a Python keyword, so it is `from_uri` here.
_IDENTITY_KWARGS = {
    "from_uri": "sip:+15550100000@trunk.example.com",
    "from_display": "",
    "p_asserted_identity": "sip:+15550100000@trunk.example.com",
    "privacy": "restricted",
    "headers": {"X-Account": "main"},
}
_IDENTITY_ARGS = {
    "from": "sip:+15550100000@trunk.example.com",
    # An empty display name removes the caller's, so it is sent, not dropped.
    "from_display": "",
    "p_asserted_identity": "sip:+15550100000@trunk.example.com",
    "privacy": "restricted",
    "headers": {"X-Account": "main"},
}


def test_cancel_dial_and_transfer_verbs_roundtrip():
    """`cancel_dial`, `play(repeat=...)`, `accept_refer`, `replace_peer` and
    `complete_refer` emit the exact args the server parses: an AoR target as an
    object, the identity arguments under their wire names, the controller mode
    with its timeout only. What the server would refuse raises `ValueError`
    before a frame goes out."""

    async def scenario():
        frames = []
        verbs = {"cancel_dial", "play", "accept_refer", "replace_peer", "complete_refer"}

        def reply(frame):
            if frame["verb"] == "replace_peer":
                return {"channel": "ch1", "replacement": "dialing"}
            return {"channel": "ch1"}

        stub = _verb_stub(verbs, reply, frames)
        async with websockets.serve(
            stub, "127.0.0.1", 0, subprotocols=[SUBPROTOCOL]
        ) as server:
            port = server.sockets[0].getsockname()[1]
            url = f"ws://127.0.0.1:{port}/control/ws"
            client = ControlClient(app=APP, token=TOKEN, url=url)
            done = asyncio.get_event_loop().create_future()

            async def drive(call):
                # cancel_dial: the reason only when one is given, so the
                # server's `cancelled` applies otherwise.
                await call.cancel_dial()
                await call.cancel_dial("operator_gave_up")
                await call.cancel_dial(reason="timer_ran_out")

                # play: a count goes out as a number, and the one string the
                # server takes goes out as `inf` however it was capitalised.
                await call.play(file="/prompts/hold.wav", repeat=3)
                await call.play(file="/prompts/hold.wav", repeat="inf")
                await call.play(file="/prompts/hold.wav", repeat="INF")
                for repeat in ("forever", "3", "", -1, 1.5, ["inf"]):
                    with pytest.raises(ValueError, match="repeat"):
                        await call.play(file="/prompts/hold.wav", repeat=repeat)

                # accept_refer: nothing named, nothing sent, so the transfer
                # dials what the referrer asked for in the server's own mode.
                await call.accept_refer()
                # An AoR is an object on the wire, where a URI is a string.
                await call.accept_refer(
                    mode="terminate",
                    profile="rtp_passthrough",
                    aor="sip:3001@example.com",
                    **_IDENTITY_KWARGS,
                )
                await call.accept_refer(
                    "sip:3002@198.51.100.7", "sip:edge.example.com", "terminate"
                )
                # The controller mode: the mode, and the timeout only when given.
                await call.accept_refer(mode="controller")
                await call.accept_refer(mode="controller", timeout=30)

                with pytest.raises(ValueError, match="not both"):
                    await call.accept_refer(
                        "sip:3002@198.51.100.7", aor="sip:3001@example.com"
                    )
                # A controller transfer dials no leg, so every argument that
                # shapes one is refused beside it.
                for kwargs in (
                    {"target": "sip:3002@198.51.100.7"},
                    {"aor": "sip:3001@example.com"},
                    {"next_hop": "sip:edge.example.com"},
                    {"profile": "rtp_passthrough"},
                    {"from_uri": "sip:+15550100000@trunk.example.com"},
                    {"from_display": "Main Line"},
                    {"p_asserted_identity": "sip:+15550100000@trunk.example.com"},
                    {"privacy": "restricted"},
                    {"headers": {"X-Account": "main"}},
                ):
                    with pytest.raises(ValueError, match="controller"):
                        await call.accept_refer(mode="controller", timeout=30, **kwargs)
                # ... and the deadline belongs to that mode alone.
                for mode in (None, "terminate", "transparent"):
                    with pytest.raises(ValueError, match="timeout"):
                        await call.accept_refer(mode=mode, timeout=30)
                with pytest.raises(ValueError, match="privacy"):
                    await call.accept_refer(privacy="hidden")

                # replace_peer: the same target and identity arguments.
                replaced = await call.replace_peer(
                    aor="sip:3001@example.com",
                    replace_a_leg=True,
                    profile="rtp_passthrough",
                    timeout=20,
                    **_IDENTITY_KWARGS,
                )
                await call.replace_peer(aor="sip:3001@example.com")
                await call.replace_peer(
                    "sip:3002@198.51.100.7",
                    next_hop="sip:edge.example.com",
                    from_uri="sip:+15550100000@trunk.example.com",
                )
                with pytest.raises(ValueError, match="not both"):
                    await call.replace_peer(
                        "sip:3002@198.51.100.7", aor="sip:3001@example.com"
                    )
                with pytest.raises(ValueError, match="requires a target"):
                    await call.replace_peer()
                with pytest.raises(ValueError, match="privacy"):
                    await call.replace_peer(aor="sip:3001@example.com", privacy="hidden")

                # complete_refer: the reason only when one is given.
                await call.complete_refer(200)
                await call.complete_refer(486, "Busy Here")
                await call.complete_refer(code=503, reason="Service Unavailable")
                return replaced

            @client.on_call
            async def handle(call):
                # A failed expectation above has to fail the test by name, not
                # as a timeout waiting for a handler that already raised.
                try:
                    result = await drive(call)
                except BaseException as error:  # noqa: BLE001
                    if not done.done():
                        done.set_exception(error)
                    return
                if not done.done():
                    done.set_result(result)

            await client.connect()
            run_task = asyncio.ensure_future(client.run())
            await asyncio.sleep(0.3)
            await client.command("test_push_stasis")

            replaced = await asyncio.wait_for(done, timeout=10)
            assert replaced == {"channel": "ch1", "replacement": "dialing"}

            for frame in frames:
                assert frame["module"] == "sip"
                assert frame["target"]["channel"] == "ch1"

            def args_of(verb):
                return [frame["args"] for frame in frames if frame["verb"] == verb]

            assert args_of("cancel_dial") == [
                {},
                {"reason": "operator_gave_up"},
                {"reason": "timer_ran_out"},
            ]
            # Three plays, and none of the six refused ones.
            assert args_of("play") == [
                {"file": "/prompts/hold.wav", "repeat": 3},
                {"file": "/prompts/hold.wav", "repeat": "inf"},
                {"file": "/prompts/hold.wav", "repeat": "inf"},
            ]
            # Five accepts, and none of the fourteen refused ones.
            assert args_of("accept_refer") == [
                {},
                {
                    "target": {"aor": "sip:3001@example.com"},
                    "mode": "terminate",
                    "profile": "rtp_passthrough",
                    **_IDENTITY_ARGS,
                },
                {
                    "target": "sip:3002@198.51.100.7",
                    "next_hop": "sip:edge.example.com",
                    "mode": "terminate",
                },
                {"mode": "controller"},
                {"mode": "controller", "timeout": 30},
            ]
            assert args_of("replace_peer") == [
                {
                    "target": {"aor": "sip:3001@example.com"},
                    "replace_a_leg": True,
                    "profile": "rtp_passthrough",
                    "timeout": 20,
                    **_IDENTITY_ARGS,
                },
                {"target": {"aor": "sip:3001@example.com"}},
                {
                    "target": "sip:3002@198.51.100.7",
                    "next_hop": "sip:edge.example.com",
                    "from": "sip:+15550100000@trunk.example.com",
                },
            ]
            assert args_of("complete_refer") == [
                {"code": 200},
                {"code": 486, "reason": "Busy Here"},
                {"code": 503, "reason": "Service Unavailable"},
            ]
            # Every frame is accounted for above: nothing refused went out.
            assert len(frames) == 3 + 3 + 5 + 3 + 3

            client.shutdown()
            with contextlib.suppress(asyncio.CancelledError, asyncio.TimeoutError):
                await asyncio.wait_for(run_task, timeout=5)

    asyncio.run(scenario())


def test_play_sources_gain_and_number_shaping_roundtrip():
    """`play` names a tone or a URL as its source and a gain in decibels, and
    `accept_refer` / `replace_peer` name how the new leg's numbers are written,
    each under the name the server parses. A second source beside the first, and
    a number argument beside a controller transfer, raise `ValueError` before a
    frame goes out."""

    async def scenario():
        frames = []
        verbs = {"play", "accept_refer", "replace_peer"}
        stub = _verb_stub(verbs, lambda frame: {"channel": "ch1"}, frames)
        async with websockets.serve(
            stub, "127.0.0.1", 0, subprotocols=[SUBPROTOCOL]
        ) as server:
            port = server.sockets[0].getsockname()[1]
            url = f"ws://127.0.0.1:{port}/control/ws"
            client = ControlClient(app=APP, token=TOKEN, url=url)
            done = asyncio.get_event_loop().create_future()

            async def drive(call):
                await call.play(tone="ringback_eu")
                await call.play(
                    url="https://media.example.com/hold.wav",
                    repeat="inf",
                    gain_decibels=-6,
                )
                await call.play(file="/prompts/welcome.wav", gain_decibels=3)
                for kwargs in (
                    {"tone": "ringback_eu", "url": "https://media.example.com/a.wav"},
                    {"file": "/prompts/welcome.wav", "tone": "ringback_eu"},
                    {"db_id": 7, "url": "https://media.example.com/a.wav"},
                    {},
                ):
                    with pytest.raises(ValueError, match="exactly one"):
                        await call.play(**kwargs)

                await call.accept_refer(mode="terminate", number_policy="carrier_e164")
                await call.accept_refer("sip:3002@198.51.100.7", format="national")
                for kwargs in ({"number_policy": "carrier_e164"}, {"format": "e164"}):
                    with pytest.raises(ValueError, match="controller"):
                        await call.accept_refer(mode="controller", **kwargs)

                await call.replace_peer(
                    "sip:3002@198.51.100.7", number_policy="carrier_e164"
                )
                await call.replace_peer(aor="sip:3001@example.com", format="plain")

            @client.on_call
            async def handle(call):
                try:
                    await drive(call)
                except BaseException as error:  # noqa: BLE001
                    if not done.done():
                        done.set_exception(error)
                    return
                if not done.done():
                    done.set_result(None)

            await client.connect()
            run_task = asyncio.ensure_future(client.run())
            await asyncio.sleep(0.3)
            await client.command("test_push_stasis")
            await asyncio.wait_for(done, timeout=10)

            def args_of(verb):
                return [frame["args"] for frame in frames if frame["verb"] == verb]

            assert args_of("play") == [
                {"tone": "ringback_eu"},
                {
                    "url": "https://media.example.com/hold.wav",
                    "repeat": "inf",
                    "gain_decibels": -6,
                },
                {"file": "/prompts/welcome.wav", "gain_decibels": 3},
            ]
            assert args_of("accept_refer") == [
                {"mode": "terminate", "number_policy": "carrier_e164"},
                {"target": "sip:3002@198.51.100.7", "format": "national"},
            ]
            assert args_of("replace_peer") == [
                {"target": "sip:3002@198.51.100.7", "number_policy": "carrier_e164"},
                {"target": {"aor": "sip:3001@example.com"}, "format": "plain"},
            ]
            # Every frame is accounted for above: nothing refused went out.
            assert len(frames) == 3 + 2 + 2

            client.shutdown()
            with contextlib.suppress(asyncio.CancelledError, asyncio.TimeoutError):
                await asyncio.wait_for(run_task, timeout=5)

    asyncio.run(scenario())


def test_transfer_route_set_roundtrip():
    """`route=` on `accept_refer` / `replace_peer` goes out as the `{uri, route}`
    target a `dial` target is, in the order given; none (or an empty list) is a
    bare URI. A route beside `aor=`, with no target, beside a controller
    transfer, or that is not a list of strings raises before a frame goes out."""

    async def scenario():
        frames = []
        verbs = {"accept_refer", "replace_peer"}
        stub = _verb_stub(verbs, lambda frame: {"channel": "ch1"}, frames)
        async with websockets.serve(
            stub, "127.0.0.1", 0, subprotocols=[SUBPROTOCOL]
        ) as server:
            port = server.sockets[0].getsockname()[1]
            url = f"ws://127.0.0.1:{port}/control/ws"
            client = ControlClient(app=APP, token=TOKEN, url=url)
            done = asyncio.get_event_loop().create_future()
            route = [
                "<sip:term@scscf.example.test;lr;odi=4f1c>",
                "<sip:edge.example.test;lr>",
            ]

            async def drive(call):
                await call.accept_refer(
                    "sip:+15550100@ims.example.test", mode="terminate", route=route
                )
                await call.replace_peer(
                    "sip:+15550100@ims.example.test", next_hop="sip:198.51.100.9", route=route
                )
                # An empty route set is no route set.
                await call.accept_refer("sip:+15550100@ims.example.test", route=[])
                await call.replace_peer("sip:+15550100@ims.example.test")
                for verb in (call.accept_refer, call.replace_peer):
                    with pytest.raises(ValueError, match="aor"):
                        await verb(aor="sip:3001@example.com", route=route)
                    with pytest.raises(ValueError, match="route"):
                        await verb(route=route)
                    with pytest.raises(TypeError):
                        await verb("sip:+15550100@ims.example.test", route=route[0])
                    with pytest.raises(TypeError):
                        await verb("sip:+15550100@ims.example.test", route=[7])
                with pytest.raises(ValueError, match="controller"):
                    await call.accept_refer(mode="controller", route=route)

            @client.on_call
            async def handle(call):
                try:
                    await drive(call)
                except BaseException as error:  # noqa: BLE001
                    if not done.done():
                        done.set_exception(error)
                    return
                if not done.done():
                    done.set_result(None)

            await client.connect()
            run_task = asyncio.ensure_future(client.run())
            await asyncio.sleep(0.3)
            await client.command("test_push_stasis")
            await asyncio.wait_for(done, timeout=10)

            def args_of(verb):
                return [frame["args"] for frame in frames if frame["verb"] == verb]

            target = {"uri": "sip:+15550100@ims.example.test", "route": route}
            assert args_of("accept_refer") == [
                {"target": target, "mode": "terminate"},
                {"target": "sip:+15550100@ims.example.test"},
            ]
            assert args_of("replace_peer") == [
                {"target": target, "next_hop": "sip:198.51.100.9"},
                {"target": "sip:+15550100@ims.example.test"},
            ]
            # Nothing refused went out.
            assert len(frames) == 4

            client.shutdown()
            with contextlib.suppress(asyncio.CancelledError, asyncio.TimeoutError):
                await asyncio.wait_for(run_task, timeout=5)

    asyncio.run(scenario())


def test_dial_reroute_after_progress_roundtrip():
    """`reroute_after_progress` goes out on a `dial` target of either form as
    given, `False` included, stays off the wire when not given, and anything but
    a bool raises `TypeError` before anything is sent."""

    async def scenario():
        frames = []
        recorded = {}

        def reply(frame):
            return {"channel": "ch1", "state": "dialing", "targets": 3}

        stub = _verb_stub({"dial"}, reply, frames)
        async with websockets.serve(
            stub, "127.0.0.1", 0, subprotocols=[SUBPROTOCOL]
        ) as server:
            port = server.sockets[0].getsockname()[1]
            url = f"ws://127.0.0.1:{port}/control/ws"
            client = ControlClient(app=APP, token=TOKEN, url=url)
            done = asyncio.get_event_loop().create_future()

            @client.on_call
            async def handle(call):
                await call.dial(
                    [
                        {
                            "uri": "sip:204@pbx.example",
                            "next_hop": "sip:192.0.2.21:5060",
                            "reroute_after_progress": False,
                        },
                        {"aor": "sip:204@pbx.example", "reroute_after_progress": True},
                        {"uri": "sip:204@pbx.example", "reroute_after_progress": None},
                    ],
                    strategy="sequential",
                )
                try:
                    call.dial(
                        [{"uri": "sip:204@pbx.example", "reroute_after_progress": "no"}],
                        strategy="sequential",
                    )
                except TypeError as error:
                    recorded["refused"] = str(error)
                if not done.done():
                    done.set_result(True)

            await client.connect()
            run_task = asyncio.ensure_future(client.run())
            await asyncio.sleep(0.3)
            await client.command("test_push_stasis")
            await asyncio.wait_for(done, timeout=5)

            assert len(frames) == 1, frames
            assert frames[0]["verb"] == "dial"
            assert frames[0]["args"]["targets"] == [
                {
                    "uri": "sip:204@pbx.example",
                    "next_hop": "sip:192.0.2.21:5060",
                    "reroute_after_progress": False,
                },
                {"aor": "sip:204@pbx.example", "reroute_after_progress": True},
                "sip:204@pbx.example",
            ]
            assert "reroute_after_progress" in recorded.get("refused", ""), recorded

            client.shutdown()
            with contextlib.suppress(asyncio.CancelledError, asyncio.TimeoutError):
                await asyncio.wait_for(run_task, timeout=5)

    asyncio.run(scenario())


def test_verify_server_roundtrip():
    """`verify_server` goes out as a bool on a `dial` target of either form and on
    a `route` target, stays off the wire when not given, and anything but a bool
    is refused before a frame is sent."""

    async def scenario():
        frames = []

        def reply(frame):
            return {"channel": "ch1", "state": frame["verb"], "targets": 1}

        stub = _verb_stub({"dial", "route"}, reply, frames)
        async with websockets.serve(
            stub, "127.0.0.1", 0, subprotocols=[SUBPROTOCOL]
        ) as server:
            port = server.sockets[0].getsockname()[1]
            url = f"ws://127.0.0.1:{port}/control/ws"
            client = ControlClient(app=APP, token=TOKEN, url=url)
            done = asyncio.get_event_loop().create_future()
            refused = []

            @client.on_call
            async def handle(call):
                await call.dial(
                    [
                        {"uri": "sip:+15550199@trunk.example.net", "verify_server": True},
                        {"aor": "sip:204@pbx.example", "verify_server": False},
                        {"uri": "sip:1001@pbx.example", "verify_server": None},
                    ]
                )
                await call.route(
                    [{"uri": "sip:+15550100@trunk.example.net", "verify_server": True}]
                )
                try:
                    await call.dial([{"uri": "sip:1001@pbx.example", "verify_server": "yes"}])
                except (TypeError, ValueError) as error:
                    refused.append(str(error))
                if not done.done():
                    done.set_result(True)

            await client.connect()
            run_task = asyncio.ensure_future(client.run())
            await asyncio.sleep(0.3)
            await client.command("test_push_stasis")
            await asyncio.wait_for(done, timeout=5)

            assert frames[0]["verb"] == "dial"
            assert frames[0]["args"]["targets"] == [
                {"uri": "sip:+15550199@trunk.example.net", "verify_server": True},
                {"aor": "sip:204@pbx.example", "verify_server": False},
                "sip:1001@pbx.example",
            ]
            assert frames[1]["verb"] == "route"
            assert frames[1]["args"]["targets"] == [
                {"uri": "sip:+15550100@trunk.example.net", "verify_server": True}
            ]
            assert len(frames) == 2, "a non-bool verify_server must not reach the wire"
            assert refused and "verify_server" in refused[0]

            client.shutdown()
            with contextlib.suppress(asyncio.CancelledError, asyncio.TimeoutError):
                await asyncio.wait_for(run_task, timeout=5)

    asyncio.run(scenario())


def test_contact_host_roundtrip():
    """`contact_host` goes out on a `dial` target of either form, on a `route`
    target and on `originate` (to and aor), and stays off the wire when not given."""

    async def scenario():
        frames = []

        def reply(frame):
            if frame["verb"] == "originate":
                return {
                    "channel": frame["args"]["channel"],
                    "call_id": "call-uuid",
                    "sip_call_id": "sipcid@host",
                    "state": "calling",
                }
            return {"channel": "ch1", "state": frame["verb"], "targets": 1}

        stub = _verb_stub({"dial", "route", "originate"}, reply, frames)
        async with websockets.serve(
            stub, "127.0.0.1", 0, subprotocols=[SUBPROTOCOL]
        ) as server:
            port = server.sockets[0].getsockname()[1]
            url = f"ws://127.0.0.1:{port}/control/ws"
            client = ControlClient(app=APP, token=TOKEN, url=url)
            done = asyncio.get_event_loop().create_future()

            @client.on_call
            async def handle(call):
                await call.dial(
                    [
                        {
                            "uri": "sip:+15550199@trunk.example",
                            "contact_host": "tenant-a.example.com",
                        },
                        {"aor": "sip:204@pbx.example", "contact_host": "203.0.113.5"},
                        {"uri": "sip:1001@pbx.example", "contact_host": None},
                    ]
                )
                await call.route(
                    [
                        {
                            "uri": "sip:+15550100@carrier.example",
                            "contact_host": "tenant-b.example.com",
                        }
                    ]
                )
                if not done.done():
                    done.set_result(True)

            await client.connect()
            run_task = asyncio.ensure_future(client.run())
            await asyncio.sleep(0.3)
            await client.command("test_push_stasis")
            await asyncio.wait_for(done, timeout=5)

            await client.originate(
                "out-1",
                "sip:+15550100@trunk.example",
                sdp="v=0\r\n",
                contact_host="2001:db8::5",
            )
            await client.originate(
                "out-2", aor="sip:201@example.com", media=True, contact_host="tenant-a.example.com"
            )
            await client.originate("out-3", "sip:+15550100@trunk.example", sdp="v=0\r\n")

            assert frames[0]["verb"] == "dial"
            assert frames[0]["args"]["targets"] == [
                {
                    "uri": "sip:+15550199@trunk.example",
                    "contact_host": "tenant-a.example.com",
                },
                {"aor": "sip:204@pbx.example", "contact_host": "203.0.113.5"},
                "sip:1001@pbx.example",
            ]
            assert frames[1]["verb"] == "route"
            assert frames[1]["args"]["targets"] == [
                {
                    "uri": "sip:+15550100@carrier.example",
                    "contact_host": "tenant-b.example.com",
                }
            ]
            originates = [frame["args"] for frame in frames[2:]]
            assert originates[0]["contact_host"] == "2001:db8::5"
            assert originates[1]["aor"] == "sip:201@example.com"
            assert originates[1]["contact_host"] == "tenant-a.example.com"
            assert "contact_host" not in originates[2]

            client.shutdown()
            with contextlib.suppress(asyncio.CancelledError, asyncio.TimeoutError):
                await asyncio.wait_for(run_task, timeout=5)

    asyncio.run(scenario())


def test_dial_target_profile_roundtrip():
    """A `dial` target's `profile` goes out on either form beside the dial's own,
    and a target without one (or with `None`) carries none, inheriting the dial's."""

    async def scenario():
        frames = []

        def reply(frame):
            return {"channel": "ch1", "state": frame["verb"], "targets": 1}

        stub = _verb_stub({"dial"}, reply, frames)
        async with websockets.serve(
            stub, "127.0.0.1", 0, subprotocols=[SUBPROTOCOL]
        ) as server:
            port = server.sockets[0].getsockname()[1]
            url = f"ws://127.0.0.1:{port}/control/ws"
            client = ControlClient(app=APP, token=TOKEN, url=url)
            done = asyncio.get_event_loop().create_future()

            @client.on_call
            async def handle(call):
                await call.dial(
                    [
                        {"uri": "sip:+15550199@trunk.example", "profile": "sdes_srtp"},
                        {"aor": "sip:204@pbx.example", "profile": "latching"},
                        {"uri": "sip:1001@pbx.example", "profile": None},
                    ],
                    profile="rtp_passthrough",
                )
                if not done.done():
                    done.set_result(True)

            await client.connect()
            run_task = asyncio.ensure_future(client.run())
            await asyncio.sleep(0.3)
            await client.command("test_push_stasis")
            await asyncio.wait_for(done, timeout=5)

            assert frames[0]["verb"] == "dial"
            assert frames[0]["args"]["profile"] == "rtp_passthrough"
            assert frames[0]["args"]["targets"] == [
                {"uri": "sip:+15550199@trunk.example", "profile": "sdes_srtp"},
                {"aor": "sip:204@pbx.example", "profile": "latching"},
                "sip:1001@pbx.example",
            ]

            client.shutdown()
            with contextlib.suppress(asyncio.CancelledError, asyncio.TimeoutError):
                await asyncio.wait_for(run_task, timeout=5)

    asyncio.run(scenario())


def test_dial_offer_roundtrip():
    """`offer` goes out on the dial and on either target form by its wire name,
    the reply's `offer` comes back on a bridge dial, and an unknown mode raises
    before anything is sent."""

    async def scenario():
        frames = []

        def reply(frame):
            return {
                "channel": "ch1",
                "state": "dialing",
                "targets": 2,
                "on_answer": "bridge",
                "offer": frame["args"].get("offer", "delayed"),
                "branches": [],
            }

        stub = _verb_stub({"dial"}, reply, frames)
        async with websockets.serve(
            stub, "127.0.0.1", 0, subprotocols=[SUBPROTOCOL]
        ) as server:
            port = server.sockets[0].getsockname()[1]
            url = f"ws://127.0.0.1:{port}/control/ws"
            client = ControlClient(app=APP, token=TOKEN, url=url)
            done = asyncio.get_event_loop().create_future()

            @client.on_call
            async def handle(call):
                with pytest.raises(ValueError):
                    await call.dial(["sip:1@x"], on_answer="bridge", offer="late")
                with pytest.raises(ValueError):
                    await call.dial([{"uri": "sip:1@x", "offer": "late"}], on_answer="bridge")
                dialing = await call.dial(
                    [
                        {"uri": "sip:+15550199@trunk.example", "offer": "early"},
                        {"aor": "sip:204@pbx.example", "offer": "delayed"},
                    ],
                    on_answer="bridge",
                    offer="early",
                )
                if not done.done():
                    done.set_result(dialing)

            await client.connect()
            run_task = asyncio.ensure_future(client.run())
            await asyncio.sleep(0.3)
            await client.command("test_push_stasis")
            dialing = await asyncio.wait_for(done, timeout=5)

            assert len(frames) == 1, "an unknown mode never reaches the wire"
            assert frames[0]["args"]["offer"] == "early"
            assert frames[0]["args"]["targets"] == [
                {"uri": "sip:+15550199@trunk.example", "offer": "early"},
                {"aor": "sip:204@pbx.example", "offer": "delayed"},
            ]
            assert dialing["offer"] == "early"

            client.shutdown()
            with contextlib.suppress(asyncio.CancelledError, asyncio.TimeoutError):
                await asyncio.wait_for(run_task, timeout=5)

    asyncio.run(scenario())


def test_caller_contact_host_roundtrip():
    """The caller side: `contact_host` on answer / answer_with / answer_anchored /
    ring / progress, `caller_contact_host` on dial and route, each only when given."""

    async def scenario():
        frames = []
        verbs = {"answer", "ring", "progress", "dial", "route"}

        def reply(frame):
            return {"channel": "ch1", "state": frame["verb"], "targets": 1}

        stub = _verb_stub(verbs, reply, frames)
        async with websockets.serve(
            stub, "127.0.0.1", 0, subprotocols=[SUBPROTOCOL]
        ) as server:
            port = server.sockets[0].getsockname()[1]
            url = f"ws://127.0.0.1:{port}/control/ws"
            client = ControlClient(app=APP, token=TOKEN, url=url)
            done = asyncio.get_event_loop().create_future()

            @client.on_call
            async def handle(call):
                await call.ring(contact_host="tenant-a.example.com")
                await call.ring("Ringing", contact_host="tenant-a.example.com")
                await call.progress(contact_host="tenant-a.example.com")
                await call.answer(contact_host="tenant-a.example.com")
                await call.answer_with(183, contact_host="2001:db8::5")
                await call.answer_anchored(profile="voice_ai", contact_host="tenant-a.example.com")
                await call.answer()
                await call.dial(
                    [{"uri": "sip:204@pbx.example"}],
                    caller_contact_host="tenant-a.example.com",
                )
                await call.route(
                    ["sip:+15550100@carrier.example"],
                    caller_contact_host="tenant-a.example.com",
                )
                if not done.done():
                    done.set_result(True)

            await client.connect()
            run_task = asyncio.ensure_future(client.run())
            await asyncio.sleep(0.3)
            await client.command("test_push_stasis")
            await asyncio.wait_for(done, timeout=5)

            args = [(frame["verb"], frame["args"]) for frame in frames]
            assert args[0] == ("ring", {"contact_host": "tenant-a.example.com"})
            assert args[1] == (
                "ring",
                {"reason": "Ringing", "contact_host": "tenant-a.example.com"},
            )
            assert args[2] == ("progress", {"contact_host": "tenant-a.example.com"})
            assert args[3] == ("answer", {"contact_host": "tenant-a.example.com"})
            assert args[4] == ("answer", {"code": 183, "contact_host": "2001:db8::5"})
            assert args[5] == (
                "answer",
                {"anchor": True, "profile": "voice_ai", "contact_host": "tenant-a.example.com"},
            )
            assert args[6][0] == "answer" and "contact_host" not in args[6][1]
            assert args[7][0] == "dial"
            assert args[7][1]["caller_contact_host"] == "tenant-a.example.com"
            assert args[8][0] == "route"
            assert args[8][1]["caller_contact_host"] == "tenant-a.example.com"
            assert args[8][1]["targets"] == ["sip:+15550100@carrier.example"]

            client.shutdown()
            with contextlib.suppress(asyncio.CancelledError, asyncio.TimeoutError):
                await asyncio.wait_for(run_task, timeout=5)

    asyncio.run(scenario())


def test_contact_user_roundtrip():
    """`contact_user` goes out on a `dial` target of either form, on a `route`
    target and on `originate` (to and aor), alone or beside `contact_host`, and
    stays off the wire when not given."""

    async def scenario():
        frames = []

        def reply(frame):
            if frame["verb"] == "originate":
                return {
                    "channel": frame["args"]["channel"],
                    "call_id": "call-uuid",
                    "sip_call_id": "sipcid@host",
                    "state": "calling",
                }
            return {"channel": "ch1", "state": frame["verb"], "targets": 1}

        stub = _verb_stub({"dial", "route", "originate"}, reply, frames)
        async with websockets.serve(
            stub, "127.0.0.1", 0, subprotocols=[SUBPROTOCOL]
        ) as server:
            port = server.sockets[0].getsockname()[1]
            url = f"ws://127.0.0.1:{port}/control/ws"
            client = ControlClient(app=APP, token=TOKEN, url=url)
            done = asyncio.get_event_loop().create_future()

            @client.on_call
            async def handle(call):
                await call.dial(
                    [
                        {"uri": "sip:+15550199@trunk.example", "contact_user": "trunk-7"},
                        {
                            "aor": "sip:204@pbx.example",
                            "contact_host": "sbc.example.net",
                            "contact_user": "trunk-7",
                        },
                        {"uri": "sip:1001@pbx.example", "contact_user": None},
                    ]
                )
                await call.route(
                    [
                        {"uri": "sip:+15550100@carrier.example", "contact_user": "trunk-7"},
                        {
                            "uri": "sip:+15550101@carrier.example",
                            "contact_host": "sbc.example.net",
                            "contact_user": "trunk-8",
                        },
                    ]
                )
                if not done.done():
                    done.set_result(True)

            await client.connect()
            run_task = asyncio.ensure_future(client.run())
            await asyncio.sleep(0.3)
            await client.command("test_push_stasis")
            await asyncio.wait_for(done, timeout=5)

            await client.originate(
                "out-1",
                "sip:+15550100@trunk.example",
                sdp="v=0\r\n",
                contact_user="trunk-7",
            )
            await client.originate(
                "out-2",
                aor="sip:201@example.com",
                media=True,
                contact_host="sbc.example.net",
                contact_user="trunk-7",
            )
            await client.originate("out-3", "sip:+15550100@trunk.example", sdp="v=0\r\n")

            assert frames[0]["verb"] == "dial"
            assert frames[0]["args"]["targets"] == [
                {"uri": "sip:+15550199@trunk.example", "contact_user": "trunk-7"},
                {
                    "aor": "sip:204@pbx.example",
                    "contact_host": "sbc.example.net",
                    "contact_user": "trunk-7",
                },
                "sip:1001@pbx.example",
            ]
            assert frames[1]["verb"] == "route"
            assert frames[1]["args"]["targets"] == [
                {"uri": "sip:+15550100@carrier.example", "contact_user": "trunk-7"},
                {
                    "uri": "sip:+15550101@carrier.example",
                    "contact_host": "sbc.example.net",
                    "contact_user": "trunk-8",
                },
            ]
            originates = [frame["args"] for frame in frames[2:]]
            assert originates[0]["contact_user"] == "trunk-7"
            assert "contact_host" not in originates[0]
            assert originates[1]["aor"] == "sip:201@example.com"
            assert originates[1]["contact_host"] == "sbc.example.net"
            assert originates[1]["contact_user"] == "trunk-7"
            assert "contact_user" not in originates[2]

            client.shutdown()
            with contextlib.suppress(asyncio.CancelledError, asyncio.TimeoutError):
                await asyncio.wait_for(run_task, timeout=5)

    asyncio.run(scenario())


def test_caller_contact_user_roundtrip():
    """The caller side: `contact_user` on answer / answer_with / answer_anchored /
    ring / progress, `caller_contact_user` on dial and route, alone or beside the
    host, each only when given."""

    async def scenario():
        frames = []
        verbs = {"answer", "ring", "progress", "dial", "route"}

        def reply(frame):
            return {"channel": "ch1", "state": frame["verb"], "targets": 1}

        stub = _verb_stub(verbs, reply, frames)
        async with websockets.serve(
            stub, "127.0.0.1", 0, subprotocols=[SUBPROTOCOL]
        ) as server:
            port = server.sockets[0].getsockname()[1]
            url = f"ws://127.0.0.1:{port}/control/ws"
            client = ControlClient(app=APP, token=TOKEN, url=url)
            done = asyncio.get_event_loop().create_future()

            @client.on_call
            async def handle(call):
                await call.ring(contact_user="trunk-7")
                await call.ring(
                    "Ringing", contact_host="sbc.example.net", contact_user="trunk-7"
                )
                await call.progress(contact_user="trunk-7")
                await call.answer(contact_user="trunk-7")
                await call.answer_with(
                    183, contact_host="sbc.example.net", contact_user="trunk-7"
                )
                await call.answer_anchored(profile="voice_ai", contact_user="trunk-7")
                await call.answer()
                await call.dial(
                    [{"uri": "sip:204@pbx.example"}],
                    caller_contact_user="trunk-7",
                )
                await call.route(
                    ["sip:+15550100@carrier.example"],
                    caller_contact_host="sbc.example.net",
                    caller_contact_user="trunk-7",
                )
                await call.route(["sip:+15550100@carrier.example"])
                if not done.done():
                    done.set_result(True)

            await client.connect()
            run_task = asyncio.ensure_future(client.run())
            await asyncio.sleep(0.3)
            await client.command("test_push_stasis")
            await asyncio.wait_for(done, timeout=5)

            args = [(frame["verb"], frame["args"]) for frame in frames]
            assert args[0] == ("ring", {"contact_user": "trunk-7"})
            assert args[1] == (
                "ring",
                {
                    "reason": "Ringing",
                    "contact_host": "sbc.example.net",
                    "contact_user": "trunk-7",
                },
            )
            assert args[2] == ("progress", {"contact_user": "trunk-7"})
            assert args[3] == ("answer", {"contact_user": "trunk-7"})
            assert args[4] == (
                "answer",
                {"code": 183, "contact_host": "sbc.example.net", "contact_user": "trunk-7"},
            )
            assert args[5] == (
                "answer",
                {"anchor": True, "profile": "voice_ai", "contact_user": "trunk-7"},
            )
            assert args[6][0] == "answer" and "contact_user" not in args[6][1]
            assert args[7][0] == "dial"
            assert args[7][1]["caller_contact_user"] == "trunk-7"
            assert "caller_contact_host" not in args[7][1]
            assert args[8][0] == "route"
            assert args[8][1]["caller_contact_host"] == "sbc.example.net"
            assert args[8][1]["caller_contact_user"] == "trunk-7"
            assert args[9][0] == "route"
            assert "caller_contact_user" not in args[9][1]

            client.shutdown()
            with contextlib.suppress(asyncio.CancelledError, asyncio.TimeoutError):
                await asyncio.wait_for(run_task, timeout=5)

    asyncio.run(scenario())


def test_gateway_group_roundtrip():
    """`gateway_group` goes out on a `dial` `{uri}` target, as the dial-level
    default, on `originate` and on `accept_refer` / `replace_peer`. On an `aor`
    target or beside `next_hop` it raises before a frame goes out."""

    async def scenario():
        frames = []

        def reply(frame):
            if frame["verb"] == "originate":
                return {
                    "channel": frame["args"]["channel"],
                    "call_id": "call-uuid",
                    "sip_call_id": "sipcid@host",
                    "state": "calling",
                }
            return {"channel": "ch1", "state": frame["verb"], "targets": 1}

        verbs = {"dial", "originate", "accept_refer", "replace_peer"}
        stub = _verb_stub(verbs, reply, frames)
        async with websockets.serve(
            stub, "127.0.0.1", 0, subprotocols=[SUBPROTOCOL]
        ) as server:
            port = server.sockets[0].getsockname()[1]
            url = f"ws://127.0.0.1:{port}/control/ws"
            client = ControlClient(app=APP, token=TOKEN, url=url)
            done = asyncio.get_event_loop().create_future()

            async def drive(call):
                await call.dial(
                    [
                        {"uri": "sip:+15550199@trunk.example", "gateway_group": "trunk-b"},
                        {"uri": "sip:+15550100@trunk.example"},
                    ],
                    gateway_group="trunk-a",
                )
                with pytest.raises(ValueError, match="gateway_group"):
                    await call.dial([{"aor": "sip:204@pbx.example", "gateway_group": "trunk-b"}])
                with pytest.raises(ValueError, match="gateway_group"):
                    await call.dial(
                        [
                            {
                                "uri": "sip:+15550199@trunk.example",
                                "gateway_group": "trunk-b",
                                "next_hop": "sip:198.51.100.9",
                            }
                        ]
                    )
                await call.accept_refer(
                    "sip:+15550100@trunk.example", mode="terminate", gateway_group="trunk-b"
                )
                await call.replace_peer("sip:+15550100@trunk.example", gateway_group="trunk-b")

            @client.on_call
            async def handle(call):
                try:
                    await drive(call)
                except BaseException as error:  # noqa: BLE001
                    if not done.done():
                        done.set_exception(error)
                    return
                if not done.done():
                    done.set_result(None)

            await client.connect()
            run_task = asyncio.ensure_future(client.run())
            await asyncio.sleep(0.3)
            await client.command("test_push_stasis")
            await asyncio.wait_for(done, timeout=10)

            await client.originate(
                "out-1", "sip:+15550100@trunk.example", sdp="v=0\r\n", gateway_group="trunk-b"
            )
            with pytest.raises(ValueError, match="gateway_group"):
                await client.originate(
                    "out-2", aor="sip:201@example.com", media=True, gateway_group="trunk-b"
                )
            with pytest.raises(ValueError, match="gateway_group"):
                await client.originate(
                    "out-3",
                    "sip:+15550100@trunk.example",
                    sdp="v=0\r\n",
                    next_hop="sip:198.51.100.9",
                    gateway_group="trunk-b",
                )

            def args_of(verb):
                return [frame["args"] for frame in frames if frame["verb"] == verb]

            assert args_of("dial") == [
                {
                    "targets": [
                        {"uri": "sip:+15550199@trunk.example", "gateway_group": "trunk-b"},
                        "sip:+15550100@trunk.example",
                    ],
                    "gateway_group": "trunk-a",
                }
            ]
            assert args_of("accept_refer") == [
                {
                    "target": "sip:+15550100@trunk.example",
                    "mode": "terminate",
                    "gateway_group": "trunk-b",
                }
            ]
            assert args_of("replace_peer") == [
                {"target": "sip:+15550100@trunk.example", "gateway_group": "trunk-b"}
            ]
            originates = args_of("originate")
            assert len(originates) == 1
            assert originates[0]["gateway_group"] == "trunk-b"

            client.shutdown()
            with contextlib.suppress(asyncio.CancelledError, asyncio.TimeoutError):
                await asyncio.wait_for(run_task, timeout=5)

    asyncio.run(scenario())


def test_credentials_roundtrip():
    """`credentials` goes out on a `dial` `{uri}` target (a `Credentials` or a
    dict), as the dial-level default, on `originate` and on `accept_refer` /
    `replace_peer`. On an `aor` target it raises before a frame goes out, and
    neither its `repr()` nor any error shows the password."""
    from siphon_control import Credentials

    secret = "leg-secret-password"
    account = Credentials("org-7", secret, realm="carrier.example")
    assert secret not in repr(account)
    assert account.username == "org-7"
    assert account.realm == "carrier.example"
    with pytest.raises(ValueError, match="password") as refused:
        Credentials("org-7", "")
    assert secret not in str(refused.value)

    async def scenario():
        frames = []

        def reply(frame):
            if frame["verb"] == "originate":
                return {
                    "channel": frame["args"]["channel"],
                    "call_id": "call-uuid",
                    "sip_call_id": "sipcid@host",
                    "state": "calling",
                }
            return {"channel": "ch1", "state": frame["verb"], "targets": 1}

        verbs = {"dial", "originate", "accept_refer", "replace_peer"}
        stub = _verb_stub(verbs, reply, frames)
        async with websockets.serve(
            stub, "127.0.0.1", 0, subprotocols=[SUBPROTOCOL]
        ) as server:
            port = server.sockets[0].getsockname()[1]
            url = f"ws://127.0.0.1:{port}/control/ws"
            client = ControlClient(app=APP, token=TOKEN, url=url)
            done = asyncio.get_event_loop().create_future()

            async def drive(call):
                await call.dial(
                    [
                        {
                            "uri": "sip:+15550199@carrier.example",
                            "next_hop": "sip:198.51.100.9",
                            "credentials": account,
                        },
                        {"uri": "sip:+15550100@carrier.example"},
                    ],
                    credentials={"username": "org-8", "password": secret},
                )
                with pytest.raises(ValueError, match="credentials") as refused:
                    await call.dial([{"aor": "sip:204@pbx.example", "credentials": account}])
                assert secret not in str(refused.value)
                with pytest.raises(TypeError, match="credentials") as refused:
                    await call.dial([{"uri": "sip:+15550199@carrier.example", "credentials": secret}])
                assert secret not in str(refused.value)
                await call.accept_refer(
                    "sip:+15550100@carrier.example", mode="terminate", credentials=account
                )
                with pytest.raises(ValueError, match="controller"):
                    await call.accept_refer(mode="controller", credentials=account)
                await call.replace_peer("sip:+15550100@carrier.example", credentials=account)

            @client.on_call
            async def handle(call):
                try:
                    await drive(call)
                except BaseException as error:  # noqa: BLE001
                    if not done.done():
                        done.set_exception(error)
                    return
                if not done.done():
                    done.set_result(None)

            await client.connect()
            run_task = asyncio.ensure_future(client.run())
            await asyncio.sleep(0.3)
            await client.command("test_push_stasis")
            await asyncio.wait_for(done, timeout=10)

            await client.originate(
                "out-1", "sip:+15550100@carrier.example", sdp="v=0\r\n", credentials=account
            )
            with pytest.raises(ValueError, match="credentials") as refused:
                await client.originate(
                    "out-2", aor="sip:201@example.com", media=True, credentials=account
                )
            assert secret not in str(refused.value)

            def args_of(verb):
                return [frame["args"] for frame in frames if frame["verb"] == verb]

            wire_account = {
                "username": "org-7",
                "password": secret,
                "realm": "carrier.example",
            }
            assert args_of("dial") == [
                {
                    "targets": [
                        {
                            "uri": "sip:+15550199@carrier.example",
                            "next_hop": "sip:198.51.100.9",
                            "credentials": wire_account,
                        },
                        "sip:+15550100@carrier.example",
                    ],
                    "credentials": {"username": "org-8", "password": secret},
                }
            ]
            assert args_of("accept_refer") == [
                {
                    "target": "sip:+15550100@carrier.example",
                    "mode": "terminate",
                    "credentials": wire_account,
                }
            ]
            assert args_of("replace_peer") == [
                {"target": "sip:+15550100@carrier.example", "credentials": wire_account}
            ]
            originates = args_of("originate")
            assert len(originates) == 1
            assert originates[0]["credentials"] == wire_account

            client.shutdown()
            with contextlib.suppress(asyncio.CancelledError, asyncio.TimeoutError):
                await asyncio.wait_for(run_task, timeout=5)

    asyncio.run(scenario())
