#!/usr/bin/env python3
"""Control application for the `control-adopt-peer` interop case.

The parties are sipp/control/adopt_peer_phones.py, which asserts what the wire
and the audio show; this asserts what only the rail shows. Two calls reach it:

  adopt-peer          — Alice. Connected to Bob with a profiled `dial` (call X,
                        anchored). Bob's REFER on X arrives here as
                        `TransferRequested` with `replaces.local` naming his
                        dialog on the consultation call and, in `peer`, the
                        party on its other end. `accept_refer {mode:
                        "controller"}`, `adopt_peer`, `PeerReplaced`,
                        `complete_refer 200`, then `hangup` on Y.
  adopt-peer-consult  — Bob's consultation call. Connected to Carol with a
                        second profiled `dial` (call Y) by the case above.

Frames, the verdict line and the connection are sipp/control/control_app.py's.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys

from control_app import App, Session, Verdict, heartbeat, is_end, note
from transfer_app import EVENT_TIMEOUT, on_channel

BOB_URI = os.environ.get("ADOPT_PEER_BOB", "sip:bob@172.20.0.242:5072")
CAROL_URI = os.environ.get("ADOPT_PEER_CAROL", "sip:carol@172.20.0.242:5073")
MEDIA_PROFILE = os.environ.get("ADOPT_PEER_MEDIA_PROFILE", "adopt_relay")
CONTROLLER_TIMEOUT_SECS = 30


def is_consultation(event: dict) -> bool:
    return (
        event.get("event") == "StasisStart"
        and ((event.get("payload") or {}).get("vars") or {}).get("case") == "adopt-peer-consult"
    )


async def connect(session: Session, channel: str, uri: str, verdict: Verdict, label: str) -> dict:
    """A profiled connecting `dial`: the media is anchored, the phone answers."""
    reply = await session.command(
        "dial",
        {"targets": [uri], "timeout": 20, "profile": MEDIA_PROFILE},
        target={"channel": channel},
    )
    verdict.check(
        f"{label}_dial_accepted",
        reply.get("status") == "ok" and (reply.get("result") or {}).get("state") == "dialing",
        json.dumps(reply),
    )
    branch = await session.wait_event(on_channel(channel, "DialBranch"), EVENT_TIMEOUT)
    answered = await session.wait_event(
        on_channel(channel, "DialAnswered", "DialFailed"), EVENT_TIMEOUT
    )
    verdict.check(
        f"{label}_answered",
        answered.get("event") == "DialAnswered",
        json.dumps(answered.get("payload")),
    )
    return branch.get("payload") or {}


async def case_adopt_peer(app: App, session: Session, event: dict, verdict: Verdict) -> None:
    x = event.get("channel") or ""
    await connect(session, x, BOB_URI, verdict, "bob")

    consultation = await session.wait_event(is_consultation, EVENT_TIMEOUT)
    y = consultation.get("channel") or ""
    carol = await connect(session, y, CAROL_URI, verdict, "carol")

    request = await session.wait_event(on_channel(x, "TransferRequested"), EVENT_TIMEOUT)
    payload = request.get("payload") or {}
    local = (payload.get("replaces") or {}).get("local") or {}
    peer = local.get("peer") or {}
    verdict.check(
        "replaces_local_names_bobs_consultation_dialog_and_its_peer",
        bool(local.get("call_actor_id"))
        and local.get("leg") == "a"
        and peer.get("leg") == "b"
        and peer.get("channel") is None,
        json.dumps(payload),
    )

    accepted = await session.command(
        "accept_refer",
        {"mode": "controller", "timeout": CONTROLLER_TIMEOUT_SECS},
        target={"channel": x},
    )
    verdict.check(
        "accept_refer_controller",
        accepted.get("status") == "ok"
        and (accepted.get("result") or {}).get("mode") == "controller",
        json.dumps(accepted),
    )

    adopted = await session.command(
        "adopt_peer",
        {"from": {"call_actor_id": local.get("call_actor_id"), "leg": local.get("leg")}},
        target={"channel": x},
    )
    result = adopted.get("result") or {}
    verdict.check(
        "adopt_peer_offering_carols_dialog",
        adopted.get("status") == "ok"
        and result.get("adoption") == "offering"
        and result.get("peer_sip_call_id") == carol.get("leg_sip_call_id"),
        json.dumps({"reply": adopted, "carol": carol}),
    )

    outcome = await session.wait_event(
        on_channel(x, "PeerReplaced", "ReplaceFailed"), EVENT_TIMEOUT
    )
    replaced = outcome.get("payload") or {}
    verdict.check(
        "peer_replaced_by_the_adoption",
        outcome.get("event") == "PeerReplaced"
        and replaced.get("origin") == "adopt"
        and replaced.get("replaced_leg_released") is False
        and replaced.get("target_sip_call_id") == carol.get("leg_sip_call_id")
        and (replaced.get("from") or {}).get("channel") == y,
        json.dumps(outcome),
    )

    completed = await session.command("complete_refer", {"code": 200}, target={"channel": x})
    verdict.check(
        "complete_refer_200",
        completed.get("status") == "ok"
        and (completed.get("result") or {}).get("transfer") == "completed",
        json.dumps(completed),
    )

    hangup = await session.command("hangup", {"reason": "transferred"}, target={"channel": y})
    verdict.check("consultation_hung_up", hangup.get("status") == "ok", json.dumps(hangup))
    await session.wait_event(is_end(y), EVENT_TIMEOUT)

    # Alice hangs up the transferred call; Carol goes with her.
    await session.wait_event(is_end(x), 60)
    extra = session.take_events(lambda event: event.get("event") in ("PeerReplaced", "ReplaceFailed"))
    verdict.check("one_outcome_for_the_adoption", not extra, json.dumps(extra))


CASES = {"adopt-peer": case_adopt_peer}


class AdoptPeerApp(App):
    async def on_stasis_start(self, session: Session, event: dict) -> None:
        case = ((event.get("payload") or {}).get("vars") or {}).get("case")
        handler = CASES.get(case)
        if handler is None:
            # The consultation call: driven by the `adopt-peer` case, which
            # waits for this same StasisStart in the backlog.
            note(f"{session.label}: StasisStart case={case} channel={event.get('channel')}")
            return
        verdict = Verdict(case)
        try:
            await handler(self, session, event, verdict)
        except Exception as error:  # noqa: BLE001 — the verdict is the report
            verdict.check("case_ran_to_completion", False, repr(error))
        finally:
            verdict.emit()


async def main() -> int:
    app = AdoptPeerApp()
    session = await app.connect_inbound("in-1")
    await heartbeat(lambda: not session.closed)
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
