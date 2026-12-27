"""``attach_ws_bridge(party=, mode=, whisper_to=)`` and the bridge events'
``party`` / ``mode`` / ``whisper_to`` keywords, as the runtime has them."""

from __future__ import annotations

import asyncio

import pytest

from siphon_sdk.call import Call
from siphon_sdk.testing import SipTestHarness


@pytest.fixture
def harness():
    h = SipTestHarness()
    h.reset()
    return h


def attach(harness, **kwargs):
    call = Call(call_id="party-1@example.invalid")
    return asyncio.run(
        harness.rtpengine.attach_ws_bridge(call, "wss://bot.example.com/s", **kwargs)
    )


class TestBridgeShape:
    def test_party_mode_and_whisper_to_are_recorded(self, harness):
        attach(harness, party="answerer")
        assert harness.rtpengine.media_calls[-1]["party"] == "answerer"
        attach(harness, mode="whisper", whisper_to="offerer")
        recorded = harness.rtpengine.media_calls[-1]
        assert (recorded["party"], recorded["mode"], recorded["whisper_to"]) == (
            None,
            "whisper",
            "offerer",
        )

    @pytest.mark.parametrize(
        "kwargs, argument",
        [
            ({"party": "callee"}, "party"),
            ({"mode": "barge"}, "mode"),
            ({"mode": "whisper", "whisper_to": "both"}, "whisper_to"),
        ],
    )
    def test_an_unknown_name_is_refused_naming_its_argument(self, harness, kwargs, argument):
        with pytest.raises(ValueError, match=f"^{argument}: "):
            attach(harness, **kwargs)
        assert not harness.rtpengine.media_calls

    @pytest.mark.parametrize(
        "kwargs, token",
        [
            ({"mode": "whisper"}, "ws-takeover-whisper-to-missing"),
            ({"whisper_to": "offerer"}, "ws-takeover-whisper-to-unexpected"),
            ({"mode": "join", "party": "offerer"}, "ws-takeover-join-party"),
        ],
    )
    def test_what_the_engine_refuses_is_refused_with_its_token(self, harness, kwargs, token):
        with pytest.raises(ValueError, match=token):
            attach(harness, **kwargs)


class TestBridgeEventKeywords:
    def test_a_handler_that_takes_them_gets_them(self, harness):
        seen = []

        @harness.rtpengine.on_ws_bridge_started
        def started(call_id, from_tag, stream_id, ws_uri, sample_rate, party=None,
                    mode=None, whisper_to=None):
            seen.append((stream_id, party, mode, whisper_to))

        @harness.rtpengine.on_ws_bridge_ended
        def ended(call_id, from_tag, stream_id, reason, **extra):
            seen.append((stream_id, reason, sorted(extra.items())))

        harness.rtpengine.fire_ws_bridge_started("c", "f", "takeover-1", "wss://h/s")
        harness.rtpengine.fire_ws_bridge_started(
            "c", "f", "whisper-1", "wss://h/s", mode="whisper", whisper_to="answerer"
        )
        harness.rtpengine.fire_ws_bridge_ended(
            "c", "f", "whisper-1", "restored", mode="whisper", whisper_to="answerer"
        )
        assert seen == [
            ("takeover-1", "offerer", None, None),
            ("whisper-1", None, "whisper", "answerer"),
            ("whisper-1", "restored", [("mode", "whisper"), ("whisper_to", "answerer")]),
        ]

    def test_a_handler_written_before_them_is_called_as_it_always_was(self, harness):
        seen = []

        @harness.rtpengine.on_ws_bridge_ended
        def ended(call_id, from_tag, stream_id, reason):
            seen.append(reason)

        assert (
            harness.rtpengine.fire_ws_bridge_ended(
                "c", "f", "s", "server_closed", party="answerer"
            )
            == 1
        )
        assert seen == ["server_closed"]
