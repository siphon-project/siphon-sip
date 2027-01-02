"""Tests for the fax surface: ``rtpengine.fax_receive`` / ``fax_send`` /
``fax_stop`` and ``@rtpengine.on_fax``.

The arguments are checked the way the runtime checks them, the refusals carry
the engine's token, and the armed fax is kept until its last event.
"""

from __future__ import annotations

import asyncio

import pytest

from siphon_sdk.testing import SipTestHarness

CALL = "fax-1@192.0.2.10"


@pytest.fixture
def harness():
    h = SipTestHarness()
    h.reset()
    return h


def run(coroutine):
    return asyncio.run(coroutine)


class TestArming:
    def test_receive_returns_a_fax_id_and_keeps_the_fax(self, harness):
        rtpengine = harness.rtpengine
        fax_id = run(rtpengine.fax_receive(CALL, "/var/spool/fax/in.tif",
                                           station_id="+1 555 0100", ecm=False,
                                           max_rate=9600))
        assert fax_id == "fax-1"
        armed = rtpengine.faxes[CALL]
        assert armed["direction"] == "receive"
        assert armed["t38"] == "prefer"
        assert armed["station_id"] == "+1 555 0100"
        assert armed["max_rate"] == 9600
        assert ("fax_receive", "fax-1") in rtpengine.operations

    def test_send_under_never(self, harness):
        fax_id = run(harness.rtpengine.fax_send(CALL, "/var/spool/fax/out.tif", t38="never"))
        assert harness.rtpengine.faxes[CALL]["t38"] == "never"
        assert harness.rtpengine.faxes[CALL]["fax_id"] == fax_id

    @pytest.mark.parametrize("kwargs, expected", [
        ({"path": "in.tif"}, "absolute"),
        ({"path": "/in.tif", "t38": "always"}, "prefer or never"),
        ({"path": "/in.tif", "station_id": "fax!"}, "station_id"),
        ({"path": "/in.tif", "station_id": "1" * 21}, "at most 20"),
        ({"path": "/in.tif", "max_rate": 2399}, "2400"),
    ])
    def test_bad_arguments_are_refused_before_the_engine(self, harness, kwargs, expected):
        with pytest.raises(ValueError, match=expected):
            run(harness.rtpengine.fax_receive(CALL, **kwargs))
        assert harness.rtpengine.faxes == {}

    def test_a_second_fax_on_the_call_is_refused_with_its_token(self, harness):
        run(harness.rtpengine.fax_receive(CALL, "/var/spool/fax/in.tif"))
        with pytest.raises(RuntimeError) as refused:
            run(harness.rtpengine.fax_send(CALL, "/var/spool/fax/out.tif"))
        assert refused.value.token == "fax-already-armed"


class TestStop:
    def test_stop_names_the_fax_and_keeps_it_until_failed(self, harness):
        rtpengine = harness.rtpengine
        fax_id = run(rtpengine.fax_receive(CALL, "/var/spool/fax/in.tif"))
        assert run(rtpengine.fax_stop(CALL)) == fax_id
        assert CALL in rtpengine.faxes
        rtpengine.fire_fax(CALL, "failed", {"reason": "stopped", "pages_transferred": 0})
        assert rtpengine.faxes == {}

    def test_an_unknown_fax_is_refused(self, harness):
        run(harness.rtpengine.fax_receive(CALL, "/var/spool/fax/in.tif"))
        with pytest.raises(RuntimeError) as refused:
            run(harness.rtpengine.fax_stop(CALL, "fax-9"))
        assert refused.value.token == "fax-unknown-id"

    def test_stop_without_a_fax_is_refused_not_armed(self, harness):
        with pytest.raises(RuntimeError) as refused:
            run(harness.rtpengine.fax_stop(CALL))
        assert refused.value.token == "fax-not-armed"


class TestEvents:
    def test_the_handler_sees_each_event_with_the_fax_id(self, harness):
        rtpengine = harness.rtpengine
        seen = []

        @rtpengine.on_fax
        def fax(call_id, event, details):
            seen.append((call_id, event, details.get("fax_id"), details.get("transport")))

        fax_id = run(rtpengine.fax_receive(CALL, "/var/spool/fax/in.tif"))
        assert rtpengine.fire_fax(CALL, "transport_changed", {"transport": "t38"}) == 1
        rtpengine.fire_fax(CALL, "page", {"page": 1, "result": "confirmed"})
        rtpengine.fire_fax(CALL, "page", {"page": 2, "result": "rejected"})
        assert rtpengine.faxes[CALL]["transport"] == "t38"
        assert rtpengine.faxes[CALL]["pages"] == 1, "a rejected page is sent again, not kept"
        rtpengine.fire_fax(CALL, "completed", {"path": "/var/spool/fax/in.tif"})
        assert rtpengine.faxes == {}
        assert seen[0] == (CALL, "transport_changed", fax_id, "t38")
        assert [event for _, event, _, _ in seen] == [
            "transport_changed", "page", "page", "completed"]

    def test_a_detection_arms_a_receiver(self, harness):
        harness.load_source(
            """
from siphon import rtpengine

@rtpengine.on_fax
async def fax(call_id, event, details):
    if event == "detected" and details["signal"] == "cng":
        await rtpengine.fax_receive(call_id, f"/var/spool/fax/{call_id}.tif")
"""
        )
        harness.rtpengine.fire_fax(CALL, "detected",
                                   {"signal": "cng", "frequency_hz": 1100.0, "offset_ms": 20})
        assert harness.rtpengine.faxes[CALL]["path"] == f"/var/spool/fax/{CALL}.tif"

    def test_a_filtered_handler_sees_its_call_only(self, harness):
        seen = []

        @harness.rtpengine.on_fax(call_id="other@192.0.2.11")
        def fax(call_id, event, details):
            seen.append(call_id)

        assert harness.rtpengine.fire_fax(CALL, "detected", {"signal": "ced"}) == 0
        assert seen == []

    def test_an_unknown_event_is_refused(self, harness):
        with pytest.raises(ValueError):
            harness.rtpengine.fire_fax(CALL, "ringing")
