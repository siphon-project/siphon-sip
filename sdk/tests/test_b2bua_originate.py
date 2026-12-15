"""Tests for b2bua.originate() — a call siphon places itself.

Unlike call.dial() (a B-leg off a call that already arrived), originate creates a
call from nothing: click-to-dial, callbacks, outbound notification. It returns as
soon as the INVITE is on the wire; ringing and answer arrive later through the
ordinary @b2bua.* handlers.
"""

from __future__ import annotations

import pytest

from siphon_sdk.testing import SipTestHarness


@pytest.fixture
def harness():
    h = SipTestHarness(local_domains=["example.com"])
    yield h
    h.reset()
    h.close()


class TestB2buaOriginate:
    def test_records_a_pre_loaded_route_set(self, harness):
        import siphon

        siphon.b2bua.originate(
            to="sip:+14035551212@ims.example.com;user=phone",
            sdp="v=0\r\n",
            route=["<sip:orig@scscf.example.com:6060;lr>"],
        )
        placed = harness.b2bua.originates[-1]
        assert placed["route"] == ["<sip:orig@scscf.example.com:6060;lr>"]

    def test_records_no_route_set_by_default(self, harness):
        import siphon

        siphon.b2bua.originate(to="sip:+14035551212@carrier.example", media=True)
        assert harness.b2bua.originates[-1]["route"] == []

    def test_returns_a_call_id_and_records_the_target(self, harness):
        import siphon

        call_id = siphon.b2bua.originate(
            to="sip:+14035551212@carrier.example",
            media=True,
        )
        assert isinstance(call_id, str) and call_id
        placed = harness.b2bua.originates[-1]
        assert placed["call_id"] == call_id
        assert placed["to"] == "sip:+14035551212@carrier.example"
        assert placed["media"] is True
        assert placed["timeout"] == 30

    def test_carries_the_full_outbound_identity(self, harness):
        import siphon

        siphon.b2bua.originate(
            to="sip:+14035551212@carrier.example",
            to_display="Callee",
            from_uri="sip:+14035550100@siphon.example",
            from_display="Reminders",
            p_asserted_identity="sip:+14035550100@siphon.example",
            privacy="restricted",
            next_hop="sip:gw.carrier.example:5060",
            headers={"X-Campaign": "reminder"},
            media=True,
            profile="voice_ai",
            ws_uri="ws://ai.invalid/{call_id}",
            timeout=45,
        )
        placed = harness.b2bua.originates[-1]
        assert placed["from_uri"] == "sip:+14035550100@siphon.example"
        assert placed["from_display"] == "Reminders"
        assert placed["to_display"] == "Callee"
        assert placed["p_asserted_identity"] == "sip:+14035550100@siphon.example"
        assert placed["privacy"] == "restricted"
        assert placed["next_hop"] == "sip:gw.carrier.example:5060"
        assert placed["headers"] == {"X-Campaign": "reminder"}
        assert placed["profile"] == "voice_ai"
        assert placed["ws_uri"] == "ws://ai.invalid/{call_id}"
        assert placed["timeout"] == 45

    def test_a_caller_supplied_offer_is_carried_verbatim(self, harness):
        import siphon

        offer = "v=0\r\no=- 1 1 IN IP4 198.51.100.10\r\n"
        siphon.b2bua.originate(to="sip:1@carrier.example", sdp=offer)
        placed = harness.b2bua.originates[-1]
        assert placed["sdp"] == offer
        assert placed["media"] is False
        # sdp= is the body carried as application/sdp — the same slot body= fills.
        assert placed["content_type"] == "application/sdp"

    def test_a_multipart_body_carries_its_own_content_type(self, harness):
        # RFC 5621 §3: the offer may ride as one part of a multipart body, beside
        # a part SIP does not interpret. The script assembles that body and names
        # its type.
        import siphon

        body = (
            "--siphon-1\r\n"
            "Content-Type: application/sdp\r\n"
            "\r\n"
            "v=0\r\nm=audio 40000 RTP/AVP 0\r\n"
            "\r\n--siphon-1\r\n"
            "Content-Type: application/vnd.example+xml\r\n"
            "\r\n"
            "<additional-data/>\r\n"
            "--siphon-1--\r\n"
        )
        siphon.b2bua.originate(
            to="sip:1@carrier.example",
            body=body,
            content_type="multipart/mixed;boundary=siphon-1",
        )
        placed = harness.b2bua.originates[-1]
        assert placed["body"] == body
        assert placed["content_type"] == "multipart/mixed;boundary=siphon-1"
        assert placed["sdp"] is None
        assert placed["media"] is False

    def test_a_bytes_body_is_accepted(self, harness):
        # Live siphon takes str or bytes, so the mock must not reject bytes.
        import siphon

        siphon.b2bua.originate(
            to="sip:1@carrier.example", body=b"v=0\r\nm=audio 40000 RTP/AVP 0\r\n"
        )
        placed = harness.b2bua.originates[-1]
        assert placed["body"] == b"v=0\r\nm=audio 40000 RTP/AVP 0\r\n"
        assert placed["content_type"] == "application/sdp"

    def test_both_spellings_of_the_offer_is_a_hard_error(self, harness):
        # One slot, two spellings — passing both leaves it ambiguous which body
        # goes on the wire.
        import siphon

        with pytest.raises(ValueError, match="not both"):
            siphon.b2bua.originate(
                to="sip:1@carrier.example", sdp="v=0\r\n", body="v=0\r\n"
            )
        assert harness.b2bua.originates == []

    def test_a_content_type_with_nothing_to_describe_is_a_hard_error(self, harness):
        import siphon

        with pytest.raises(ValueError, match="content_type"):
            siphon.b2bua.originate(
                to="sip:1@carrier.example", sdp="v=0\r\n", content_type="text/plain"
            )
        with pytest.raises(ValueError, match="content_type"):
            siphon.b2bua.originate(
                to="sip:1@carrier.example", media=True, content_type="application/sdp"
            )
        assert harness.b2bua.originates == []

    def test_no_media_plan_is_a_hard_error(self, harness):
        # An INVITE with no offer and no anchor cannot answer the callee's own
        # offer, so it would connect a call with no audio.
        import siphon

        with pytest.raises(ValueError, match="media plan"):
            siphon.b2bua.originate(to="sip:1@carrier.example")
        assert harness.b2bua.originates == []

    def test_both_media_plans_is_a_hard_error(self, harness):
        import siphon

        with pytest.raises(ValueError, match="not both"):
            siphon.b2bua.originate(
                to="sip:1@carrier.example", sdp="v=0\r\n", media=True
            )
        assert harness.b2bua.originates == []

    def test_empty_offer_is_a_hard_error(self, harness):
        import siphon

        with pytest.raises(ValueError, match="must not be empty"):
            siphon.b2bua.originate(to="sip:1@carrier.example", sdp="   ")

    def test_unknown_privacy_value_is_a_hard_error(self, harness):
        # Guessing at a privacy setting is how identities leak.
        import siphon

        with pytest.raises(ValueError, match="privacy"):
            siphon.b2bua.originate(
                to="sip:1@carrier.example", media=True, privacy="maybe"
            )
        assert harness.b2bua.originates == []

    def test_originate_from_a_timer_handler(self, harness):
        # The real shape: an outbound reminder campaign driven by a timer, with
        # no inbound call anywhere in the picture — nothing about originate
        # needs a `call` object or an inbound INVITE in scope.
        from siphon_sdk.mock_module import get_registry

        harness.load_source(
            """
from siphon import b2bua, timer

@timer.every(seconds=60)
def reminders():
    b2bua.originate(
        to="sip:+14035551212@carrier.example",
        from_uri="sip:+14035550100@siphon.example",
        media=True,
    )
"""
        )
        handlers = get_registry().handlers.get("timer.every", [])
        assert len(handlers) == 1
        _filter, fn, _is_async, _metadata = handlers[0]
        fn()

        assert len(harness.b2bua.originates) == 1
        assert harness.b2bua.originates[0]["to"] == "sip:+14035551212@carrier.example"

    def test_returned_call_id_drives_terminate(self, harness):
        # The Call-ID originate returns is the handle for every other imperative
        # verb — that is what makes it useful without a `call` object in scope.
        import siphon

        call_id = siphon.b2bua.originate(to="sip:1@carrier.example", media=True)
        assert siphon.b2bua.terminate(call_id, reason="campaign done") is True
        assert harness.b2bua.terminates[-1] == {
            "call_id": call_id,
            "reason": "campaign done",
        }

    def test_reset_drains_recorded_originates(self, harness):
        import siphon

        siphon.b2bua.originate(to="sip:1@carrier.example", media=True)
        assert harness.b2bua.originates
        harness.reset()
        assert harness.b2bua.originates == []

    def test_a_session_timer_is_recorded_with_the_runtime_defaults(self, harness):
        # RFC 4028: the INVITE asks for this session timer, over the
        # session_timer: block. Keys left out default as in call.session_timer().
        import siphon

        siphon.b2bua.originate(
            to="sip:1@carrier.example",
            media=True,
            session_timer={"expires": 90, "refresher": "UAC"},
        )
        placed = harness.b2bua.originates[-1]
        assert placed["session_timer"] == {
            "expires": 90,
            "min_se": 90,
            "refresher": "uac",
        }

    def test_a_session_timer_turned_off_is_recorded_as_off(self, harness):
        import siphon

        siphon.b2bua.originate(
            to="sip:1@carrier.example", media=True, session_timer="off"
        )
        assert harness.b2bua.originates[-1]["session_timer"] == "off"
        with pytest.raises(ValueError, match='"off"'):
            siphon.b2bua.originate(
                to="sip:1@carrier.example", media=True, session_timer="never"
            )

    def test_a_session_modification_is_recorded_and_checked(self, harness):
        import siphon

        siphon.b2bua.originate(
            to="sip:1@carrier.example", media=True, session_modification="barred"
        )
        assert harness.b2bua.originates[-1]["session_modification"] == "barred"
        siphon.b2bua.originate(to="sip:1@carrier.example", media=True)
        assert harness.b2bua.originates[-1]["session_modification"] is None
        with pytest.raises(ValueError, match="session_modification"):
            siphon.b2bua.originate(
                to="sip:1@carrier.example",
                media=True,
                session_modification="never",
            )

    def test_no_session_timer_is_recorded_as_none(self, harness):
        import siphon

        siphon.b2bua.originate(to="sip:1@carrier.example", media=True)
        assert harness.b2bua.originates[-1]["session_timer"] is None

    def test_an_unknown_session_timer_key_is_a_hard_error(self, harness):
        import siphon

        with pytest.raises(ValueError, match="session_timer"):
            siphon.b2bua.originate(
                to="sip:1@carrier.example",
                media=True,
                session_timer={"interval": 90},
            )
        assert harness.b2bua.originates == []

    def test_an_unknown_session_timer_refresher_is_a_hard_error(self, harness):
        import siphon

        with pytest.raises(ValueError, match="refresher"):
            siphon.b2bua.originate(
                to="sip:1@carrier.example",
                media=True,
                session_timer={"refresher": "sometimes"},
            )
        assert harness.b2bua.originates == []
