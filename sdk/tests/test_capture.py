"""
Tests for ``Call.capture`` / ``capture_start`` / ``capture_stop`` and
``Request.capture``, the per-call pcap spool controls.
"""

import pytest

from siphon_sdk.call import Call
from siphon_sdk.request import Request


class TestCallCapture:
    def test_a_call_decides_nothing_by_default(self):
        call = Call()
        assert call.capture_decision is None
        assert call.capturing is False

    def test_capture_turns_it_on_and_the_last_call_wins(self):
        call = Call()
        call.capture()
        assert call.capture_decision is True
        call.capture(False)
        assert call.capture_decision is False

    def test_capture_start_and_stop_follow_the_call(self):
        call = Call()
        call.capture_start()
        assert call.capturing is True
        call.capture_stop()
        assert call.capturing is False
        assert call.capture_decision is False

    def test_media_left_out_is_recorded_as_the_nodes_default(self):
        call = Call()
        call.capture()
        assert call.capture_media is None
        call.capture(media=False)
        assert call.capture_media is False
        # The default may resolve to media, so a payload alone is accepted.
        call.capture(payload={"audio": "full"})
        assert call.capture_payload == {"audio": "full"}

    def test_media_and_payload_are_recorded(self):
        call = Call()
        call.capture(media=True, payload={"audio": "full", "text": "header_only"})
        assert call.capture_decision is True
        assert call.capture_media is True
        assert call.capture_payload == {"audio": "full", "text": "header_only"}

    def test_capture_start_takes_media_and_payload(self):
        call = Call()
        call.capture_start(media=True, payload={"dtmf": "header_only"})
        assert call.capturing is True
        assert call.capture_media is True
        assert call.capture_payload == {"dtmf": "header_only"}

    def test_capture_stop_ends_the_media_capture_too(self):
        call = Call()
        call.capture_start(media=True)
        call.capture_stop()
        assert call.capture_media is False

    @pytest.mark.parametrize("method", ["capture", "capture_start"])
    def test_a_payload_with_media_false_is_refused_not_ignored(self, method):
        call = Call()
        with pytest.raises(ValueError, match="media=False"):
            getattr(call, method)(media=False, payload={"audio": "full"})
        assert call.capture_decision is None
        assert call.capturing is False

    @pytest.mark.parametrize("method", ["capture", "capture_start"])
    @pytest.mark.parametrize(
        "payload", [{"video": "full"}, {"audoi": "full"}, {"audio": "all"}]
    )
    def test_a_bad_payload_is_refused(self, method, payload):
        call = Call()
        with pytest.raises(ValueError):
            getattr(call, method)(media=True, payload=payload)
        assert call.capture_media is None

    def test_a_payload_that_is_not_a_dict_is_refused(self):
        with pytest.raises(TypeError):
            Call().capture(media=True, payload="full")

    def test_media_on_an_uncaptured_call_is_a_contradiction(self):
        with pytest.raises(ValueError, match="contradicts"):
            Call().capture(False, media=True)


class TestRequestCapture:
    def test_a_request_decides_nothing_by_default(self):
        assert Request().capture_decision is None

    def test_capture_records_the_decision_either_way(self):
        request = Request()
        request.capture()
        assert request.capture_decision is True
        request.capture(enabled=False)
        assert request.capture_decision is False

    def test_media_and_payload_are_recorded(self):
        request = Request()
        request.capture(media=True, payload={"audio": "full"})
        assert request.capture_decision is True
        assert request.capture_media is True
        assert request.capture_payload == {"audio": "full"}

    def test_a_payload_with_media_false_is_refused_not_ignored(self):
        request = Request()
        with pytest.raises(ValueError, match="media=False"):
            request.capture(media=False, payload={"dtmf": "full"})
        assert request.capture_decision is None

    def test_a_bad_payload_is_refused(self):
        request = Request()
        with pytest.raises(ValueError):
            request.capture(media=True, payload={"video": "full"})
        assert request.capture_decision is None
