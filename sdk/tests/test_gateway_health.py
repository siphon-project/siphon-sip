"""Tests for destination health in the gateway mock: ``state``, ``last_probe``,
unknown destinations as a last resort, and ``gateway.rejected()``."""

from __future__ import annotations

import pytest

from siphon_sdk import mock_module
from siphon_sdk.call import Call
from siphon_sdk.mock_module import ProbeResult, RejectedDestination

NEW = "sip:new.example.com"
KNOWN = "sip:known.example.com"


@pytest.fixture
def gateway():
    namespace = mock_module.get_gateway()
    namespace.clear()
    yield namespace
    namespace.clear()


def test_an_unprobed_group_is_unprobed_and_healthy(gateway):
    gateway.add_group("static", [{"uri": NEW}])

    dest = gateway.list("static")[0]
    assert dest.state == "unprobed"
    assert dest.healthy
    assert dest.last_probe is None


def test_a_probed_group_starts_unknown_and_not_healthy(gateway):
    gateway.add_group("carriers", [{"uri": NEW}], probe=True)

    dest = gateway.list("carriers")[0]
    assert dest.state == "unknown"
    assert not dest.healthy
    assert dest, "an unknown destination still reads true"


def test_a_probe_answer_makes_it_up_and_is_recorded(gateway):
    gateway.add_group("carriers", [{"uri": NEW}], probe=True)

    assert gateway.set_probe_result("carriers", NEW, 200, time=1_700_000_000.0)

    dest = gateway.list("carriers")[0]
    assert dest.state == "up"
    assert dest.healthy
    assert dest.last_probe == ProbeResult(200, 1_700_000_000.0)
    status, when = dest.last_probe
    assert (status, when) == (200, 1_700_000_000.0)


def test_no_answer_or_a_503_makes_it_down(gateway):
    gateway.add_group("carriers", [{"uri": NEW}, {"uri": KNOWN}], probe=True)

    gateway.set_probe_result("carriers", NEW, None)
    gateway.set_probe_result("carriers", KNOWN, 503)

    states = {dest.uri: dest.state for dest in gateway.list("carriers")}
    assert states == {NEW: "down", KNOWN: "down"}
    assert gateway.list("carriers")[0].last_probe.status is None
    assert not gateway.list("carriers")[0]


def test_unknown_is_never_selected_while_something_is_up(gateway):
    gateway.add_group(
        "carriers",
        [{"uri": NEW, "priority": 1}, {"uri": KNOWN, "priority": 2}],
        probe=True,
    )
    gateway.set_probe_result("carriers", KNOWN, 200)

    for _ in range(5):
        assert gateway.select("carriers").uri == KNOWN


def test_unknown_is_selected_when_nothing_is_up(gateway):
    gateway.add_group("carriers", [{"uri": NEW}, {"uri": KNOWN}], probe=True)
    gateway.set_probe_result("carriers", KNOWN, None)

    assert gateway.select("carriers").uri == NEW


def test_a_down_destination_is_never_selected(gateway):
    gateway.add_group("carriers", [{"uri": NEW}], probe=True)
    gateway.set_probe_result("carriers", NEW, None)

    assert gateway.select("carriers") is None


def test_a_dial_into_a_group_of_unknown_members_is_accepted(gateway):
    gateway.add_group("carriers", [{"uri": NEW}], probe=True)

    call = Call()
    call.dial("sip:+12025550123@trunk.example.com", gateway_group="carriers")


def test_mark_down_and_up_set_the_state(gateway):
    gateway.add_group("carriers", [{"uri": NEW}])

    gateway.mark_down("carriers", NEW)
    assert gateway.list("carriers")[0].state == "down"
    gateway.mark_up("carriers", NEW)
    assert gateway.list("carriers")[0].state == "up"


def test_an_unknown_state_name_is_refused():
    with pytest.raises(ValueError):
        mock_module.MockDestination(NEW, state="sideways")


def test_rejected_lists_rows_and_unpacks_as_tuples(gateway):
    assert gateway.rejected() == []

    gateway.set_rejected([("trunk", "sip:gw.unresolvable.invalid", "cannot resolve")])

    rows = gateway.rejected()
    assert rows == [RejectedDestination("trunk", "sip:gw.unresolvable.invalid", "cannot resolve")]
    group, uri, reason = rows[0]
    assert (group, uri, reason) == ("trunk", "sip:gw.unresolvable.invalid", "cannot resolve")
    assert rows[0].reason == "cannot resolve"

    gateway.clear()
    assert gateway.rejected() == []
