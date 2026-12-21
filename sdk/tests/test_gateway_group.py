"""Tests for ``gateway_group=`` on the methods that dial a leg.

A leg sent through a gateway group goes to a member of it while the dialled URI
stays its Request-URI, and answers its challenges with that group's
credentials alone. The mock refuses what siphon refuses: a group that is not
configured, a group with no member up, and a group beside ``next_hop``.
"""

from __future__ import annotations

import pytest

from siphon_sdk import mock_module
from siphon_sdk.call import Call


@pytest.fixture
def gateway():
    namespace = mock_module.get_gateway()
    namespace.clear()
    namespace.add_group("trunk-a", [{"uri": "sip:198.51.100.10:5060"}])
    namespace.add_group("trunk-b", [{"uri": "sip:198.51.100.10:5060"}])
    namespace.add_group("trunk-down", [{"uri": "sip:198.51.100.11:5060"}])
    namespace.mark_down("trunk-down", "sip:198.51.100.11:5060")
    yield namespace
    namespace.clear()


@pytest.fixture
def b2bua():
    namespace = mock_module.get_b2bua()
    namespace.clear()
    yield namespace
    namespace.clear()


class TestCallDial:
    def test_records_the_group(self, gateway):
        call = Call()
        call.dial("sip:+15550100@trunk.example", gateway_group="trunk-b")
        assert call._actions[0].extras["gateway_group"] == "trunk-b"
        assert call._actions[0].targets == ["sip:+15550100@trunk.example"]

    def test_unknown_group_is_a_value_error_naming_it(self, gateway):
        with pytest.raises(ValueError, match="no gateway group named 'trunk-z'"):
            Call().dial("sip:+15550100@trunk.example", gateway_group="trunk-z")

    def test_group_with_no_member_up_is_a_runtime_error(self, gateway):
        with pytest.raises(RuntimeError, match="'trunk-down' has no member available"):
            Call().dial("sip:+15550100@trunk.example", gateway_group="trunk-down")

    def test_refused_beside_next_hop_or_flow(self, gateway):
        with pytest.raises(ValueError, match="name one"):
            Call().dial(
                "sip:+15550100@trunk.example",
                gateway_group="trunk-b",
                next_hop="sip:198.51.100.9",
            )
        with pytest.raises(ValueError, match="name one"):
            Call().dial(
                "sip:+15550100@trunk.example", gateway_group="trunk-b", flow=object()
            )


class TestAcceptRefer:
    def test_records_the_group(self, gateway):
        call = Call()
        call.accept_refer(
            target="sip:+15550100@trunk.example", mode="terminate", gateway_group="trunk-b"
        )
        assert call._actions[0].extras["gateway_group"] == "trunk-b"

    def test_refused_where_no_leg_is_dialled(self, gateway):
        with pytest.raises(ValueError, match="gateway_group"):
            Call().accept_refer(mode="transparent", gateway_group="trunk-b")
        with pytest.raises(ValueError, match="gateway_group"):
            Call().accept_refer(mode="script", gateway_group="trunk-b")

    def test_unknown_and_down_groups_are_refused(self, gateway):
        with pytest.raises(ValueError, match="trunk-z"):
            Call().accept_refer(gateway_group="trunk-z")
        with pytest.raises(RuntimeError, match="trunk-down"):
            Call().accept_refer(gateway_group="trunk-down")


class TestOriginate:
    def test_records_the_group(self, gateway, b2bua):
        b2bua.originate("sip:+15550100@trunk.example", sdp="v=0\r\n", gateway_group="trunk-b")
        assert b2bua.originates[0]["gateway_group"] == "trunk-b"

    def test_every_refusal_is_a_value_error(self, gateway, b2bua):
        with pytest.raises(ValueError, match="trunk-z"):
            b2bua.originate("sip:+15550100@trunk.example", sdp="v=0\r\n", gateway_group="trunk-z")
        with pytest.raises(ValueError, match="trunk-down"):
            b2bua.originate(
                "sip:+15550100@trunk.example", sdp="v=0\r\n", gateway_group="trunk-down"
            )
        with pytest.raises(ValueError, match="name one"):
            b2bua.originate(
                "sip:+15550100@trunk.example",
                sdp="v=0\r\n",
                gateway_group="trunk-b",
                next_hop="sip:198.51.100.9",
            )
        assert b2bua.originates == []


class TestReplacePeer:
    def test_records_the_group(self, gateway, b2bua):
        b2bua.replace_peer("call-1", "sip:+15550100@trunk.example", gateway_group="trunk-b")
        assert b2bua.replacements[0]["gateway_group"] == "trunk-b"

    def test_refusals_carry_the_cause_token(self, gateway, b2bua):
        with pytest.raises(ValueError, match="^not_found: no gateway group named 'trunk-z'$"):
            b2bua.replace_peer("call-1", "sip:+15550100@trunk.example", gateway_group="trunk-z")
        with pytest.raises(ValueError, match="^unavailable: gateway group 'trunk-down'"):
            b2bua.replace_peer(
                "call-1", "sip:+15550100@trunk.example", gateway_group="trunk-down"
            )
        assert b2bua.replacements == []
