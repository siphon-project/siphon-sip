"""The outbound ``proxy`` of a registrant entry and a gateway destination."""

import pytest

from siphon_sdk import mock_module
from siphon_sdk.gateways import GatewayRow
from siphon_sdk.registrants import RegistrantRow


def test_registrant_row_round_trips_a_proxy_and_omits_it_when_absent():
    base = dict(aor="sip:a@x.example", registrar="sip:r.invalid", username="a", password="p")
    assert "proxy" not in RegistrantRow(**base).to_dict()
    encoded = RegistrantRow(proxy="sip:sbc.example.com", **base).to_dict()
    assert encoded["proxy"] == "sip:sbc.example.com"
    assert RegistrantRow.from_dict(encoded).proxy == "sip:sbc.example.com"


def test_gateway_row_round_trips_a_proxy():
    row = GatewayRow(group="carriers", uri="sip:carrier.invalid", proxy="sip:sbc.example.com")
    assert GatewayRow.from_dict(row.to_dict()).proxy == "sip:sbc.example.com"
    assert "proxy" not in GatewayRow(group="g", uri="sip:x.invalid").to_dict()


def test_registration_add_takes_a_proxy_and_refuses_a_bad_one():
    registration = mock_module.get_registration()
    registration.add("sip:a@example.com", "sip:registrar.invalid", user="a", proxy="sip:127.0.0.1:5090")
    registration.add("sip:b@example.com", "sip:registrar.invalid", user="b", proxy="")
    for bad in ("not a uri", "sip:u@sbc.example.com", "sip:sbc.example.com;transport=sctp",
                "sips:sbc.example.com;transport=udp"):
        with pytest.raises(ValueError):
            registration.add("sip:c@example.com", "sip:registrar.invalid", user="c", proxy=bad)


def test_gateway_add_group_takes_a_proxy_and_refuses_a_bad_one():
    gateway = mock_module.get_gateway()
    gateway.add_group("carriers", [{"uri": "sip:carrier.invalid", "proxy": "sip:sbc.example.com"}])
    with pytest.raises(ValueError):
        gateway.add_group("bad", [{"uri": "sip:carrier.invalid", "proxy": "nonsense"}])


def test_destination_next_hop_is_the_proxy_with_its_transport():
    gateway = mock_module.get_gateway()
    gateway.add_group("carriers", [
        {"uri": "sip:carrier.invalid", "proxy": "sip:127.0.0.1:5090;transport=tcp"},
        {"uri": "sip:carrier.invalid", "proxy": "sips:sbc.example.com"},
        {"uri": "sip:plain.example.com", "address": "198.51.100.5:5060"},
    ])
    hops = [d.next_hop for d in gateway.list("carriers")]
    assert hops == [
        "sip:127.0.0.1:5090;transport=tcp",
        "sip:sbc.example.com:5061;transport=tls",
        None,
    ]
