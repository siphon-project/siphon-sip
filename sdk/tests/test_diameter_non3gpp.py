"""TS 29.273 HSS and PGW procedures in the scripting mock."""
import asyncio
import pytest
from siphon_sdk.mock_module import MockDiameter, MockDiameterAnswer


def test_hss_originates_rtr_and_ppr_with_swx_identity():
    diameter = MockDiameter()
    rta = MockDiameterAnswer(result_code=5001)
    diameter.set_originate_outcome(304, "swx", rta)
    assert asyncio.run(diameter.swx_rtr("001010000000001", "example.net", "aaa.example.net")) is rta
    profile = [("Non-3GPP-IP-Access", 0), ("Non-3GPP-IP-Access-APN", 0)]
    answer = asyncio.run(diameter.swx_ppr("001010000000001", profile, "example.net", "aaa.example.net"))
    assert answer.result_code == 2001
    rtr, ppr = diameter.originated
    assert rtr["proxiable"]
    assert not ppr["proxiable"]
    assert ("Non-3GPP-User-Data", profile) in ppr["avps"]
    assert ("Auth-Session-State", 1) in rtr["avps"]


def test_gateway_keeps_the_session_and_reads_authorization():
    diameter = MockDiameter()
    aaa = MockDiameterAnswer(result_code=2001)
    aaa.set_avp("Session-Timeout", 3600)
    diameter.set_originate_outcome(265, "s6b", aaa)
    answer = asyncio.run(diameter.s6b_aar("001010000000001", "example.net", session_id="pgw;1;1",
        avps=[("Service-Selection", "internet"), ("MIP6-Feature-Vector", 1 << 40)]))
    assert answer.get_avp("Session-Timeout") == 3600
    asyncio.run(diameter.s6b_str("pgw;1;1", "001010000000001", "example.net"))
    for request in diameter.originated:
        assert request["session_id"] == "pgw;1;1"
        assert ("Auth-Application-Id", 16777272) in request["avps"]
        assert not any(name == "Auth-Session-State" for name, _ in request["avps"])


@pytest.mark.parametrize("method,args,kwargs", [
    ("s6b_aar", ("", "example.net"), {}),
    ("s6b_aar", ("imsi", "example.net"), {"auth_request_type": 0}),
    ("s6b_str", ("", "imsi", "example.net"), {}),
    ("s6b_str", ("session", "imsi", "example.net"), {"termination_cause": 9}),
    ("swx_rtr", ("imsi", "example.net", "aaa.example.net"), {"reason_code": 4}),
    ("s6b_aar", ("imsi", "example.net"), {"avps": [("Session-Id", "duplicate")]}),
])
def test_invalid_requests_are_refused(method, args, kwargs):
    with pytest.raises(ValueError):
        asyncio.run(getattr(MockDiameter(), method)(*args, **kwargs))


def test_transport_failure_is_visible():
    diameter = MockDiameter()
    diameter.set_originate_outcome(265, "s6b", TimeoutError("expired"))
    with pytest.raises(TimeoutError):
        asyncio.run(diameter.s6b_aar("imsi", "example.net"))


@pytest.mark.parametrize("application", [16777264, 16777272])
def test_access_answers_copy_only_the_required_application_fields(application):
    from siphon_sdk.mock_module import MockDiameterRequest
    for command in (265, 268, 274, 275, 258):
        request = MockDiameterRequest(application_id=application, command_code=command,
            avps={(258, 0): application, (274, 0): 3})
        answer = request.answer(2001)
        assert answer.get_avp(258) == (application if command in (265, 268) else None)
        assert answer.get_avp(274) == (3 if command in (265, 268) else None)
