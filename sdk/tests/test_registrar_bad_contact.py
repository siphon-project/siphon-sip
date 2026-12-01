"""``registrar.save()`` and a Contact it cannot parse (RFC 3261 §10.3 step 6).

An unparsable Contact is answered ``400`` and stores nothing, as the engine
does; a quoted parameter value holding commas (several ICSIs in one
``+g.3gpp.icsi-ref``, RFC 3840 §9) is one binding.
"""
import pytest

from siphon_sdk import mock_module
from siphon_sdk.request import Request

AOR = "sip:001010000000001@ims.example.com"
HELD = "<sip:001010000000001@192.0.2.10:5060>"
MULTI_ICSI = (
    "<sip:ue1@192.0.2.20;transport=ws>;+sip.ice;reg-id=1;"
    '+sip.instance="<urn:uuid:00000000-0000-4000-8000-000000000002>";'
    '+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mcptt,'
    "urn%3Aurn-7%3A3gpp-service.ims.icsi.mcvideo,"
    'urn%3Aurn-7%3A3gpp-service.ims.icsi.mcdata";'
    "+g.3gpp.mcdata.sds;expires=600"
)
UNPARSABLE = "<sip:001010000000001@192.0.2.12:5060"


def _register(contact_lines: list[str]) -> Request:
    return Request(
        method="REGISTER",
        ruri="sip:ims.example.com",
        from_uri=AOR,
        to_uri=AOR,
        source_ip="192.0.2.10",
        source_port=5060,
        headers={"Contact": list(contact_lines), "Expires": "3600"},
    )


@pytest.fixture
def registrar():
    mock_module.reset()
    mock_module.install()
    return mock_module.get_registrar()


def _reply_code(request: Request) -> int:
    return request.actions[-1].status_code


def test_several_icsis_in_one_feature_tag_are_one_binding(registrar):
    request = _register([MULTI_ICSI])

    assert registrar.save(request) is True

    bindings = registrar.lookup(AOR)
    assert len(bindings) == 1
    assert "192.0.2.20" in str(bindings[0].uri)


def test_an_unparsable_sole_contact_is_answered_400_and_stores_nothing(registrar):
    request = _register([UNPARSABLE])

    assert registrar.save(request) is False
    assert _reply_code(request) == 400
    assert registrar.lookup(AOR) == []


def test_an_unparsable_contact_beside_a_good_one_refuses_the_register(registrar):
    assert registrar.save(_register([HELD])) is True

    request = _register([MULTI_ICSI, UNPARSABLE])
    assert registrar.save(request, force=True) is False
    assert _reply_code(request) == 400
    assert len(registrar.lookup(AOR)) == 1


def test_save_pending_raises_on_an_unparsable_contact(registrar):
    with pytest.raises(ValueError):
        registrar.save_pending(_register([MULTI_ICSI, UNPARSABLE]))
    assert registrar.lookup(AOR) == []
