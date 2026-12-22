"""RFC 8599 push bindings in the mock registrar.

With ``registrar.push`` configured the engine grants a push binding (its
Contact URI names a listed ``pn-provider``) up to ``push.max_expires``, answers
its REGISTER with ``Feature-Caps``, refuses an unlisted provider with ``555``,
and keeps the binding asleep when its connection closes. ``lookup()`` leaves an
asleep binding out unless asked. Without ``registrar.push`` pn-* parameters are
opaque. The mock has to agree, or a script that tests green here would push or
fork differently on the engine.
"""
from siphon_sdk import mock_module
from siphon_sdk.request import Request
from siphon_sdk.types import Contact

AOR = "sip:1001@example.com"
APP = (
    "<sip:1001@192.0.2.20;transport=tcp;pn-provider=apns;"
    "pn-prid=00fc13adff78512;pn-param=ABCD1234.com.example.voip>"
)
DESK = "<sip:1001@192.0.2.30;transport=tcp>"


def _registrar(**limits):
    mock_module.reset()
    mock_module.install()
    registrar = mock_module.get_registrar()
    if limits:
        registrar.configure(**limits)
    return registrar


def _register(*contacts: str, expires: str = "604800") -> Request:
    return Request(
        method="REGISTER",
        ruri="sip:example.com",
        from_uri=AOR,
        to_uri=AOR,
        transport="tcp",
        source_ip="198.51.100.20",
        source_port=40000,
        headers={"Contact": list(contacts), "Expires": expires},
    )


def _reply(request: Request) -> tuple:
    return request.actions[-1].status_code, request.actions[-1].reason


def test_contact_push_is_parsed_from_the_uri_and_decoded():
    contact = Contact(uri="sip:1001@192.0.2.20;pn-provider=FCM;pn-prid=ab%3Acd")
    assert contact.push == {"provider": "fcm", "prid": "ab:cd", "param": None}
    assert Contact(uri="sip:1001@192.0.2.30").push is None
    assert Contact(uri="sip:1001@192.0.2.30").asleep is False


def test_without_registrar_push_pn_parameters_are_opaque():
    registrar = _registrar(max_expires=3600)
    request = _register(APP)

    assert registrar.save(request) is True

    assert _reply(request) == (200, "OK")
    assert request.get_reply_header("Feature-Caps") is None
    assert registrar.lookup(AOR)[0].expires == 3600
    assert registrar.sleep(AOR) == 0


def test_a_push_binding_gets_the_push_lifetime_and_feature_caps():
    registrar = _registrar(max_expires=3600, push_providers=["apns", "fcm"])
    request = _register(APP, DESK)

    assert registrar.save(request) is True

    assert _reply(request) == (200, "OK")
    assert request.get_reply_header("Feature-Caps") == '*;+sip.pns="apns";+sip.pns="fcm"'
    lifetimes = {contact.push is not None: contact.expires for contact in registrar.lookup(AOR)}
    assert lifetimes == {True: 604800, False: 3600}


def test_an_unlisted_provider_is_refused_555_and_stores_nothing():
    registrar = _registrar(push_providers=["fcm"])
    request = _register(APP)

    assert registrar.save(request) is False

    assert _reply(request) == (555, "Push Notification Service Not Supported")
    assert request.get_reply_header("Feature-Caps") == '*;+sip.pns="fcm"'
    assert registrar.lookup(AOR, include_asleep=True) == []


def test_an_asleep_binding_is_found_only_when_asked_for():
    registrar = _registrar(push_providers=["apns"])
    registrar.save(_register(APP, DESK))
    changes = []
    registrar.on_change(lambda aor, event, contacts: changes.append(event))

    assert registrar.sleep(AOR) == 1

    assert changes == ["asleep"]
    assert [contact.uri for contact in registrar.lookup(AOR)] == ["sip:1001@192.0.2.30;transport=tcp"]
    asleep = [contact for contact in registrar.lookup(AOR, include_asleep=True) if contact.asleep]
    assert len(asleep) == 1
    assert asleep[0].flow is None
    assert asleep[0].push["prid"] == "00fc13adff78512"
    assert registrar.lookup_contact("sip:1001@192.0.2.20") == []


def test_registering_again_wakes_the_binding():
    registrar = _registrar(push_providers=["apns"])
    registrar.save(_register(APP))
    registrar.sleep(AOR)

    registrar.save(_register(APP))

    contacts = registrar.lookup(AOR)
    assert len(contacts) == 1
    assert contacts[0].asleep is False
