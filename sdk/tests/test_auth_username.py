"""`request.auth_username` keeps the digest username a device verified with.

Several credentials (a desk phone, a softphone, an app) can register one AoR:
the script maps each verified username onto the extension's identity through
``request.auth_user``, and ``registrar.save()`` keeps both, so every binding
still says which credential registered it. Mirrors siphon, where the digest
helpers record the credential apart from ``auth_user`` and only a verified
digest sets it.
"""

import asyncio
import hashlib

from siphon_sdk.mock_module import MockAuth, MockRegistrar
from siphon_sdk.request import Request

REALM = "example.com"
PASSWORD = "s3cret"
NONCE = "0000000067a1b2c3.test"
DIGEST_URI = "sip:example.com"


def _md5(data: str) -> str:
    return hashlib.md5(data.encode("utf-8")).hexdigest()


def _signed_register(username: str, contact_host: str) -> Request:
    ha1 = _md5(f"{username}:{REALM}:{PASSWORD}")
    response = _md5(f"{ha1}:{NONCE}:{_md5(f'REGISTER:{DIGEST_URI}')}")
    return Request(
        method="REGISTER",
        from_uri="sip:alice@example.com",
        to_uri="sip:alice@example.com",
        headers={
            "Authorization": (
                f'Digest username="{username}", realm="{REALM}", nonce="{NONCE}", '
                f'uri="{DIGEST_URI}", algorithm=MD5, response="{response}"'
            ),
            "Contact": f"<sip:alice@{contact_host}:5060>",
        },
    )


def test_auth_username_is_none_until_a_digest_verifies():
    request = Request(method="REGISTER", auth_user="alice")
    assert request.auth_username is None


def test_a_verified_digest_sets_auth_username_and_a_rewrite_leaves_it():
    request = _signed_register("alice-desk", "192.0.2.10")
    assert asyncio.run(MockAuth().require_www_digest(request, realm=REALM, password=PASSWORD))
    assert request.auth_username == "alice-desk"
    assert request.auth_user == "alice-desk"

    request.auth_user = "alice"
    assert request.auth_user == "alice"
    assert request.auth_username == "alice-desk"


def test_save_keeps_each_credential_on_its_binding():
    registrar = MockRegistrar()
    for username, host in [("alice-desk", "192.0.2.10"), ("alice-app", "192.0.2.11")]:
        request = _signed_register(username, host)
        assert asyncio.run(
            MockAuth().require_www_digest(request, realm=REALM, password=PASSWORD)
        )
        request.auth_user = "alice"
        registrar.save(request)

    bindings = registrar.lookup("sip:alice@example.com")
    assert {binding.auth_user for binding in bindings} == {"alice"}
    assert {binding.auth_username for binding in bindings} == {"alice-desk", "alice-app"}
