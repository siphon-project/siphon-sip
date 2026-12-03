"""The ``contact_user`` of a registrant entry: the generated Contact's user part."""

import pytest

from siphon_sdk import mock_module
from siphon_sdk.registrants import RegistrantRow


def test_registrant_row_round_trips_a_contact_user_and_omits_it_when_absent():
    base = dict(aor="sip:+15550100100@carrier.example", registrar="sip:carrier.example",
                username="account-7", password="p")
    assert "contact_user" not in RegistrantRow(**base).to_dict()
    encoded = RegistrantRow(contact_user="+15550100100", **base).to_dict()
    assert encoded["contact_user"] == "+15550100100"
    assert RegistrantRow.from_dict(encoded).contact_user == "+15550100100"


def test_registration_add_takes_a_contact_user_and_refuses_a_bad_one():
    registration = mock_module.get_registration()
    registration.add("sip:+15550100100@example.com", "sip:127.0.0.1", user="account-7",
                     contact_user="+15550100100")
    registration.add("sip:b@example.com", "sip:127.0.0.1", user="b", contact_user="")
    for bad in ("1234@carrier.example", "with space", "a:b", "%zz"):
        with pytest.raises(ValueError):
            registration.add("sip:c@example.com", "sip:127.0.0.1", user="c", contact_user=bad)
