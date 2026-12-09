"""The P-CSCF restoration surface of the mock: the restart hook and the N5
custom operation (TS 29.514 clause 4.2.2.27)."""

import asyncio

import pytest

from siphon_sdk.mock_module import MockIpsec, MockSbi, _registry


@pytest.fixture(autouse=True)
def _clean_registry():
    _registry.clear()
    yield
    _registry.clear()


def test_each_dropped_binding_reaches_the_handler():
    ipsec = MockIpsec()
    seen = []

    @ipsec.on_restored_binding_dropped
    def dropped(aor, contact, owned_elsewhere):
        seen.append((aor, contact, owned_elsewhere))

    ipsec.drop_restored_binding("sip:001010000000001@ims.example.com", "c1")
    ipsec.drop_restored_binding("sip:001010000000002@ims.example.com", "c2", owned_elsewhere=True)

    assert seen == [
        ("sip:001010000000001@ims.example.com", "c1", False),
        ("sip:001010000000002@ims.example.com", "c2", True),
    ]


def test_an_async_handler_is_run():
    ipsec = MockIpsec()
    seen = []

    @ipsec.on_restored_binding_dropped
    async def dropped(aor, contact, owned_elsewhere):
        seen.append(aor)

    ipsec.drop_restored_binding("sip:001010000000003@ims.example.com", None)
    assert seen == ["sip:001010000000003@ims.example.com"]


def test_pcscf_restoration_records_and_answers():
    sbi = MockSbi()
    assert asyncio.run(sbi.pcscf_restoration(ue_ipv4="198.51.100.7", dnn="ims")) == "requested"
    sbi.set_pcscf_restoration_outcome("no_session")
    assert asyncio.run(sbi.pcscf_restoration(ue_ipv6="2001:db8::7")) == "no_session"
    assert sbi.pcscf_restorations[0]["ue_ipv4"] == "198.51.100.7"
    assert sbi.pcscf_restorations[0]["dnn"] == "ims"
    assert sbi.pcscf_restorations[1]["ue_ipv6"] == "2001:db8::7"


def test_pcscf_restoration_raises_what_it_is_told_and_checks_the_address():
    sbi = MockSbi()
    sbi.set_pcscf_restoration_outcome(RuntimeError("sbi.pcscf_restoration failed: SBI HTTP error: 503"))
    with pytest.raises(RuntimeError):
        asyncio.run(sbi.pcscf_restoration(ue_ipv4="198.51.100.7"))
    for arguments in ({}, {"ue_ipv4": "198.51.100.7", "ue_ipv6": "2001:db8::7"}):
        with pytest.raises(ValueError):
            asyncio.run(sbi.pcscf_restoration(**arguments))
