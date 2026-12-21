"""Argument checks shared by ``Call.capture``, ``Call.capture_start`` and
``Request.capture``: the same ones the engine makes, minus the two it makes
from the node's configuration (a ``capture.pcap`` block, and a siphon-rtp
media backend for ``media=True``)."""

from typing import Dict, Optional

PAYLOAD_KINDS = ("audio", "dtmf", "text")
PAYLOAD_MODES = ("full", "header_only")


def checked_payload(
    method: str, enabled: bool, media: Optional[bool], payload: Optional[dict]
) -> Dict[str, str]:
    """The ``payload`` a script named, validated; ``{}`` for none.

    ``media=None`` follows the node's ``capture.pcap.default``, which the mock
    cannot know, so a ``payload`` with it is accepted (the engine refuses it
    when the default resolves to SIP only).

    Raises:
        TypeError: ``payload`` is not a dict.
        ValueError: ``payload`` with ``media=False``, ``media=True`` on a call
            that is not captured, an unknown kind (``video`` is not captured),
            or a mode other than ``"full"`` / ``"header_only"``.
    """
    named: Dict[str, str] = {}
    if payload is not None:
        if not isinstance(payload, dict):
            raise TypeError(
                f'{method}(payload=...) takes a dict such as {{"audio": "full"}}'
            )
        for kind, mode in payload.items():
            if kind not in PAYLOAD_KINDS:
                raise ValueError(
                    f"{method}(payload={{{kind!r}: ...}}): not a media kind; "
                    "use audio, dtmf or text"
                )
            if mode not in PAYLOAD_MODES:
                raise ValueError(
                    f'{method}(payload={{{kind!r}: {mode!r}}}): the value must be '
                    '"full" or "header_only"'
                )
            named[kind] = mode
    if media is False and named:
        raise ValueError(
            f"{method}(payload=...) says what a media capture keeps; "
            "it contradicts media=False"
        )
    if media is True and not enabled:
        raise ValueError(
            f"{method}(False, media=True) contradicts itself: a call that is "
            "not captured has no media capture"
        )
    return named
