"""
Mock of **fax**: ``rtpengine.fax_receive`` / ``fax_send`` / ``fax_stop`` and
the ``on_fax`` event.

The media engine is the fax terminal of a call it answered itself
(``answer_local``): it writes the pages it receives to a TIFF Class F file, or
sends one. Arming returns the ``fax_id`` every fax event carries. With
``t38="prefer"`` (the default) siphon re-INVITEs the caller to T.38 right after
arming and keeps the audio when the caller refuses; the caller's own switch is
taken either way. ``t38="never"`` keeps the fax on audio, which needs an engine
that runs a fax modem on audio.

The mock checks the arguments the way the runtime does (an absolute ``path``,
a station id of digits, ``+`` and space up to 20, a rate of at least 2400
bit/s), refuses a second fax on a call (``fax-already-armed``) and a stop of
an unknown one (``fax-unknown-id``) with the token as ``.token``, and keeps the
armed faxes in :attr:`~_FaxMixin.faxes`. The events the engine sends are fired
by the test: :meth:`~_FaxMixin.fire_fax`.

Example::

    from siphon import rtpengine

    @rtpengine.on_fax
    async def fax(call_id, event, details):
        if event == "detected" and details["signal"] == "cng":
            await rtpengine.fax_receive(call_id, f"/var/spool/fax/{call_id}.tif")

    # In a test:
    harness.rtpengine.fire_fax("call-1@example.com", "detected",
                               {"signal": "cng", "frequency_hz": 1100.0, "offset_ms": 20})
    assert harness.rtpengine.faxes["call-1@example.com"]["direction"] == "receive"
"""

from __future__ import annotations

from typing import Any, Optional

from siphon_sdk.ws_split import _refusal

#: The slowest rate T.30 has (V.27 ter), in bit/s.
FAX_MIN_RATE_BPS = 2400

#: The events ``on_fax`` handlers are called with.
FAX_EVENTS = ("detected", "transport_changed", "page", "completed", "failed")

#: The events that end a fax.
_ENDING = ("completed", "failed")


def _check_request(verb: str, path: str, t38: str, station_id: Optional[str],
                   max_rate: Optional[int]) -> None:
    if t38 not in ("prefer", "never"):
        raise ValueError(f"rtpengine.{verb}: t38 {t38!r} is prefer or never")
    if not isinstance(path, str) or not path.startswith("/"):
        raise ValueError(f"rtpengine.{verb}: path must be an absolute path, not {path!r}")
    if station_id is not None:
        if len(station_id) > 20:
            raise ValueError(f"rtpengine.{verb}: station_id is at most 20 characters (T.30 Table 3)")
        bad = next((character for character in station_id
                    if not (character.isdigit() or character in "+ ")), None)
        if bad is not None:
            raise ValueError(
                f"rtpengine.{verb}: station_id holds {bad!r}: only digits, '+' and space (T.30 Table 3)")
    if max_rate is not None and max_rate < FAX_MIN_RATE_BPS:
        raise ValueError(
            f"rtpengine.{verb}: max_rate_bps {max_rate} is below {FAX_MIN_RATE_BPS} bit/s, "
            "the slowest rate T.30 has")


class _FaxMixin:
    """The fax half of :class:`MockRtpEngine`."""

    def _fax_init(self) -> None:
        self.faxes: dict[str, dict[str, Any]] = {}
        """Faxes armed, by SIP Call-ID: ``{"fax_id", "direction", "path",
        "t38", "station_id", "ecm", "max_rate", "transport", "pages"}``.
        An entry goes when :meth:`fire_fax` reports ``completed`` or
        ``failed`` for it."""
        self._fax_handlers: list[dict[str, Any]] = []
        self._fax_serial = 0

    async def _fax_arm(self, verb: str, direction: str, target: Any, path: str,
                       t38: str, station_id: Optional[str], ecm: Optional[bool],
                       max_rate: Optional[int]) -> str:
        from siphon_sdk.mock_module import _resolve_media_target
        _check_request(verb, path, t38, station_id, max_rate)
        call_id, _ = _resolve_media_target(target)
        if call_id in self.faxes:
            raise _refusal(verb, "fax-already-armed", "a fax is already armed on the call")
        self._fax_serial += 1
        fax_id = f"fax-{self._fax_serial}"
        self.faxes[call_id] = {
            "fax_id": fax_id, "direction": direction, "path": path, "t38": t38,
            "station_id": station_id, "ecm": ecm, "max_rate": max_rate,
            "transport": None, "pages": 0,
        }
        self.operations.append((verb, fax_id))
        return fax_id

    async def fax_receive(self, target: Any, path: str, t38: str = "prefer",
                          station_id: Optional[str] = None, ecm: Optional[bool] = None,
                          max_rate: Optional[int] = None) -> str:
        """Arm the media engine as the **fax receiver** of a call it answered
        itself (``answer_local``), returning the ``fax_id`` every fax event
        names.

        ``path`` is the absolute path of the TIFF Class F file to write (its
        directory must exist). With ``t38="prefer"`` (the default) siphon
        re-INVITEs the caller to T.38 right after arming and keeps the audio
        when the caller refuses; the caller's own switch is taken either way.
        ``t38="never"`` keeps the fax on audio and needs an engine that lists
        ``fax_audio``. ``station_id`` is the CSI (digits, ``+`` and space, at
        most 20), ``ecm`` offers error correction (default on) and
        ``max_rate`` caps the rate in bit/s (at least 2400). The fax reports
        through :meth:`on_fax`; ``completed`` comes only once the file is
        closed. A refusal raises ``RuntimeError`` with the engine's token as
        ``token`` (``fax-not-single-leg``, ``fax-bad-path``, ...). Native
        **siphon-rtp** backend only, on an engine that lists ``fax_t38``.

        Example::

            fax_id = await rtpengine.fax_receive(call, "/var/spool/fax/in.tif",
                                                 station_id="+1 555 0100")
        """
        return await self._fax_arm("fax_receive", "receive", target, path, t38,
                                   station_id, ecm, max_rate)

    async def fax_send(self, target: Any, path: str, t38: str = "prefer",
                       station_id: Optional[str] = None, ecm: Optional[bool] = None,
                       max_rate: Optional[int] = None) -> str:
        """Arm the media engine as the **fax sender** of a call it answered or
        placed itself, returning the ``fax_id``.

        ``path`` is the absolute path of the TIFF Class F file to send. The
        engine calls with CNG until the call is on T.38; ``t38``,
        ``station_id`` (the TSI), ``ecm`` and ``max_rate`` are as for
        :meth:`fax_receive`.

        Example::

            fax_id = await rtpengine.fax_send(call, "/var/spool/fax/out.tif")
        """
        return await self._fax_arm("fax_send", "send", target, path, t38,
                                   station_id, ecm, max_rate)

    async def fax_stop(self, target: Any, fax_id: Optional[str] = None) -> str:
        """Stop the armed or running fax ``fax_id`` (absent: the one armed on
        the call), returning the ``fax_id`` stopped. ``failed`` with reason
        ``stopped`` follows through :meth:`on_fax`, with the pages kept.

        In the mock the fax stays in :attr:`faxes` until the test fires that
        ``failed`` (:meth:`fire_fax`).
        """
        from siphon_sdk.mock_module import _resolve_media_target
        call_id, _ = _resolve_media_target(target)
        armed = self.faxes.get(call_id)
        if armed is None:
            if fax_id is None:
                error = RuntimeError("rtpengine.fax_stop failed: no fax is armed on the call")
                error.token = "fax-not-armed"  # type: ignore[attr-defined]
                raise error
            raise _refusal("fax_stop", "fax-unknown-id", "no such fax on the call")
        if fax_id is not None and fax_id != armed["fax_id"]:
            raise _refusal("fax_stop", "fax-unknown-id", "no such fax on the call")
        self.operations.append(("fax_stop", armed["fax_id"]))
        return armed["fax_id"]

    def on_fax(self, func_or_none: Any = None, *, call_id: Optional[str] = None) -> Any:
        """Register a handler for **fax** events, called with
        ``(call_id, event, details)``.

        ``event`` is ``"detected"`` (a CNG or CED tone on a call with
        ``fax_detection``, before anything is armed), ``"transport_changed"``
        (the call is on T.38), ``"page"``, ``"completed"`` (a received file is
        closed) or ``"failed"``; ``details`` is the engine's fields for it with
        the ``fax_id``. ``call_id`` is the SIP Call-ID of the call.

        Delivered by the native **siphon-rtp** backend only.

        Usage::

            @rtpengine.on_fax
            async def fax(call_id, event, details):
                if event == "completed":
                    await deliver(details["path"])
        """
        def decorator(fn: Any) -> Any:
            self._fax_handlers.append({"fn": fn, "call_id": call_id})
            return fn
        if func_or_none is not None:
            return decorator(func_or_none)
        return decorator

    def fire_fax(self, call_id: str, event: str, details: Optional[dict] = None) -> int:
        """Test helper: the engine reports fax ``event`` on ``call_id``.

        ``details`` gets the armed fax's ``fax_id`` when it names none. A
        ``transport_changed`` and each kept ``page`` update :attr:`faxes`;
        ``completed`` and ``failed`` drop the entry. Returns how many handlers
        ran.
        """
        from siphon_sdk.mock_module import _call_media_handler, _run_async
        if event not in FAX_EVENTS:
            raise ValueError(f"fax event {event!r} is one of {', '.join(FAX_EVENTS)}")
        details = dict(details or {})
        armed = self.faxes.get(call_id)
        if armed is not None and event != "detected":
            details.setdefault("fax_id", armed["fax_id"])
            if event == "transport_changed":
                armed["transport"] = details.get("transport")
            elif event == "page" and details.get("result") != "rejected":
                armed["pages"] += 1
            elif event in _ENDING:
                del self.faxes[call_id]
        fired = 0
        for entry in self._fax_handlers:
            if entry["call_id"] is not None and entry["call_id"] != call_id:
                continue
            _run_async(_call_media_handler(entry["fn"], (call_id, event, details), None))
            fired += 1
        return fired
