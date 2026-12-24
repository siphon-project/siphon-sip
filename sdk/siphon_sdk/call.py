"""
Mock B2BUA Call object — mirrors ``PyCall`` from the Rust engine.

Passed to ``@b2bua.on_invite``, ``@b2bua.on_early_media``,
``@b2bua.on_answer``, ``@b2bua.on_failure``, and ``@b2bua.on_bye`` handlers.
"""

from __future__ import annotations

import ipaddress
import re
import uuid
from typing import Any, Optional, Union

from siphon_sdk.types import (
    Action, Contact, FailureResponse, Flow, MediaHandle, SipUri, route_name_addrs,
)
from siphon_sdk._capture import checked_payload
from siphon_sdk.request import _parse_uri, _validate_send_socket
from siphon_sdk.lcr import Route

# Distinguishes "caller said nothing about local_tag" (generate one, like the
# engine does when it creates the dialog) from an explicit ``local_tag=None``
# (simulate a call that is no longer live).
_UNSET_LOCAL_TAG: Any = object()


def _check_session_modification(session_modification: Optional[str]) -> None:
    """Refuse a ``session_modification`` other than ``"allowed"``, ``"barred"``
    or ``None``, as siphon does."""
    if session_modification not in (None, "allowed", "barred"):
        raise ValueError(
            'session_modification must be "allowed" or "barred", '
            f"not {session_modification!r}"
        )


def _check_gateway_group_shape(
    method: str, gateway_group: Optional[str], next_hop: Optional[str]
) -> None:
    """Refuse a ``gateway_group`` that cannot go on a leg as named, as siphon
    does: an empty name, or one beside ``next_hop`` (two answers to where the
    leg goes)."""
    if gateway_group is None:
        return
    if not isinstance(gateway_group, str) or not gateway_group.strip():
        raise ValueError(f"{method}(gateway_group=…) must name a configured gateway group")
    if next_hop is not None:
        raise ValueError(
            f"{method}(): gateway_group and next_hop both say where the leg goes: name one"
        )


def _check_gateway_group(
    method: str, gateway_group: Optional[str], next_hop: Optional[str]
) -> None:
    """:func:`_check_gateway_group_shape`, then refuse a group the mock gateway
    namespace could send no leg through now, as siphon does: a group that is
    not configured raises ``ValueError``, one with no healthy member
    ``RuntimeError``.  Configure groups with ``gateway.add_group()``."""
    _check_gateway_group_shape(method, gateway_group, next_hop)
    if gateway_group is None:
        return
    from siphon_sdk import mock_module
    members = mock_module.get_gateway()._groups.get(gateway_group)
    if members is None:
        raise ValueError(f"{method}(): no gateway group named '{gateway_group}'")
    # A member still unknown counts: siphon routes to one when nothing is up.
    if not any(member.state != "down" for member in members):
        raise RuntimeError(
            f"{method}(): gateway group '{gateway_group}' has no member available"
        )


def _validate_replaces(replaces: Optional[dict]) -> None:
    """Validate an attended-transfer ``replaces`` dict (RFC 3891).

    ``None`` (a blind transfer) is always valid.  A dict must carry
    ``call_id``, ``from_tag`` and ``to_tag`` (``early_only`` is optional).
    Raises :class:`ValueError` otherwise.
    """
    if replaces is None:
        return
    required = ("call_id", "from_tag", "to_tag")
    missing = [key for key in required if key not in replaces]
    if missing:
        raise ValueError(
            f"replaces dict must contain {', '.join(required)} "
            f"(missing: {', '.join(missing)})"
        )


# The action kinds that decide what happens to the INVITE, mirroring the Rust
# ``CallAction`` a handler leaves behind: the most recent one wins.
_DECISION_KINDS = frozenset((
    "reject", "answer", "dial", "fork", "route", "handover", "terminate",
    "take_over",
))


# The headers siphon owns on a response it sends the caller itself; mirrors
# ``src/b2bua/uas_headers.rs``. Compact forms are folded to their long names.
_UAS_FRAMEWORK_OWNED = frozenset(name.lower() for name in (
    "Via", "From", "To", "Call-ID", "CSeq", "Max-Forwards", "Contact",
    "Record-Route", "Route", "Content-Length", "Content-Type", "RSeq", "RAck",
    "Require", "Supported", "Session-Expires", "Min-SE",
))
_COMPACT_FORMS = {
    "v": "via", "f": "from", "t": "to", "i": "call-id", "m": "contact",
    "l": "content-length", "c": "content-type", "k": "supported",
    "x": "session-expires",
}
_TOKEN_CHARACTERS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-.!%*_+`'~"
)


def _uas_response_headers(method: str,
                          headers: Optional[dict[str, str]]) -> dict[str, str]:
    """Check the ``headers=`` of ``progress()`` / ``answer()`` / ``reject()``
    the way siphon does, and return them in the order given."""
    if not headers:
        return {}
    for name, value in headers.items():
        if not isinstance(name, str) or not isinstance(value, str):
            raise TypeError(
                f"{method}(headers=…) takes a mapping of str header names to str values"
            )
        if not name or any(character not in _TOKEN_CHARACTERS for character in name):
            raise ValueError(f"{method}(headers=…): '{name}' is not a SIP header name")
        lowered = name.lower()
        if _COMPACT_FORMS.get(lowered, lowered) in _UAS_FRAMEWORK_OWNED:
            raise ValueError(
                f"{method}(headers=…): {name} cannot be set by a script on a "
                f"response siphon sends"
            )
        if any(character in value for character in "\r\n\0"):
            raise ValueError(
                f"{method}(headers=…): the value of {name} contains a line break or NUL"
            )
    return dict(headers)


_CONTACT_PARAM = re.compile(
    r"""^[A-Za-z0-9.!%*_+`'~-]+(=([A-Za-z0-9.!%*_+`'~-]+|\[?[0-9A-Fa-f:.]+\]?|"([^"\\]|\\.)*"))?$"""
)


def _uas_contact(method: str, contact: Optional[str],
                 contact_params: Optional[str]) -> Optional[str]:
    """Check the ``contact=`` / ``contact_params=`` of ``progress()`` /
    ``answer()`` the way siphon does, and return the Contact header value
    siphon advertises (``<uri>;param``), or ``None``."""
    if contact is None:
        if contact_params is not None:
            raise ValueError(f"{method}(contact_params=…) needs contact=, the URI they go with")
        return None
    if (any(character in contact for character in "\r\n\0<> \t")
            or not contact.lower().startswith(("sip:", "sips:"))
            or "@" in contact and not contact.split("@", 1)[1]):
        raise ValueError(f"{method}(contact=…): {contact!r} is not a bare SIP or SIPS URI")
    value = f"<{contact}>"
    params = (contact_params or "").strip()
    params = params[1:] if params.startswith(";") else params
    if not params:
        return value
    for param in re.split(r';(?=(?:[^"]*"[^"]*")*[^"]*$)', params):
        param = param.strip()
        if not _CONTACT_PARAM.match(param):
            raise ValueError(f"{method}(contact=…): {param!r} is not a contact parameter")
        value += f";{param}"
    return value


class Call:
    """A B2BUA call with two legs (A-leg = caller, B-leg = callee).

    The call object is the primary interface for B2BUA scripts.  It tracks
    call state and provides methods to dial, fork, reject, and terminate.

    Example::

        @b2bua.on_invite
        def new_call(call):
            contacts = registrar.lookup(call.ruri)
            if not contacts:
                call.reject(404, "Not Found")
                return
            call.fork([c.uri for c in contacts], strategy="parallel")

        @b2bua.on_bye
        def call_ended(call, initiator):
            log.info(f"Call ended by {initiator.side}-leg")
            call.terminate()
    """

    def __init__(
        self,
        call_id: Optional[str] = None,
        from_uri: Union[str, SipUri, None] = "sip:alice@example.com",
        to_uri: Union[str, SipUri, None] = "sip:bob@example.com",
        ruri: Union[str, SipUri, None] = "sip:bob@example.com",
        source_ip: str = "127.0.0.1",
        state: str = "calling",
        body: Optional[bytes] = None,
        headers: Optional[dict[str, str]] = None,
        refer_to: Optional[str] = None,
        refer_replaces: Optional[dict] = None,
        refer_side: Optional[str] = None,
        transport: str = "udp",
        active_route: Optional[Route] = None,
        route_attempts: Optional[list[dict]] = None,
        flow: Optional[Flow] = None,
        local_tag: Optional[str] = _UNSET_LOCAL_TAG,
        failure_response: Optional[FailureResponse] = None,
    ) -> None:
        self._id = call_id or str(uuid.uuid4())
        self._from_uri = _parse_uri(from_uri)
        self._to_uri = _parse_uri(to_uri)
        self._ruri = _parse_uri(ruri)
        self._source_ip = source_ip
        self._flow = flow
        self._state = state
        # Transport the A-leg arrived on.  Not a public property (the real
        # PyCall does not expose one either) — it exists so cdr.write(call)
        # produces a record carrying the A-leg transport, like the engine does.
        self._transport = transport
        self._body = body
        # siphon mints the A-leg To-tag with the dialog, so a live call always
        # has one — default to a generated tag rather than None, or every mock
        # call would look like a torn-down one. ``local_tag=None`` opts into
        # exactly that case.
        self._local_tag = (
            f"sb-{uuid.uuid4().hex[:12]}"
            if local_tag is _UNSET_LOCAL_TAG
            else local_tag
        )
        self._call_id = call_id or self._id
        self._headers: dict[str, str] = dict(headers) if headers else {}
        self._actions: list[Action] = []
        # Charging params stashed by ``set_charging_param`` for the Rf
        # B2BUA auto-emit path.  Tests can assert on them via the
        # ``charging_params`` property.
        self._charging_params: list[tuple[str, str]] = []
        self._media = MediaHandle()
        self._refer_to = refer_to
        self._refer_replaces = refer_replaces
        self._refer_side = refer_side
        self._contact_user_override: Optional[str] = None
        self._contact_override: Optional[str] = None
        # The Contact siphon advertises to the caller when it answers the call
        # itself, once ``answer(contact=…)`` / ``progress(contact=…)`` named
        # one; ``None`` is siphon's own address. Kept for the dialog, as
        # siphon keeps it.
        self._local_contact: Optional[str] = None
        # Cap on how long the call may stay answered, from ``max_duration=`` on
        # dial/fork/route or from ``set_max_duration()``.  ``None`` inherits
        # ``b2bua.max_call_duration_secs``; ``0`` opts out of it.  Tests read it
        # through the ``max_duration`` property.
        self._max_duration_secs: Optional[int] = None
        # What ``capture()`` decided for the pcap spool (``None``: leave the
        # configured default) and whether ``capture_start()`` is in effect.
        self._capture_decision: Optional[bool] = None
        self._capture_media: Optional[bool] = None
        self._capture_payload: dict = {}
        self._capturing: bool = False
        # LCR: the carrier that won the sequential failover. In the engine the
        # dispatcher sets this on the on_answer/on_bye Call; in tests pass
        # ``active_route=`` (or set ``call._active_route``) to simulate the winner.
        self._active_route = active_route
        # LCR: the carriers that FAILED before the sequence settled. The
        # dispatcher fills this from the call actor's recorded attempts; pass
        # ``route_attempts=`` to simulate a call that failed over.
        self._route_attempts: list[dict] = list(route_attempts) if route_attempts else []
        # The dialled leg's own final response a failure code came from; the
        # dispatcher attaches it for ``@b2bua.on_failure``. Pass
        # ``failure_response=`` to simulate what the far end sent.
        self._failure_response = failure_response
        # Ro reserve-before-connect gate: the result ``ro_authorize`` returns
        # (default a grant), and a record of each call for test assertions.
        self._ro_authorize_result: Optional[dict] = None
        self._ro_authorizations: list[dict] = []
        # Username the A-leg authenticated as, set by
        # ``auth.require_proxy_digest(call, realm)`` / ``require_www_digest``.
        self._auth_user: Optional[str] = None

    # -- Properties ------------------------------------------------------------

    @property
    def active_route(self) -> Optional[Route]:
        """The carrier :class:`~siphon_sdk.lcr.Route` that won an LCR sequence
        (``call.route(...)``), or ``None`` for a non-LCR call. Read in
        ``@b2bua.on_answer`` / ``on_bye`` to stamp the carrier onto a CDR."""
        return self._active_route

    @property
    def route_attempts(self) -> list[dict]:
        """Every carrier attempt that FAILED before this call settled, oldest
        first — the counterpart to :attr:`active_route`, which names only the
        winner.

        Each entry is a dict with ``carrier_id``, ``status``, ``elapsed_ms``
        and ``dialed``. Empty for a non-LCR call, and for an LCR call whose
        first carrier answered. Available wherever the ``Call`` is, so a call
        that answered *after* burning a carrier can still record which one it
        burned — siphon stamps the same list onto the CDR as ``lcr_attempts``.

        ``dialed`` is ``False`` when siphon never put an INVITE on the wire for
        that carrier — its gateway group was unknown or entirely down, or its
        destination would not resolve. ``status`` is then siphon's own verdict
        on the route, not the carrier's answer, so filter on it before counting
        a failure against a carrier: a local DNS or gateway problem is not the
        carrier's fault and does not belong in their quality figures.

        Example::

            @b2bua.on_answer
            def answered(call, reply):
                for attempt in call.route_attempts:
                    if not attempt["dialed"]:
                        continue        # siphon never reached this carrier
                    log.warn(f"carrier {attempt['carrier_id']} failed "
                             f"{attempt['status']} after {attempt['elapsed_ms']}ms")
        """
        return self._route_attempts

    @property
    def failure_response(self) -> Optional[FailureResponse]:
        """In ``@b2bua.on_failure``: the dialled leg's own final response that
        the handler's ``code`` was derived from, read-only, or ``None``.

        ``code`` is what the caller is sent, which is not always what the far
        end said: a ``503`` reaches the caller as ``500`` (RFC 3261 §16.7 step
        6), and an exhausted ``call.route()`` sequence or a fork ends on the
        best failure of all its legs. This is that leg's response as it
        arrived: ``status_code``, ``reason``, ``get_header(name)``,
        ``get_headers(name)``, ``body`` and ``content_type``.

        ``None`` when siphon concluded the leg itself: a ring timeout, a B-leg
        INVITE that was never sent, a sequence that ended on carriers it could
        not dial, or a refusal of the caller's own request. ``None`` outside
        ``@b2bua.on_failure``.

        Example (TS 24.292 §10.4.7, CS breakout)::

            @b2bua.on_failure
            def failed(call, code, reason):
                response = call.failure_response
                if response is None:
                    return
                cause = response.get_header("Reason") or ""
                no_audio = (response.status_code == 488
                            and b"m=audio" not in (response.body or b""))
                if no_audio or (response.status_code == 500
                                and "FAILURE_CAUSE;cause=2" in cause):
                    call.dial(cs_breakout_uri(call))
        """
        return self._failure_response

    @property
    def id(self) -> str:
        """Unique call identifier (UUID)."""
        return self._id

    @property
    def state(self) -> str:
        """Call state: ``"calling"``, ``"ringing"``, ``"answered"``, ``"terminated"``."""
        return self._state

    @property
    def source_ip(self) -> str:
        """Source IP address of the A-leg caller."""
        return self._source_ip

    @property
    def flow(self) -> Optional[Flow]:
        """The inbound flow this call's INVITE arrived on.

        The B2BUA twin of :attr:`Request.flow`.  ``None`` when the dispatcher
        had no transport binding to build one from (an internally-originated
        call, or a ``Call`` constructed in a test without ``flow=``).

        The point of it is RFC 5626 connection reuse: a :class:`Contact` saved
        at REGISTER time carries the flow the registration arrived on, so a
        call can be authorised by matching the two rather than by challenging
        every INVITE with a 407::

            @b2bua.on_invite
            def on_invite(call):
                bindings = registrar.lookup(str(call.from_uri))
                if any(c.flow == call.flow for c in bindings):
                    call.dial(str(call.ruri))
                else:
                    call.reject(403, "Forbidden")

        On a stream transport (TCP/TLS/WS/WSS) that comparison is an exact
        match on one accepted socket — far stronger than a source-address
        check, which is worthless behind carrier NAT where every subscriber
        shares an address.  On UDP there is no connection, so the flow carries
        no more assurance than the address does.

        The match survives the UE reusing the connection across many calls: the
        connection id identifies the socket, not the transaction.
        """
        return self._flow

    @property
    def auth_user(self) -> Optional[str]:
        """Username the A-leg authenticated as, or ``None`` if never challenged.

        The B2BUA twin of ``request.auth_user``.  Set by
        ``auth.require_proxy_digest(call, realm)`` /
        ``auth.require_www_digest(call, realm)`` in ``@b2bua.on_invite`` once
        the caller answers the challenge correctly, and carried onto the call's
        CDR as ``auth_user``.

        Example::

            @b2bua.on_invite
            async def new_call(call):
                if not await auth.require_proxy_digest(call, realm="example.com"):
                    return          # 407 armed; siphon answers the A-leg
                log.info(f"call from {call.auth_user}")
                call.dial(call.ruri)

        Writable, like ``request.auth_user``.  A deployment whose
        authentication identity is not its subscriber identity reduces the
        credential to the identity it wants downstream, **after** the challenge
        has been answered::

            @b2bua.on_invite
            async def new_call(call):
                if not await auth.require_proxy_digest(call, realm="example.com"):
                    return
                call.auth_user = normalise(call.auth_user)

        Assigning it before the challenge is answered asserts an identity that
        was never proven, so set it only on the success path.
        """
        return self._auth_user

    @auth_user.setter
    def auth_user(self, value: Optional[str]) -> None:
        self._auth_user = value

    @auth_user.setter
    def auth_user(self, value: Optional[str]) -> None:
        self._auth_user = value

    def from_gateway(self, group_name: str) -> bool:
        """Check if the A-leg source IP is a member of a gateway group.

        The B2BUA equivalent of ``request.from_gateway`` — returns ``True``
        when the A-leg caller's source IP is one of the resolved addresses of
        the gateway group ``group_name`` (configured under ``gateway.groups``
        in ``siphon.yaml``, or via ``gateway.add_group``).  This is siphon's
        answer to Kamailio ``ds_is_from_list()`` / OpenSIPS ``ds_is_in_list()``
        — a routing-direction / trust predicate that replaces hardcoded source
        CIDRs.

        The match is on IP only (source port ignored) against **every**
        resolved address in the group, so a hostname that round-robins across
        many IPs matches on any of them.

        Infallible: returns ``False`` (never raises) when the group does not
        exist, no gateway is configured, or the source IP does not parse.

        Security: on connection-oriented transports (TCP/TLS/WS/WSS) the source
        IP is handshake-verified and trustworthy as an authorization signal; on
        UDP it is spoofable, so ``from_gateway`` there is a best-effort
        direction hint, not an auth gate.

        Args:
            group_name: Name of the gateway group to test membership against.

        Returns:
            ``True`` if the A-leg source IP belongs to the group.

        Example::

            @b2bua.on_invite
            def on_invite(call):
                if call.from_gateway("teams"):
                    # Inbound from that trunk — bridge to the internal side.
                    call.dial("sip:pbx.internal:5060")
                else:
                    call.reject(403, "Forbidden")
        """
        # Lazy import avoids a circular import (mock_module imports from the
        # request module, which this module also imports at load time).
        from siphon_sdk.mock_module import get_gateway

        return get_gateway().contains_source(group_name, self._source_ip)

    def source_ip_in(self, cidr_list: list[str]) -> bool:
        """Check if the A-leg source IP is within any of the given CIDR ranges.

        The B2BUA counterpart of :meth:`Request.source_ip_in`.  Use it to gate on
        a peer's published source subnets directly, when that peer sources SIP
        from a whole range rather than only the IPs its signalling FQDNs resolve
        to — the case :meth:`from_gateway` (which tracks the destinations' DNS)
        cannot cover.  Accepts IPv4 and IPv6 CIDRs.

        Args:
            cidr_list: List of CIDR strings (e.g. ``["203.0.113.0/24"]``).

        Returns:
            ``True`` if the A-leg source IP falls within any range; ``False`` if
            the source IP does not parse.

        Example::

            if call.source_ip_in(["203.0.113.0/24", "2001:db8::/32"]):
                ...
        """
        try:
            addr = ipaddress.ip_address(self._source_ip)
        except ValueError:
            return False
        return any(addr in ipaddress.ip_network(cidr) for cidr in cidr_list)

    @property
    def from_uri(self) -> Optional[SipUri]:
        """From URI of the A-leg INVITE."""
        return self._from_uri

    @property
    def to_uri(self) -> Optional[SipUri]:
        """To URI of the A-leg INVITE."""
        return self._to_uri

    @property
    def ruri(self) -> Optional[SipUri]:
        """Request-URI of the A-leg INVITE."""
        return self._ruri

    @property
    def call_id(self) -> Optional[str]:
        """Call-ID header value."""
        return self._call_id

    @property
    def body(self) -> Optional[bytes]:
        """SDP body content, or ``None``."""
        return self._body

    @property
    def local_tag(self) -> Optional[str]:
        """The UAS To-tag siphon minted for this call's A-leg.

        siphon owns this tag: it is generated with the A-leg dialog, so it is
        readable from the first handler onwards — before any response goes
        out — and it is the tag stamped on every response the framework sends,
        from the ``progress()`` 18x through the ``answer()`` 2xx and on into
        in-dialog requests.  It does not change for the life of the dialog.
        ``None`` only when the call is no longer live.

        Read it when something outside siphon has to agree with siphon about
        the dialog's identity — an external media controller keying an
        offer/answer on ``(call-id, from-tag, to-tag)`` needs the same to-tag
        siphon put on the wire, and minting its own there desynchronises the
        media answer from the dialog.

        Example::

            @b2bua.on_invite
            def new_call(call):
                answer_sdp = media_control.answer(
                    call_id=call.call_id,
                    to_tag=call.local_tag,
                    offer=call.body,
                )
                call.answer(200, "OK", answer_sdp, "application/sdp")

        In tests, pass ``local_tag=`` to pin it, or ``local_tag=None`` to
        simulate reading it on a call that has already gone away.
        """
        return self._local_tag

    @property
    def media(self) -> MediaHandle:
        """Handle for media anchoring operations.

        Example::

            call.media.anchor(engine="rtpengine", profile="wss_to_rtp")
            call.media.release()
        """
        return self._media

    @property
    def refer_to(self) -> Optional[str]:
        """Refer-To URI from an incoming REFER request.

        Available in ``@b2bua.on_refer`` handlers.  Returns the URI the
        remote party wants to transfer the call to, or ``None`` if no
        REFER is pending.

        Example::

            @b2bua.on_refer
            def handle_refer(call):
                log.info(f"Transfer to {call.refer_to}")
                call.accept_refer()
        """
        return self._refer_to

    @property
    def refer_side(self) -> Optional[str]:
        """Which leg sent the REFER: ``"a"`` (caller) or ``"b"`` (callee).

        Available in ``@b2bua.on_refer`` handlers, matching the
        ``initiator.side`` convention in ``@b2bua.on_bye``.  ``None`` when no
        REFER is pending.

        The party that **survives** the transfer is the peer of this one, which
        is what decides the media profile the surviving pair needs — see
        :meth:`accept_refer`.  At a mixed edge (SRTP on one side, plain RTP on
        the other) the right profile differs depending on which side is
        leaving.

        Example::

            @b2bua.on_refer
            def handle_refer(call):
                a_leg_is_secure = call.from_gateway("teams")
                referrer_is_secure = a_leg_is_secure == (call.refer_side == "a")
                # The secure party leaving leaves two plain-RTP ends behind.
                profile = "rtp_passthrough" if referrer_is_secure else "srtp_to_rtp"
                call.accept_refer(mode="terminate", profile=profile)
        """
        return self._refer_side

    @property
    def refer_replaces(self) -> Optional[dict]:
        """Parsed Replaces parameter from the Refer-To header.

        Returns a dict with **four** keys — ``call_id``, ``from_tag``,
        ``to_tag`` and ``early_only`` (a ``bool``) — if the REFER includes a
        Replaces header (attended transfer, RFC 3891), or ``None`` for a blind
        transfer.  ``early_only`` is ``True`` when the Replaces carried the
        ``early-only`` flag (match only a dialog still in the early state).

        Example::

            @b2bua.on_refer
            def handle_refer(call):
                repl = call.refer_replaces
                if repl:
                    log.info(
                        f"Attended transfer, replaces {repl['call_id']} "
                        f"(early_only={repl['early_only']})"
                    )
        """
        return self._refer_replaces

    @property
    def refer_replaces_call(self) -> Optional[dict]:
        """What siphon knows of the call the ``Replaces`` names, when this
        node holds it: the facts :meth:`b2bua.adopt_replaced` compares with the
        dialog the REFER came in.

        A dict with ``call_id``, ``leg`` (``"caller"`` or ``"callee"``: which
        leg of that call the dialog is), ``source`` (``"ip:port"``),
        ``transport``, ``from_uri`` (the party's own URI on the dialog) and
        ``auth_user`` (``None`` on a leg siphon dialled). ``None`` outside
        ``@b2bua.on_refer``, without a ``Replaces``, or when no call here has
        the dialog. A script can refuse more than siphon does; it cannot
        accept what siphon refuses.

        In the mock, read off the calls ``b2bua.hold_call(...)`` registered.

        Example::

            @b2bua.on_refer
            async def on_refer(call):
                held = call.refer_replaces_call
                if held is not None and held["transport"] != "tls":
                    call.reject_refer(403, "Forbidden")
                    return
                call.accept_refer(mode="script")
                status = await b2bua.adopt_replaced(call, "room-1")
                b2bua.complete_refer(call.call_id, status)
        """
        from siphon_sdk import mock_module

        return mock_module.get_b2bua().replaces_call_facts(self._refer_replaces)

    @property
    def conference(self) -> Optional[tuple]:
        """The room this call is seated in, as ``(conference_id,
        owner_call_id)``, or ``None`` when it is in none.

        ``owner_call_id`` is the SIP Call-ID of the conference dialog that
        adopted the call (``b2bua.adopt_replaced``), ``None`` for a call seated
        with ``rtpengine.conference_join`` / ``conference_answer``. siphon
        reads it from its roster, so it is there in ``@b2bua.on_bye`` and every
        other handler for as long as the seat is, whatever a reload did to the
        script.

        Example::

            @b2bua.on_bye
            def bye(call, initiator):
                if call.conference is not None:
                    room, owner = call.conference
        """
        from siphon_sdk import mock_module

        engine = mock_module.get_rtpengine()
        for conference_id, room in engine.conferences.items():
            for seat in room.values():
                if self.call_id in (seat["call_id"], seat.get("sip_call_id")):
                    return conference_id, seat.get("owner_call_id")
        return None

    # -- Call control ----------------------------------------------------------

    async def ro_authorize(
        self,
        *,
        subscription_id: Optional[str] = None,
        subscription_id_type: Optional[str] = None,
        role_of_node: Optional[str] = None,
    ) -> dict:
        """Reserve prepaid credit (Ro CCR-INITIAL) BEFORE dialing the B-leg — the
        reserve-before-connect gate. Await it in ``@b2bua.on_invite`` and branch:

        Example::

            @b2bua.on_invite
            async def on_invite(call):
                decision = await call.ro_authorize()
                if not decision["authorized"]:
                    call.reject(402, "Payment Required")   # no B-leg dialed
                    return
                call.dial("sip:bob@carrier")               # credit reserved

        On a grant siphon opens the credit-control session, re-authorizes on the
        OCS cadence, disconnects mid-call on exhaustion, and sends
        CCR-TERMINATION on BYE. ``subscription_id`` overrides the charged
        identity (a ``sip:`` URI is typed as a SIP URI, never as an E.164
        number); when omitted it comes from the ``ro.charge`` config.
        ``role_of_node`` sets the Role-Of-Node (TS 32.299 clause 7.2.177):
        ``"originating"``, ``"terminating"`` or ``"forwarding"`` (or ``"orig"``,
        ``"term"``, ``"orig-cdiv"``); when omitted it is the INVITE's session
        case, and an unknown value raises ``ValueError``. Returns
        ``{"authorized": bool, "result_code": int|None, "granted_time": int|None,
        "session_id": str|None}``.

        Tests can force the outcome with :meth:`set_ro_authorize_result` and
        assert on :attr:`ro_authorizations`.
        """
        if role_of_node is not None and role_of_node.strip().lower() not in (
            "originating", "orig", "terminating", "term", "forwarding", "orig-cdiv",
        ):
            raise ValueError(
                f"unknown role_of_node {role_of_node!r}; expected one of "
                "'originating'/'terminating'/'forwarding'"
            )
        self._ro_authorizations.append({
            "subscription_id": subscription_id,
            "subscription_id_type": subscription_id_type,
            "role_of_node": role_of_node,
        })
        if self._ro_authorize_result is not None:
            return dict(self._ro_authorize_result)
        return {
            "authorized": True,
            "result_code": 2001,
            "granted_time": 30,
            "session_id": f"mock-ro;{self._id}",
        }

    def set_ro_authorize_result(
        self,
        authorized: bool,
        *,
        result_code: Optional[int] = None,
        granted_time: Optional[int] = None,
        session_id: Optional[str] = None,
    ) -> None:
        """Test hook — pin what the next :meth:`ro_authorize` returns (e.g. a
        4012 denial so a script's ``call.reject(402)`` branch is exercised)."""
        self._ro_authorize_result = {
            "authorized": authorized,
            "result_code": result_code,
            "granted_time": granted_time,
            "session_id": session_id,
        }

    @property
    def ro_authorizations(self) -> list[dict]:
        """Every ``ro_authorize`` call made on this call (for test assertions)."""
        return self._ro_authorizations

    def reject(self, code: int, reason: str,
               headers: dict[str, str] | None = None) -> None:
        """Reject the call with an error response.

        Args:
            code: SIP status code (e.g. 404, 486, 503).
            reason: Reason phrase.
            headers: Optional ``{name: value}`` mapping added to the response.
                The headers siphon owns on a response it sends itself (Via,
                From, To, Call-ID, CSeq, Contact, Record-Route, Route,
                Max-Forwards, Content-Length, Content-Type, RSeq, RAck,
                Require, Supported, Session-Expires, Min-SE) raise
                ``ValueError``, as does a value with a line break in it.

        Example::

            call.reject(486, "Busy Here")
            call.reject(480, "Temporarily Unavailable",
                        headers={"Retry-After": "120"})
        """
        checked = _uas_response_headers("call.reject", headers)
        self._state = "terminated"
        self._actions.append(Action(
            kind="reject",
            status_code=code,
            reason=reason,
            extras={"headers": checked} if checked else None,
        ))

    def answer(self, code: int, reason: str,
               body: Union[str, bytes, None] = None,
               content_type: str | None = None,
               headers: dict[str, str] | None = None,
               contact: str | None = None,
               contact_params: str | None = None) -> None:
        """UAS-mode answer — send a final 2xx response to the inbound INVITE
        **immediately**, without bridging to a B-leg.

        The response goes on the wire the moment this is called (not deferred to
        when the handler returns), so an ``async`` handler can answer and then
        keep working — e.g. play a prompt to completion before starting echo —
        without delaying the 200 OK. Synchronous; no ``await`` needed.

        Answering the call itself makes siphon the caller's only UAS, so a
        caller that ``Require``-s an extension siphon does not implement (any
        but ``100rel``, ``timer``, ``replaces``, ``sec-agree``) is refused
        ``420 Bad Extension`` with ``Unsupported`` instead, whatever the
        header policy, and the call ends (RFC 3261 §8.2.2.3).

        When a reliable provisional that carried SDP (a ``progress()`` 183 to a
        caller that requires ``100rel``) has not been PRACKed yet, the 2xx waits
        for the caller's PRACK and goes out right after siphon's 200 for it
        (RFC 3262 §3).

        Args:
            code: Final 2xx status code (200, 202, etc.).
            reason: Reason phrase.
            body: Optional response body (``bytes`` or ``str``) — typically SDP.
            content_type: Content-Type for the body (e.g. ``"application/sdp"``).
            headers: Optional ``{name: value}`` mapping added to the 2xx. The
                headers siphon owns raise ``ValueError`` (see ``reject()``).
            contact: Optional SIP or SIPS URI siphon advertises as its Contact
                on this dialog instead of its own address: on this 2xx and on
                every later request and response it sends the caller in the
                dialog (RFC 3261 §12.1.1, the caller's remote target). A
                conference focus puts the conference URI here (RFC 4579 §5.1),
                which is where a caller that INVITEd the factory URI learns it
                (§5.2). The URI must reach siphon: the caller's in-dialog
                requests are sent to it, through the dialog's route set.
            contact_params: Optional Contact header parameters for
                ``contact``, e.g. ``"isfocus"`` (RFC 3840 feature parameters).

        Example::

            @b2bua.on_invite
            async def on_invite(call):
                await rtpengine.offer(call, profile="ivr")
                call.answer(200, "OK", body=call.body, content_type="application/sdp")
                await rtpengine.play_media(call, file=prompt)   # 200 already sent
                await rtpengine.echo(call)

            # A conference focus answering its factory URI:
            call.answer(200, "OK", body=sdp, content_type="application/sdp",
                        contact=f"sip:{room}@conf.example.com",
                        contact_params="isfocus")
        """
        if not 200 <= code < 300:
            raise ValueError(
                f"call.answer() requires a 2xx status code; "
                f"use call.reject() for failures (got {code})"
            )
        if self._last_decision() == "take_over":
            raise ValueError(
                "call.answer() after call.take_over(): the takeover answers the INVITE itself"
            )
        checked = _uas_response_headers("call.answer", headers)
        local_contact = _uas_contact("call.answer", contact, contact_params)
        if isinstance(body, str):
            body = body.encode("utf-8")
        if local_contact is not None:
            self._local_contact = local_contact
        self._state = "answered"
        self._actions.append(Action(
            kind="answer",
            status_code=code,
            reason=reason,
            extras={"body": body, "content_type": content_type,
                    "headers": checked, "contact": self._local_contact},
        ))

    def progress(self, code: int, reason: str = "Ringing",
                 body: Union[str, bytes, None] = None,
                 content_type: str | None = None,
                 headers: dict[str, str] | None = None,
                 contact: str | None = None,
                 contact_params: str | None = None,
                 anchor: bool = False,
                 profile: str | None = None,
                 ws_uri: str | None = None) -> None:
        """UAS-mode provisional — send a 1xx response to the inbound INVITE
        **immediately** (e.g. ``183 Session Progress`` with early-media SDP, or
        ``180 Ringing``). Does not answer the call: the handler must still
        ``answer()`` / ``dial()`` / ``reject()`` for a final response.

        To a caller that sent ``Require: 100rel`` a 101-199 goes out reliably,
        and so does one carrying SDP to a caller that only sent
        ``Supported: 100rel`` (RFC 3262 §3): siphon adds ``Require: 100rel`` and its own ``RSeq``,
        retransmits it until the caller's PRACK, answers that PRACK itself, and
        sends a later provisional only after it.

        Args:
            code: Provisional status code (must be 1xx; 100 carries no To-tag).
            reason: Reason phrase.
            body: Optional response body (``bytes`` or ``str``) — early-media SDP.
            content_type: Content-Type for the body (e.g. ``"application/sdp"``).
            headers: Optional ``{name: value}`` mapping added to the 1xx, e.g.
                ``{"P-Early-Media": "sendrecv"}`` (RFC 5009) on an
                announcement's 183. The headers siphon owns raise
                ``ValueError`` (see ``reject()``): ``Require`` and ``RSeq``
                stay siphon's.
            contact: Optional SIP or SIPS URI siphon advertises as its Contact
                on the early dialog and, unless ``answer()`` names another, on
                the dialog after it (see ``answer()``).
            contact_params: Optional Contact header parameters for ``contact``.
            anchor: Answer the caller's offer on the media engine
                (``answer_local``) and send the engine's answer as the body, so
                ``rtpengine.play_media`` plays into it and a later ``dial()``
                connects the callee behind it. Takes no ``body``.
            profile: Media profile for ``anchor=True``.
            ws_uri: WebSocket bridge URI for ``anchor=True``.

        A ``dial()`` or sequential ``route()`` after the engine's own early
        answer offers the callee a far leg the engine binds behind it, and
        every later response repeats the caller's answer unchanged. A parallel
        ``fork()`` there, and a ``dial()`` after an early answer that is not
        the engine's, raise ``ValueError`` in siphon.

        Example::

            call.progress(183, "Session Progress", body=sdp, content_type="application/sdp")
            call.progress(183, "Session Progress", body=sdp,
                          content_type="application/sdp",
                          headers={"P-Early-Media": "sendrecv"})
        """
        if not 100 <= code < 200:
            raise ValueError(
                f"call.progress() requires a 1xx status code (got {code}); "
                f"use call.answer() for the final response"
            )
        checked = _uas_response_headers("call.progress", headers)
        local_contact = _uas_contact("call.progress", contact, contact_params)
        if anchor and (body is not None or code == 100):
            raise ValueError(
                "call.progress(anchor=True) sends the media engine's answer: "
                "it takes no body, and not a 100"
            )
        if isinstance(body, str):
            body = body.encode("utf-8")
        if local_contact is not None:
            self._local_contact = local_contact
        self._actions.append(Action(
            kind="progress",
            status_code=code,
            reason=reason,
            extras={"body": body, "content_type": content_type,
                    "headers": checked, "contact": self._local_contact,
                    "anchor": anchor, "profile": profile, "ws_uri": ws_uri},
        ))

    def handover(self, app: str, on_lost: str | None = None,
                 deadline_ms: int | None = None,
                 vars: dict[str, str] | None = None,
                 answer: bool = False,
                 profile: str | None = None,
                 ws_uri: str | None = None) -> None:
        """Hand this call over to an out-of-process control application (the ARI
        *Stasis* model). siphon holds the INVITE transaction un-dialed, sends a
        keep-alive ``180``, registers the call with the control plane, and emits
        a ``StasisStart`` (with the full SIP context) to the owning connection.
        The external app then drives the call (answer / play / dtmf / bridge /
        hangup) over the control WebSocket.

        A handoff deadline protects against an absent/slow controller: if no
        controller accepts and acts in time, a default action fires (``503`` by
        default), so a dead controller degrades instead of hanging calls.

        Args:
            app: The control app name (must be configured under ``control.apps``).
            on_lost: What to do if the owning connection is lost mid-call —
                ``"hangup"`` (end the call, the default) or ``"continue"``
                (leave it running without an owner).
            deadline_ms: Handoff deadline in milliseconds; ``None`` uses
                ``control.limits.handoff_deadline_ms``.
            vars: Per-call variables seeded into the control channel, readable +
                writable by the app via ``get_var`` / ``set_var``.
            answer: Answer-first (AI-park) mode. When ``True``, siphon answers
                (``200 OK``) and anchors media to the ``voice_ai`` bridge before
                handing over, so the controller drives an already-connected
                channel (answering commits the call; declining is a BYE, not a
                4xx). When ``False`` (default), the call is parked un-answered and
                the controller decides how to respond.
            profile: Answer-first only — the media profile to anchor with
                (default ``"voice_ai"``).
            ws_uri: Answer-first only — the per-call WebSocket bridge URI the media
                engine dials out for this leg's audio (computed per session /
                tenant). Supports ``{call_id}`` / ``{from_tag}`` / ``{from_user}``
                / ``{to_user}`` templating; falls back to the profile's own
                ``ws_uri`` when omitted.

        Raises:
            ValueError: if ``app`` is empty, ``on_lost`` is not one of
                ``"hangup"`` / ``"continue"``, or ``profile`` / ``ws_uri`` are
                passed without ``answer=True``.

        Example::

            @b2bua.on_invite
            async def route(call):
                if is_ai_number(call.to_uri):
                    call.handover("ai-app", answer=True,
                                  ws_uri="wss://ai.example/stream/{call_id}")
                elif is_ivr_number(call.to_uri):
                    call.handover("ivr-app", on_lost="hangup", deadline_ms=3000,
                                  vars={"queue": "support"})
                else:
                    call.dial(call.ruri)
        """
        if not app:
            raise ValueError("call.handover() requires a non-empty app name")
        if on_lost is not None and on_lost not in ("hangup", "continue"):
            detail = (
                " `fallback` would re-dispatch the call through the Python "
                "handlers, which does not exist; it behaved as `hangup`."
                if on_lost == "fallback"
                else ""
            )
            raise ValueError(
                f"call.handover(on_lost=…) is {on_lost!r}, which siphon does not "
                'implement — it is "hangup" (end the call, the default) or '
                '"continue" (leave it running without an owner).' + detail
            )
        if not answer and (profile is not None or ws_uri is not None):
            raise ValueError(
                "call.handover(profile=…/ws_uri=…) requires answer=True "
                "(they only apply to answer-first mode)"
            )
        self._actions.append(Action(
            kind="handover",
            extras={
                "app": app,
                "on_lost": on_lost,
                "deadline_ms": deadline_ms,
                "vars": dict(vars) if vars else {},
                "answer": answer,
                "profile": profile,
                "ws_uri": ws_uri,
            },
        ))

    def dial(
        self,
        uri: str,
        timeout: int = 30,
        max_duration: Optional[int] = None,
        next_hop: Optional[str] = None,
        flow: Optional["Flow"] = None,
        header_policy: Optional[str] = None,
        copy: Optional[list[str]] = None,
        strip: Optional[list[str]] = None,
        translate: Optional[list[tuple[str, str]]] = None,
        route: Optional[list[str]] = None,
        send_socket: Optional[str] = None,
        auth_passthrough: bool = False,
        number_policy: Optional[str] = None,
        format: Optional[str] = None,
        session_modification: Optional[str] = None,
        gateway_group: Optional[str] = None,
    ) -> None:
        """Dial a single B-leg target.

        Args:
            uri: Destination URI — drives the B-leg R-URI.  A SIP URI also
                gives the B-leg To its ``host[:port]``.  A ``tel:`` URI
                (RFC 3966), or one in any other scheme, has no host: it goes
                out as the R-URI as written, needs ``next_hop=``, ``route=``
                or ``flow=`` to be sent anywhere, and leaves the To as the
                caller wrote it (pin its host with :meth:`set_to_host`).
            timeout: How long the B-leg may **ring** before siphon gives up,
                in seconds.  On expiry siphon CANCELs, fires
                ``@b2bua.on_failure`` and answers the caller ``408``.
            max_duration: How long the call may stay **answered**, in seconds.
                A different clock from ``timeout``: it starts at the answer, so
                a call that rang for 25 seconds still gets its full talk time.
                On expiry siphon BYEs both legs through the ordinary teardown
                (CDR with ``disconnect_initiator="timeout"``, Rf/Ro
                ``ACR-STOP``, media released) with
                ``Reason: Q.850;cause=102``; no Python handler fires, the same
                as for a session-timer expiry.  ``None`` (the default) inherits
                ``b2bua.max_call_duration_secs``; ``0`` opts this call out of
                that ceiling.
            next_hop: Optional routing destination.  When set, the new
                INVITE's R-URI is still built from ``uri`` (so the called
                party / IMPU shape is preserved), but the message is sent
                to ``next_hop``.  Mirrors ``proxy.send_request(next_hop=...)``.
            flow: Captured inbound :class:`Flow` (typically ``contact.flow``
                from ``registrar.lookup()``).  When set, the B-leg INVITE is
                sent over that connection — RFC 5626 §5.3 connection reuse,
                mandatory for a WebSocket callee (RFC 7118 §5) whose Contact
                URI is unresolvable.  Bypasses DNS resolution of
                ``uri``/``next_hop``; guard on ``contact.is_local`` first.
                A callee's flow yields to a ``route=`` set, which is then its
                Path (RFC 3327 §5.3).  A ``registration.flow(impu)`` is the
                UE's own SA to the P-CSCF instead: the INVITE always leaves
                over it, and ``route=`` goes on the wire as Route headers
                (TS 24.229 §5.1.2A.1.1).  With ``listen.mtu`` set, an INVITE
                over that SA that is over the threshold (RFC 3261 §18.1.1)
                leaves over TCP from the UE's protected client port to the
                P-CSCF's protected server port, with a TCP Via, and falls back
                to UDP when the connection cannot be opened.  The leg stays on
                TCP for its CANCEL and in-dialog requests.  A callee's flow
                and a flow already on a stream transport keep their transport.
            header_policy: Qualified policy name selecting which header
                policy the framework applies when building the B-leg
                INVITE and forwarding responses back to the A-leg.
                Defaults to ``b2bua.default_header_policy`` from
                ``siphon.yaml`` (which itself defaults to
                ``"transparent-b2bua@2026"``).  Built-in presets:
                ``"transparent-b2bua@2026"`` (today's behaviour),
                ``"ims-intra-trust-domain@2026"`` (intra-trust IMS,
                passes P-* and end-to-end preconditions),
                ``"ims-trust-domain-boundary@2026"`` (BGCF/IBCF/P-CSCF
                edge, strict trust-boundary hygiene),
                ``"sip-trunk-edge@2026"`` (plain SIP trunk).  An
                operator-defined policy from the ``header_policies:``
                block of ``siphon.yaml`` is named the same way — one
                namespace, so a custom policy is indistinguishable from
                a built-in here.  Reach for one of those when the posture
                is "that preset, except for these headers", rather than
                repeating ``copy=[…]`` on every call site.  Whatever the
                policy, the B-leg INVITE's ``Supported`` and ``Allow`` are
                siphon's own, because siphon is that leg's UAC: ``Allow``
                is siphon's method set, and ``Supported`` is ``replaces``
                plus the caller's ``100rel`` / ``timer``, with the caller's
                ``precondition`` / ``histinfo`` / ``resource-priority``
                only when the policy copies what that extension negotiates
                with in both directions (``Supported`` + ``Require``,
                ``History-Info``, ``Resource-Priority`` out and
                ``Accept-Resource-Priority`` back).  A value set with
                :meth:`set_header` goes out instead.  Responses relayed back
                to the caller get the same treatment with the callee's tags:
                siphon's ``Allow``, and ``Supported`` narrowed the same way
                plus ``replaces``.
            copy: Per-call delta — headers to copy verbatim regardless of
                the preset's default verb (e.g. ``["X-Operator-Tag"]``).
            strip: Per-call delta — headers to strip regardless of the
                preset's default verb (e.g. ``["History-Info"]``).
            translate: Per-call delta — ``[(header_name, op_name), …]``
                pairs.  ``op_name`` is one of: ``"rfc7044"`` /
                ``"diversion-to-history-info"`` (translate ``Diversion``
                per RFC 7044).  Unknown ops are logged and dropped.
            route: Route header set prepended to the B-leg INVITE *after* the
                A-leg Route/Record-Route are stripped.  Carries the captured
                IMS Service-Route on MO calls so the request traverses the
                originating S-CSCF (RFC 3608).  A UE's route set is the
                P-CSCF's protected URI followed by the Service-Route (TS 24.229
                §5.1.2A.1.1): ``[f"<sip:{flow.remote_addr};lr>"] +
                registration.service_route(impu)``.  With a
                ``registration.flow()`` the route set rides the flow; with a
                callee's flow it replaces the flow (see ``flow``).  Each
                entry goes out as one ``name-addr`` (RFC 3261 §20.34)
                whatever form it is written in: a bare URI (``"sip:scscf.example.com:6060;lr"``,
                every parameter the URI's), a bracketed one, a full
                ``'"Name" <sip:...;lr>;param'``, or a received ``Route`` value
                with several bracketed entries, which is taken apart at its
                commas.  An entry that is not a SIP or SIPS URI raises
                ``ValueError`` naming it.
            send_socket: Optional egress socket pin
                (``"<transport>:<ip>:<port>"``, e.g. ``"udp:10.0.0.1:5060"``)
                — the operator equivalent of Kamailio's ``force_send_socket()``.
                Selects which of siphon's own configured listeners the B-leg
                INVITE leaves from on a multi-homed host; the B-leg Via
                advertises that listener's address.  UDP pins the exact
                ``(ip, port)`` listener; TCP/TLS bind the source IP with an
                ephemeral port.  Ignored when ``flow`` is set (the flow already
                pins egress), and when its transport doesn't match the B-leg
                transport.  A malformed spec raises ``ValueError``.
            auth_passthrough: Relay B-leg authentication to the caller
                end-to-end instead of siphon answering it (RFC 3261 §22.3).
                When ``True``, siphon copies ``Proxy-Authenticate`` (B→A) and
                ``Proxy-Authorization`` (A→B) across the B2BUA, and treats a
                B-leg ``401``/``407`` (with no ``set_credentials()`` on this
                call) as a *non-terminal* challenge: it forwards the challenge
                to the caller without firing ``@b2bua.on_failure``, writing a
                failure CDR, or tearing down the anchored media — so the caller
                (which holds the credentials) can authenticate and re-INVITE.
                Use this when the endpoint, not siphon, owns the credentials
                (e.g. an extension authenticating to its own PBX through the
                B2BUA).  Mutually exclusive with ``set_credentials()``; if both
                are set, the stored credentials win.
            number_policy: Named E.164 number policy (from ``number_policies:``)
                applied as the final normalization step: reformats the A-leg
                identity headers that flow to the B-leg plus this dial target.
                Defaults to ``b2bua.default_number_policy`` from ``siphon.yaml``
                when unset (no normalization if that is also unset).  Use
                :meth:`rewrite_identities` for imperative per-identity control.
            session_modification: ``"barred"`` for a callee that fails the
                call on any re-INVITE or UPDATE: siphon sends it none, asks it
                for no session timer, and answers the caller's holds and
                re-offers itself.  ``"allowed"`` overrides a barring gateway;
                ``None`` (the default) leaves it to
                ``gateway.groups[].session_modification``.  Another word raises
                ``ValueError``.
            gateway_group: Name of a configured ``gateway.groups[]`` entry the
                leg goes through.  siphon selects a healthy member of it (lowest
                priority tier first) and sends the INVITE there, while ``uri``
                stays the Request-URI; the leg answers its ``401``/``407``
                challenges with that group's credentials alone.  Name it when
                several trunks share one host and differ only by account.  A
                group that is not configured raises ``ValueError``, one with no
                member up ``RuntimeError``, each naming the group; siphon never
                falls back to the URI's host.  Not with ``next_hop`` or
                ``flow`` (``ValueError``).

        Example::

            # Basic dial (uses configured default policy)
            call.dial("sip:bob@10.0.0.2:5060", timeout=30)

            # 30s to answer, then at most an hour of talk time.
            call.dial("sip:bob@10.0.0.2:5060", timeout=30, max_duration=3600)

            # Device-driven proxy auth: let the extension authenticate to the
            # PBX itself; siphon just relays the challenge and credentials.
            call.dial("sip:bob@pbx.example.com:5060", auth_passthrough=True)

            # IMS edge: stamp canonical IMPU on R-URI, route via I-CSCF,
            # apply the trust-domain-boundary preset for outbound hygiene.
            call.dial(
                "sip:1000@ims.mnc001.mcc001.3gppnetwork.org",
                next_hop="sip:192.0.2.178:4060",
                header_policy="ims-trust-domain-boundary@2026",
                copy=["X-Operator-Tag"],
                strip=["History-Info"],
            )

            # Emergency call — keep PAI / Reason / Geolocation through a
            # trunk edge that would otherwise strip them.
            call.dial(
                "sip:911@psap.example.com",
                header_policy="sip-trunk-edge@2026",
                copy=["Geolocation", "Geolocation-Routing",
                      "P-Asserted-Identity", "Reason"],
            )
        """
        _validate_send_socket(send_socket)
        _check_session_modification(session_modification)
        if gateway_group is not None and flow is not None:
            raise ValueError(
                "call.dial(): gateway_group sends the leg to a member of the group, flow over a "
                "registered phone's connection: name one"
            )
        _check_gateway_group("call.dial", gateway_group, next_hop)
        if max_duration is not None:
            self._max_duration_secs = max_duration
        uri = self._normalize_dial_targets([uri], number_policy, format)[0]
        route_set = route_name_addrs(route)
        self._actions.append(Action(
            kind="dial",
            targets=[uri],
            timeout=timeout,
            next_hop=next_hop,
            extras={
                "max_duration": max_duration,
                "flow": flow,
                "header_policy": header_policy,
                "copy": copy or [],
                "strip": strip or [],
                "translate": translate or [],
                "route": route_set,
                "send_socket": send_socket,
                "auth_passthrough": auth_passthrough,
                "session_modification": session_modification,
                "gateway_group": gateway_group,
            },
        ))

    def fork(
        self,
        targets: list[Union[str, Contact]],
        strategy: str = "parallel",
        timeout: int = 30,
        max_duration: Optional[int] = None,
        header_policy: Optional[str] = None,
        copy: Optional[list[str]] = None,
        strip: Optional[list[str]] = None,
        translate: Optional[list[tuple[str, str]]] = None,
        send_socket: Optional[str] = None,
        auth_passthrough: bool = False,
        number_policy: Optional[str] = None,
        format: Optional[str] = None,
    ) -> None:
        """Fork to multiple B-leg targets.

        Args:
            targets: List of URI strings or :class:`Contact` objects.  Pass
                ``Contact`` objects (not just ``.uri``) for two reasons.  A
                binding this process accepted (``contact.is_local``) routes its
                branch over the captured inbound flow — RFC 5626 §5.3
                connection reuse, mandatory for a WebSocket callee (RFC 7118
                §5).  And a binding registered through an edge proxy gets its
                own RFC 3327 Path as that branch's Route set, which is also
                where the branch is sent (RFC 3261 §16.6 step 6) — without it
                the B-leg goes to the UE's own Contact, the address the Path
                exists to route around, and two bindings of one AoR would share
                the first one's route set.  Bare strings keep pure Request-URI
                routing.
            strategy: ``"parallel"`` (ring all, first answer wins, and the
                      other branches are CANCELled when one answers; the call
                      fails only once every branch has, with the best of their
                      failures and a single ``@b2bua.on_failure``) or
                      ``"sequential"`` (try in order).
            timeout: Per-branch ring timeout in seconds.  On expiry siphon
                CANCELs the branches still ringing and answers the caller
                ``408``, unless a branch already failed with something that
                outranks a timeout (a ``486``, say), which is relayed instead.
            max_duration: Cap on how long the call may stay answered, in
                seconds — same semantics as :meth:`dial`.  Unlike ``timeout``
                this is not per-branch: whichever branch answers hands over one
                answered call, and the cap is on that call.
            header_policy: Header policy applied to every branch of the fork —
                same semantics as :meth:`dial`, built-in or operator-defined
                (per-branch policy is a follow-up).
            copy: Per-call header copy deltas — same semantics as :meth:`dial`.
            strip: Per-call header strip deltas — same semantics as :meth:`dial`.
            translate: Per-call header translation deltas — same semantics as
                :meth:`dial`.
            send_socket: Optional egress socket pin applied to every branch
                (same ``"<transport>:<ip>:<port>"`` form as :meth:`dial`).  A
                per-branch captured flow still takes precedence for that branch.
            auth_passthrough: Relay B-leg authentication to the caller
                end-to-end — same semantics as :meth:`dial`.  Applies to every
                branch of the fork.
            number_policy: Named E.164 number policy applied to every branch
                target plus the A-leg identity headers — same semantics as
                :meth:`dial`.

        Example::

            contacts = registrar.lookup(call.ruri)
            # Pass Contact objects so WebSocket callees route over their flow.
            call.fork(contacts, strategy="parallel", timeout=30)
        """
        _validate_send_socket(send_socket)
        if max_duration is not None:
            self._max_duration_secs = max_duration
        uris = [t.uri if isinstance(t, Contact) else str(t) for t in targets]
        uris = self._normalize_dial_targets(uris, number_policy, format)
        self._actions.append(Action(
            kind="fork",
            targets=uris,
            strategy=strategy,
            timeout=timeout,
            extras={
                "max_duration": max_duration,
                "header_policy": header_policy,
                "copy": copy or [],
                "strip": strip or [],
                "translate": translate or [],
                "send_socket": send_socket,
                "auth_passthrough": auth_passthrough,
            },
        ))

    def route(
        self,
        routes: list["Route"],
        timeout: int = 30,
        max_duration: Optional[int] = None,
        send_socket: Optional[str] = None,
    ) -> None:
        """Route the call across an ordered list of carrier :class:`~siphon_sdk.lcr.Route`
        objects with **sequential failover** — B2BUA-only LCR execution.

        The carriers (from ``await lcr.route(call)``, optionally filtered /
        reordered) are tried cheapest-first: dial the first routable carrier
        (a ``gateway_group`` resolved to a healthy member, else ``next_hop`` /
        ``ruri``; the dialled number shaped by the route's ``number_policy``,
        else ``b2bua.default_number_policy``, with any ``tech_prefix``
        prepended to the shaped number and ``headers`` injected), and on a
        reroute cause advance to the next — each attempt a fresh B-leg dialog.
        On answer, :attr:`active_route` is the carrier that won.

        Args:
            routes: Ordered carriers (cheapest first).
            timeout: Default ring timeout (seconds) for a route without its own
                ``timeout_secs``.  Also the ring bound for a carrier that has
                shown progress (a 101-199): such a carrier keeps the call to the
                later of its own ``timeout_secs`` and this, counted from its
                dial, and the call then fails with 408 rather than going to the
                next carrier (unless the route sets
                ``reroute_after_progress``).  ``0`` leaves that ring unbounded.
                A sequence that ends on the ring timeout of a carrier that never
                sent a 101-199 fails with 503 instead: no carrier reached the
                callee.  So does one that moves on and finds none of the
                carriers left can be dialled, whatever the carrier before them
                did.
            max_duration: Cap on how long the call may stay answered, in
                seconds — same semantics as :meth:`dial`.  Per call, not per
                attempt: ``timeout`` bounds each carrier's ring, but the
                carrier that answers hands over one answered call.
            send_socket: Optional egress socket pin applied to every attempt.

        Example::

            @b2bua.on_invite
            async def route(call):
                decision = await lcr.route(call)
                if decision and decision.routes:
                    call.route(decision.routes)
        """
        _validate_send_socket(send_socket)
        if max_duration is not None:
            self._max_duration_secs = max_duration
        self._actions.append(Action(
            kind="route",
            targets=[route.carrier_id for route in routes],
            timeout=timeout,
            extras={
                "max_duration": max_duration,
                "routes": list(routes),
                "send_socket": send_socket,
            },
        ))

    def terminate(self) -> None:
        """Terminate the call (send BYE to both legs).

        Also honoured from ``@b2bua.on_answer``, where it fails the call rather
        than connecting it: the B-leg has answered by then but the A-leg has
        not — its 2xx is only sent once the handler returns — so the caller
        receives a ``500``, the answered B-leg is ACKed and BYEd, and no
        answer-time charging is reported. Use it when the handler discovers the
        call cannot work, typically because the media backend refused the
        answer. An exception out of the handler has the same effect.

        Example::

            @b2bua.on_bye
            def call_ended(call, initiator):
                call.terminate()

            @b2bua.on_answer
            def answered(call, reply):
                if not media_ok(reply):
                    call.terminate()
        """
        self._state = "terminated"
        self._actions.append(Action(kind="terminate"))

    def _last_decision(self) -> Optional[str]:
        for action in reversed(self._actions):
            if action.kind in _DECISION_KINDS:
                return action.kind
        return None

    def take_over(self, call_id: str, local_tag: str, remote_tag: str,
                  reinvite: bool = True,
                  headers: dict[str, str] | None = None) -> None:
        """Take over a dialog this node hosts for the party whose INVITE this is.

        The ``Replaces`` takeover (RFC 3891) for any header that names a
        dialog to hand over, decided by the script: an SCC AS taking the
        source access leg over for the INVITE an SRVCC transfer sends with
        ``Target-Dialog`` and ``Require: tdialog`` (RFC 4538, TS 24.237
        §12.3.5). Once the handler returns, siphon answers this INVITE
        ``200`` with the SDP the surviving party last gave, BYEs the named
        dialog's party, keeps the surviving party's dialog, and relays between
        it and this INVITE's dialog from then on.

        The dialog is named the way siphon holds it: its Call-ID, siphon's own
        tag on it, and the far party's tag on it. A ``Target-Dialog`` is
        written as its recipient sees the dialog (RFC 4538 §3), so siphon's tag
        is its ``local-tag`` and the far party's its ``remote-tag``.

        This is the script's authorisation, so it works whether or not
        ``b2bua.accept_replaces`` is set. Holding a dialog's identifiers is no
        authority to end it (RFC 3891 §5, RFC 4538 §4): check the request (its
        source, ``Require: tdialog``, your own correlation) first. It is an
        action like ``dial()``: the last action of the handler wins, and it
        runs after the handler returns. It cannot follow or precede
        ``answer()`` (``ValueError``).

        Refused on the wire once the handler returns: ``481`` when no dialog
        of this node matches, ``480`` when the named dialog is not confirmed
        yet (TS 24.237 §12.3.2.3), ``488`` when the INVITE carries no offer.

        Args:
            call_id: Call-ID of the dialog to take over.
            local_tag: siphon's own tag on that dialog.
            remote_tag: the far party's tag on that dialog.
            reinvite: ``True`` (default) re-INVITEs the surviving party with
                this INVITE's offer. ``False`` leaves it alone, for a new leg
                whose media is the old one's (TS 24.237 §12.3.5). The real
                engine raises ``ValueError`` for ``False`` on a call it
                anchors on a media engine.
            headers: Optional ``{name: value}`` mapping added to the ``200``
                that answers this INVITE (TS 24.237 §6A.4.3A: the remote
                party's ``P-Asserted-Identity``, ``Feature-Caps``, ``Accept``,
                ``Recv-Info``). The headers siphon owns raise ``ValueError``
                (see ``reject()``).

        Example::

            @b2bua.on_invite
            def on_invite(call):
                target = call.get_header("Target-Dialog")
                if target and "tdialog" in (call.get_header("Require") or ""):
                    dialog_call_id, _, rest = target.partition(";")
                    params = dict(p.strip().split("=", 1)
                                  for p in rest.split(";") if "=" in p)
                    call.take_over(dialog_call_id.strip(),
                                   local_tag=params["local-tag"],
                                   remote_tag=params["remote-tag"],
                                   reinvite=False,
                                   headers={"P-Asserted-Identity": "<tel:+15550100001>"})
                    return
                call.dial(call.ruri)
        """
        for name, value in (("call_id", call_id), ("local_tag", local_tag),
                            ("remote_tag", remote_tag)):
            if not isinstance(value, str):
                raise TypeError(f"call.take_over() {name} must be a str")
            if not value.strip():
                raise ValueError(f"call.take_over() requires a non-empty {name}")
        if not isinstance(reinvite, bool):
            raise TypeError("call.take_over() reinvite must be a bool")
        if self._last_decision() == "answer":
            raise ValueError(
                "call.take_over() after call.answer(): the INVITE is already answered"
            )
        checked = _uas_response_headers("call.take_over", headers)
        self._actions.append(Action(
            kind="take_over",
            extras={"call_id": call_id, "local_tag": local_tag,
                    "remote_tag": remote_tag, "reinvite": reinvite,
                    "headers": checked},
        ))

    @property
    def capture_decision(self) -> Optional[bool]:
        """What :meth:`capture` decided for the pcap spool: ``True`` or
        ``False`` overrides ``capture.pcap.default``, ``None`` leaves it.

        Read-only view, for test assertions.
        """
        return self._capture_decision

    @property
    def capture_media(self) -> Optional[bool]:
        """What :meth:`capture` / :meth:`capture_start` asked of the media:
        ``True`` or ``False``, or ``None`` when left out (the node's
        ``capture.pcap.default`` decides). Read-only view, for test
        assertions."""
        return self._capture_media

    @property
    def capture_payload(self) -> dict:
        """The ``payload`` the script named (kind to ``"full"`` or
        ``"header_only"``); a kind it left out keeps the configured value.
        Read-only view, for test assertions."""
        return dict(self._capture_payload)

    @property
    def capturing(self) -> bool:
        """Whether :meth:`capture_start` is in effect (cleared by
        :meth:`capture_stop`). Read-only view, for test assertions."""
        return self._capturing

    def capture(self, enabled: bool = True, media: Optional[bool] = None,
                payload: Optional[dict] = None) -> None:
        """Decide whether this call's SIP signalling is captured to the pcap
        spool (``capture.pcap``), over the configured default and in either
        direction.

        Decide in ``@b2bua.on_invite``: the INVITE is already held and is
        written first, then every message of the call follows, one file per leg
        (the A-leg's named after the A-leg Call-ID, each B-leg's after its own),
        with a JSON sidecar beside each that lists the call's legs. The last call to ``capture()``
        before the handler returns wins.

        ``media`` left out follows ``capture.pcap.default``: on
        ``sip_and_media`` the call is captured with its media, on ``sip``
        without. ``media=False`` forces SIP only, ``media=True`` forces media.
        With media the media engine writes
        the RTP and RTCP of the call into a file of its own, and the two are
        merged into each leg's file when the call ends (``capture.pcap.merge``). It
        needs ``media.backend: siphon-rtp``; on another engine the real call
        raises ``RuntimeError``. ``payload`` overrides what the configured
        ``capture.pcap.media_payload`` keeps, per kind of media; a kind left
        out keeps the configured value. (The mock cannot know whether
        ``capture.pcap`` is configured or which media backend the node runs,
        so it does not raise for those; the engine does.)

        Args:
            enabled: ``True`` to capture this call, ``False`` to leave it out
                even when ``capture.pcap.default`` is ``sip``.
            media: ``None`` (default) follows ``capture.pcap.default``;
                ``True`` captures the media too, ``False`` does not.
            payload: ``{"audio": "full" | "header_only", "dtmf": ..., "text": ...}``.
                Needs media (``media=True``, or the default). ``video`` is not
                captured.

        Raises:
            ValueError: ``payload`` with ``media=False``, ``media=True`` with
                ``enabled=False``, an unknown kind or a bad mode.

        Example::

            @b2bua.on_invite
            def route(call):
                call.capture()          # capture this call, whatever the default
                call.capture(media=True, payload={"audio": "full"})
                call.dial("sip:bob@example.com")
        """
        named = checked_payload("call.capture", enabled, media, payload)
        self._capture_decision = enabled
        self._capture_media = media
        self._capture_payload = named

    def capture_start(self, media: Optional[bool] = None,
                      payload: Optional[dict] = None) -> None:
        """Start capturing a call that is already up, from now on: the messages
        before this call are not in the file. Takes effect at once, and may be
        called from any handler of the call.

        ``media`` left out follows ``capture.pcap.default``, as for
        :meth:`capture` (``capture_start()`` on a ``sip_and_media`` node
        captures the media too). With media the media engine starts writing the call's RTP and
        RTCP from now on (what came before is not in the file), and the two
        files are merged when the call ends. ``payload`` is as for
        :meth:`capture`. Needs ``media.backend: siphon-rtp`` and an engine that
        lists ``pcap_capture``; the real call raises ``RuntimeError`` without
        the first, and an engine that refuses the start is logged and counted
        (``siphon_pcap_spool_media_total{outcome="engine_refused"}``) with the
        call captured SIP only.

        Example::

            @b2bua.on_answer
            def answered(call, reply):
                call.capture_start(media=True)
        """
        named = checked_payload("call.capture_start", True, media, payload)
        self._capture_media = media
        self._capture_payload = named
        self._capturing = True

    def capture_stop(self) -> None:
        """Stop capturing this call: its file is finished (renamed to
        ``.pcap``) a moment later, and the media engine, if it was capturing
        the call's media, closes its file and reports it, so the two are merged
        right away rather than at the call's end. A no-op for a call that is
        not being captured.

        Example::

            @b2bua.on_answer
            def answered(call, reply):
                call.capture_stop()
        """
        self._capture_decision = False
        self._capture_media = False
        self._capturing = False

    @property
    def max_duration(self) -> Optional[int]:
        """The cap this call carries on how long it may stay answered, in
        seconds, or ``None`` when it inherits ``b2bua.max_call_duration_secs``.

        Read-only view of what ``max_duration=`` / :meth:`set_max_duration`
        recorded, for test assertions.
        """
        return self._max_duration_secs

    def set_max_duration(self, seconds: int) -> None:
        """Cap how long this call may stay answered, in seconds.

        The same knob as ``max_duration=`` on :meth:`dial` / :meth:`fork` /
        :meth:`route`, reachable from a call that never dials — a UAS-mode
        :meth:`answer` (IVR, announcement) or a :meth:`handover` — which would
        otherwise be stuck on the configured ceiling.

        The clock starts at the answer.  On expiry siphon BYEs both legs
        through the ordinary teardown (CDR, charging stop, media release) with
        ``Reason: Q.850;cause=102``; no Python handler fires.  ``0`` means
        uncapped, overriding a configured ``b2bua.max_call_duration_secs``.

        Example::

            @b2bua.on_invite
            def ivr(call):
                call.set_max_duration(600)     # 10 minutes, then hang up
                call.answer(200, "OK")
        """
        self._max_duration_secs = seconds

    def accept_refer(self, target: Optional[str] = None,
                     next_hop: Optional[str] = None,
                     mode: Optional[str] = None,
                     profile: Optional[str] = None,
                     number_policy: Optional[str] = None,
                     format: Optional[str] = None,
                     timeout: Optional[int] = None,
                     gateway_group: Optional[str] = None) -> None:
        """Accept an incoming REFER and honour the transfer.

        Call this from a ``@b2bua.on_refer`` handler to proceed with the
        transfer the remote party asked for.

        Args:
            target: Optionally rewrite the transfer destination before
                honouring it.  Defaults to :attr:`refer_to` (the URI carried
                in the incoming Refer-To header).
            next_hop: Optionally steer egress to a specific next-hop, exactly
                like ``dial(next_hop=...)`` — the R-URI is still built from
                ``target`` (so the referred-to identity is preserved on the
                wire) but the message is sent to ``next_hop``.
            mode: How siphon honours the REFER:

                - ``"terminate"`` — siphon **terminates** the transfer: it
                  answers ``202 Accepted`` locally, dials ``target`` (the
                  Refer-To) as a brand-new leg, re-bridges the surviving leg to
                  it, and sends BYE to the referred-away leg.  The transferor
                  drops out; siphon owns both new legs.  The transferee never
                  sees the REFER.

                  The new leg is dialled **directly**: ``@b2bua.on_invite``
                  does not run again for it, so any routing that handler does
                  is this handler's to repeat.  ``number_policy`` below covers
                  the number-shaping half of that.
                - ``"transparent"`` — siphon **re-emits** the REFER on the far
                  leg and relays the far leg's ``202 Accepted`` plus the
                  sipfrag ``NOTIFY`` progress reports back to the transferor,
                  staying out of the transfer decision.
                - ``None`` (default) — use the configured
                  ``b2bua.default_refer_mode`` from ``siphon.yaml`` (which
                  itself defaults to ``"terminate"``).
            profile: Media profile for the pairing the transfer creates.

                **Required whenever the call is anchored with a
                direction-bound profile** — one whose offer and answer halves
                describe different sides, such as ``srtp_to_rtp`` at an
                SRTP edge.  A transfer moves the party that half was
                written for out of the call, so inheriting the profile
                re-offers *that party's* transport to whoever remains: SRTP to
                a plain-RTP carrier, which answers ``m=audio 0``.  The call
                connects and carries no audio in either direction, and the SIP
                trace looks healthy.

                Direction-bound built-ins: ``srtp_to_rtp``, ``rtp_to_srtp``,
                ``ws_to_rtp``, ``wss_to_rtp``.  ``rtp_passthrough`` is
                symmetric and re-pairs safely.  ``None`` inherits the call's
                profile, which is correct only when it is symmetric; siphon
                logs a WARN when it is not.
            number_policy: Reshape the transferred leg's number, exactly as
                ``dial(number_policy=...)`` reshapes a dialled one: this named
                policy, else ``b2bua.default_number_policy``, else no
                reshaping.  It applies to ``target`` (and so to the R-URI and
                To of the triggered INVITE) and to that INVITE's identity
                headers.

                Without it the target goes out in whatever shape the
                *referrer* named it in.  A ``Refer-To`` often names
                ``+E.164``, so a trunk that takes bare digits sees every
                ordinary call arrive as ``32...`` and every transferred one as
                ``+32...``.

                Terminate mode only: in ``"transparent"`` mode siphon dials
                nothing — it re-emits the REFER and the far end resolves the
                target under its own numbering — so this has no effect there.
            format: The inline form of the same thing, exactly as on
                :meth:`rewrite_identities`: ``"e164"``, ``"plain"``,
                ``"international"`` or ``"national"``, applied over the default
                identity header set on the configured home locale.  Use this
                when you shape numbers inline and have no ``number_policies:``
                block to name.  Pass this or ``number_policy``, never both.
            gateway_group: Send the transferred leg through a member of this
                configured gateway group, exactly as ``dial(gateway_group=...)``
                does: ``target`` stays the R-URI and the leg answers challenges
                with that group's credentials alone.  Terminate mode only; not
                with ``next_hop``.  A group that is not configured raises
                ``ValueError``, one with no member up ``RuntimeError``.

        Raises:
            ValueError: if ``mode`` is not one of ``None``, ``"terminate"``,
                or ``"transparent"``; if ``number_policy`` names a policy that
                is not configured; if ``format`` is not a known format; if
                both ``number_policy`` and ``format`` are given; or (siphon
                only, the mock cannot know) with ``session_modification_barred``
                when a ``"terminate"`` transfer's surviving party bars session
                modification on a call whose media is not anchored, since its
                media could follow the target only by a re-INVITE to it.

        Example::

            @b2bua.on_refer
            def handle_refer(call):
                # Blind transfer — let siphon terminate + re-bridge (default).
                call.accept_refer()

            @b2bua.on_refer
            def handle_refer(call):
                # Steer the referred-to leg out a specific trunk, transparently.
                call.accept_refer(next_hop="sip:trunk.example.com:5060",
                                  mode="transparent")

            @b2bua.on_refer
            def handle_refer(call):
                # SRTP edge: the SRTP party is the one leaving, so the pair
                # that remains is plain RTP on both sides.
                call.accept_refer(target=call.refer_to, mode="terminate",
                                  profile="rtp_passthrough")

            @b2bua.on_refer
            def handle_refer(call):
                # Trunk takes bare digits; the Refer-To names +E.164.
                call.accept_refer(target=target, next_hop=gw.uri,
                                  mode="terminate", profile="rtp_passthrough",
                                  number_policy="carrier-plain@2026")

            @b2bua.on_refer
            def handle_refer(call):
                # Same thing inline, with no number_policies: block to name.
                call.accept_refer(target=target, next_hop=gw.uri,
                                  mode="terminate", profile="rtp_passthrough",
                                  format="plain")

        ``mode="script"``: siphon transfers nothing and dials nothing. It
        answers ``202 Accepted`` and sends the first NOTIFY (sipfrag ``100
        Trying``, RFC 3515 section 2.4.4) **at once**, before the handler
        returns, so the handler can go on to do what the REFER asks itself and
        then report with ``b2bua.complete_refer(call.call_id, code)``. The
        referrer stays in its dialog: a REFER to a conference focus inside a
        participant's dialog (RFC 4579 section 5.5), say. ``timeout`` (seconds,
        default 60, at most 180) is how long the script has to report before
        siphon reports ``503`` for it. ``target``, ``next_hop``, ``profile``,
        ``number_policy`` and ``format`` do not apply and raise ``ValueError``;
        a REFER no longer awaiting a decision raises ``RuntimeError``::

            @b2bua.on_refer
            async def on_refer(call):
                call.accept_refer(mode="script")     # 202 + NOTIFY 100 now
                code = await add_to_conference(call.refer_to)
                b2bua.complete_refer(call.call_id, code)
        """
        if mode == "script":
            if any(value is not None for value in
                   (target, next_hop, profile, number_policy, format, gateway_group)):
                raise ValueError(
                    'accept_refer(mode="script") dials nothing: target, next_hop, '
                    "gateway_group, profile, number_policy and format do not apply"
                )
            from siphon_sdk import mock_module
            mock_module.get_b2bua().open_script_refers.add(self.call_id)
            self._actions.append(Action(
                kind="accept_refer",
                extras={"mode": "script", "timeout": timeout},
            ))
            return
        if timeout is not None:
            raise ValueError('accept_refer(timeout=…) applies to mode="script" only')
        if mode not in (None, "terminate", "transparent"):
            raise ValueError(
                f"accept_refer(mode=...) must be None, 'terminate', 'transparent' "
                f"or 'script' (got {mode!r})"
            )
        if gateway_group is not None and mode == "transparent":
            raise ValueError(
                'accept_refer(mode="transparent") relays the REFER and dials no leg: '
                'gateway_group applies to mode="terminate"'
            )
        _check_gateway_group("call.accept_refer", gateway_group, next_hop)
        from siphon_sdk import mock_module
        mock_module.get_numbers()._resolve_dial(number_policy, format)
        self._actions.append(Action(
            kind="accept_refer",
            targets=[target] if target else None,
            next_hop=next_hop,
            extras={"mode": mode, "profile": profile,
                    "number_policy": number_policy, "format": format,
                    "gateway_group": gateway_group},
        ))

    def reject_refer(self, code: int, reason: str) -> None:
        """Reject an incoming REFER.

        Args:
            code: SIP status code (e.g. 403, 603).
            reason: Reason phrase.

        Example::

            @b2bua.on_refer
            def handle_refer(call):
                call.reject_refer(403, "Forbidden")
        """
        self._actions.append(Action(kind="reject_refer", status_code=code, reason=reason))

    def refer(self, target: str, replaces: Optional[dict] = None) -> None:
        """Originate an outbound REFER — siphon is the *referrer*.

        Use this when siphon itself drives the transfer, e.g. a UAS/IVR
        offload that answers the call, plays a menu, then transfers the caller
        onward.  This is the mirror of :meth:`accept_refer` (which honours a
        REFER siphon *received*).

        Args:
            target: The Refer-To URI — where the remote party should be
                transferred to.
            replaces: For an **attended** transfer, a dict identifying the
                dialog to replace (RFC 3891) with keys ``call_id``,
                ``from_tag`` and ``to_tag`` (and an optional ``early_only``
                bool).  Omit / ``None`` for a **blind** transfer.

        Raises:
            ValueError: if ``replaces`` is given but is missing any of
                ``call_id`` / ``from_tag`` / ``to_tag``.

        Note:
            This is a **deferred** call action — it is honoured after the
            handler returns, so it works from a call-scoped handler like
            ``@b2bua.on_answer``.  From an out-of-band event callback
            (``@rtpengine.on_dtmf``, a timer) where no ``call`` is in scope and
            deferred actions are no-ops, use the imperative
            :func:`b2bua.refer` (keyed by Call-ID) instead.

        Example::

            @b2bua.on_answer
            def on_answer(call, reply):
                # Blind transfer the freshly answered call onward.
                call.refer("sip:+15550142@example.com")

            @b2bua.on_answer
            def attended(call, reply):
                call.refer(
                    "sip:+15550142@example.com",
                    replaces={"call_id": "held-dialog@example.com",
                              "from_tag": "ft-held",
                              "to_tag": "tt-held"},
                )
        """
        _validate_replaces(replaces)
        self._actions.append(Action(
            kind="refer",
            targets=[target],
            next_hop=None,
            extras={"replaces": replaces},
        ))

    def session_timer(self, expires: Union[int, str, None] = None,
                      min_se: int = 90, refresher: str = "b2bua") -> None:
        """Run an RFC 4028 session timer on this call, overriding ``session_timer:``.

        siphon negotiates a session timer on each dialog of the call: the
        callee's, where siphon sends the INVITE, and the caller's, where siphon
        answers it. It refreshes the dialogs it ends up the refresher of and
        ends the call when a session runs out on either.

        A call siphon answers itself has the caller's dialog only, and the
        timer runs there: call this before ``call.answer()`` in the same
        handler and the 2xx carries ``Session-Expires`` with the refresher,
        and ``Require: timer`` toward a caller that supports the extension
        (RFC 4028 section 9). ``answer(headers=...)`` refuses those headers,
        which stay siphon's. What the caller asked for comes first there: a
        shorter ``Session-Expires`` is the interval and a refresher it named
        stands. A caller that neither supports the extension nor asks for an
        interval gets no timer when ``refresher`` is ``"uac"``: it cannot
        refresh, and siphon was not asked to.

        ``call.session_timer("off")`` runs no session timer at all, whatever
        the ``session_timer:`` block says: no ``Session-Expires`` is asked of
        the callee, granted to the caller or relayed, so no refresh is ever
        sent. For a peer that fails the call on a re-INVITE or UPDATE; a leg
        that bars session modification (``session_modification: barred``)
        runs none on its own dialog anyway.

        Args:
            expires: Session interval in seconds (default 1800), or ``"off"``
                for no session timer.
            min_se: Smallest session interval accepted, in seconds (default 90).
            refresher: Who siphon would have refresh each dialog, where the
                negotiation leaves it the choice: ``"uac"`` (the UAC of each
                dialog: siphon refreshes the callee, the caller refreshes
                itself), ``"uas"`` (the UAS of each: the callee refreshes
                itself, siphon refreshes the caller) or ``"b2bua"`` (siphon
                refreshes both). Default ``"b2bua"``. A caller that chose its own
                refresher, or cannot refresh, keeps what RFC 4028 gives it.

        Raises:
            ValueError: ``refresher`` is not one of ``"uac"``, ``"uas"`` or
                ``"b2bua"``, or ``expires`` is a word other than ``"off"``.

        Example::

            @b2bua.on_invite
            def new_call(call):
                call.session_timer(1800, min_se=90, refresher="b2bua")
                call.dial("sip:bob@example.com")

            @b2bua.on_invite
            def announcement(call):
                # No callee: the caller refreshes, or is released at expiry.
                call.session_timer(1800, min_se=90, refresher="uac")
                call.answer(200, "OK", body=sdp, content_type="application/sdp")
        """
        if isinstance(expires, str):
            if expires != "off":
                raise ValueError(
                    f'session_timer expires must be seconds or "off", not {expires!r}'
                )
            self._actions.append(Action(kind="session_timer",
                                        extras={"expires": "off"}))
            return
        if refresher.lower() not in ("uac", "uas", "b2bua"):
            raise ValueError(
                f'refresher must be "uac", "uas" or "b2bua", not {refresher!r}'
            )
        self._actions.append(Action(
            kind="session_timer",
            extras={"expires": 1800 if expires is None else expires,
                    "min_se": min_se, "refresher": refresher.lower()},
        ))

    def keep_call_id(self) -> None:
        """Copy the A-leg Call-ID to the B-leg instead of generating a new one.

        By default the B2BUA generates a fresh Call-ID for each B-leg to fully
        decouple the two SIP dialogs (proper topology hiding).  Call this
        method if you need the trunk to see the same Call-ID as the
        originating side.

        Note: the From-tag is **always** regenerated regardless — it must be
        unique per leg.

        Example::

            @b2bua.on_invite
            def on_invite(call):
                call.keep_call_id()  # trunk sees same Call-ID
                call.dial("sip:trunk@carrier.example.com")
        """
        self._actions.append(Action(kind="keep_call_id"))

    def set_credentials(self, username: str, password: str) -> None:
        """Set outbound credentials for B-leg digest authentication.

        When the B-leg returns 401/407, SIPhon automatically retries the
        INVITE with these credentials instead of firing ``on_failure``.

        Args:
            username: Digest username.
            password: Digest password.

        Example::

            @b2bua.on_invite
            def on_invite(call):
                call.set_credentials("trunk_user", "s3cret")
                call.dial("sip:gw@carrier.example.com")
        """
        self._actions.append(Action(
            kind="set_credentials",
            extras={"username": username, "password": password},
        ))

    def set_ruri_user(self, value: str) -> None:
        """Set the user part of the Request-URI.

        Args:
            value: New user part (e.g. ``"+33123456789"``).

        Example::

            @b2bua.on_invite
            async def on_invite(call):
                call.set_ruri_user("+33123456789")
                call.dial("sip:gw@carrier.example.com")
        """
        if self._ruri is not None:
            self._ruri.user = value

    def restrict_caller_id(self) -> None:
        """Withhold the calling party's identity on the B-leg (CLIR).

        RFC 3323 §4.1 / 3GPP TS 24.607::

            @b2bua.on_invite
            def route(call):
                if caller_withheld(call):
                    call.restrict_caller_id()
                call.dial(str(call.ruri))

        - ``From`` becomes ``"Anonymous" <sip:anonymous@anonymous.invalid>``,
          keeping its dialog tag.
        - ``Privacy: id`` is asserted (RFC 3325 §7), appended to any existing
          ``Privacy`` value rather than replacing it.
        - ``P-Asserted-Identity`` is left intact, carrying the real identity to
          the trusted next hop — that is how the network stays able to identify
          the caller for regulatory and emergency purposes.
        - ``P-Preferred-Identity`` is removed: it is the UA's *request* for what
          to assert, and forwarding it past a privacy boundary re-leaks the
          number.

        Setting ``Privacy: id`` by hand while leaving the real number in
        ``From`` leaks it to every carrier that renders ``From`` rather than
        PAI — which defeats CLIR while looking like it works.  This moves both
        together.

        Call it *after* any identity reshaping: anonymisation is the last step,
        or a number policy will try to reformat ``anonymous`` as a number.  The
        LCR twin is a route's ``caller_id_presentation="restricted"``.
        """
        from_raw = self._headers.get("From")
        tag = None
        if from_raw and ";tag=" in from_raw:
            tag = from_raw.split(";tag=", 1)[1].split(";")[0]
        anonymous = '"Anonymous" <sip:anonymous@anonymous.invalid>'
        if tag:
            anonymous = f"{anonymous};tag={tag}"
        self._headers["From"] = anonymous
        self._headers.pop("P-Preferred-Identity", None)

        existing = self._headers.get("Privacy", "")
        tokens = [t.strip() for t in existing.split(";") if t.strip()]
        if "id" not in [t.lower() for t in tokens]:
            tokens.append("id")
        self._headers["Privacy"] = ";".join(tokens)

    def set_caller_id(self, number: str) -> bool:
        """Present ``number`` as the calling party.

        Applied to ``From`` and to ``P-Asserted-Identity`` /
        ``P-Preferred-Identity`` where present, preserving the dialog tag —
        which is why this exists rather than a ``set_header("From", ...)``: the
        B-leg ``From`` host is rewritten after the script runs, and a ``From``
        set without a tag drops the mandatory dialog tag (RFC 3261 §8.1.1.3), a
        failure that only surfaces later on the ACK.

        Unlike a number policy, which reshapes the *format* of whatever number
        is already there, this substitutes a different one.  The LCR twin is a
        route's ``caller_id``.

        Returns ``True`` if anything was rewritten.
        """
        if not number:
            return False
        rewritten = False
        for header in ("From", "P-Asserted-Identity", "P-Preferred-Identity"):
            value = self._headers.get(header)
            if not value or "@" not in value:
                continue
            before, _, after = value.partition("@")
            scheme, _, _user = before.rpartition(":")
            self._headers[header] = f"{scheme}:{number}@{after}"
            rewritten = True
        return rewritten

    def set_from_user(self, value: str) -> None:
        """Set the user part of the From header URI.

        Preserves display name and tag parameter while replacing the user part.

        Args:
            value: New user part (e.g. ``"+33123456789"``).

        Example::

            @b2bua.on_invite
            async def on_invite(call):
                call.set_from_user("+33123456789")
                call.dial("sip:gw@carrier.example.com")
        """
        if self._from_uri is not None:
            self._from_uri.user = value

    def set_to_user(self, value: str) -> None:
        """Set the user part of the To header URI.

        Mirrors :meth:`set_from_user` / :meth:`set_ruri_user` for the To
        header.  Useful at IMS edges (BGCF inbound) where the B-leg R-URI
        is rewritten from a public E.164 to a short-code IMPU and
        downstream nodes expect To to match.

        Preserves scheme/host/port and any existing To-tag — only the
        userpart changes.  Must be called before :meth:`dial` for the
        change to take effect on the B-leg INVITE.

        Args:
            value: New user part (e.g. ``"1000"``).

        Example::

            @b2bua.on_invite
            async def on_invite(call):
                call.set_ruri_user("1000")
                call.set_to_user("1000")
                call.dial("sip:1000@ims.mnc001.mcc001.3gppnetwork.org")
        """
        if self._to_uri is not None:
            self._to_uri.user = value

    def rewrite_identities(
        self,
        policy: Optional[str] = None,
        format: Optional[str] = None,
        headers: Optional[list[str]] = None,
        home: Optional[str] = None,
    ) -> int:
        """Rewrite dialable identity userparts into a target E.164 shape.

        Walks From, To, P-Asserted-Identity, P-Preferred-Identity (and any
        opted-in header) on the A-leg INVITE, which flows to the B-leg. Pass
        **either** a named ``policy`` from ``number_policies:`` **or** an inline
        ``format`` (``"e164"`` | ``"plain"`` | ``"international"`` |
        ``"national"``) with an optional ``headers`` list and ``home``
        country-code override. Returns the number of headers changed. Must be
        called before :meth:`dial`.

        Example::

            call.rewrite_identities("ims-e164@2026")
            call.rewrite_identities(format="e164")
        """
        from siphon_sdk import mock_module

        resolved = mock_module.get_numbers()._resolve(policy, format, headers, home)
        return self._apply_number_policy(resolved, include_request_uri=True)

    def _apply_number_policy(self, resolved, include_request_uri: bool) -> int:
        from siphon_sdk.numbers import rewrite_nameaddr_userpart

        changed = 0
        for header in resolved.headers:
            target = resolved.format_for(header)
            if header == "request-uri":
                uri = self._ruri
                if include_request_uri and uri is not None and getattr(uri, "user", None):
                    new = resolved.reformat_user(uri.user, target)
                    if new is not None:
                        uri.user = new
                        changed += 1
            elif header in ("From", "To"):
                uri = self._from_uri if header == "From" else self._to_uri
                if uri is not None and getattr(uri, "user", None):
                    new = resolved.reformat_user(uri.user, target)
                    if new is not None:
                        uri.user = new
                        changed += 1
            else:
                raw = self._headers.get(header)
                if raw:
                    new_value = rewrite_nameaddr_userpart(
                        raw, lambda user: resolved.reformat_user(user, target)
                    )
                    if new_value != raw:
                        self._headers[header] = new_value
                        changed += 1
        return changed

    def _normalize_dial_targets(
        self, targets: list, number_policy: Optional[str], format: Optional[str] = None
    ) -> list:
        """Apply a B2BUA dial/fork number policy: normalize the A-leg header
        identities plus each branch target. Returns the (possibly rewritten)
        targets."""
        from siphon_sdk import mock_module
        from siphon_sdk.numbers import rewrite_nameaddr_userpart

        resolved = mock_module.get_numbers()._resolve_dial(number_policy, format)
        if resolved is None:
            return targets
        self._apply_number_policy(resolved, include_request_uri=False)
        target_format = resolved.format_for("request-uri")
        return [
            rewrite_nameaddr_userpart(
                target, lambda user: resolved.reformat_user(user, target_format)
            )
            if isinstance(target, str)
            else target
            for target in targets
        ]

    def set_from_host(self, value: str) -> None:
        """Pin the host part of the B-leg From header URI.

        By default the B2BUA rewrites the From URI host to its own advertised
        address (topology hiding — masking the A-leg identity).  At a
        multitenant edge the downstream selects the tenant from the From
        domain: a domainless call lands in an unauthenticated/default routing
        context, so the tenant domain must survive.  ``set_from_host()`` opts
        this leg out of the From host-rewrite and pins the host to ``value``.

        Only the host changes; scheme/user/port/params and the From-tag are
        preserved.  ``value`` is a bare host (no port).  Must be called before
        :meth:`dial` for the change to take effect on the B-leg INVITE — same
        model as :meth:`set_from_user`.

        Args:
            value: New host (e.g. ``"tenant.example.com"``).

        Example::

            @b2bua.on_invite
            async def on_invite(call):
                call.set_from_host("tenant.example.com")
                call.dial(str(call.ruri), next_hop="sip:pbx.example.com:5060")
        """
        if self._from_uri is not None:
            self._from_uri.host = value

    def set_to_host(self, value: str) -> None:
        """Pin the host part of the B-leg To header URI.

        By default the B2BUA rewrites the To URI host to the dial-target host,
        and leaves it as the caller wrote it when the target has none (a
        ``tel:`` URI).  ``set_to_host()`` pins it to ``value`` instead, so the
        To domain does what the script says regardless of the routing next-hop
        (declarative replacement for the raw
        ``set_header("To", "<sip:user@host>")`` idiom).

        Only the host changes; scheme/user/port/params and any To-tag are
        preserved.  ``value`` is a bare host (no port).  Must be called before
        :meth:`dial` — same model as :meth:`set_to_user`.

        Args:
            value: New host (e.g. ``"trunk.example.com"``).

        Example::

            @b2bua.on_invite
            async def on_invite(call):
                call.set_to_user(callee)
                call.set_to_host(TRUNK_DOMAIN)
                call.dial(str(call.ruri))
        """
        if self._to_uri is not None:
            self._to_uri.host = value

    def set_from_uri(self, value: str) -> None:
        """Replace the entire From header URI on the B-leg INVITE.

        The whole-URI form of :meth:`set_from_user` / :meth:`set_from_host` —
        rewrites scheme, user, host, port and URI params in one call while
        preserving the display name and From-tag. The host is also pinned (the
        B-leg builder would otherwise rewrite it to the advertised address for
        topology hiding — same opt-out as :meth:`set_from_host`). Must be called
        before :meth:`dial`.

        Args:
            value: New From URI, e.g.
                ``"sip:+31123@tenant.example.com:5060;transport=tcp"``.

        Example::

            @b2bua.on_invite
            async def on_invite(call):
                call.set_from_uri("sip:1001@tenant.example.com:5060")
                call.dial("sip:gw@carrier.example.com")
        """
        self._from_uri = _parse_uri(value)

    def set_to_uri(self, value: str) -> None:
        """Replace the entire To header URI on the B-leg INVITE.

        The whole-URI form of :meth:`set_to_user` / :meth:`set_to_host`,
        preserving the display name and any To-tag. The host is also pinned
        (same opt-out as :meth:`set_to_host`). Must be called before
        :meth:`dial`.

        Args:
            value: New To URI, e.g.
                ``"sip:1000@ims.mnc001.mcc001.3gppnetwork.org"``.
        """
        self._to_uri = _parse_uri(value)

    def set_contact_user(self, value: str) -> None:
        """Inject a userpart into the B-leg Contact URI, keeping siphon's
        advertised host:port.

        The B2BUA advertises its own address as the Contact so in-dialog
        requests (BYE, re-INVITE) route back through siphon; by default that
        Contact is userless (RFC 3261 §8.1.1.8 puts no identity in the Contact
        userpart). ``set_contact_user()`` adds a userpart while leaving the
        host:port untouched, so in-dialog routing still works and the userpart
        rides along — e.g. a downstream that keys a tenant/extension off the
        Contact userpart, the way it does for a REGISTER Contact.

        Pass an empty string to force a userless Contact. Must be called before
        :meth:`dial`.

        Args:
            value: Contact userpart (e.g. the extension).

        Example::

            @b2bua.on_invite
            async def on_invite(call):
                call.set_contact_user(call.from_uri.user)
                call.dial("sip:gw@carrier.example.com")
        """
        self._contact_user_override = value

    def set_contact_uri(self, value: str) -> None:
        """Replace the entire B-leg Contact URI — a full override of siphon's
        advertised Contact.

        Power tool for edge deployments that front siphon (GRUU, edge SBC).
        Overriding the host/port moves the in-dialog anchor off siphon, so the
        deployment must route the far side's in-dialog requests back to siphon
        or the dialog breaks. Takes precedence over :meth:`set_contact_user`.
        ``value`` is a bare URI (no angle brackets). Must be called before
        :meth:`dial`.

        Args:
            value: Full Contact URI, e.g. ``"sip:gruu-token@edge.example.com:5060"``.
        """
        self._contact_override = value

    # -- Header access ---------------------------------------------------------

    def get_header(self, name: str) -> Optional[str]:
        """Get the first value of a header (case-insensitive)."""
        for key, value in self._headers.items():
            if key.lower() == name.lower():
                return value
        return None

    def header(self, name: str) -> Optional[str]:
        """Alias for :meth:`get_header`."""
        return self.get_header(name)

    def set_header(self, name: str, value: str) -> None:
        """Set (replace) a header value on the captured A-leg INVITE.

        The B-leg INVITE is built from this message, and a header set here
        (or removed with :meth:`remove_header` /
        :meth:`remove_headers_matching`) goes out as written: the header
        policy, preset and ``copy=`` / ``strip=`` / ``translate=`` deltas
        alike, neither strips, rewrites nor translates it.  The
        framework-managed headers (``Via``, ``Call-ID``, ``CSeq``,
        ``Max-Forwards``, ``Content-Length``, ``From``, ``To``, ``Contact``,
        ``Record-Route``, ``Route``) stay siphon's, and the number policy,
        session-timer headers and LCR route headers still apply on top.
        ``Supported`` and ``Allow`` set here replace the capabilities siphon
        would advertise; ``replaces`` is still merged into a ``Supported`` set
        this way.  To relay the caller's own list::

            call.set_header("Supported", call.get_header("Supported"))
        """
        self._headers[name] = value

    def set_body(
        self,
        body: Union[str, bytes],
        content_type: Optional[str] = None,
    ) -> None:
        """Replace the body of the captured A-leg INVITE.

        Updates ``Content-Type`` and ``Content-Length`` to match.  ``body``
        accepts ``str`` or ``bytes``.

        The B-leg INVITE is built from this message, so a body set here is the
        body the callee receives — this is the ``dial()``-time counterpart of
        :meth:`set_ruri_user` / :meth:`set_from_user` and must be called
        *before* :meth:`dial` / :meth:`fork`.  The typical use is sanitising
        the SDP an anchoring step left behind: ``rtpengine.offer(call)``
        rewrites the captured INVITE in place, and a script that needs to strip
        or rewrite attributes before the offer goes out has nowhere else to put
        the result.

        Args:
            body: Replacement body, ``str`` or ``bytes``.
            content_type: Content-Type to set.  Omit to leave the existing one
                in place — the body changed, the type did not.

        Example::

            @b2bua.on_invite
            async def new_call(call):
                await rtpengine.offer(call, profile="trunk_to_ims")
                cleaned = strip_unwanted_attributes(call.body)
                call.set_body(cleaned, "application/sdp")
                call.dial("sip:bob@example.com")
        """
        payload = body.encode() if isinstance(body, str) else bytes(body)
        self._body = payload or None
        if content_type is not None:
            self.set_header("Content-Type", content_type)
        self.set_header("Content-Length", str(len(payload)))

    def set_charging_param(self, name: str, value: str) -> None:
        """Stash a charging-param for the Rf B2BUA auto-emit hook.

        Mirrors :py:meth:`siphon_sdk.request.Request.set_charging_param`
        for B2BUA scripts that get a ``Call`` object.  Recognised names
        map to TS 32.299 IMS-Information AVPs; unknown names are still
        captured so future siphon versions can recognise more without
        breaking deployed scripts.

        Example (BGCF as B2BUA)::

            @b2bua.on_invite
            async def on_invite(call):
                gw = gateway.select("connect")
                call.set_charging_param(
                    "outgoing-trunk-group-id", gw.attrs["group"],
                )
                call.dial(gw.uri)
        """
        self._charging_params.append((name, value))

    @property
    def charging_params(self) -> list[tuple[str, str]]:
        """List of `(name, value)` tuples stashed via
        :meth:`set_charging_param`.  Test helper."""
        return list(self._charging_params)

    def remove_header(self, name: str) -> None:
        """Remove a header entirely."""
        self._headers = {
            k: v for k, v in self._headers.items()
            if k.lower() != name.lower()
        }

    def has_header(self, name: str) -> bool:
        """Check if a header exists."""
        return any(k.lower() == name.lower() for k in self._headers)

    def remove_headers_matching(self, prefix: str) -> None:
        """Remove all headers whose name starts with a prefix.

        Args:
            prefix: Prefix string (e.g. ``"X-"`` removes all custom headers).

        Example::

            call.remove_headers_matching("X-")
        """
        self._headers = {
            k: v for k, v in self._headers.items()
            if not k.startswith(prefix)
        }

    # -- Test helpers ----------------------------------------------------------

    @property
    def actions(self) -> list[Action]:
        """All actions recorded (test-only)."""
        return self._actions

    @property
    def last_action(self) -> Optional[Action]:
        """Most recent action, or ``None``."""
        return self._actions[-1] if self._actions else None
