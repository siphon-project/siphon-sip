"""
Core SIP types used by SIPhon scripts.

These mirror the Rust PyO3 classes that SIPhon injects at runtime.
All properties and methods carry type annotations and docstrings so that
type checkers and LLMs can reason about script correctness.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional


_TOKEN_EXTRA = set("-.!%*_+`'~")
_PARAMCHAR_EXTRA = set("-_.!~*'()%[]/:&+$")
_USER_FORBIDDEN = set("@:?<>\"")


def _check_user(value: str) -> None:
    """Refuse a user part that would change the URI's structure (runtime rule)."""
    if value == "":
        raise ValueError("empty URI user: pass None to remove the user part")
    if ";" in value:
        raise ValueError(
            f"invalid URI user {value!r}: user parameters (e.g. RFC 4694 npdi/rn) "
            "go in a full URI via set_ruri()"
        )
    for c in value:
        if c in _USER_FORBIDDEN or c.isspace() or not c.isprintable():
            raise ValueError(f"invalid URI user {value!r}: {c!r} is not allowed")


def _check_host(value: str) -> str:
    """A bare host (domain, IPv4, IPv6 with optional brackets), normalised."""
    import ipaddress

    if "[" not in value and ":" not in value:
        if value and all(c.isascii() and (c.isalnum() or c in "-.") for c in value):
            return value
        raise ValueError(
            f"invalid URI host {value!r}: expected a domain, IPv4 or IPv6 address "
            "with no scheme, user or port (use set_ruri() to change the port)"
        )
    inner = value[1:-1] if value.startswith("[") and value.endswith("]") else value
    try:
        ipaddress.IPv6Address(inner)
    except ValueError:
        raise ValueError(f"invalid URI host {value!r}: not an IPv6 address") from None
    return f"[{inner}]"


def _check_param(name: str, value: Optional[str]) -> None:
    """URI parameter: RFC 3261 ``token`` name, ``paramchar`` value."""
    if not name or not all(c.isascii() and (c.isalnum() or c in _TOKEN_EXTRA) for c in name):
        raise ValueError(f"invalid URI parameter name {name!r}")
    if value is not None and (
        not value or not all(c.isascii() and (c.isalnum() or c in _PARAMCHAR_EXTRA) for c in value)
    ):
        raise ValueError(f"invalid value {value!r} for URI parameter {name!r}")


def _split_params(text: str) -> list:
    params = []
    for piece in text.split(";"):
        if not piece:
            continue
        name, sep, value = piece.partition("=")
        params.append((name, value if sep else None))
    return params


def _join_params(params) -> str:
    return "".join(f";{n}" if v is None else f";{n}={v}" for n, v in params)


def parse_uri(value: str, strict: bool = False) -> "SipUri":
    """Parse a URI string the way the runtime does.

    ``strict=True`` is the ``request.set_ruri()`` rule: the whole string must
    be one URI and every part must pass the runtime's checks, else
    ``ValueError``.  The lenient form reads what a header held.
    """
    text = str(value)
    if strict and (text != text.strip() or any(c.isspace() for c in text) or ">" in text):
        raise ValueError(f"invalid SIP URI {text!r}")
    scheme_end = text.find(":")
    scheme = text[:scheme_end].lower() if scheme_end > 0 else ""
    if scheme not in ("sip", "sips", "tel"):
        if scheme_end > 0 and text[0].isalpha():
            # absoluteURI (e.g. urn:service:sos): opaque, kept verbatim.
            return SipUri(scheme=text[:scheme_end], host=text[scheme_end + 1:])
        if strict:
            raise ValueError(f"invalid SIP URI {text!r}")
        scheme, rest = "sip", text
    else:
        rest = text[scheme_end + 1:]

    if scheme == "tel":
        number, _, param_text = rest.partition(";")
        params = _split_params(param_text)
        uri = SipUri(scheme="tel", user=number, host="", _params=params)
        uri._sync_tel_host()
        return uri

    rest, _, headers = rest.partition("?")
    user, user_params = None, []
    if "@" in rest:
        userinfo, rest = rest.rsplit("@", 1)
        user, _, user_param_text = userinfo.partition(";")
        user_params = _split_params(user_param_text)
    if rest.startswith("["):
        close = rest.find("]")
        hostport, param_text = rest[: close + 1], rest[close + 1:]
        host, port_text = hostport, ""
        if param_text.startswith(":"):
            port_text, _, param_text = param_text[1:].partition(";")
            param_text = ";" + param_text if param_text else ""
    else:
        hostport, _, param_text = rest.partition(";")
        param_text = ";" + param_text if param_text else ""
        host, _, port_text = hostport.partition(":")
    port = None
    if port_text:
        if not port_text.isdigit() or not 0 < int(port_text) < 65536:
            if strict:
                raise ValueError(f"invalid SIP URI {text!r}: bad port {port_text!r}")
            host, port_text = hostport, ""
        else:
            port = int(port_text)
    params = _split_params(param_text)
    if strict:
        if user is not None:
            _check_user(user)
        host = _check_host(host)
        for name, val in params + user_params:
            _check_param(name, val)
    uri = SipUri(scheme=scheme, user=user, host=host, port=port, _params=params)
    uri._user_params = user_params
    uri._headers = headers
    return uri


@dataclass
class SipUri:
    """A parsed SIP or SIPS URI (e.g. ``sip:alice@example.com:5060``).

    At runtime this is backed by the Rust ``PySipUri`` class.  The mock
    version is a plain dataclass with the same properties.

    Assigning ``user``, ``host`` or ``port`` is checked with the same rules
    as ``request.set_ruri_user()`` / ``set_ruri_host()`` and raises
    ``ValueError`` on a bad value.  On ``request.ruri`` the assignment
    rewrites the request.

    Examples::

        uri = SipUri(user="alice", host="example.com")
        assert str(uri) == "sip:alice@example.com"

        uri = SipUri(scheme="sips", host="proxy.example.com", port=5061)
        assert str(uri) == "sips:proxy.example.com:5061"
    """

    scheme: str = "sip"
    """URI scheme — ``"sip"`` or ``"sips"``."""

    user: Optional[str] = None
    """User part of the URI (e.g. ``"alice"``).  ``None`` for server URIs."""

    host: str = "localhost"
    """Host or domain (e.g. ``"example.com"``, ``"10.0.0.1"``)."""

    port: Optional[int] = None
    """Port number.  ``None`` means default (5060 for SIP, 5061 for SIPS)."""

    # Set by the engine based on the ``domain:`` config list.
    _is_local: bool = False

    # URI parameters after the host, in order: [(name, value | None)].
    _params: list = field(default_factory=list)

    def __post_init__(self) -> None:
        object.__setattr__(self, "_user_params", [])
        object.__setattr__(self, "_headers", "")
        object.__setattr__(self, "_checked", True)

    def __setattr__(self, name: str, value) -> None:
        if getattr(self, "_checked", False) and self.scheme in ("sip", "sips"):
            if name == "user":
                if value is None:
                    object.__setattr__(self, "_user_params", [])
                else:
                    _check_user(value)
            elif name == "host":
                value = _check_host(value)
            elif name == "port" and value is not None and not 0 < int(value) < 65536:
                raise ValueError(f"URI port {value!r} is not a port")
        object.__setattr__(self, name, value)

    @property
    def params(self) -> dict:
        """URI parameters as a dict (after the host).  Flag parameters such as
        ``;lr`` appear with an empty-string value.

        Example::

            request.ruri.params.get("user")   # "phone" for ...;user=phone
        """
        return {name: (value or "") for name, value in self._params}

    @property
    def user_params(self) -> dict:
        """User parameters as a dict: the ones inside the userinfo, between
        the user and ``@``, which :attr:`params` does not include.  Flag
        parameters read as an empty string.  RFC 4694 number portability
        lives here.

        Read-only: write user parameters as a whole URI with
        ``request.set_ruri()``.

        Example::

            # sip:+15551234567;npdi;rn=+15559876543@carrier.example.net;user=phone
            request.ruri.user_params   # {"npdi": "", "rn": "+15559876543"}
            "npdi" in request.ruri.user_params    # dip already done
            request.ruri.params                   # {"user": "phone"}
        """
        return {name: (value or "") for name, value in self._user_params}

    @property
    def is_local(self) -> bool:
        """``True`` if the host matches one of the locally configured domains.

        In the mock, set via ``SipUri._is_local = True`` or via the test
        harness ``local_domains`` parameter.
        """
        return self._is_local

    @property
    def is_tel(self) -> bool:
        """``True`` if the scheme is ``tel:``."""
        return self.scheme == "tel"

    def _sync_tel_host(self) -> None:
        if self.scheme == "tel":
            object.__setattr__(
                self, "host", next((v or "" for n, v in self._params if n == "phone-context"), "")
            )

    def _assign(self, other: "SipUri") -> None:
        """Take every part of ``other`` in place, so references stay live."""
        for name in ("scheme", "user", "host", "port", "_params", "_user_params", "_headers"):
            object.__setattr__(self, name, getattr(other, name))

    def __str__(self) -> str:
        if self.scheme not in ("sip", "sips", "tel"):
            return f"{self.scheme}:{self.host}"
        uri = f"{self.scheme}:"
        if self.scheme == "tel":
            return uri + (self.user or "") + _join_params(self._params)
        if self.user is not None:
            uri += self.user + _join_params(self._user_params) + "@"
        uri += self.host
        if self.port is not None:
            uri += f":{self.port}"
        uri += _join_params(self._params)
        if self._headers:
            uri += f"?{self._headers}"
        return uri

    def __repr__(self) -> str:
        return f"SipUri({self})"


@dataclass(frozen=True)
class Flow:
    """Opaque view of an inbound flow captured at REGISTER time.

    Returned by :attr:`Contact.flow`, :attr:`Request.flow` and
    :attr:`Call.flow`.  Pass back to :meth:`Request.relay` (``flow=`` kwarg)
    to send a request over the same listener that received the REGISTER —
    bypassing DNS resolution of the Request-URI.  Used by P-CSCF MT routing
    (RFC 3327 §5 / TS 24.229 §5.2.7.2) where the UE's Contact URI is
    unreachable (NAT, IPSec) and the only path back is the captured flow.

    Flows compare by value and hash, so the RFC 5626 connection-reuse test
    is written directly::

        @b2bua.on_invite
        def on_invite(call):
            bindings = registrar.lookup(str(call.from_uri))
            if any(c.flow == call.flow for c in bindings):
                call.dial(str(call.ruri))     # same connection as the REGISTER
            else:
                call.reject(403, "Forbidden")

    Equality covers the transport, both addresses and the connection id
    together.  On a stream transport that makes it an exact match on one
    accepted socket, which is a far stronger signal than a source-address
    check — worthless behind carrier NAT, where every subscriber on the
    network shares an address.  On UDP there is no connection, so the flow
    carries no more assurance than the address does.

    Treat as opaque: scripts read :attr:`is_alive` for defensive checks
    but should not depend on the internal field shapes.
    """

    transport: str = "udp"
    """Lowercase transport name: ``"udp"``, ``"tcp"``, ``"tls"``, ``"ws"``,
    or ``"wss"``."""

    remote_addr: str = "0.0.0.0:0"
    """String form of the captured UE source address (``"ip:port"``)."""

    local_addr: str = "0.0.0.0:0"
    """String form of the captured listener local address — load-bearing
    for IPSec sec-agree where the protected port pair must be preserved
    (3GPP TS 33.203 §7.4)."""

    connection_id: int = 0
    """Identifier of the accepted inbound connection this flow was captured
    on.

    For a stream transport (TCP/TLS/WS/WSS) this identifies one accepted
    socket, so it is what distinguishes a UE still on the connection its
    REGISTER arrived on from one that reconnected.  For UDP it is a
    deterministic hash of ``(local_addr, remote_addr)`` — there is no
    connection to speak of.

    Prefer comparing whole flows over reading this: equality covers the
    transport and both addresses as well, and a connection id is only
    meaningful alongside them.
    """

    @property
    def is_alive(self) -> bool:
        """Whether the flow is still usable.

        For UDP, always ``True``: the listener socket survives any
        individual exchange.  For stream transports (TCP/TLS/WS/WSS), the
        real implementation returns ``True`` only while the *exact* accepted
        connection that delivered the REGISTER is still open on this process
        — a real lookup against the unified stream-connection registry (see
        PyFlow.is_alive in src/script/api/registrar.rs).  A UE that
        reconnected, or whose socket closed, reports ``False``.

        The mock always returns ``True`` (no live connections to track).
        """
        return True


class RegisterExchange:
    """One REGISTER as received and the 200 OK siphon sent for it (3GPP
    TS 24.229 clause 5.4.1.7).

    Passed as ``exchange=`` to an ``@registrar.on_change`` handler that names
    that parameter. One REGISTER is one device, so with several devices
    registered to one AoR each device's change carries its own request, not the
    AoR's whole registration. It is ``None`` where no REGISTER of this node's
    own is behind the change: an expiry, a network or admin removal, a
    ``"snapshot"``, a ``registrar.save_proxy()`` binding, and a ``save()`` of a
    request built without ``wire=``.

    Attributes:
        request: The REGISTER byte for byte as received (``bytes``).
        response: The 200 OK as siphon sent it, To-tag included (``bytes``),
            or ``None``. The mock registrar does not build a response, so it is
            ``None`` there unless a test sets it.

    An S-CSCF builds the third-party REGISTER body from it::

        @registrar.on_change
        async def on_change(aor, event, contacts, exchange):
            if exchange is None or event not in ("registered", "refreshed", "deregistered"):
                return
            # message/sip: the REGISTER as received.
            body = exchange.request
            content_type = "message/sip"
            # multipart/mixed: the REGISTER, the 200 OK and the service info
            # (TS 24.229 clause 5.4.1.7).
            if exchange.response is not None:
                boundary = "ims-boundary"
                service_info = b'<?xml version="1.0"?><ims-3gpp version="1"><service-info>info</service-info></ims-3gpp>'
                parts = [
                    (b"message/sip", exchange.request),
                    (b"message/sip", exchange.response),
                    (b"application/3gpp-ims+xml", service_info),
                ]
                body = b"".join(
                    b"--" + boundary.encode() + b"\r\nContent-Type: " + kind
                    + b"\r\n\r\n" + data + b"\r\n"
                    for kind, data in parts
                ) + b"--" + boundary.encode() + b"--\r\n"
                content_type = f"multipart/mixed;boundary={boundary}"
            await proxy.send_request(
                "REGISTER", "sip:as.ims.example.com", body=body,
                headers={"Content-Type": content_type, "Expires": "600000"},
            )
    """

    def __init__(self, request: bytes, response: Optional[bytes] = None) -> None:
        self.request = request
        self.response = response

    def __repr__(self) -> str:
        response = "None" if self.response is None else f"{len(self.response)} bytes"
        return f"RegisterExchange(request={len(self.request)} bytes, response={response})"


@dataclass
class Contact:
    """A registered contact binding returned by ``registrar.lookup()``.

    Attributes:
        uri: The contact URI string (e.g. ``"sip:alice@192.168.1.5:5060"``).
        received: Source address of the REGISTER as a SIP URI, or ``None``.
        q: Quality value between 0.0 and 1.0 (higher = preferred).
        expires: Seconds remaining until this binding expires.
        age_secs: Seconds since the binding was created or last refreshed.
    """

    uri: str
    """Contact URI as a string."""

    received: Optional[str] = None
    """Transport source address of the REGISTER that created this binding, as
    a SIP URI — ``"sip:<ip>:<port>;transport=<proto>"``, the shape OpenSIPS
    puts in its ``received_avp``.  ``None`` when the binding was saved without
    source address info.

    Prefer this over :attr:`uri` when routing: a Contact URI can carry a
    private or NATed address, while this is the address the UE is actually
    reachable on::

        request.fork([c.received or c.uri for c in contacts])

    Behind NAT the two differ — the UE advertises ``sip:alice@10.0.0.5:5060``
    in its Contact while the packet arrives from ``198.51.100.20:41234`` — and
    only the latter is routable.  It is a full URI rather than a bare
    ``host:port`` precisely so it can be handed to ``fork()`` / ``relay()``
    verbatim."""

    q: float = 1.0
    """Quality value (0.0–1.0).  Higher values are preferred.
    Default is 1.0 per RFC 3261."""

    expires: int = 3600
    """Seconds remaining until this contact binding expires."""

    age_secs: int = 0
    """Seconds since this binding was created or last refreshed.

    Use for recency rules — :attr:`expires` cannot answer that question,
    because it is time *remaining* and every UE asks for a different
    lifetime: a handset that requested 600 s and registered a second ago
    sorts below one that requested 3600 s an hour ago.

    ``registrar.lookup()`` already returns bindings most-recent-first
    within one q-value; this is for scripts that need a different rule::

        fresh = [c for c in registrar.lookup(uri) if c.age_secs < 3600]

    Monotonic (immune to wall-clock steps) and preserved across a restart
    for bindings restored from a persistence backend.  A binding whose
    stored record pre-dates age tracking reports ``0``."""

    path: list = field(default_factory=list)
    """RFC 3327 Path headers stored with this binding.

    Passing the ``Contact`` itself to ``request.fork()`` makes the proxy
    build this branch's Route header set from the Path automatically (in
    order, per RFC 3327 §5.3) and route the branch by its topmost entry —
    which is what lets the bindings of one AoR fail over independently,
    since two bindings usually carry different Path tokens.  Read it
    directly only when routing by hand with
    ``request.set_header("Route", ...)``."""

    instance_id: Optional[str] = None
    """Stable identity of the siphon instance that originally accepted the
    REGISTER (typically the StatefulSet pod name).  ``None`` for legacy
    bindings or deployments that do not configure ``server.instance_id``."""

    instance_epoch: Optional[str] = None
    """Boot-time epoch UUID of the process that accepted the REGISTER.
    Combined with :attr:`instance_id`, distinguishes successive runs of the
    same logical replica."""

    is_local: bool = False
    """``True`` when the binding's ``(instance_id, instance_epoch)`` matches
    the *current* siphon process — i.e. this process accepted the REGISTER.
    Useful for graceful-shutdown deregister and NAT keepalive ownership."""

    flow_token: Optional[str] = None
    """Opaque proxy-side token attached at REGISTER time via
    ``registrar.save(flow_token=...)``.  ``None`` for non-P-CSCF
    bindings."""

    flow: Optional[Flow] = None
    """Captured inbound flow (``Flow`` view).  Pass to
    ``request.relay(flow=...)`` / ``request.fork(contacts)`` /
    ``call.dial(flow=...)`` for RFC 5626 §5.3 connection reuse — the only
    way to reach a WebSocket UE (RFC 7118 §5).  Populated for *any* binding
    this process accepted (no ``flow_token=`` required); ``None`` only for a
    binding restored cross-instance whose local listener / connection id
    aren't available here.  Guard on :attr:`is_local` before routing over
    it."""

    params: list = field(default_factory=list)
    """Contact-header parameters preserved from the originating REGISTER
    (or 3PR 200 OK), excluding ``tag``, ``q``, ``expires``,
    ``+sip.instance``, and ``reg-id`` which are broken out into other
    fields.  Each entry is a ``(name, value)`` tuple — ``value`` is
    ``None`` for flag parameters (e.g. ``+g.3gpp.smsip``) and a string
    for valued parameters (e.g. ``+g.3gpp.icsi-ref="urn:..."``).

    Surfaced verbatim by :func:`registrar.reginfo_xml` as
    ``<unknown-param>`` children per RFC 3680 §5.3.2 so watchers see the
    same capability advertisement the registrar received."""

    kind: str = "ue"
    """``"ue"`` (UE-side binding from a REGISTER — the default and the
    only contacts returned by :func:`registrar.lookup`) or ``"as"``
    (application-server capability record captured from a 3PR 200 OK
    via :func:`registrar.save_as_contact`).  AS contacts surface in
    reg-event NOTIFY bodies (TS 24.229 §5.4.2.1.2) but are excluded
    from routing lookups."""

    client_transport: Optional[str] = None
    """Transport the client used to reach the front when this binding was
    registered (``"tls"``, ``"wss"``, …), or ``None`` when no front declared
    one.

    Descriptive, like :attr:`received`: it records that a UE behind a
    TLS-terminating front spoke TLS even though siphon accepted the REGISTER
    over plain TCP.  Routing still follows :attr:`flow` and :attr:`uri`, which
    name the socket the UE is actually reachable on.  ``None`` does not mean
    insecure — it means nothing contradicted the hop the REGISTER arrived on."""

    auth_user: Optional[str] = None
    """Authenticated identity that stored this binding: what
    ``request.auth_user`` held when ``registrar.save()`` ran, which in IMS is
    the private identity (IMPI).  ``None`` when the REGISTER was saved without
    an authenticated user, and on every ``registrar.save_proxy()`` cache.

    ``auth.verify_integrity_protected()`` trusts a protected re-/de-REGISTER
    only when its IMPI is this one, so a binding saved without it is
    challenged on its next protected refresh::

        bindings = registrar.lookup("sip:001010000000001@ims.example.com")
        owners = {c.auth_user for c in bindings}"""

    auth_username: Optional[str] = None
    """The digest username the REGISTER that stored this binding verified
    with, exactly as the device sent it (``request.auth_username``).  Differs
    from :attr:`auth_user` when the script or ``auth.database.identity_column``
    mapped the credential onto an identity; with several credentials
    registering one AoR, it tells the devices apart.  ``None`` when no digest
    verified for it::

        devices = {c.auth_username: c.uri for c in registrar.lookup(aor)}"""

    reg_id: Optional[int] = None
    """RFC 5626 ``reg-id`` Contact parameter the binding was registered with,
    or ``None``.  Like ``+sip.instance`` it is kept out of :attr:`params`."""

    asleep: bool = False
    """True for an RFC 8599 push binding (``registrar.push`` lists its
    ``pn-provider``) whose connection closed: it has no :attr:`flow`, and
    nothing is sent to it until the app, woken by a push, registers again.
    ``registrar.lookup()`` leaves it out unless ``include_asleep=True``."""

    _sip_instance: Optional[str] = field(default=None, repr=False, compare=False)
    """RFC 5627 ``+sip.instance`` the binding was registered with, read
    through :attr:`sip_instance`.  The mock registrar replaces a binding by
    instance before URI the way the engine does."""

    @property
    def push(self) -> Optional[dict]:
        """The Contact URI's RFC 8599 push parameters,
        ``{"provider": "apns", "prid": "...", "param": "..."}`` (``prid`` and
        ``param`` ``None`` when absent, values ``%XX``-decoded), or ``None``
        when it names no ``pn-provider``::

            for contact in registrar.lookup(aor, include_asleep=True):
                if contact.asleep and contact.push:
                    notify(contact.push["provider"], contact.push["prid"])"""
        from siphon_sdk.mock_module import _push_params_of

        return _push_params_of(self.uri)

    @property
    def sip_instance(self) -> Optional[str]:
        """The binding's ``+sip.instance`` Contact parameter (RFC 5626 §4.1)
        as the REGISTER sent it, quotes and angle brackets included, or
        ``None``.  With :attr:`reg_id` it is what a script needs to write the
        binding back as a Contact (the S-CSCF's restoration information, TS
        23.380 §4.6.2)."""
        return self._sip_instance


def _split_route_entries(value: str) -> list:
    """Split a ``Route`` value at the commas between its entries: those
    outside angle brackets and outside a quoted display name."""
    entries, start = [], 0
    quoted = escaped = bracketed = False
    for offset, character in enumerate(value):
        if escaped:
            escaped = False
        elif quoted and character == "\\":
            escaped = True
        elif character == '"' and not bracketed:
            quoted = not quoted
        elif quoted:
            continue
        elif character == "<":
            bracketed = True
        elif character == ">":
            bracketed = False
        elif character == "," and not bracketed:
            entries.append(value[start:offset].strip())
            start = offset + 1
    entries.append(value[start:].strip())
    return [entry for entry in entries if entry]


def _route_uri(uri: str, entry: str) -> str:
    """``uri`` when it is a complete SIP or SIPS URI, as the URI of ``entry``."""
    try:
        parsed = parse_uri(uri, strict=True)
    except ValueError as error:
        raise ValueError(f"route entry {entry!r} is not a URI: {error}") from None
    if parsed.scheme not in ("sip", "sips") or not parsed.host:
        raise ValueError(
            f"route entry {entry!r} is not a SIP or SIPS URI with a host, "
            "which is all a request can be routed to"
        )
    return uri


def route_parts(value: str) -> list:
    """Take apart the route entries a script supplied as one string.

    Mirrors the runtime: a bare URI, a URI in angle brackets, a full
    ``name-addr`` with or without a display name and header parameters, or
    several bracketed entries separated by commas (a received ``Route`` or
    ``Service-Route`` value).  A value with no angle brackets is one URI, its
    semicolons and commas included.

    Returns:
        ``(display_name, uri, parameters)`` per entry, each as written.

    Raises:
        ValueError: An entry is not a complete SIP or SIPS URI.
    """
    text = str(value).strip()
    if not text:
        raise ValueError("a route entry is empty")
    if "<" not in text:
        return [("", _route_uri(text, text), "")]
    parts = []
    for entry in _split_route_entries(text):
        open_at, quoted, escaped = -1, False, False
        for offset, character in enumerate(entry):
            if escaped:
                escaped = False
            elif quoted and character == "\\":
                escaped = True
            elif character == '"':
                quoted = not quoted
            elif not quoted and character == "<":
                open_at = offset
                break
        if open_at < 0:
            raise ValueError(
                f"route entry {entry!r} has no '<' outside its display name")
        close_at = entry.find(">", open_at)
        if close_at < 0:
            raise ValueError(f"route entry {entry!r} has no '>' closing its URI")
        parameters = entry[close_at + 1:].strip()
        if parameters and not parameters.startswith(";"):
            raise ValueError(
                f"route entry {entry!r} has text after '>' that is not a "
                "';'-separated parameter")
        uri = _route_uri(entry[open_at + 1:close_at].strip(), entry)
        parts.append((entry[:open_at].strip(), uri, parameters))
    return parts


def _name_addr(display_name: str, uri: str, parameters: str) -> str:
    if display_name:
        return f"{display_name} <{uri}>{parameters}"
    return f"<{uri}>{parameters}"


def route_name_addrs(entries) -> list:
    """The route set ``entries`` name, one ``name-addr`` per entry.

    What the runtime puts in a ``Route`` header for
    ``call.dial(route=[...])`` and ``presence.subscribe_dialog(route_set=[...])``
    (RFC 3261 §20.34): a URI written there without angle brackets has its
    parameters, ``lr`` among them, read as the header's.

    Example::

        route_name_addrs(["sip:scscf.example.com;lr"])
        # ['<sip:scscf.example.com;lr>']

    Raises:
        ValueError: An entry is not a complete SIP or SIPS URI.
    """
    route_set = []
    for entry in entries or []:
        route_set.extend(_name_addr(*parts) for parts in route_parts(entry))
    return route_set


def _has_lr(uri: str) -> bool:
    parameters = uri.split("?", 1)[0].split(";")[1:]
    return any(p.split("=", 1)[0].strip().lower() == "lr" for p in parameters)


def loose_route_entry(value: str) -> str:
    """``value`` as one loose-route entry, ``<uri;lr>``, exactly once.

    What the runtime's ``request.prepend_route()`` / ``request.add_path()``
    write: a bare URI or a bracketed one gains ``;lr`` when it has none, and a
    full ``name-addr`` keeps its display name and header parameters.
    """
    text = str(value).strip()
    if "<" in text:
        try:
            parts = route_parts(text)
        except ValueError:
            parts = []
        if len(parts) == 1:
            display_name, uri, parameters = parts[0]
            if not _has_lr(uri):
                uri = f"{uri};lr"
            return _name_addr(display_name, uri, parameters)
    inner = text[1:-1].strip() if text.startswith("<") and text.endswith(">") else text
    return f"<{inner}>" if _has_lr(inner) else f"<{inner};lr>"


@dataclass
class Action:
    """Records a single action taken by a handler (reply, relay, fork, etc.).

    Used by the test harness to capture what a script did in response to a
    SIP message, so you can assert on it.
    """

    kind: str
    """Action type: ``"reply"``, ``"relay"``, ``"fork"``, ``"reject"``,
    ``"dial"``, ``"terminate"``, ``"handover"``, ``"record_route"``,
    ``"silent_drop"``, ``"withhold"``."""

    status_code: Optional[int] = None
    """For ``reply`` / ``reject`` — the SIP status code (e.g. 200, 404)."""

    reason: Optional[str] = None
    """For ``reply`` / ``reject`` — the reason phrase (e.g. ``"OK"``)."""

    next_hop: Optional[str] = None
    """For ``relay`` — the explicit next-hop URI, or ``None`` for default."""

    targets: Optional[list[str]] = None
    """For ``fork`` — list of target URIs."""

    strategy: Optional[str] = None
    """For ``fork`` — ``"parallel"`` or ``"sequential"``."""

    timeout: Optional[int] = None
    """For ``dial`` / ``fork`` — timeout in seconds."""

    headers_set: dict[str, str] = field(default_factory=dict)
    """Headers that were set/modified before this action."""

    headers_removed: list[str] = field(default_factory=list)
    """Headers that were removed before this action."""

    extras: Optional[dict] = None
    """Additional action-specific data (e.g. session timer params, SRS URI;
    ``{"body": False}`` on the ``relay`` of ``reply.relay(body=False)``)."""

    reliable: bool = False
    """For ``reply`` — RFC 3262 reliable provisional flag (``Require: 100rel``)."""


@dataclass
class ByeInitiator:
    """Passed to ``@b2bua.on_bye`` handlers indicating which side sent BYE.

    Attributes:
        side: ``"a"`` (caller) or ``"b"`` (callee).
    """

    side: str
    """``"a"`` for the A-leg (caller) or ``"b"`` for the B-leg (callee)."""


class FailureResponse:
    """A dialled leg's own final failure response, read-only, as
    ``call.failure_response`` shows it in ``@b2bua.on_failure``.

    Build one in a test to stand for what the far end sent::

        FailureResponse(503, "Service Unavailable",
                        headers={"Reason": "FAILURE_CAUSE;cause=2"})

    ``headers`` maps a name to one value or a list of values (one per header
    line). Names match case-insensitively, as on the wire.
    """

    def __init__(self, status_code: int, reason: str,
                 headers: Optional[dict] = None,
                 body: Optional[bytes] = None,
                 content_type: Optional[str] = None) -> None:
        self._status_code = status_code
        self._reason = reason
        self._headers: dict[str, list[str]] = {}
        for name, value in (headers or {}).items():
            values = list(value) if isinstance(value, (list, tuple)) else [value]
            self._headers.setdefault(name.lower(), []).extend(values)
        if isinstance(body, str):
            body = body.encode("utf-8")
        self._body = body or None
        if content_type is None and "content-type" in self._headers:
            content_type = self._headers["content-type"][0]
        self._content_type = content_type

    @property
    def status_code(self) -> int:
        """The leg's own status code, e.g. ``503`` where the caller is sent ``500``."""
        return self._status_code

    @property
    def reason(self) -> str:
        """The leg's own reason phrase."""
        return self._reason

    def get_header(self, name: str) -> Optional[str]:
        """The first value of a header, or ``None``."""
        values = self._headers.get(name.lower())
        return values[0] if values else None

    def get_headers(self, name: str) -> list[str]:
        """Every value of a header, in order; an empty list when it is absent."""
        return list(self._headers.get(name.lower(), []))

    @property
    def body(self) -> Optional[bytes]:
        """The response body as ``bytes``, or ``None`` when it has none."""
        return self._body

    @property
    def content_type(self) -> Optional[str]:
        """The ``Content-Type`` header value, or ``None``."""
        return self._content_type

    def __repr__(self) -> str:
        return f"<FailureResponse {self._status_code} {self._reason}>"


@dataclass
class MediaHandle:
    """Handle for media anchoring operations on a B2BUA call.

    Accessible as ``call.media``.  In the mock, ``anchor()`` and
    ``release()`` are recorded as actions.
    """

    is_active: bool = False
    """``True`` if media is currently anchored through an RTP engine."""

    _actions: list[str] = field(default_factory=list)

    def anchor(self, engine: str = "rtpengine", profile: str = "srtp_to_rtp") -> None:
        """Anchor media through an RTP engine.

        Args:
            engine: Engine name (currently only ``"rtpengine"``).
            profile: RTP profile — ``"srtp_to_rtp"``, ``"ws_to_rtp"``,
                     ``"wss_to_rtp"``, or ``"rtp_passthrough"``.
        """
        self.is_active = True
        self._actions.append(f"anchor:{engine}:{profile}")

    def release(self) -> None:
        """Release media anchor, returning to direct RTP flow."""
        self.is_active = False
        self._actions.append("release")
