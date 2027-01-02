"""
Mock ``siphon`` module — drop-in replacement for the Rust-injected module.

Call ``install()`` to register a fake ``siphon`` package in ``sys.modules``
so that scripts using ``from siphon import proxy, registrar, ...`` work
without the Rust binary.

The mock module records all decorator registrations and provides
configurable backends for registrar, auth, cache, etc.
"""

from __future__ import annotations

import asyncio
import copy
import hashlib
import ipaddress
import math
import inspect
import re
import sys
import time
import urllib.parse
import uuid
from types import ModuleType
from typing import Any, Awaitable, Callable, NamedTuple, Optional, Union

from siphon_sdk.types import Contact, SipUri, route_name_addrs
from siphon_sdk.request import _parse_uri
from siphon_sdk.cdr import CallDetailRecord
from siphon_sdk.lcr import Route
from siphon_sdk.smpp import MockSmpp
from siphon_sdk.http import MockHttp
from siphon_sdk.fax import _FaxMixin
from siphon_sdk.ws_split import _WsSplitMixin


_AOR_UNRESERVED = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.!~*'()"
)


def _unescape_aor_user(user: str) -> str:
    """Decode ``%HH`` escapes of unreserved characters (RFC 3261 §19.1.4, §25.1).

    Mirrors ``push_unescaped_user`` on the Rust side: other well-formed escapes
    stay escaped with uppercase hex, a malformed ``%`` is copied as written.
    """
    out = []
    index = 0
    while index < len(user):
        if user[index] == "%" and index + 2 < len(user):
            pair = user[index + 1:index + 3]
            if all(c in "0123456789abcdefABCDEF" for c in pair):
                decoded = chr(int(pair, 16))
                out.append(decoded if decoded in _AOR_UNRESERVED else "%" + pair.upper())
                index += 3
                continue
        out.append(user[index])
        index += 1
    return "".join(out)


def _strip_nameaddr(value: str) -> str:
    """Reduce a name-addr header value to its bare URI.

    ``"Alice" <sip:alice@ex>;tag=abc`` → ``sip:alice@ex``.  Mirrors the Rust
    side so a script can pass a raw header value straight through.
    """
    trimmed = value.strip()
    start, end = trimmed.find("<"), trimmed.rfind(">")
    if 0 <= start < end:
        return trimmed[start + 1:end]
    return trimmed.split(";")[0].strip()


# ---------------------------------------------------------------------------
# Handler registry
# ---------------------------------------------------------------------------


def _proxy_next_hop(proxy: Optional[str], fallback_transport: Optional[str]) -> Optional[str]:
    """A destination's ``next_hop``: its proxy with the transport spelled out."""
    if proxy is None:
        return None
    match = re.fullmatch(r"(sips?):([^;]+)((?:;.*)?)", proxy)
    scheme, hostport, params = match.group(1), match.group(2), match.group(3)
    named = re.search(r";transport=([A-Za-z]+)", params)
    transport = (
        "tls" if scheme.lower() == "sips"
        else named.group(1).lower() if named
        else (fallback_transport or "udp").lower()
    )
    if ":" not in hostport.rsplit("]", 1)[-1]:
        hostport += ":5061" if transport == "tls" else ":5060"
    return f"sip:{hostport};transport={transport}"


def _check_contact_user(field: str, user: Optional[str]) -> Optional[str]:
    """Validate a registrant ``contact_user`` as siphon does and return it trimmed.

    An RFC 3261 user part (unreserved, ``%HH`` escapes and ``&=+$,;?/``), so a
    number such as ``"+15550100100"`` passes and ``"a@b"`` does not. ``None``
    or an empty string is no override. Raises ``ValueError`` otherwise.
    """
    if user is None or not user.strip():
        return None
    value = user.strip()
    if re.fullmatch(r"(?:[A-Za-z0-9\-_.!~*'()&=+$,;?/]|%[0-9A-Fa-f]{2})+", value) is None:
        raise ValueError(f"{field}: {value!r} is not a SIP user part (RFC 3261 25.1)")
    return value


def _check_outbound_proxy(field: str, proxy: Optional[str]) -> Optional[str]:
    """Validate an outbound ``proxy`` as siphon does and return it trimmed.

    A SIP URI ``sip:host[:port][;transport=udp|tcp|tls]`` (``sips:`` is TLS).
    ``None`` or an empty string is no proxy. Raises ``ValueError`` for anything
    else: another scheme, a user part, a transport siphon cannot dial, or a
    ``sips:`` URI naming a plaintext transport.
    """
    if proxy is None or not proxy.strip():
        return None
    value = proxy.strip()
    match = re.fullmatch(
        r"(sips?):(?P<host>\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.\-]+)(?::(?P<port>\d{1,5}))?"
        r"(?P<params>(?:;[A-Za-z0-9\-]+(?:=[^;\s]*)?)*)",
        value,
    )
    if match is None:
        raise ValueError(
            f"{field}: {value!r} must be a sip: or sips: URI such as "
            "'sip:sbc.example.com:5060;transport=tcp' (no user part)"
        )
    transport = None
    for param in match.group("params").split(";"):
        if param.lower().startswith("transport="):
            transport = param.split("=", 1)[1].lower()
    if transport is not None and transport not in ("udp", "tcp", "tls"):
        raise ValueError(
            f"{field}: {transport!r} is not a transport siphon can dial, "
            "use 'udp', 'tcp' or 'tls'"
        )
    if value.lower().startswith("sips:") and transport not in (None, "tls"):
        raise ValueError(f"{field}: a sips: URI is TLS but names transport {transport}")
    return value

class _HandlerRegistry:
    """Stores decorated handler functions, mirroring ``_siphon_registry``."""

    def __init__(self) -> None:
        self.handlers: dict[str, list[tuple[Optional[str], Callable, bool]]] = {}

    def register(self, event: str, method_filter: Optional[str],
                 fn: Callable, is_async: bool,
                 metadata: Optional[dict[str, Any]] = None) -> None:
        self.handlers.setdefault(event, []).append((method_filter, fn, is_async, metadata))

    def clear(self) -> None:
        self.handlers.clear()

    def get(self, event: str, method: Optional[str] = None
            ) -> list[tuple[Callable, bool]]:
        """Return matching handlers for an event, filtered by SIP method."""
        result = []
        for method_filter, fn, is_async, _metadata in self.handlers.get(event, []):
            if method_filter is None:
                result.append((fn, is_async))
            elif method and method in method_filter.split("|"):
                result.append((fn, is_async))
        return result


# Global registry instance
_registry = _HandlerRegistry()


def _takes_sequence(fn: Callable) -> bool:
    """Whether an ``on_change`` handler accepts a ``sequence`` keyword, as the
    engine decides before passing one."""
    import inspect

    try:
        inspect.signature(fn).bind(None, None, None, sequence=0)
    except (TypeError, ValueError):
        return False
    return True


def _takes_exchange(fn: Callable) -> bool:
    """Whether an ``on_change`` handler names an ``exchange`` parameter (or takes
    ``**kwargs``), as the engine decides when the script loads."""
    import inspect

    try:
        inspect.signature(fn).bind(None, None, None, exchange=None)
    except (TypeError, ValueError):
        return False
    return True


def _run_async(coroutine: Any) -> Any:
    """Drive an awaitable to completion from sync code.

    Used by the mock fire-paths (``_fire_on_change`` etc.) that are
    synchronous methods but may invoke handlers registered as ``async def``.
    Reuses the running loop when one is available so the harness's loop is
    preferred; otherwise falls back to a fresh per-call loop.
    """
    if not asyncio.iscoroutine(coroutine):
        return coroutine
    try:
        # Already inside a running loop — schedule and let it complete.
        running = asyncio.get_running_loop()
        return asyncio.ensure_future(coroutine, loop=running)
    except RuntimeError:
        pass
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coroutine)
    finally:
        loop.close()


# ---------------------------------------------------------------------------
# Proxy namespace
# ---------------------------------------------------------------------------

def _method_filtered(kind: str, fn_or_filter: Union[Callable, str, None]) -> Any:
    """Decorator body shared by the hooks that take an optional method filter.

    Accepts ``@hook``, ``@hook()``, ``@hook("REGISTER")`` and
    ``@hook("INVITE|SUBSCRIBE")``.
    """
    if fn_or_filter is None or callable(fn_or_filter):
        method_filter = None
    elif isinstance(fn_or_filter, str):
        method_filter = fn_or_filter
    else:
        raise TypeError(
            f"{kind} expects a callable or method filter string, "
            f"got {type(fn_or_filter).__name__}"
        )

    def decorator(fn: Callable) -> Callable:
        is_async = asyncio.iscoroutinefunction(fn)
        _registry.register(kind, method_filter, fn, is_async)
        return fn

    if callable(fn_or_filter):
        return decorator(fn_or_filter)
    return decorator


class MockProxy:
    """Mock proxy namespace with decorator registration and utility stubs.

    Decorators:
        - ``@proxy.on_request`` / ``@proxy.on_request("INVITE")``
        - ``@proxy.on_reply`` / ``@proxy.on_reply("INVITE")``
        - ``@proxy.on_failure``
        - ``@proxy.on_cancel``
        - ``@proxy.on_register_reply`` (shorthand for ``@proxy.on_reply("REGISTER")``)

    Example::

        from siphon import proxy

        @proxy.on_request("REGISTER")
        def handle_register(request):
            request.reply(200, "OK")
    """

    def on_request(self, fn_or_filter: Union[Callable, str, None] = None) -> Any:
        """Register a handler for incoming SIP requests.

        Can be used as:
            - ``@proxy.on_request`` — handle all methods
            - ``@proxy.on_request()`` — same, explicit call
            - ``@proxy.on_request("REGISTER")`` — single method filter
            - ``@proxy.on_request("INVITE|SUBSCRIBE")`` — pipe-separated filter

        **A filtered handler does not replace the unfiltered one — both run**,
        in registration order; an unfiltered handler matches every method.

        They also share **one action slot**. ``reply()`` / ``relay()`` /
        ``fork()`` assign it rather than sending, and only its final value is
        executed, so a later handler silently replaces an earlier one's routing
        decision::

            @proxy.on_request("OPTIONS")
            def probe(request):
                request.reply(200, "OK")      # discarded below

            @proxy.on_request          # also runs for OPTIONS
            def route(request):
                request.relay(NEXT_HOP)

        The probe is *not* answered and then relayed — it is only relayed. Use
        ``request.stop_propagation()`` to keep a decision, or branch inside one
        handler rather than registering two. Side effects (``set_header``,
        ``record_route``, logging, metrics) do happen from every handler; it is
        only the routing decision that is last-writer-wins.

        (``@diameter.on_request`` takes a filter of the same shape but
        dispatches only the single most specific match: a Diameter request needs
        exactly one answer, where a SIP request can legitimately interest
        several handlers at once.)

        """
        return _method_filtered("proxy.on_request", fn_or_filter)

    @staticmethod
    def on_reply(fn_or_filter: Union[Callable, str, None] = None) -> Any:
        """Register a handler for SIP replies.

        Handler signature: ``(request, reply) -> None``

        Can be used as:
            - ``@proxy.on_reply`` — every response
            - ``@proxy.on_reply()`` — same, explicit call
            - ``@proxy.on_reply("REGISTER")`` — responses to REGISTER only
            - ``@proxy.on_reply("INVITE|UPDATE")`` — pipe-separated filter

        The filter matches the method of the request the response answers
        (its CSeq method), not anything in the response itself. Filtered and
        unfiltered handlers all run, in registration order, as with
        ``@proxy.on_request``. A response that no handler matches is
        forwarded unchanged, exactly as when no reply handler is registered.

        Filtering is how a reply handler that awaits for one method stays off
        the asyncio driver for every other response::

            @proxy.on_reply("INVITE")
            async def anchor_answer(request, reply):
                if reply.has_body("application/sdp"):
                    await rtpengine.answer(reply)
                reply.relay()

            @proxy.on_reply
            def every_reply(request, reply):
                reply.relay()
        """
        return _method_filtered("proxy.on_reply", fn_or_filter)

    @staticmethod
    def on_failure(fn: Callable) -> Callable:
        """Register a handler for proxy failure (all branches failed).

        Handler signature: ``(request, reply) -> None``
        """
        is_async = asyncio.iscoroutinefunction(fn)
        _registry.register("proxy.on_failure", None, fn, is_async)
        return fn

    @staticmethod
    def on_cancel(fn: Callable) -> Callable:
        """Register a handler for a CANCELled INVITE (RFC 3261 §9).

        Handler signature: ``(request) -> None``

        Fires once, with the original INVITE, when a relayed INVITE is
        CANCELled before any final response — the one teardown that neither
        ``on_reply`` nor ``on_failure`` delivers (the proxy answers the CANCEL
        with 487 at the transaction layer and the session is gone). Use it to
        release per-call resources that no BYE will ever clear: Diameter
        Rx / N5 QoS sessions, rtpengine media anchors, charging maps.

        Fire-and-forget — it does not gate or alter the 487 sent to the UAC.

        Example::

            @proxy.on_cancel
            async def handle_cancel(request):
                await _release_qos(request.call_id)
                await rtpengine.delete(request)
        """
        is_async = asyncio.iscoroutinefunction(fn)
        _registry.register("proxy.on_cancel", None, fn, is_async)
        return fn

    @staticmethod
    def on_register_reply(fn: Callable) -> Callable:
        """Register a handler for REGISTER replies.

        Shorthand for ``@proxy.on_reply("REGISTER")``: it runs alongside any
        unfiltered ``@proxy.on_reply`` handler, in registration order.

        Handler signature: ``(request, reply) -> None``
        """
        return _method_filtered("proxy.on_reply", "REGISTER")(fn)

    async def send_request(self, method: str, ruri: str,
                           headers: Optional[dict[str, str]] = None,
                           body: Optional[Any] = None,
                           next_hop: Optional[str] = None,
                           wait_for_response: bool = False,
                           timeout_ms: int = 2000,
                           flow: Optional[Any] = None,
                           route: Optional[list[str]] = None) -> Any:
        """Originate an outbound SIP request.

        Always returns an awaitable — scripts must ``await`` it. Fire-and-forget
        by default; when ``wait_for_response=True``, the awaitable resolves to
        a configured mock ``Reply`` (or ``None`` on timeout).

        Transport: the request leaves over the transport its next hop
        resolves to, UDP unless the URI says otherwise. With ``listen.mtu``
        set, a request built for UDP that is over ``mtu - 200`` bytes (RFC
        3261 18.1.1), a large MESSAGE for instance, leaves over TCP when the
        next hop accepts a TCP connection, with a TCP top Via, and over UDP
        when it does not. ``;transport=udp`` on the URI the request is routed
        by (``next_hop``, else the first ``Route``, else ``ruri``) keeps it on
        UDP whatever its size::

            # Over TCP when it is over the MTU and the AS listens for TCP.
            await proxy.send_request("MESSAGE", "sip:as.example.com", body=text)
            # Always UDP.
            await proxy.send_request(
                "MESSAGE", "sip:as.example.com;transport=udp", body=text)

        Args:
            method: SIP method name (e.g. "NOTIFY", "OPTIONS", "MESSAGE").
            ruri: Request-URI string (e.g. "sip:alice@10.0.0.1:5060").
            headers: Optional dict of header name → value to add.  When a
                ``Route`` header is supplied without ``next_hop``, the request
                is sent to the first ``Route`` entry's URI (its ``;lr``
                loose-route target) per RFC 3261 §8.1.2 — the R-URI stays in
                the Request-Line.  Use this to steer a request straight to a
                known next hop (e.g. a served IMPU's serving S-CSCF) instead of
                resolving the R-URI's home domain.
            body: Optional body — ``str`` or ``bytes``.
            next_hop: Optional next-hop URI override.  Outranks a ``Route``
                header for next-hop selection.
            wait_for_response: When ``True``, return the configured mock reply.
            timeout_ms: Response timeout (not meaningfully enforced in the mock).
            flow: Send over a flow. A ``registration.flow(impu)`` is the UE's
                own SA: the request leaves over it with ``route`` as its Route
                headers (TS 24.229 5.1.2A.1.1). With ``listen.mtu`` set, a
                request over that SA that is over the threshold (RFC 3261
                18.1.1) leaves over TCP from the UE's protected client port to
                the P-CSCF's protected server port, each request by its own
                size, and goes over UDP when the connection cannot be opened.
                A callee's flow is used with no route set and yields to one,
                as in ``call.dial``; it keeps its transport, as does a flow
                already on a stream transport.
            route: The route set, one Route header per entry, in order. Not
                with a ``Route`` in ``headers``.

        Raises:
            ValueError: ``flow`` with ``next_hop``, or ``route`` with a
                ``Route`` in ``headers``.
        """
        if flow is not None and next_hop is not None:
            raise ValueError("proxy.send_request: pass flow= or next_hop=, not both")
        if route and any(name.lower() == "route" for name in (headers or {})):
            raise ValueError(
                "proxy.send_request: pass the route set as route= or as a Route "
                "in headers=, not both"
            )
        record = {
            "method": method,
            "ruri": ruri,
            "headers": headers or {},
            "body": body,
            "next_hop": next_hop,
            "wait_for_response": wait_for_response,
            "timeout_ms": timeout_ms,
            "flow": flow,
            "route": list(route or []),
        }
        self._sent_requests.append(record)
        if not wait_for_response:
            return None
        key = (method, ruri)
        return self._send_request_responses.get(key)

    def set_response_for(self, method: str, ruri: str, reply: Any) -> None:
        """Test helper: configure the mock reply returned by
        ``send_request(wait_for_response=True)`` for a given (method, ruri).

        Args:
            method: SIP method (e.g. "OPTIONS").
            ruri: Request-URI the script will pass.
            reply: Any object (often a ``MockReply``) — returned to the script.
        """
        self._send_request_responses[(method, ruri)] = reply

    @property
    def sent_requests(self) -> list[dict]:
        """List of requests sent via ``send_request()`` (for test assertions)."""
        return self._sent_requests

    def __init__(self) -> None:
        self._utils = MockProxyUtils()
        self._sent_requests: list[dict] = []
        self._send_request_responses: dict[tuple[str, str], Any] = {}
        self.subscribe_state = MockSubscribeState()

    def __getattr__(self, name: str) -> Any:
        # The real `proxy` exposes its utility helpers flat
        # (``proxy.sanity_check``, ``proxy.rate_limit``, ``proxy.enum_lookup``,
        # ``proxy.memory_used_pct``); the mock keeps them on ``_utils``, so
        # delegate any otherwise-unknown attribute there. ``__getattr__`` only
        # fires when normal lookup misses, so real attributes are unaffected.
        if name != "_utils":
            utils = self.__dict__.get("_utils")
            if utils is not None and hasattr(utils, name):
                return getattr(utils, name)
        raise AttributeError(
            f"{type(self).__name__!r} object has no attribute {name!r}"
        )


# ---------------------------------------------------------------------------
# proxy.subscribe_state (managed SUBSCRIBE dialog API)
# ---------------------------------------------------------------------------

def _subscribe_body(caller: str, body: Any, content_type: Optional[str]) -> Optional[dict]:
    """Check ``body=`` / ``content_type=``: both or neither, like siphon.

    Returns ``{"body": bytes, "content_type": str}`` or ``None``. A ``str``
    body is kept as its UTF-8 bytes. Raises ``ValueError`` for one without
    the other.
    """
    if body is None and content_type is None:
        return None
    if body is None:
        raise ValueError(f"{caller}: content_type= needs body=")
    if content_type is None:
        raise ValueError(f"{caller}: body= needs content_type=")
    data = body.encode("utf-8") if isinstance(body, str) else bytes(body)
    return {"body": data, "content_type": content_type}


def _resource_uri(value: Any) -> str:
    """A URI as ``proxy.subscribe_state`` keeps a subscription's resource: the
    URI alone, without name-addr brackets, display name or header parameters."""
    text = str(value or "").strip()
    left, right = text.find("<"), text.rfind(">")
    if 0 <= left < right:
        return text[left + 1:right]
    return text.split(";")[0].strip()


# The headers siphon owns on a NOTIFY it sends inside a subscription; mirrors
# ``src/script/api/notify_headers.rs``. Compact forms fold to their long names.
_NOTIFIER_OWNED = frozenset((
    "via", "from", "to", "call-id", "cseq", "contact", "route", "max-forwards",
    "content-length", "content-type", "event", "subscription-state",
))
_NOTIFY_COMPACT_FORMS = {
    "v": "via", "f": "from", "t": "to", "i": "call-id", "m": "contact",
    "l": "content-length", "c": "content-type", "o": "event",
}
_HEADER_NAME_CHARACTERS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-.!%*_+`'~"
)


def _notify_headers(method: str, headers: Optional[dict]) -> dict:
    """Check the ``headers=`` of ``handle.notify()`` / ``handle.terminate()``
    the way siphon does, and return them in the order given."""
    if headers is None:
        return {}
    if not isinstance(headers, dict):
        # siphon takes a dict and nothing else that quacks like one.
        raise TypeError(
            f"{method}(headers=…) takes a dict, got {type(headers).__name__}"
        )
    for name, value in headers.items():
        if not isinstance(name, str) or not isinstance(value, str):
            raise TypeError(
                f"{method}(headers=…) takes a mapping of str header names to str values"
            )
        if not name or any(character not in _HEADER_NAME_CHARACTERS for character in name):
            raise ValueError(f"{method}(headers=…): '{name}' is not a SIP header name")
        if any(character in value for character in "\r\n\0"):
            raise ValueError(
                f"{method}(headers=…): the value of {name} contains a line break or NUL"
            )
        lowered = name.lower()
        if _NOTIFY_COMPACT_FORMS.get(lowered, lowered) in _NOTIFIER_OWNED:
            raise ValueError(
                f"{method}(headers=…): {name} cannot be set by a script on a "
                f"NOTIFY of a subscription"
            )
    return dict(headers)


class MockSubscribeHandle:
    """Mock of the Rust ``SubscribeHandle``.

    In the mock, NOTIFY / terminate calls are recorded on the parent
    ``MockSubscribeState`` for test assertions.  No real SIP message is
    produced.
    """

    def __init__(self, parent: "MockSubscribeState", id_: str, dialog: dict) -> None:
        self._parent = parent
        self._id = id_
        self._dialog = dialog

    def _live(self) -> dict:
        """The dialog, or ``LookupError`` once it is gone.

        Mirrors the Rust handle, which reads local store state only — so a
        property never waits on the L2 cache, and a dialog that has been
        terminated or reaped raises instead of being revived from it.
        ``await handle.reload()`` is the way back.
        """
        if self._id not in self._parent._dialogs:
            raise LookupError(f"subscribe_state dialog '{self._id}' not found")
        return self._dialog

    @property
    def id(self) -> str:
        return self._id

    @property
    def local_tag(self) -> str:
        return self._live().get("local_tag", "")

    @property
    def event(self) -> str:
        return self._live().get("event", "")

    @property
    def expires(self) -> int:
        return int(self._live().get("expires_secs", 0))

    @property
    def event_version(self) -> int:
        """Current event-package body version (read-only).

        Mirrors the Rust ``SubscribeHandle.event_version`` — used for
        RFC 3680 reginfo / RFC 4235 dialog-info / RFC 4575 conference
        bodies that require a monotonic ``version=`` attribute.
        """
        return int(self._live().get("event_version", 0))

    def next_event_version(self) -> int:
        """Atomically increment and return the next event-package body version.

        Call before building a NOTIFY body whose monotonicity matters::

            version = handle.next_event_version()
            body = registrar.reginfo_xml(aor, state="full", version=version)
            await handle.notify(body=body, content_type="application/reginfo+xml")
        """
        dialog = self._live()
        new_version = int(dialog.get("event_version", 0)) + 1
        dialog["event_version"] = new_version
        return new_version

    def reload(self) -> bool:
        """Awaitable re-read of the dialog; ``True`` when it is still live.

        In siphon this goes to the L2 cache, so a replica can recover a dialog
        another one owns after its own entry was reaped. The mock has one tier,
        so this is a liveness check::

            if not await handle.reload():
                return
        """
        async def _run():
            return self._id in self._parent._dialogs

        return _run()

    def notify(self, body=None, content_type: Optional[str] = None,
               state: Optional[str] = None,
               headers: Optional[dict[str, str]] = None) -> bool:
        """Send an in-dialog NOTIFY.  Awaitable; recorded on the parent's
        ``notifies`` (``id``, ``body``, ``content_type``, ``state``,
        ``headers``).

        ``state`` is the whole ``Subscription-State`` value; left out, siphon
        sends ``active;expires=<what is left>``.

        ``headers`` is a ``dict`` of headers added to the NOTIFY, in its
        order: what the event package or its profile puts on a notification,
        such as the identity it is sent under (``P-Asserted-Identity``, RFC
        3325) and the service it belongs to (``P-Asserted-Service``, RFC
        6050). The order holds among the headers themselves; like every
        message siphon writes, the NOTIFY keeps its ``Content-*`` headers
        last, so a ``Content-Language`` goes there wherever the dict has it::

            await handle.notify(
                body=conference_info,
                content_type="application/conference-info+xml",
                headers={
                    "P-Asserted-Identity": "<sip:group@example.com>",
                    "P-Asserted-Service": "urn:urn-7:3gpp-service.ims.icsi.mcptt",
                },
            )

        siphon owns the headers that make the NOTIFY a request of the
        subscription's dialog (RFC 3261 section 12.2.1.1, RFC 6665 section
        4.2.1.2): ``Via``, ``From``, ``To``, ``Call-ID``, ``CSeq``,
        ``Contact``, ``Route``, ``Max-Forwards``, ``Content-Length``,
        ``Content-Type`` (pass ``content_type=``), ``Event`` and
        ``Subscription-State`` (pass ``state=``). Naming one, in any case or
        compact form, raises ``ValueError`` saying which; a name or value
        that is not a ``str`` raises ``TypeError``. Nothing is sent and the
        CSeq is not used up in either case.

        Resolves ``True`` as soon as the NOTIFY is handed to the transport;
        it does not wait for the subscriber's answer.  siphon reads that
        answer in the background.  A subscriber that lost the dialog answers
        481; that, any other of the responses RFC 6665 §4.2.2 names (404,
        405, 410, 416, 480-485, 489, 501, 604), a 408, or no final response
        before Timer F removes the subscription, here and in the Redis cache.
        From then on the handle raises ``LookupError``, ``await
        handle.reload()`` is ``False`` and
        ``proxy.subscribe_state.for_resource()`` no longer lists it, so a
        state change stops sending NOTIFYs to a subscriber that is gone.  Any
        other failure (a 401, a 5xx) only failed the transaction and keeps
        the subscription.  A SUBSCRIBE refresh that arrives while the NOTIFY
        is out keeps it too: the subscriber still holds the dialog.  Every
        NOTIFY that did not get a 2xx is counted in
        ``siphon_subscribe_notify_failures_total{code}`` (the status, or
        ``timeout``).

        Raises ``LookupError`` when the dialog is gone (terminated, expired,
        or removed after a failed NOTIFY)::

            for handle in proxy.subscribe_state.for_resource(aor, "reg"):
                try:
                    await handle.notify(body=xml,
                                        content_type="application/reginfo+xml")
                except LookupError:
                    pass            # removed meanwhile

        In the mock the NOTIFY is answered with the status set by
        :meth:`MockSubscribeState.set_notify_response` (200 unless set), and a
        removal takes effect at once.
        """
        checked = _notify_headers("notify", headers)

        async def _run():
            # Raises like the native handle: a NOTIFY in a dialog that is gone
            # is a script bug, and a False return would hide it.
            dialog = self._live()
            entry = {
                "id": self._id,
                "body": body,
                "content_type": content_type,
                "state": state or f"active;expires={self.expires}",
                "headers": checked,
            }
            self._parent.notifies.append(entry)
            if not dialog.get("is_outbound") and _notify_ends_subscription(
                self._parent._notify_response
            ):
                self._parent._dialogs.pop(self._id, None)
            return True

        return _run()

    def terminate(self, reason: Optional[str] = None,
                  body=None, content_type: Optional[str] = None,
                  headers: Optional[dict[str, str]] = None) -> bool:
        """Terminate the subscription. Recorded on the parent's ``terminates``.

        A dialog accepted from a SUBSCRIBE (notifier role) gets its final
        NOTIFY and is removed at once. ``headers`` adds headers to that
        NOTIFY, checked as for :meth:`notify`: a header siphon owns raises
        ``ValueError`` and a non-``str`` raises ``TypeError``, with nothing
        sent and the subscription left standing::

            await handle.terminate(
                reason="deactivated",
                headers={"P-Asserted-Identity": "<sip:group@example.com>"},
            )

        A subscription made with ``send()`` (watcher role) is unsubscribed:
        siphon sends SUBSCRIBE with ``Expires: 0``, and the subscription is
        over when the notifier's terminating NOTIFY arrives (RFC 6665 section
        4.1.2.3). It therefore stays until then, so the NOTIFY handler finds
        it and answers 200::

            await handle.terminate()
            # later, in @proxy.on_request("NOTIFY"):
            #   proxy.subscribe_state.find(...) still returns the handle, and
            #   siphon removes it once the handler has returned.

        siphon removes it after 32 seconds (Timer N) when no such NOTIFY
        comes; in a test, deliver the NOTIFY or call
        ``proxy.subscribe_state.expire_unanswered()``.
        """
        checked = _notify_headers("terminate", headers)

        async def _run():
            dialog = self._live()
            reason_str = reason or "noresource"
            self._parent.terminates.append({
                "id": self._id,
                "reason": reason_str,
                "body": body,
                "content_type": content_type,
                "headers": checked,
            })
            if dialog.get("is_outbound"):
                dialog["unsubscribed"] = True
                dialog["expires_secs"] = min(
                    int(dialog.get("expires_secs", 0)), MockSubscribeState.TIMER_N_SECS
                )
            else:
                self._parent._dialogs.pop(self._id, None)
            return True

        return _run()

    def refresh(self, expires: Optional[int] = None,
                timeout_ms: int = 2000, body=None,
                content_type: Optional[str] = None) -> bool:
        """Mock refresh — records the call and updates the dialog's expiry.

        Tests can assert on the parent's ``refreshes`` list. Raises if
        the dialog wasn't created via ``send()`` (consistent with the
        Rust contract that refresh is only valid on outbound dialogs).

        The refresh carries the body the subscription was sent with
        (``send(body=, content_type=)``); each entry of ``refreshes`` records
        it as ``body`` and ``content_type``. ``body=`` and ``content_type=``,
        given together, replace it for this refresh and the ones after it;
        one without the other raises ``ValueError``::

            await handle.refresh(
                body=info_xml, content_type="application/vnd.3gpp.mcptt-info+xml"
            )
        """
        replacement = _subscribe_body("refresh", body, content_type)

        async def _run():
            if not self._live().get("is_outbound"):
                raise RuntimeError(
                    "refresh() is only valid on outbound dialogs (created via send())"
                )
            if not hasattr(self._parent, "refreshes"):
                self._parent.refreshes = []
            new_expires = expires if expires is not None else self.expires
            self._dialog["expires_secs"] = new_expires
            if replacement is not None:
                self._dialog["body"] = replacement["body"]
                self._dialog["content_type"] = replacement["content_type"]
            self._parent.refreshes.append({
                "id": self._id,
                "expires": new_expires,
                "timeout_ms": timeout_ms,
                "body": self._dialog.get("body"),
                "content_type": self._dialog.get("content_type"),
            })
            return True

        return _run()

    def __repr__(self) -> str:
        return f"MockSubscribeHandle(id={self._id!r})"


class MockSubscribeState:
    """Mock of the Rust ``proxy.subscribe_state`` namespace.

    Used from scripts under test as ``proxy.subscribe_state.create(request)``.
    Records NOTIFY and terminate invocations on ``notifies`` /
    ``terminates`` lists for test assertions.
    """

    #: Timer N of RFC 6665 section 4.1.2.4, 64*T1, in seconds.
    TIMER_N_SECS = 32

    def __init__(self) -> None:
        self._dialogs: dict[str, dict] = {}
        self.notifies: list[dict] = []
        self.terminates: list[dict] = []
        self._notify_response: Optional[int] = 200

    def set_notify_response(self, status: Optional[int]) -> None:
        """Answer the NOTIFYs that follow with ``status`` (test helper).

        ``None`` models a subscriber that never answers: Timer F expires.
        A status RFC 6665 §4.2.2 names (404, 405, 410, 416, 480-485, 489,
        501, 604), a 408 or ``None`` removes the subscription the NOTIFY was
        sent in, as siphon does; any other status keeps it::

            handle = proxy.subscribe_state.accept(request)
            proxy.subscribe_state.set_notify_response(481)
            await handle.notify(body="...")      # True: it was sent
            assert proxy.subscribe_state.local_count == 0
        """
        self._notify_response = status

    @staticmethod
    def _event_identity(value: str) -> tuple[str, Optional[str]]:
        """The event-type and the ``id`` parameter of an Event header value,
        which is all that is compared (RFC 6665 section 8.2.1)."""
        parts = value.split(";")
        event_id = None
        for parameter in parts[1:]:
            name, _, parameter_value = parameter.partition("=")
            if name.strip().lower() == "id":
                event_id = parameter_value.strip()
                break
        return parts[0].strip(), event_id

    def _place_notify(self, request: Any) -> tuple[str, Optional[str]]:
        """What siphon does with a NOTIFY before the script sees it.

        Mirrors the dispatcher. Returns ``("reject", None)`` for a NOTIFY for
        one of our SUBSCRIBEs from another notifier than its dialog's (481
        without running the handler, RFC 6665 section 5.4.9),
        ``("end", dialog_id)`` for one that terminates a subscription (it is
        removed once the handlers have returned, section 4.4.1) and
        ``("deliver", None)`` otherwise. A NOTIFY from the dialog's notifier
        that states a shorter ``expires`` shortens the subscription (section
        4.1.2.2); it never lengthens it.
        """
        event = request.get_header("Event") or getattr(request, "event", None) or ""
        state = request.get_header("Subscription-State") or ""
        for dialog_id, dialog in self._dialogs.items():
            if (
                not dialog.get("is_outbound")
                or dialog.get("call_id") != request.call_id
                or dialog.get("local_tag") != request.to_tag
                or self._event_identity(dialog.get("event", "")) != self._event_identity(event)
            ):
                continue
            if dialog.get("remote_tag") != request.from_tag:
                return "reject", None
            parts = [part.strip() for part in state.split(";")]
            if parts[0].lower() == "terminated":
                return "end", dialog_id
            for parameter in parts[1:]:
                name, _, seconds = parameter.partition("=")
                if name.strip().lower() == "expires" and seconds.strip().isdigit():
                    dialog["expires_secs"] = min(
                        int(dialog.get("expires_secs", 0)), int(seconds.strip())
                    )
            return "deliver", None
        return "deliver", None

    def expire_unanswered(self) -> list[str]:
        """Test helper: let Timer N run out.

        Removes every subscription a script unsubscribed with
        ``handle.terminate()`` whose terminating NOTIFY never came, as siphon
        does 32 seconds after the SUBSCRIBE, and returns their ids.
        """
        gone = [
            dialog_id
            for dialog_id, dialog in self._dialogs.items()
            if dialog.get("is_outbound") and dialog.get("unsubscribed")
        ]
        for dialog_id in gone:
            del self._dialogs[dialog_id]
        return gone

    def create(self, request: Any, expires: Optional[int] = None) -> MockSubscribeHandle:
        import uuid
        event = getattr(request, "event", None) or "presence"
        expires_secs = expires if expires is not None else 3600
        handle_id = uuid.uuid4().hex
        dialog = {
            "id": handle_id,
            "event": event,
            "expires_secs": expires_secs,
            "call_id": getattr(request, "call_id", ""),
            "remote_tag": getattr(request, "from_tag", ""),
            "local_uri": _resource_uri(getattr(request, "to_uri", None)),
            "event_version": 0,
        }
        self._dialogs[handle_id] = dialog
        return MockSubscribeHandle(self, handle_id, dialog)

    def accept(self, request: Any, expires: Optional[int] = None) -> Optional[MockSubscribeHandle]:
        """Accept or refresh an authorized notifier subscription; body is script-owned.

        Stages the 200 (To-tag, negotiated Expires, Contact); siphon sends it when
        the handler returns. A ``handle.notify()`` / ``handle.terminate()`` awaited
        in the same handler is held and goes on the wire after that 200
        (RFC 6665 section 4.1.2.3), so a test can expect 200 then NOTIFY::

            handle = proxy.subscribe_state.accept(request, expires=3600)
            if handle is not None:
                await handle.notify(body=summary, content_type=MWI_TYPE)

        A refresh inside a known dialog may leave out its Contact: the remote
        target stays as it was (RFC 3261 section 12.2.2). An initial SUBSCRIBE
        without a Contact has no remote target (RFC 6665 section 4.1.2.1):
        siphon's ``accept()`` raises ``ValueError("SUBSCRIBE missing Contact")``
        and stores nothing, so check the header first and answer
        ``request.reply(400, "Bad Request")``. The mock does not enforce that.
        """
        import uuid
        to_value = request.get_header("To") or ""
        to_tag = to_value.split(";tag=", 1)[1].split(";", 1)[0] if ";tag=" in to_value else None
        event = request.get_header("Event") or ""
        call_id = request.call_id
        from_tag = request.from_tag
        handle = self.find(call_id, to_tag, from_tag) if to_tag else None
        if to_tag and (handle is None or handle.event != event):
            request.reply(481, "Subscription Does Not Exist")
            return None
        if handle is None:
            handle = self.create(request, expires)
            handle._dialog["local_tag"] = uuid.uuid4().hex
            handle._dialog["event"] = event
        handle._dialog["expires_secs"] = expires if expires is not None else int(request.get_header("Expires") or 3600)
        request.set_reply_header("To", to_value if to_tag else f"{to_value};tag={handle.local_tag}")
        request.set_reply_header("Expires", str(handle.expires))
        request.set_reply_header("Contact", f"<{request.to_uri}>")
        request.reply(200, "OK")
        return handle

    def get(self, id: str) -> Optional[MockSubscribeHandle]:
        async def _run():
            dialog = self._dialogs.get(id)
            if dialog is None:
                return None
            return MockSubscribeHandle(self, id, dialog)

        return _run()

    def send(
        self,
        ruri: str,
        event: str,
        expires: int,
        accept: Optional[str] = None,
        target_uri: Optional[str] = None,
        headers: Optional[dict] = None,
        timeout_ms: int = 2000,
        flow: Optional[Any] = None,
        route: Optional[list[str]] = None,
        body: Optional[Any] = None,
        content_type: Optional[str] = None,
    ) -> MockSubscribeHandle:
        """Mock outbound SUBSCRIBE — records the call and synthesises a dialog.

        ``flow=registration.flow(impu)`` subscribes as that UE over its SA, with
        ``route`` (the P-CSCF's protected URI, then the Service-Route) as the
        SUBSCRIBE's Route headers; siphon sends the refreshes and the
        unsubscribe over the SA set the registration holds at the time, and
        refuses a callee's flow with ``ValueError``. With ``listen.mtu`` set,
        each of those requests that is over the threshold (RFC 3261 18.1.1)
        goes over TCP from the UE's protected client port to the P-CSCF's
        protected server port, each by its own size, and over UDP when the
        connection cannot be opened. Without a flow the same holds toward the
        resolved next hop: a SUBSCRIBE or refresh over the threshold goes over
        TCP when the next hop accepts a TCP connection, unless the URI it is
        routed by names ``;transport=udp``. ``route`` cannot be
        combined with ``target_uri`` or a ``Route`` in ``headers``.

        ``body`` (``str`` or ``bytes``) and ``content_type`` put a body on the
        SUBSCRIBE, with a matching ``Content-Length``, and on every refresh of
        the subscription (TS 24.379 section 9.2.1.4); the unsubscribe carries
        none. Give both or neither: one without the other raises
        ``ValueError``. The recorded ``sends`` entry holds them as ``body``
        (bytes) and ``content_type``::

            handle = await proxy.subscribe_state.send(
                ruri, event="conference", expires=600,
                body=mcptt_info_xml,
                content_type="application/vnd.3gpp.mcptt-info+xml",
                flow=flow, route=route,
            )

        Tests can assert on the recorded ``self.sends`` list to verify a
        script originated a SUBSCRIBE with the expected parameters.

        In siphon the subscription exists from the moment the SUBSCRIBE is
        sent. The notifier's first NOTIFY may arrive before the 2xx (RFC 6665
        section 4.1.2.4); it then establishes the dialog (section 4.4.1), and
        :meth:`find` in the NOTIFY handler returns the handle this call
        returns once the 2xx is in::

            @proxy.on_request("NOTIFY")
            def notify(request):
                handle = proxy.subscribe_state.find(
                    request.call_id, request.to_tag, request.from_tag
                )
                if handle is None:
                    request.reply(481, "Subscription Does Not Exist")
                    return
                request.reply(200, "OK")

        A subscription a NOTIFY established stands when the SUBSCRIBE gets
        no final response within ``timeout_ms``: its handle is returned then
        too (section 4.1.2).

        One call tracks one dialog: the first NOTIFY's, or the 2xx's when no
        NOTIFY came before it. siphon itself answers 481 to a NOTIFY for the
        same SUBSCRIBE from another notifier tag, without running the
        handler, and a 2xx from another fork does not change the dialog
        (section 5.4.9).

        What this call returns depends on which messages arrived, never on
        their order. A NOTIFY with ``Subscription-State: terminated`` is
        reported to the NOTIFY handler and nowhere else, so a one-shot fetch
        (``expires=0``) returns its handle whether that NOTIFY came before
        the 2xx or after. The subscription is gone by then or soon after, and
        the handle raises ``LookupError`` once it is: take what you need from
        the NOTIFY in its handler.

        Raises ``RuntimeError`` on a non-2xx response (no subscription was
        created, even if a NOTIFY came first, section 4.1.2.1) and on a
        timeout with no NOTIFY received. Nothing of the attempt is left in
        either case.

        What the subscription then holds is the notifier's to say. Its
        duration is the shortest the notifier states, in the ``Expires`` of
        the 2xx or the ``expires`` of a NOTIFY's ``Subscription-State``, so
        schedule a refresh from ``handle.expires`` and not from the value you
        asked for. siphon also ends a subscription on its own in two cases:
        a 2xx that no NOTIFY follows within 32 seconds (Timer N, section
        4.1.2.4), and a non-2xx that arrives after this call stopped waiting
        and returned a subscription a NOTIFY had established.

        In the mock the SUBSCRIBE is accepted at once. Deliver the NOTIFYs
        with ``harness.send_request("NOTIFY", ...)``: the harness places them
        against the subscription the way siphon does.
        """
        if route and (target_uri is not None
                      or any(name.lower() == "route" for name in (headers or {}))):
            raise ValueError(
                "subscribe_state.send: pass the route set as route= or as "
                "target_uri= / a Route in headers=, not both"
            )
        kept_body = _subscribe_body("subscribe_state.send", body, content_type)

        async def _run():
            import uuid
            if not hasattr(self, "sends"):
                self.sends = []
            handle_id = uuid.uuid4().hex
            local_tag = uuid.uuid4().hex
            remote_tag = uuid.uuid4().hex
            dialog = {
                "id": handle_id,
                "event": event,
                "expires_secs": expires,
                "call_id": f"py-sub-{uuid.uuid4().hex}",
                "local_tag": local_tag,
                "remote_tag": remote_tag,
                "event_version": 0,
                "is_outbound": True,
            }
            if kept_body is not None:
                dialog.update(kept_body)
            self._dialogs[handle_id] = dialog
            self.sends.append({
                "ruri": ruri,
                "event": event,
                "expires": expires,
                "accept": accept,
                "target_uri": target_uri,
                "headers": dict(headers or {}),
                "timeout_ms": timeout_ms,
                "flow": flow,
                "route": list(route or []),
                "body": dialog.get("body"),
                "content_type": dialog.get("content_type"),
            })
            return MockSubscribeHandle(self, handle_id, dialog)

        return _run()

    def find(
        self,
        call_id: str,
        local_tag: str,
        remote_tag: str,
    ) -> Optional[MockSubscribeHandle]:
        """Mock dialog lookup by tags. Returns the first live dialog
        matching all three identity fields, or ``None``.

        On a NOTIFY, ``local_tag`` is the To tag and ``remote_tag`` the From
        tag. In siphon the first NOTIFY of a :meth:`send` that is still
        awaiting its 2xx is found too, so ``None`` means the NOTIFY belongs
        to no subscription and 481 is the answer (RFC 6665 section 4.1.3).

        A NOTIFY with ``Subscription-State: terminated`` still finds its
        subscription. siphon removes the subscription once the NOTIFY
        handlers have returned (section 4.4.1): read what you need from the
        handle inside the handler, afterwards it raises ``LookupError``.
        """
        for dialog_id, dialog in self._dialogs.items():
            if dialog.get("terminated"):
                continue
            if (
                dialog.get("call_id") == call_id
                and dialog.get("local_tag") == local_tag
                and dialog.get("remote_tag") == remote_tag
            ):
                return MockSubscribeHandle(self, dialog_id, dialog)
        return None

    def for_resource(self, uri: str, event: str) -> list[MockSubscribeHandle]:
        """The live subscriptions this node is the notifier of for one
        resource and event package, oldest first.

        ``uri`` is compared exactly after the normalisation a stored resource
        has (name-addr brackets and display name stripped); ``event`` is the
        package token, case-insensitive, any ``;id=`` parameter aside.
        Terminated and expired subscriptions are left out, and so are
        subscriptions the script originated with :meth:`send`.

        siphon reads its in-process store, as :meth:`find` does: the Redis
        cache is keyed by dialog id and cannot be searched by resource, so a
        subscription held only there is listed once ``await
        proxy.subscribe_state.get(id)`` has loaded it. The mock has one tier.

        Example::

            for handle in proxy.subscribe_state.for_resource(
                    "sip:room-1@conf.example.com", "conference"):
                await handle.notify(body=xml, content_type="application/conference-info+xml")
        """
        resource = _resource_uri(uri)
        package = event.split(";")[0].strip().lower()
        return [
            MockSubscribeHandle(self, dialog_id, dialog)
            for dialog_id, dialog in self._dialogs.items()
            if not dialog.get("terminated")
            and not dialog.get("is_outbound")
            and int(dialog.get("expires_secs", 0)) > 0
            and dialog.get("local_uri") == resource
            and dialog.get("event", "").split(";")[0].strip().lower() == package
        ]

    @property
    def local_count(self) -> int:
        return len(self._dialogs)

    def clear(self) -> None:
        self._dialogs.clear()
        self.notifies.clear()
        self.terminates.clear()
        self._notify_response = 200
        if hasattr(self, "sends"):
            self.sends.clear()


# ---------------------------------------------------------------------------
# Proxy utilities
# ---------------------------------------------------------------------------

class MockProxyUtils:
    """Mock ``proxy._utils`` namespace.

    Provides rate limiting, sanity checking, ENUM lookup, and memory stats.
    In the mock, these return configurable defaults.
    """

    def __init__(self) -> None:
        self._rate_limit_allow = True
        self._sanity_check_pass = True
        self._enum_results: dict[str, str] = {}
        self._enum_answers: dict[str, "MockEnumAnswer"] = {}
        self.enum_queries: list[dict] = []
        self._memory_pct = 25
        self._releasable: set[str] = set()
        self.releases: list[dict] = []

    def rate_limit(self, request: Any, window_secs: float,
                   max_requests: int) -> bool:
        """Check if a request is within the rate limit.

        Args:
            request: The SIP request object.
            window_secs: Sliding window duration in seconds.
            max_requests: Maximum requests allowed in the window.

        Returns:
            ``True`` if allowed, ``False`` if rate-limited.

        In the mock, returns the value of ``_rate_limit_allow`` (default ``True``).
        """
        return self._rate_limit_allow

    def sanity_check(self, request: Any) -> bool:
        """Validate request per RFC 3261 (mandatory headers, Max-Forwards, etc.).

        Returns:
            ``True`` if valid, ``False`` otherwise.

        In the mock, returns ``_sanity_check_pass`` (default ``True``).
        """
        return self._sanity_check_pass

    async def enum_lookup(self, number: str, suffix: str = "e164.arpa.",
                          service: str = "E2U+sip") -> Optional[str]:
        """DNS NAPTR lookup for phone number to SIP URI.

        Resolves the number through ENUM (RFC 6116): the NAPTR records of
        the number under ``suffix`` are taken by order, then preference, and
        the first terminal (``u`` flag) record that offers one of the
        Enumservices in ``service`` and whose regular expression matches the
        number gives the result. The expression is matched against the
        number written with its leading ``+`` and digits only, and the
        record's replacement is returned with its back-references
        (``\\1`` to ``\\9``) filled in. Non-terminal records are not
        followed.

        Args:
            number: E.164 number (e.g. ``"+441632960083"``). Characters
                other than digits are ignored.
            suffix: DNS suffix (default ``"e164.arpa."``).
            service: Services field naming the wanted Enumservices,
                ``"E2U+enumservice[+enumservice...]"`` (default
                ``"E2U+sip"``). Compared without case; a record matches
                when it offers any one of them.

        Returns:
            The URI string (e.g. ``"sip:+441632960083@example.com"``) or
            ``None`` when no record yields one.

        In the mock, looks up ``_enum_results`` dict.
        """
        return self._enum_results.get(number)

    def set_enum_answer(self, number: str, outcome: str = "ok",
                        uris: Optional[list[str]] = None,
                        records: Optional[list[dict]] = None,
                        server: Optional[str] = None) -> None:
        """Test helper: what ``enum_query`` answers for ``number``."""
        self._enum_answers[number] = MockEnumAnswer(outcome, uris or [], records or [], server)

    def enum_query(self, number: str, suffix: str = "e164.arpa.",
                   service: str = "E2U+sip", servers: Optional[list[str]] = None,
                   timeout_ms: Optional[int] = None, attempts: Optional[int] = None,
                   follow_non_terminal: bool = True) -> Any:
        """Run an ENUM query (RFC 6116) and report what it came to. Awaitable;
        resolves to an :class:`MockEnumAnswer` (``EnumAnswer``).

        ``enum_lookup`` returns one URI or ``None`` and cannot tell "this
        number has no ENUM entry" from "the ENUM service did not answer". This
        does: ``answer.outcome`` is ``"ok"``, ``"no_such_name"`` (NXDOMAIN),
        ``"no_records"`` (NODATA), ``"no_usable_record"``,
        ``"server_failure"`` (SERVFAIL, REFUSED, no server reachable) or
        ``"timeout"``, and ``answer.uris`` holds every usable URI in ORDER /
        PREFERENCE sequence, so the caller can move on to the next when one
        does not work (RFC 6116 section 5.2, RFC 3402 section 3.3).

        A non-terminal record (empty Flags) names the next domain to ask in
        its Replacement (RFC 6116 sections 3.4.2 and 5.2.1); with
        ``follow_non_terminal`` (the default) that domain's records are walked
        in its place, up to five in a chain, a loop back to a name already
        asked ending the chain rather than the query.

        Args:
            number: the E.164 number; characters other than digits are ignored.
            suffix: the ENUM domain (default ``"e164.arpa."``).
            service: ``E2U+enumservice[+enumservice...]``, e.g.
                ``"E2U+sip+pstn:tel"``; a record offering any of them qualifies.
            servers: ENUM servers to ask instead of the node's resolver,
                ``"ip"`` (port 53) or ``"ip:port"``, in order. The first that
                answers wins; one that times out or answers with an error is
                held down for ``enum.server_hold_down_secs`` (default 30) and
                asked only after the others (``siphon_enum_server_up``).
            timeout_ms: per attempt at one server (default 2000); needs
                ``servers``.
            attempts: per server (default 2); needs ``servers``.
            follow_non_terminal: follow non-terminal records (default True).

        Raises:
            ValueError: the number holds no digit, ``service`` is not an E2U
                field, ``servers`` is empty, or ``timeout_ms`` / ``attempts``
                is given without ``servers``.

        Example::

            answer = await proxy.enum_query(
                "+15550100106", service="E2U+sip+pstn:tel",
                servers=["192.0.2.10:53", "192.0.2.20:53"], timeout_ms=500,
            )
            if answer.outcome in ("server_failure", "timeout"):
                ...   # the ENUM service is down: retry or alarm
            for uri in answer.uris:
                ...   # try in turn

        In the mock, the answer given to ``set_enum_answer()`` for the
        number; else ``"ok"`` with the ``_enum_results`` URI for it, or
        ``"no_such_name"``. Every call is recorded on ``enum_queries``.
        """
        if not any(character.isdigit() for character in number):
            raise ValueError(f"proxy.enum_query: number {number!r} holds no digit")
        tokens = service.split("+")
        if "E2U" not in (tokens[0].upper(), tokens[-1].upper()) or len(tokens) < 2:
            raise ValueError(
                f"proxy.enum_query: service {service!r} is not an E2U service field"
            )
        if servers is not None and not servers:
            raise ValueError(
                "proxy.enum_query: servers is empty; pass None for the node's resolver"
            )
        if servers is None and (timeout_ms is not None or attempts is not None):
            raise ValueError(
                "proxy.enum_query: timeout_ms and attempts bound the servers= list"
            )

        async def _run() -> "MockEnumAnswer":
            self.enum_queries.append({
                "number": number, "suffix": suffix, "service": service,
                "servers": servers, "timeout_ms": timeout_ms,
                "attempts": attempts, "follow_non_terminal": follow_non_terminal,
            })
            if number in self._enum_answers:
                return self._enum_answers[number]
            uri = self._enum_results.get(number)
            if uri is not None:
                return MockEnumAnswer("ok", [uri], [], None)
            return MockEnumAnswer("no_such_name", [], [], None)

        return _run()

    def add_releasable_session(self, call_id: str) -> None:
        """Test helper: make ``call_id`` a session ``release()`` finds, as a
        Record-Routed call is on a node with ``dialog.proxy_release: true``."""
        self._releasable.add(call_id)

    def release(self, call_id: str, reason: Optional[str] = None,
                toward: str = "both", status: int = 487) -> Any:
        """End a session this proxy Record-Routed, by its Call-ID. Awaitable.

        Callable from any context: a Diameter handler (``Rx:ASR``),
        ``@sbi.on_terminate``, a media timeout, a timer. Needs
        ``dialog.proxy_release: true`` in ``siphon.yaml``, which keeps the
        dialog state of every INVITE the script Record-Routes.

        * A confirmed dialog gets a BYE toward each end in ``toward``, built
          from the stored dialog (TS 24.229 §5.2.8.1.2): Request-URI from that
          end's Contact, the dialog's From, To and Call-ID, the CSeq one above
          the last seen in that direction, the stored route set, ``reason``
          as the ``Reason`` header. Toward a UE on IPsec it leaves from the
          SA's port, as a relayed in-dialog request does.
        * A session still being established has every pending branch
          CANCELled (with ``reason``) and the caller answered ``status``;
          ``@proxy.on_cancel`` runs once (§5.2.8.1.1).

        The Rf ACR-STOP and the CDR close as for a relayed BYE. Media and QoS
        sessions are the script's to end, as in its BYE handler. Until the
        BYEs are answered, other requests on the dialog are answered 481
        (§5.2.8.1.3).

        Args:
            call_id: the session's Call-ID.
            reason: ``Reason`` header value, e.g.
                ``'SIP;cause=503;text="Bearer released"'``.
            toward: ``"both"`` (default), ``"caller"`` or ``"callee"``.
            status: final response for a session still being established,
                300-699 (default 487).

        Returns:
            ``True`` once the release is on the wire, ``False`` when the
            Call-ID names no session (nothing is sent; never raises for it).

        Raises:
            ValueError: ``toward`` or ``status`` is not one it accepts.

        Example::

            @diameter.on_request("Rx:ASR")
            async def on_abort(request):
                call_id = sessions.pop(request.session_id, None)
                if call_id:
                    await proxy.release(call_id, reason='SIP;cause=503;text="Bearer released"')
                return request.answer(2001)

        In the mock, ``True`` for a Call-ID given to
        ``add_releasable_session()`` (once), ``False`` otherwise; every call
        is recorded on ``releases``.
        """
        if toward.lower() not in ("both", "caller", "callee"):
            raise ValueError(
                f'proxy.release: toward must be "both", "caller" or "callee", not {toward!r}'
            )
        if not 300 <= status <= 699:
            raise ValueError(
                f"proxy.release: status must be a final non-2xx status (300-699), not {status}"
            )

        async def _run() -> bool:
            released = call_id in self._releasable
            self._releasable.discard(call_id)
            self.releases.append({
                "call_id": call_id,
                "reason": reason,
                "toward": toward.lower(),
                "status": status,
                "released": released,
            })
            return released

        return _run()

    def memory_used_pct(self) -> int:
        """Process RSS memory usage as percentage (0–100).

        In the mock, returns ``_memory_pct`` (default 25).
        """
        return self._memory_pct


class MockEnumAnswer:
    """The result of ``proxy.enum_query`` (``EnumAnswer``).

    Attributes:
        outcome: ``"ok"``, ``"no_such_name"`` (NXDOMAIN: the number has no
            entry), ``"no_records"`` (NODATA), ``"no_usable_record"``,
            ``"server_failure"`` or ``"timeout"``. The last two are failures
            of the ENUM service, worth a retry or an alarm; the middle three
            are answers.
        uris: every usable URI, in ORDER / PREFERENCE sequence (RFC 6116
            section 5.2). Try them in turn; the first is what ``enum_lookup``
            would pick.
        records: every record considered, as dicts with ``order``,
            ``preference``, ``flags``, ``services``, ``regexp``,
            ``replacement``, ``domain`` and ``rejected`` (``None``, or why it
            gave no URI).
        server: the server (``"ip:port"``) that answered, when ``servers=``
            was given and one did; else ``None``.
    """

    def __init__(self, outcome: str, uris: list[str], records: list[dict],
                 server: Optional[str]) -> None:
        self.outcome = outcome
        self.uris = list(uris)
        self.records = list(records)
        self.server = server

    def __repr__(self) -> str:
        return f"EnumAnswer(outcome={self.outcome!r}, uris={self.uris!r})"


# ---------------------------------------------------------------------------
# B2BUA namespace
# ---------------------------------------------------------------------------


_STREAM_TRANSPORTS = ("tcp", "tls", "ws", "wss")


def _uri_user(uri: Optional[str]) -> Optional[str]:
    """The user part of a SIP URI, inside a name-addr or bare."""
    if not uri:
        return None
    match = re.search(r"sips?:([^@;>]+)@", uri)
    return match.group(1) if match else None


def _party_uri(target: Any, answered: bool = False) -> Optional[str]:
    """The URI of the party a seat's object faces: its ``From`` (the
    participant dialled in), or for a seat answered by the participant the
    ``To`` of the focus's own INVITE. ``None`` for a ``(call_id, tag)`` pair."""
    header = getattr(target, "header", None)
    if header is None:
        return None
    try:
        return _bare_uri(header("To" if answered else "From"))
    except Exception:
        return None


def _run_to_completion(awaitable: Any) -> None:
    """Run a coroutine to completion from sync code, whether or not an event
    loop is already running here: on a thread of its own, so a handler that
    awaits is finished before the call that raised the change returns."""
    import threading

    failure: list[BaseException] = []

    def _run() -> None:
        try:
            asyncio.run(awaitable)
        except BaseException as error:  # noqa: BLE001 — reported to the caller
            failure.append(error)

    thread = threading.Thread(target=_run)
    thread.start()
    thread.join()
    if failure:
        raise failure[0]


def _bare_uri(uri: Optional[str]) -> Optional[str]:
    """A party's URI without name-addr brackets, display name or parameters."""
    if not uri:
        return None
    return _resource_uri(uri) or None


class HeldLeg:
    """One leg of a call the mock node holds (test helper for
    :meth:`MockB2bua.adopt_replaced`): the dialog's identifiers as siphon holds
    them, and the party on it as the ownership check reads it.

    Args:
        call_id: the dialog's SIP Call-ID.
        local_tag: siphon's tag on the dialog (a ``Replaces`` ``to-tag``).
        remote_tag: the party's tag (a ``Replaces`` ``from-tag``).
        source: where the party's signalling comes from, ``"ip:port"``.
        uri: the party's own URI on the dialog.
        transport: ``"udp"``, ``"tcp"``, ``"tls"``, ``"ws"`` or ``"wss"``.
        connection_id: the accepted connection, on a stream transport.
        auth_user: the digest identity the party authenticated as (only a
            party that placed the call can have one).
    """

    def __init__(self, call_id: str, local_tag: str, remote_tag: str,
                 source: str, uri: str, transport: str = "udp",
                 connection_id: int = 0,
                 auth_user: Optional[str] = None) -> None:
        self.call_id = call_id
        self.local_tag = local_tag
        self.remote_tag = remote_tag
        self.source = source
        self.uri = uri
        self.transport = transport
        self.connection_id = connection_id
        self.auth_user = auth_user

    def replaces(self) -> dict:
        """The ``Replaces`` a client names this dialog by (RFC 3891), as
        ``call.refer_replaces`` carries it."""
        return {
            "call_id": self.call_id,
            "from_tag": self.remote_tag,
            "to_tag": self.local_tag,
            "early_only": False,
        }


class HeldCall:
    """A call the mock node holds: a caller leg and a callee leg (test helper
    for :meth:`MockB2bua.adopt_replaced`). After a merge, the leg that was
    named is ``None`` and :attr:`adoption` says which room the other is in."""

    def __init__(self, caller: HeldLeg, callee: HeldLeg,
                 state: str = "answered") -> None:
        self._call_id = caller.call_id
        self.caller: Optional[HeldLeg] = caller
        self.callee: Optional[HeldLeg] = callee
        self.state = state
        self.adoption: Optional[dict] = None

    @property
    def call_id(self) -> str:
        """The SIP Call-ID the call is known by: its caller dialog's."""
        return self._call_id

    def _named(self, replaces: dict) -> Optional[str]:
        for side in ("caller", "callee"):
            leg = getattr(self, side)
            if (leg is not None
                    and leg.call_id == replaces.get("call_id")
                    and leg.local_tag == replaces.get("to_tag")
                    and leg.remote_tag == replaces.get("from_tag")):
                return side
        return None


class MockB2bua:
    """Mock B2BUA namespace with decorator registration.

    Decorators:
        - ``@b2bua.on_invite`` — new call
        - ``@b2bua.on_provisional``: every provisional response relayed (101-199)
        - ``@b2bua.on_early_media`` — provisional response with SDP (183/180)
        - ``@b2bua.on_originate_progress``: every provisional response
          (101-199) on a leg placed with ``b2bua.originate()``
        - ``@b2bua.on_answer`` — call answered
        - ``@b2bua.on_failure`` — all B-legs failed
        - ``@b2bua.on_bye`` — call ended
        - ``@b2bua.on_refer`` — call transfer (RFC 3515)
        - ``@b2bua.on_reoffer`` / ``@b2bua.on_reoffer_answered`` — an in-dialog
          re-INVITE or UPDATE (hold, resume, refresh), before it is relayed
          and once it is answered
        - ``@b2bua.on_cancel`` — unanswered call cancelled (RFC 3261 §9)

    Imperative:
        - ``b2bua.originate(to=...)`` — place an outbound call with no inbound
          INVITE behind it (records onto ``originates`` for test assertions)
        - ``b2bua.terminate(call_id)`` — end a call by SIP Call-ID from any
          context (records onto ``terminates`` for test assertions)
        - ``b2bua.refer(call_id, target)`` — transfer a call by SIP Call-ID
          from any context (records onto ``refers`` for test assertions)
        - ``await b2bua.bridge(call_id, with_call_id)`` — join two answered
          calls so the two parties hear each other (records onto ``bridges``
          for test assertions)
        - ``await b2bua.unbridge(call_id)`` — break a bridge, leaving both
          legs answered, owned and held (records onto ``unbridges`` for test
          assertions)
    """

    def __init__(self) -> None:
        # Records b2bua.terminate(...) calls for test assertions.
        self.terminates: list[dict] = []
        # Records b2bua.refer(...) calls for test assertions.
        self.refers: list[dict] = []
        # Records b2bua.originate(...) calls for test assertions.
        self.originates: list[dict] = []
        # Records b2bua.bridge(...) calls for test assertions.
        self.bridges: list[dict] = []
        # Records b2bua.unbridge(...) calls for test assertions.
        self.unbridges: list[dict] = []
        # Records b2bua.replace_peer(...) calls for test assertions.
        self.replacements: list[dict] = []
        # Sequence counter for the mock's synthetic originated Call-IDs.
        self._originate_seq = 0
        # SIP Call-IDs with a REFER accepted by call.accept_refer(mode="script")
        # and not reported yet, and the b2bua.complete_refer(...) reports.
        self.open_script_refers: set[str] = set()
        self.refer_reports: list[dict] = []
        # The calls the mock node holds (b2bua.hold_call), and every merge
        # b2bua.adopt_replaced carried out.
        self.held_calls: list[HeldCall] = []
        self.adoptions: list[dict] = []
        # Conference dialogs conference_dialog_ended played hanging up.
        self._ended_owners: set[str] = set()
        # Handler raises from @b2bua.on_conference_change, for assertions.
        self.conference_change_errors: list[BaseException] = []
        # Records b2bua.send_info(...) calls, and the status they resolve to.
        self.sent_infos: list[dict] = []
        self.info_status: Optional[int] = 200
        self.reoffers: list[dict] = []
        self.reoffer_status: Optional[int] = 200
        self.session_sdps: dict = {}
        self.info_body: bytes = b""
        self.info_content_type: Optional[str] = None

    def clear(self) -> None:
        """Reset recorded imperative calls (called by ``reset()``)."""
        self.open_script_refers.clear()
        self.refer_reports.clear()
        self.held_calls.clear()
        self.adoptions.clear()
        self._ended_owners.clear()
        self.conference_change_errors.clear()
        self.sent_infos.clear()
        self.info_status = 200
        self.reoffers.clear()
        self.reoffer_status = 200
        self.session_sdps.clear()
        self.info_body = b""
        self.info_content_type = None
        self.terminates.clear()
        self.refers.clear()
        self.originates.clear()
        self.bridges.clear()
        self.unbridges.clear()
        self.replacements.clear()
        self._originate_seq = 0

    def originate(
        self,
        to: str,
        from_uri: Optional[str] = None,
        from_display: Optional[str] = None,
        to_display: Optional[str] = None,
        next_hop: Optional[str] = None,
        p_asserted_identity: Optional[str] = None,
        privacy: Optional[str] = None,
        headers: Optional[dict] = None,
        sdp: Optional[str] = None,
        media: bool = False,
        profile: Optional[str] = None,
        ws_uri: Optional[str] = None,
        timeout: int = 30,
        body: Optional[Union[str, bytes]] = None,
        content_type: Optional[str] = None,
        session_timer: Union[dict, str, None] = None,
        route: Optional[list] = None,
        session_modification: Optional[str] = None,
        gateway_group: Optional[str] = None,
    ) -> str:
        """Place an outbound call siphon owns, with no inbound INVITE behind it.

        The primitive under click-to-dial, callbacks and outbound notification.
        Unlike ``call.dial()`` (which builds a B-leg off a call that already
        arrived), this creates a call from nothing.

        **Asynchronous.** Returns as soon as the INVITE is on the wire, with the
        new leg's SIP Call-ID — it does not wait for the callee. Ringing and
        answer arrive through handlers: ``@b2bua.on_originate_progress`` fires
        with ``(call_id, code, reason, reply)`` for each provisional (101-199)
        the callee sends, ``@b2bua.on_answer`` fires
        with ``(call, reply)``, ``@b2bua.on_failure`` with
        ``(call, code, reason)``, ``@b2bua.on_bye`` on teardown. Feed the
        returned Call-ID to ``b2bua.terminate()`` / ``b2bua.refer()``.

        Exactly one media plan is required — an INVITE with no offer and no way
        to answer the callee's would connect a call with no audio:

        * ``sdp="v=0..."`` — your own offer, carried verbatim as
          ``application/sdp`` (any backend);
        * ``body=…, content_type=…`` — the same slot with the type spelled out,
          for an INVITE whose offer travels as one part of a ``multipart/*``
          body (RFC 5621 §3) beside a part SIP does not interpret: ISUP on a
          SIP-I trunk, a PIDF-LO location object, an operator-specific document.
          You assemble the multipart; siphon carries it verbatim and derives
          Content-Length from it;
        * ``media=True`` — siphon anchors the leg on the configured media
          backend (siphon-rtp), so ``rtpengine.play_media()``, DTMF and the
          WebSocket tee all work against it.

        Whichever spelling, the body must carry an SDP offer — bare
        ``application/sdp``, or a ``multipart/*`` with an ``application/sdp``
        part in it. Live siphon raises for one that carries none, because a
        callee that reads the INVITE as offerless offers in its own 2xx and this
        plan has nothing to answer that with (RFC 3261 §13.2.2.4).

        Args:
            to: called party — the Request-URI and the To URI.
            from_uri: calling identity (From URI). Defaults to siphon's own
                advertised address.
            from_display: From display name.
            to_display: To display name.
            next_hop: route the INVITE here while the R-URI keeps the called
                party's shape (IMS edge / trunk steering).
            p_asserted_identity: ``P-Asserted-Identity`` for a trusted next hop.
            privacy: ``"allowed"`` or ``"restricted"``. Restricted anonymises
                From and asserts ``Privacy: id``, keeping the real identity in
                ``P-Asserted-Identity``.
            headers: dict of extra headers applied last. Dialog-defining headers
                (Via/From/To/Call-ID/CSeq/Contact/Route/…) are ignored.
            sdp: your own SDP offer, carried as ``application/sdp``.
            media: True to have siphon anchor the leg on the media backend.
            profile: media profile for ``media=True`` (default
                ``"rtp_passthrough"``).
            ws_uri: per-call WebSocket bridge URI for ``media=True``.
            timeout: ring timeout in seconds; the call is CANCELled when it
                elapses. 0 disables it.
            body: the INVITE body, ``str`` or ``bytes`` — the offer itself, or a
                multipart carrying it. Mutually exclusive with ``sdp``.
            content_type: Content-Type for ``body`` (e.g.
                ``"multipart/mixed;boundary=…"``). Defaults to
                ``"application/sdp"``, which makes ``body`` identical to ``sdp``.
            session_timer: the RFC 4028 session timer to run on the call, over
                the ``session_timer:`` block: a dict with ``expires``,
                ``min_se`` and ``refresher``, each defaulting as in
                ``call.session_timer()`` (1800, 90, ``"b2bua"``). The INVITE asks
                for it, the callee's 2xx decides who refreshes, and siphon
                refreshes the dialog or ends the call at expiry. ``"off"`` runs
                none: no ``Session-Expires`` is asked, so no refresh is ever
                sent. ``None`` runs the configured timer, if any.
            session_modification: ``"barred"`` for a callee that fails the
                call on any re-INVITE or UPDATE: siphon sends it none and asks
                it for no session timer. ``"allowed"`` overrides a barring
                gateway; ``None`` leaves it to
                ``gateway.groups[].session_modification``. Another word raises
                ``ValueError``.
            gateway_group: send the call through this configured gateway
                group: a member of it (lowest priority tier first, as an LCR
                route) is the next hop while ``to`` stays the Request-URI, and
                a 401/407 is answered with that group's credentials alone. Not
                with ``next_hop``. A group that is not configured, or whose
                members are all down, raises ``ValueError`` naming it.
            route: a pre-loaded route set (RFC 3261 §8.1.2), e.g.
                ``["<sip:orig@scscf.example.com;lr>"]``: the INVITE's Route
                headers, in order, copied onto its CANCEL and the ACK of a
                failure. With no ``next_hop`` the INVITE goes to the topmost
                entry. How an application server hands a request it originates
                to its S-CSCF with the session case in the Route entry
                (TS 24.229 §5.7.3); ``next_hop`` only says where the packet goes.

        Returns:
            str: the new leg's SIP Call-ID.

        Raises:
            ValueError: no media plan, two media plans, both spellings of the
                offer, a ``content_type`` with nothing to describe, or an
                unrecognised ``privacy`` value. Live siphon also raises for
                unparseable URIs, no route, a media plan the backend cannot
                serve, and a body carrying no offer — never a silent ``None``
                for a call that was never placed.

        In the mock, records the full argument set on ``originates`` and returns
        a synthetic Call-ID. Inspect via ``siphon.get_b2bua().originates``.

        Usage::

            @timer.every(seconds=60)
            def reminders():
                for number in due_numbers():
                    b2bua.originate(
                        to=f"sip:{number}@carrier.example",
                        from_uri="sip:+14035550100@siphon.example",
                        media=True,
                    )
        """
        if sdp is not None and body is not None:
            raise ValueError(
                "b2bua.originate takes either sdp= (an SDP offer) or body= "
                "(a body with its own content_type=), not both"
            )
        if sdp is not None and content_type is not None:
            raise ValueError(
                "b2bua.originate content_type= goes with body= — sdp= is "
                "application/sdp by definition"
            )
        offer = sdp if sdp is not None else body
        if offer is not None and media:
            raise ValueError(
                "b2bua.originate takes either your own offer (sdp= / body=) or "
                "media=True (siphon anchors the leg), not both"
            )
        if offer is not None:
            probe = offer.decode("utf-8", "replace") if isinstance(offer, bytes) else offer
            if not probe.strip():
                raise ValueError("b2bua.originate sdp= / body= must not be empty")
        if offer is None and media and content_type is not None:
            raise ValueError(
                "b2bua.originate content_type= needs body= — media=True sends "
                "an offerless INVITE"
            )
        if offer is None and not media:
            raise ValueError(
                "b2bua.originate needs a media plan: sdp= / body= (your own "
                "offer) or media=True (siphon anchors the leg)"
            )
        if privacy is not None and privacy not in (
            "allowed", "allow", "present", "presented",
            "restricted", "restrict", "private", "anonymous",
        ):
            raise ValueError(
                'b2bua.originate privacy= must be "allowed" or "restricted", '
                f"got '{privacy}'"
            )

        from siphon_sdk.call import _check_gateway_group, _check_session_modification

        _check_session_modification(session_modification)
        try:
            _check_gateway_group("b2bua.originate", gateway_group, next_hop)
        except RuntimeError as unavailable:
            raise ValueError(str(unavailable)) from None
        timer = None
        if isinstance(session_timer, str):
            if session_timer != "off":
                raise ValueError(
                    'b2bua.originate session_timer= must be "off" or a dict, '
                    f"not {session_timer!r}"
                )
            timer = "off"
        elif session_timer is not None:
            unknown = set(session_timer) - {"expires", "min_se", "refresher"}
            if unknown:
                raise ValueError(
                    "b2bua.originate session_timer= takes expires, min_se and "
                    f"refresher, not {sorted(unknown)!r}"
                )
            refresher = str(session_timer.get("refresher", "b2bua")).lower()
            if refresher not in ("uac", "uas", "b2bua"):
                raise ValueError(
                    'refresher must be "uac", "uas" or "b2bua", '
                    f"not {session_timer.get('refresher')!r}"
                )
            timer = {
                "expires": session_timer.get("expires", 1800),
                "min_se": session_timer.get("min_se", 90),
                "refresher": refresher,
            }

        self._originate_seq += 1
        call_id = f"b2b-originate-{self._originate_seq}"
        self.originates.append({
            "call_id": call_id,
            "session_timer": timer,
            "session_modification": session_modification,
            "gateway_group": gateway_group,
            "to": to,
            "from_uri": from_uri,
            "from_display": from_display,
            "to_display": to_display,
            "next_hop": next_hop,
            "p_asserted_identity": p_asserted_identity,
            "privacy": privacy,
            "headers": dict(headers) if headers else {},
            "sdp": sdp,
            "media": media,
            "profile": profile,
            "ws_uri": ws_uri,
            "timeout": timeout,
            "body": body,
            "route": list(route) if route else [],
            # What the INVITE would actually carry the body under, so a test can
            # assert the wire shape without restating the default.
            "content_type": (
                content_type
                if content_type is not None
                else ("application/sdp" if offer is not None else None)
            ),
        })
        return call_id

    async def bridge(self, call_id: str, with_call_id: str,
                     on_peer_hangup: str = "hangup") -> bool:
        """Join two answered calls siphon owns, so the two parties hear each other.

        The primitive under callback-and-connect and attended hand-off: every
        other B2BUA verb acts on one call, this one joins two. Both legs are
        named by SIP Call-ID, so it works from an event callback or a timer
        where no ``call`` object is in scope.

        **Awaitable.** It resolves once the media has been re-pointed and the
        first re-INVITE is on the wire — the same "the local action was
        performed" contract :meth:`originate` has. A bridge is two RFC 3261 §14
        re-INVITEs across two dialogs; whether the far ends accept them is a
        far-end outcome, delivered on the control rail as ``ChannelBridged`` /
        ``BridgeFailed``. A browser (WebRTC) leg whose DTLS ends on the media
        engine is joined into the other leg's engine call instead, on an
        engine that lists ``join_leg``: no re-INVITE is sent, and the bridge
        has formed when it resolves. An engine refusal raises
        ``unsupported_verb: join_leg_refused``.

        Args:
            call_id: SIP Call-ID of the leg that keeps its media anchor — its
                ports, and anything attached to them, survive the bridge.
            with_call_id: SIP Call-ID of the leg joined to it. Its own media
                session is deleted; it becomes the second party on the first's.
            on_peer_hangup: what happens to the survivor when one party leaves.
                ``"hangup"`` (default) tears it down too; ``"hold"`` keeps it up
                and held so it can be bridged to somebody else.

        Returns:
            bool: True once the bridge has been accepted and put in motion.

        Raises:
            ValueError: an ``on_peer_hangup`` that is neither ``"hangup"`` nor
                ``"hold"`` — guessing at a teardown policy is how calls get
                stranded. Live siphon also raises when a leg is unknown, has not
                answered, is already bridged, has a re-INVITE outstanding,
                carries no media description, or the media backend cannot
                express the bridge. The message is prefixed with the stable
                cause token (``not_found``, ``invalid_state``, ``bad_request``,
                ``unsupported_verb``, ``unavailable``) — never a hollow success.

        In the mock, records ``{"call_id", "with_call_id", "on_peer_hangup"}``
        on ``bridges`` and returns True. Inspect via
        ``siphon.get_b2bua().bridges``.

        Usage::

            # Callback-and-connect: join the parked caller to the leg siphon
            # placed for them, once that leg has answered.
            @b2bua.on_answer
            async def connect(call, reply):
                parked = await cache.fetch("callbacks", call.call_id)
                if parked:
                    await b2bua.bridge(parked, call.call_id)
        """
        if on_peer_hangup not in ("hangup", "hold"):
            raise ValueError(
                "b2bua.bridge(on_peer_hangup=…) must be 'hangup' or 'hold' "
                f"(got '{on_peer_hangup}')"
            )
        self.bridges.append({
            "call_id": call_id,
            "with_call_id": with_call_id,
            "on_peer_hangup": on_peer_hangup,
        })
        return True

    async def unbridge(self, call_id: str, reason: str = "unbridged") -> bool:
        """Break a bridge, leaving both legs answered, owned and held.

        Each leg falls back to exactly the state a freshly answered, unbridged
        leg is in — siphon re-offers it ``a=sendonly`` (RFC 3264 §8.4; RFC 6337
        §3.1 prefers that to ``c=0.0.0.0``), so the endpoint stops sending and
        hears nothing. Neither leg is hung up: that would make ``unbridge``
        indistinguishable from two :meth:`terminate` calls. A later
        :meth:`bridge` re-offers ``sendrecv``.

        **Awaitable.**

        Args:
            call_id: SIP Call-ID of either leg of the bridge.
            reason: carried on the control-plane ``ChannelUnbridged`` event.

        Returns:
            bool: True once both legs have been held and the bridge dropped.

        Raises:
            ValueError: live siphon raises when the leg is unknown, is not
                bridged, or its bridge is still forming. The message carries the
                same stable cause token as :meth:`bridge`.

        In the mock, records ``{"call_id", "reason"}`` on ``unbridges`` and
        returns True. Inspect via ``siphon.get_b2bua().unbridges``.

        Usage::

            @b2bua.on_bye
            async def split(call, initiator):
                await b2bua.unbridge(call.call_id, reason="supervisor split")
        """
        self.unbridges.append({"call_id": call_id, "reason": reason})
        return True

    def replace_peer(
        self,
        call_id: str,
        target: str,
        next_hop: Optional[str] = None,
        replace_a_leg: bool = False,
        profile: Optional[str] = None,
        timeout: int = 30,
        number_policy: Optional[str] = None,
        format: Optional[str] = None,
        gateway_group: Optional[str] = None,
    ) -> bool:
        """Replace one leg of an answered call with a freshly dialed target.

        The transfer siphon already knows how to run, reachable without a remote
        party asking for it: it dials ``target`` as a new leg on the same call,
        re-anchors the surviving party's media onto it, and when the target
        answers promotes it into the surviving pair and BYEs the leg it
        replaced. An IVR that has decided where a caller goes next, a controller
        handing a call from an AI to a human, a supervisor take-over.

        The replaced leg **stays up while the target rings** and is released
        only once the target answers, so the surviving party hears ringback
        rather than silence, and a target that rejects or never answers leaves
        the original call exactly as it was.

        Acts now, so it works from an out-of-band event callback
        (``@rtpengine.on_dtmf``), a timer, or a normal handler.

        Args:
            call_id: SIP Call-ID of the call to act on.
            target: URI to dial as the replacement.
            next_hop: steer egress without reshaping the R-URI, as on
                :meth:`siphon_sdk.call.Call.dial`.
            replace_a_leg: False (default) replaces the callee and keeps the
                caller; True does the reverse.
            profile: media profile for the pair this creates. Required when the
                call is anchored with a direction-bound profile — the inherited
                one describes the party that is leaving.
            timeout: seconds to wait for the target to answer. 0 means no ring
                policy, only siphon's guard against a target that never answers.
            number_policy: reshape the target's number (and the triggered
                INVITE's identity headers) the way
                :meth:`siphon_sdk.call.Call.dial` does — this named policy,
                else ``b2bua.default_number_policy``, else no reshaping. A
                replacement leg does not re-enter ``@b2bua.on_invite``, so this
                is where a carrier's number format gets applied to it.
            format: the inline form of the same thing, as on
                ``rewrite_identities(format=...)``: ``"e164"``, ``"plain"``,
                ``"international"`` or ``"national"``. Pass this or
                ``number_policy``, never both.
            gateway_group: send the new leg through this configured gateway
                group, as on :meth:`siphon_sdk.call.Call.dial`: a member of it
                is the next hop and the leg answers its challenges as that
                group's account. Not with ``next_hop``. A group that is not
                configured raises ``ValueError("not_found: …")``, one with every
                member down ``ValueError("unavailable: …")``.

        Returns:
            bool: True once the INVITE is on the wire. It does not wait for the
            target — the replacement completes later, and ``@b2bua.on_bye``
            fires for the leg that was replaced.

        Raises:
            ValueError: the call is unknown, has not answered, has no peer leg
                to replace, already has a replacement in flight, or the target
                will not route. The message is prefixed with the stable cause
                token (``not_found``, ``invalid_state``, ``bad_request``,
                ``unavailable``).

        In the mock, records every argument on ``replacements`` and returns
        True; an empty ``target`` raises ``ValueError`` the way live siphon
        refuses one it cannot route. Inspect via
        ``siphon.get_b2bua().replacements``.

        Usage::

            @rtpengine.on_dtmf
            def on_ivr_dtmf(call_id, from_tag, digit, duration_ms, volume):
                if digit == "0":
                    b2bua.replace_peer(call_id, "sip:operator@pbx.example",
                                       timeout=45)
        """
        if not target or not str(target).strip():
            raise ValueError("bad_request: cannot route to replacement target: ")
        from siphon_sdk.call import _check_gateway_group_shape

        _check_gateway_group_shape("b2bua.replace_peer", gateway_group, next_hop)
        if gateway_group is not None:
            members = get_gateway()._groups.get(gateway_group)
            if members is None:
                raise ValueError(f"not_found: no gateway group named '{gateway_group}'")
            if not any(member.state != "down" for member in members):
                raise ValueError(
                    f"unavailable: gateway group '{gateway_group}' has no member available"
                )
        get_numbers()._resolve_dial(number_policy, format)
        self.replacements.append(
            {
                "call_id": call_id,
                "target": target,
                "next_hop": next_hop,
                "replace_a_leg": replace_a_leg,
                "profile": profile,
                "timeout": timeout,
                "number_policy": number_policy,
                "format": format,
                "gateway_group": gateway_group,
            }
        )
        return True

    def hold_call(self, caller: HeldLeg, callee: HeldLeg,
                  state: str = "answered") -> HeldCall:
        """Make the mock node hold a call between ``caller`` and ``callee``,
        for :meth:`adopt_replaced` to find (test helper). ``state`` is
        ``"answered"`` for a confirmed call; anything else is an early one."""
        held = HeldCall(caller, callee, state)
        self.held_calls.append(held)
        return held

    def _named_leg(self, replaces: Optional[dict]) -> Optional[tuple]:
        if not replaces:
            return None
        for held in self.held_calls:
            side = held._named(replaces)
            if side is not None:
                return held, side
        return None

    def replaces_call_facts(self, replaces: Optional[dict]) -> Optional[dict]:
        """What ``call.refer_replaces_call`` reads: the facts of the leg the
        ``Replaces`` names, or ``None`` when the node holds no such dialog."""
        named = self._named_leg(replaces)
        if named is None:
            return None
        held, side = named
        leg = getattr(held, side)
        return {
            "call_id": leg.call_id,
            "leg": side,
            "source": leg.source,
            "transport": leg.transport,
            "from_uri": leg.uri,
            "auth_user": leg.auth_user if side == "caller" else None,
        }

    @staticmethod
    def _referrer_facts(call: Any) -> dict:
        flow = getattr(call, "flow", None)
        if flow is not None:
            source, transport, connection = (
                flow.remote_addr, flow.transport, flow.connection_id)
        else:
            source = f"{call.source_ip}:5060"
            transport = getattr(call, "_transport", "udp")
            connection = 0
        return {
            "source": source,
            "transport": transport,
            "connection_id": connection,
            "from_uri": str(call.from_uri),
            "auth_user": call.auth_user,
        }

    @staticmethod
    def _same_party(referrer: dict, named: dict, connection_id: int) -> bool:
        if referrer["auth_user"] and named["auth_user"]:
            return referrer["auth_user"] == named["auth_user"]
        if (referrer["transport"] in _STREAM_TRANSPORTS
                and named["transport"] in _STREAM_TRANSPORTS):
            return (referrer["transport"] == named["transport"]
                    and referrer["connection_id"] == connection_id
                    and connection_id != 0)
        user = _uri_user(referrer["from_uri"])
        return (referrer["source"] == named["source"]
                and user is not None
                and user == _uri_user(named["from_uri"]))

    async def adopt_replaced(self, call: Any, conference_id: str,
                             role: str = "talker",
                             on_owner_leave: str = "end",
                             on_last_leave: str = "keep",
                             dtmf: Optional[str] = None) -> int:
        """Merge the call a REFER's ``Replaces`` names into a conference room
        on this node (RFC 4579 section 5.5, a handset's "merge").

        Called from ``@b2bua.on_refer`` on the conference dialog, after
        ``call.accept_refer(mode="script")``. The named dialog is the
        referrer's own leg of a call this node holds (its caller or callee
        leg). The call's *other* leg, the far party, is seated in
        ``conference_id`` in place (siphon-rtp ``conference_seat``): no SIP goes
        to that party, its media keeps the same ports and the same session.
        The named leg is then sent a BYE with ``Reason: SIP;cause=200;
        text="Merged into conference"`` (RFC 3891).

        The adopted call stays a call: its Ro session, maximum duration,
        session timer and CDR carry on, with the far party as its one SIP leg.
        A re-INVITE or UPDATE from the far party is answered against the
        session in force (``@b2bua.on_reoffer`` sees it first); its BYE, a
        credit or duration teardown, or the seat going silent ends it, which
        takes the seat out of the room.

        siphon first checks the dialog belongs to the referrer: the same
        ``auth_user`` when both legs carry one, else the same connection on a
        stream transport, else the same source address and the same user.
        ``call.refer_replaces_call`` shows the facts compared, so a script can
        refuse more; it cannot accept what siphon refuses.

        Args:
            call: the ``Call`` of the ``@b2bua.on_refer`` handler.
            conference_id: the room to seat the far party in.
            role: ``"talker"`` (default), ``"listener"`` or ``"muted"``.
            on_owner_leave: ``"end"`` (default) tears the adopted call down
                with a BYE (``Reason: Q.850;cause=16``) when the conference
                dialog that adopted it ends; ``"keep"`` leaves it in the room.
            on_last_leave: ``"keep"`` (default) leaves the conference dialog
                alone. ``"end_owner"`` ends it, with a BYE carrying
                ``Reason: Q.850;cause=16``, when the last call adopted under it
                has left the room and no seat but the dialog's own remains: a
                conference of one is over. Held by siphon, not the script.
            dtmf: ``None`` or ``"events"`` (default): the adopted party's
                digits stay ``@rtpengine.on_dtmf`` events. ``"forward"`` has
                the room regenerate them toward the other seats; an engine
                that does not list ``conference_dtmf`` refuses it (``501``).
                Anything else raises ``ValueError``.

        Returns:
            int: the status for ``b2bua.complete_refer``: ``200``; ``481`` no
            confirmed dialog here matches (or no ``Replaces``); ``403`` the
            dialog is not the referrer's; ``488`` the engine or the call's
            state refused the seat; ``501`` the media backend is not
            siphon-rtp or the engine lacks ``conference_seat``. A refusal
            leaves the named call untouched.

        Raises:
            ValueError: outside ``@b2bua.on_refer``, an empty
                ``conference_id``, or an unknown ``role`` / ``on_owner_leave``
                / ``on_last_leave``.

        In the mock the comparison is applied for real to the calls
        :meth:`hold_call` registered, and the far leg is seated in
        ``rtpengine.conferences[conference_id]`` under its tag. The referrer's
        source is ``call.flow.remote_addr`` (``"<source_ip>:5060"`` without a
        flow). Prime the engine with
        ``rtpengine.set_conference_seat_supported(False)`` (501) or
        ``rtpengine.refuse_conference_seat(reason)`` (488). Each merge is
        recorded on ``adoptions``; :meth:`conference_dialog_ended` plays the
        conference dialog hanging up.

        Usage::

            @b2bua.on_refer
            async def on_refer(call):
                call.accept_refer(mode="script")
                status = await b2bua.adopt_replaced(call, room_of(call))
                b2bua.complete_refer(call.call_id, status)
        """
        if role not in ("talker", "listener", "muted"):
            raise ValueError(
                f'b2bua.adopt_replaced(role=…) is "talker", "listener" or "muted" (got {role!r})')
        if on_owner_leave not in ("end", "keep"):
            raise ValueError(
                f'b2bua.adopt_replaced(on_owner_leave=…) is "end" or "keep" (got {on_owner_leave!r})')
        if on_last_leave not in ("keep", "end_owner"):
            raise ValueError(
                f'b2bua.adopt_replaced(on_last_leave=…) is "keep" or "end_owner" (got {on_last_leave!r})')
        MockRtpEngine._check_dtmf(dtmf)
        if not conference_id:
            raise ValueError("b2bua.adopt_replaced(conference_id=…) names a room; it is empty")
        if getattr(call, "refer_to", None) is None:
            raise ValueError(
                "b2bua.adopt_replaced() works on the call of an @b2bua.on_refer handler")
        named = self._named_leg(call.refer_replaces)
        if named is None:
            return 481
        held, side = named
        if held.state != "answered":
            return 481
        leg = getattr(held, side)
        facts = self.replaces_call_facts(call.refer_replaces) or {}
        if not self._same_party(self._referrer_facts(call), facts, leg.connection_id):
            return 403
        engine = get_rtpengine()
        if not engine._conference_seat_supported:
            return 501
        if dtmf == "forward" and not engine._conference_dtmf_supported:
            return 501
        if held.adoption is not None or engine._conference_seat_refusal is not None:
            return 488
        far_side = "callee" if side == "caller" else "caller"
        far = getattr(held, far_side)
        setattr(held, side, None)
        held.adoption = {
            "conference_id": conference_id,
            "owner_call_id": call.call_id,
            "on_owner_leave": on_owner_leave,
            "on_last_leave": on_last_leave,
        }
        engine._seat_in(conference_id, far.remote_tag, {
            "call_id": held.call_id,
            "sip_call_id": far.call_id,
            "profile": None,
            "adopted": True,
            "kind": "adopted",
            "dtmf": dtmf or "events",
            "party_uri": _bare_uri(far.uri),
            "owner_call_id": call.call_id,
            "on_last_leave": on_last_leave,
            **engine._conference_role(role, None, None),
        })
        self.adoptions.append({
            "call_id": held.call_id,
            "conference_id": conference_id,
            "owner_call_id": call.call_id,
            "replaced_leg": side,
            "seated_tag": far.remote_tag,
            "role": role,
            "on_owner_leave": on_owner_leave,
            "on_last_leave": on_last_leave,
            "bye": {"call_id": leg.call_id,
                    "reason": 'SIP;cause=200;text="Merged into conference"'},
        })
        return 200

    def conference_dialog_ended(self, owner_call_id: str) -> list[str]:
        """Play the conference dialog ``owner_call_id`` hanging up (test
        helper): every call it adopted with ``on_owner_leave="end"`` is ended
        with ``Reason: Q.850;cause=16`` and its seat leaves the room, each
        reported to ``@b2bua.on_conference_change`` as a ``"left"``. Returns
        the Call-IDs of the calls ended; each is also on ``terminates``. The
        dialog's own seat is the script's to free, as in siphon
        (``rtpengine.delete(call)`` in ``@b2bua.on_bye``)."""
        ended = []
        engine = get_rtpengine()
        self._ended_owners.add(owner_call_id)
        for held in list(self.held_calls):
            adoption = held.adoption
            if (adoption is None or adoption["owner_call_id"] != owner_call_id
                    or adoption["on_owner_leave"] != "end"):
                continue
            far = held.caller or held.callee
            self.held_calls.remove(held)
            self.terminates.append({"call_id": held.call_id,
                                    "reason": "Q.850;cause=16"})
            ended.append(held.call_id)
            if far is not None:
                engine._leave_seat(adoption["conference_id"], far.remote_tag)
        return ended

    def adopted_call_ended(self, call_id: str) -> bool:
        """Play the far party of an adopted call hanging up, or the call
        ending any other way (test helper): the call goes and its seat leaves
        the room, reported to ``@b2bua.on_conference_change``. With
        ``on_last_leave="end_owner"`` the last such call going also ends the
        conference dialog. ``True`` when ``call_id`` was an adopted call
        (``@b2bua.on_bye`` is not run: dispatch it with
        ``harness.send_bye``, which calls this)."""
        engine = get_rtpengine()
        for held in list(self.held_calls):
            if held.adoption is None or call_id not in (held.call_id, getattr(
                    held.caller or held.callee, "call_id", None)):
                continue
            far = held.caller or held.callee
            self.held_calls.remove(held)
            if far is not None:
                engine._leave_seat(held.adoption["conference_id"], far.remote_tag)
            return True
        return False

    def conference_roster(self, conference_id: str) -> list[dict]:
        """The seats currently in a conference room, from siphon's own state.

        A list of dicts, in the order the seats were taken, one per seat:
        ``call_id`` (the SIP Call-ID of the dialog with the seated party),
        ``from_tag``, ``party_uri`` (the seated party's own URI, or ``None``),
        ``role`` (``"talker"``, ``"listener"``, ``"muted"``, ``"whisper"`` or
        ``"monitor"``), ``dtmf`` (``"events"`` or ``"forward"``: whether the
        room sends the seat's digits on to the other seats), ``joined_at`` (unix seconds, a float), ``kind``
        (``"joined"`` for a seat taken with ``rtpengine.conference_join`` /
        ``conference_answer``, ``"adopted"`` for one :meth:`adopt_replaced`
        made) and ``owner_call_id`` (the SIP Call-ID of the conference dialog
        that adopted the call, ``None`` for a joined seat). An empty list for
        a room nobody is seated in.

        Nothing here is the script's: it reads the same after a reload, so a
        stateless script can build a conference-info body (RFC 4575) from it
        at any time.

        Example::

            users = [seat["party_uri"] for seat in b2bua.conference_roster(room)]
        """
        return get_rtpengine()._roster(conference_id)

    def complete_refer(self, call_id: str, code: int,
                       reason: Optional[str] = None) -> bool:
        """Report how a REFER the script accepted with
        ``call.accept_refer(mode="script")`` went, ending its implicit
        subscription: a NOTIFY whose ``message/sipfrag`` body is the status
        line of ``code`` (RFC 3515 section 2.4.5), with
        ``Subscription-State: terminated``. A 2xx tells the referrer it
        succeeded, anything else that it failed.

        Args:
            call_id: the SIP Call-ID of the dialog the REFER came in
                (``call.call_id`` in ``@b2bua.on_refer``).
            code: the final status to report, 200-699.
            reason: the reason phrase; the usual one for ``code`` when omitted.

        Returns:
            bool: True once the NOTIFY is sent. False when no REFER on that
            call is awaiting its report (already reported, its deadline passed
            and siphon reported 503 for it, or the referrer hung up).

        Raises:
            ValueError: ``code`` is not 200-699, or ``reason`` has a line break.

        In the mock, records ``{"call_id", "code", "reason"}`` on
        ``refer_reports`` for a call in ``open_script_refers`` (which
        ``accept_refer(mode="script")`` adds to) and returns True.

        Usage::

            @b2bua.on_refer
            async def on_refer(call):
                call.accept_refer(mode="script")
                code = await add_to_conference(call.refer_to)
                b2bua.complete_refer(call.call_id, code)
        """
        if not 200 <= code <= 699:
            raise ValueError(
                f"b2bua.complete_refer(code=…) reports a final status, 200-699 (got {code})"
            )
        if reason is not None and any(character in reason for character in "\r\n\0"):
            raise ValueError("b2bua.complete_refer(reason=…) contains a line break or NUL")
        if call_id not in self.open_script_refers:
            return False
        self.open_script_refers.discard(call_id)
        self.refer_reports.append({"call_id": call_id, "code": code, "reason": reason})
        return True

    async def send_info(self, call_id: str,
                        body: Optional[Union[str, bytes]] = None,
                        content_type: Optional[str] = None,
                        headers: Optional[dict] = None,
                        timeout_ms: int = 5000,
                        leg: str = "caller",
                        with_body: bool = False) -> Optional[Union[int, tuple]]:
        """Send an INFO (RFC 6086) in the caller's dialog of a call (on a call
        siphon answered itself, its only dialog), or with ``leg="callee"`` in
        the answered callee's. The CSeq is the dialog's,
        the request goes to the remote target through the route set, and on
        UDP it is retransmitted until answered.

        Args:
            call_id: the SIP Call-ID of the call.
            body: str or bytes.
            content_type: the body's Content-Type.
            headers: extra headers; the ones that place a request in its
                dialog (Call-ID, CSeq, From, To, Via, Route, Contact, ...)
                are siphon's and refused.
            timeout_ms: how long to wait for the final response.
            leg: ``"caller"`` or ``"callee"``.
            with_body: resolve to ``(status, body, content_type)`` instead.

        Returns:
            Optional[Union[int, tuple]]: the final status code (or the
                ``(status, body, content_type)`` tuple), or None when none
                arrived in ``timeout_ms``.

        Raises:
            ValueError: the call is unknown (``not_found``), a header may not
                be set (``bad_request``), or the call has no dialog yet
                (``invalid_state``).

        In the mock, records ``{"call_id", "body", "content_type",
        "headers", "leg"}`` on ``sent_infos`` and returns ``info_status``
        (200), or ``(info_status, info_body, info_content_type)``.

        Usage::

            status = await b2bua.send_info(call.call_id, body,
                                           "application/example+xml")
        """
        if leg not in ("caller", "callee"):
            raise ValueError(f'b2bua.send_info(leg=…) is "caller" or "callee" (got {leg!r})')
        if isinstance(body, str):
            body = body.encode()
        self.sent_infos.append({"call_id": call_id, "body": body or b"",
                                "content_type": content_type,
                                "headers": dict(headers or {}), "leg": leg})
        if with_body:
            return (self.info_status, self.info_body, self.info_content_type)
        return self.info_status

    def session_sdp(self, call_id: str, leg: str = "caller") -> Optional[str]:
        """The session in force toward one party of a call, by its SIP Call-ID:
        the description siphon last sent the caller, or with ``leg="callee"``
        the answered callee. None when the call or party is unknown or siphon
        has sent it none.

        In the mock, what the test put in ``session_sdps[(call_id, leg)]``.
        """
        if leg not in ("caller", "callee"):
            raise ValueError(f'b2bua.session_sdp(leg=…) is "caller" or "callee" (got {leg!r})')
        return self.session_sdps.get((call_id, leg))

    # The headers siphon writes on a re-INVITE it sends in a dialog; mirrors
    # ``src/dispatcher/b2bua/script_reoffer.rs``.
    _REOFFER_OWNED_HEADERS = frozenset({
        "via", "from", "to", "call-id", "cseq", "max-forwards", "contact",
        "route", "record-route", "content-length", "content-type", "require",
        "supported", "session-expires", "min-se", "rack", "rseq", "user-agent",
    })
    _REOFFER_COMPACT_FORMS = {
        "v": "via", "f": "from", "t": "to", "i": "call-id", "m": "contact",
        "l": "content-length", "c": "content-type", "k": "supported",
        "x": "session-expires",
    }
    _REOFFER_TOKEN = frozenset(
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-.!%*_+`'~"
    )

    async def reoffer(self, call_id: str, sdp: Optional[str] = None,
                      leg: str = "caller", timeout_ms: int = 32000,
                      body: Optional[Union[str, bytes]] = None,
                      content_type: Optional[str] = None,
                      headers: Optional[dict[str, str]] = None) -> Optional[int]:
        """Re-offer one party of a call by its SIP Call-ID: a re-INVITE in the
        caller's dialog (on a call siphon answered itself, its only dialog), or
        with ``leg="callee"`` in the answered callee's, carrying ``sdp``, or the
        session in force toward that party when ``sdp`` is None. siphon puts its
        own ``o=`` on ``sdp``; the session in force keeps the ``o=`` it was sent
        with. Either goes out at the dialog's next ``o=`` version (RFC 3264 §8).
        The other party is told nothing.

        For telling a party something about the session it did not ask about:
        RFC 7866's ``a=record`` when a recording starts or stops on its own, or
        a change that is not in the media at all, such as a call's priority,
        carried in ``headers`` and ``body``.

        Args:
            call_id: the SIP Call-ID of the call.
            sdp: the offer; the session in force toward the party when None.
            leg: ``"caller"`` or ``"callee"``.
            timeout_ms: how long to wait for the final status, retries of a
                ``491`` included.
            body: a body sent with the offer (RFC 5621 §3), with
                ``content_type``. A single part of any type goes out as the
                second part of a ``multipart/mixed`` body after the SDP; a
                ``multipart/*`` body without an ``application/sdp`` part gets
                the SDP part first under its own boundary; one with an SDP
                part, or an ``application/sdp`` body, is the offer itself.
            content_type: the ``Content-Type`` of ``body``.
            headers: ``{name: value}`` added to the re-INVITE, in order. The
                headers siphon writes on it are refused: ``Via``, ``From``,
                ``To``, ``Call-ID``, ``CSeq``, ``Max-Forwards``, ``Contact``,
                ``Route``, ``Record-Route``, ``Content-Length``,
                ``Content-Type``, ``Require``, ``Supported``,
                ``Session-Expires``, ``Min-SE``, ``RAck``, ``RSeq`` and
                ``User-Agent``.

        With no ``sdp``, on a call the media engine answered itself, an answer
        that changes the party's media is given to the engine. Otherwise the
        engine is told nothing.

        A ``491`` (RFC 3261 §14.1), from the party or because an INVITE toward
        it was already in progress, is waited out and the re-INVITE sent
        again: after a random 0 to 2 seconds on a dialog whose Call-ID the
        party generated, 2.1 to 4 seconds on one siphon generated, up to three
        times within ``timeout_ms``.

        Returns:
            Optional[int]: the final status code, ``491`` when the glare
                outlasted the retries or the time left, or None when no final
                response arrived in ``timeout_ms``.

        Raises:
            ValueError: the call is unknown (``not_found``), the party's
                dialog is not established or was never sent a session
                (``invalid_state``), a header siphon writes, ``body`` without
                ``content_type`` or the reverse, an empty ``body``, an offer
                given both in ``sdp`` and in the body, or a ``multipart/*``
                body without a ``boundary`` or a part delimited by it.
            TypeError: a header name or value that is not a ``str``.

        In the mock, records ``{"call_id", "sdp", "leg"}`` on ``reoffers``,
        with ``"body"`` (bytes), ``"content_type"`` and ``"headers"`` when
        they were given, and returns ``reoffer_status`` (200). The mock does
        not retry: set ``reoffer_status`` to what the script should see.

        Usage::

            status = await b2bua.reoffer(call_id, sdp=session + "a=record:off\\r\\n")
            status = await b2bua.reoffer(
                call_id, body=service_info_xml,
                content_type="application/vnd.example.info+xml",
                headers={"Resource-Priority": "example.0"})
        """
        from siphon_sdk.reoffer import sdp_and_body

        if leg not in ("caller", "callee"):
            raise ValueError(f'b2bua.reoffer(leg=…) is "caller" or "callee" (got {leg!r})')
        for name, value in (headers or {}).items():
            if not isinstance(name, str) or not isinstance(value, str):
                raise TypeError(
                    "b2bua.reoffer(headers=…) takes a mapping of str header names to str values"
                )
            if not name or any(character not in self._REOFFER_TOKEN for character in name):
                raise ValueError(f"b2bua.reoffer(headers=…): '{name}' is not a SIP header name")
            lowered = name.lower()
            if self._REOFFER_COMPACT_FORMS.get(lowered, lowered) in self._REOFFER_OWNED_HEADERS:
                raise ValueError(
                    f"b2bua.reoffer(headers=…): {name} cannot be set by a script on a "
                    f"re-INVITE siphon sends"
                )
            if any(character in value for character in "\r\n\0"):
                raise ValueError(
                    f"b2bua.reoffer(headers=…): the value of {name} contains a line break or NUL"
                )
        sdp, beside = sdp_and_body("b2bua.reoffer", sdp, body, content_type)
        record: dict = {"call_id": call_id, "sdp": sdp, "leg": leg}
        if beside is not None:
            record["content_type"], record["body"] = beside
        if headers:
            record["headers"] = dict(headers)
        self.reoffers.append(record)
        return self.reoffer_status

    def terminate(self, call_id: str, reason: str = "Normal Clearing") -> bool:
        """Imperatively end a B2BUA call by its SIP Call-ID.

        Unlike ``call.terminate()`` (deferred until its handler returns), this
        acts immediately and is keyed by SIP Call-ID, so it works from an
        out-of-band event callback (``@rtpengine.on_dtmf``,
        ``@rtpengine.on_media_timeout``), a timer, or a normal handler.

        What goes on the wire depends on how far the call got (RFC 3261
        sections 9.1 and 15):

        * An answered call gets an in-dialog BYE on every leg.
        * A leg placed with ``b2bua.originate()`` that has not been answered
          gets a CANCEL of its INVITE: at once if it is ringing, on its first
          provisional response if it has sent none yet, and not at all if the
          INVITE times out first. The 487 is ACKed. An answer that crosses the
          CANCEL is ACKed and released with a BYE.

        Either way the call is over for the script when this returns. No
        handler runs for a leg ended here: no ``@b2bua.on_bye``, no
        ``@b2bua.on_failure`` for the 487, and no ``@b2bua.on_answer`` for an
        answer that crossed the CANCEL.

        Args:
            call_id: the SIP Call-ID of the call to end (for a leg the script
                placed, the one ``b2bua.originate()`` returned).
            reason: free-text hangup reason (RFC 3326 ``Reason`` on the BYE).
                A CANCEL carries no Reason.

        Returns:
            bool: True if a matching call was found and torn down, False if the
            Call-ID is unknown / already gone. Never raises.

        In the mock, records ``{"call_id", "reason"}`` on ``terminates`` and
        returns True. Inspect via ``siphon.get_b2bua().terminates``.

        Usage::

            @rtpengine.on_dtmf
            def on_ivr_dtmf(call_id, from_tag, digit, duration_ms, volume):
                if digit == "#":
                    b2bua.terminate(call_id)

        Ringing several of a user's clients and keeping the first to answer.
        Which legs belong together is cross-request state, so it lives in the
        ``cache`` namespace, not in a module global::

            @b2bua.on_answer
            async def answered(call, reply):
                others = await cache.fetch("ring_groups", call.call_id)
                for leg in (others or "").split():
                    b2bua.terminate(leg)    # CANCEL while it rings
        """
        self.terminates.append({"call_id": call_id, "reason": reason})
        return True

    def refer(self, call_id: str, target: str,
              replaces: Optional[dict] = None) -> bool:
        """Imperatively transfer a B2BUA call by its SIP Call-ID.

        The imperative twin of :meth:`Call.refer`.  Unlike ``call.refer()``
        (a deferred call action, honoured after its handler returns), this
        acts immediately and is keyed by SIP Call-ID, so it works from an
        out-of-band event callback (``@rtpengine.on_dtmf``, a timer) where
        no ``call`` object is in scope and deferred actions are no-ops — the
        same reason :meth:`terminate` exists alongside ``call.terminate()``.

        Args:
            call_id: the SIP Call-ID of the call to transfer.
            target: the Refer-To URI (transfer destination).
            replaces: optional attended-transfer dict (RFC 3891) with
                ``call_id`` / ``from_tag`` / ``to_tag`` (and an optional
                ``early_only``); ``None`` for a blind transfer.

        Returns:
            bool: True if a matching call was found and the REFER was
            originated, False if the Call-ID is unknown / already gone.
            Never raises for a missing call.

        Raises:
            ValueError: if ``replaces`` is given but missing any of
                ``call_id`` / ``from_tag`` / ``to_tag``.

        In the mock, records ``{"call_id", "target", "replaces"}`` on
        ``refers`` and returns True. Inspect via
        ``siphon.get_b2bua().refers``.

        Usage::

            @rtpengine.on_dtmf
            def on_ivr_dtmf(call_id, from_tag, digit, duration_ms, volume):
                if digit == "*":
                    b2bua.refer(call_id, "sip:+15550142@example.com")
        """
        from siphon_sdk.call import _validate_replaces

        _validate_replaces(replaces)
        self.refers.append(
            {"call_id": call_id, "target": target, "replaces": replaces}
        )
        return True

    @staticmethod
    def on_invite(fn: Optional[Callable] = None, *,
                  request_uri: Optional[str] = None) -> Callable:
        """Register handler for new INVITE (new call).

        Handler signature: ``(call) -> None``

        Usage::

            @b2bua.on_invite                                  # every new INVITE
            @b2bua.on_invite(request_uri=r"^sip:transfer@")   # only these

        ``request_uri`` is a regular expression searched for anywhere in the
        Request-URI as it is serialised (anchor it with ``^`` / ``$`` to match
        the whole URI). The runtime compiles it with Rust's ``regex`` syntax
        (no look-around, no backreferences); an invalid pattern raises
        ``ValueError`` at decoration. The mock checks it with Python's ``re``.

        With no filter, any ``@b2bua.*`` handler makes every new INVITE a
        B2BUA call. When every ``on_invite`` handler carries a filter, the
        B2BUA takes only the initial INVITEs (no To-tag) a filter matches and
        runs only the handlers that match (plus any unfiltered ones). Every
        other INVITE, an in-dialog one included, takes the proxy path, where
        ``@proxy.on_request`` sees it as in a script with no B2BUA handlers.
        ``control.inbound`` still takes every INVITE. Drive both paths with
        :meth:`siphon_sdk.testing.SipTestHarness.dispatch_invite`.

        Not every inbound INVITE reaches this handler. With
        ``b2bua.inbound_limit`` configured, a call past
        ``max_concurrent_calls`` or ``max_calls_per_second`` is refused by
        siphon first (``503`` and ``Retry-After`` unless configured otherwise)
        and no handler runs for it: there is no ``Call``, and nothing for a
        script to log or re-route. The refusal is visible as a CDR
        (:attr:`siphon_sdk.cdr.CallDetailRecord.is_refused`) and in
        ``siphon_b2bua_inbound_calls_refused_total``.

        ``max_calls_per_second`` counts INVITEs, so a call this handler
        challenges with ``auth.require_proxy_digest()`` spends two: the
        challenged INVITE and the retry that carries credentials.

        Test it with
        :meth:`siphon_sdk.testing.SipTestHarness.set_inbound_limit`.
        """
        if request_uri is not None:
            if not isinstance(request_uri, str):
                raise TypeError(
                    "b2bua.on_invite(request_uri=...) must be a str, "
                    f"got {type(request_uri).__name__}"
                )
            if not request_uri:
                raise ValueError("b2bua.on_invite(request_uri=...) is empty")
            try:
                re.compile(request_uri)
            except re.error as error:
                raise ValueError(
                    "b2bua.on_invite(request_uri=...) is not a valid regular "
                    f"expression: {error}"
                ) from None
        metadata = None if request_uri is None else {"request_uri": request_uri}

        def decorator(handler: Callable) -> Callable:
            is_async = asyncio.iscoroutinefunction(handler)
            _registry.register("b2bua.on_invite", None, handler, is_async, metadata)
            return handler

        if fn is None:
            return decorator
        if not callable(fn):
            raise TypeError(
                "b2bua.on_invite expects a handler function; pass a filter as "
                "request_uri=..."
            )
        return decorator(fn)

    @staticmethod
    def on_provisional(fn: Callable) -> Callable:
        """Register handler for every provisional response relayed to the caller.

        Called for each 101-199 the callee sends that siphon relays to the
        caller, with or without SDP: a plain ``180 Ringing`` as much as a
        ``183`` with early media. Not for a ``100 Trying``, which is hop by
        hop, nor for a provisional siphon drops (one that arrives after the
        answer, or on a leg that has already ended). Use it to mark the
        response the caller sees, or to note that the callee is being
        alerted.

        Handler signature: ``(call, reply) -> None``

        ``reply`` is the callee's response. A header set or removed on it
        reaches the caller as the handler left it, as in ``on_answer``; the
        dialog headers stay siphon's. A provisional with SDP goes on to
        ``on_early_media`` afterwards, with the same ``reply``.

        The handler may also decide what the caller is sent of the response:
        ``reply.relay(body=False)`` relays it without its body, and
        ``reply.withhold()`` relays nothing for it. Either way the callee's
        dialog goes on as it would have, and the caller gets the answer in
        the 2xx. A handler that does neither leaves the response relayed as
        it is.

        Example::

            @b2bua.on_provisional
            def provisional(call, reply):
                if reply.status_code == 180:
                    reply.set_header("Privacy", "id")
        """
        is_async = asyncio.iscoroutinefunction(fn)
        _registry.register("b2bua.on_provisional", None, fn, is_async)
        return fn

    @staticmethod
    def on_early_media(fn: Callable) -> Callable:
        """Register handler for provisional response with SDP (183/180).

        Called when the B-leg sends a provisional response containing SDP
        (early media).  Use this to process the SDP through RTPEngine so
        early media is anchored correctly.  A provisional without SDP runs
        ``on_provisional`` only.

        Handler signature: ``(call, reply) -> None``

        Example::

            @b2bua.on_early_media
            async def early_media(call, reply):
                await rtpengine.answer(reply)
        """
        is_async = asyncio.iscoroutinefunction(fn)
        _registry.register("b2bua.on_early_media", None, fn, is_async)
        return fn

    @staticmethod
    def on_originate_progress(fn: Callable) -> Callable:
        """Register handler for the provisional responses of a call the
        script placed with ``b2bua.originate()``.

        Called for each 101-199 the called party sends on that leg: a
        ``180 Ringing``, a ``183`` with or without SDP. Not for a
        ``100 Trying``, which is hop by hop. Once per response, in the order
        they arrive, and before ``on_answer``. A provisional sent reliably
        (RFC 3262) has been PRACKed by siphon when the handler runs, and its
        retransmissions run nothing.

        Handler signature: ``(call_id, code, reason, reply) -> None``

        * ``call_id``: the Call-ID ``b2bua.originate()`` returned.
        * ``code`` / ``reason``: the status and its phrase (``180``,
          ``"Ringing"``).
        * ``reply``: the response, to read (``reply.get_header()``,
          ``reply.body``). Nothing relays it, so changing it does nothing.

        ``on_provisional`` and ``on_early_media`` are for a callee's
        provisionals relayed to a caller and do not run for these. A leg the
        control plane placed runs no handler: its progress is reported as
        channel events.

        A script that holds a caller while it rings the called party with
        ``originate()`` tells the caller itself::

            waiting = {}    # per-process here; use the cache namespace in production

            @b2bua.on_originate_progress
            def ringing(call_id, code, reason, reply):
                held = waiting.get(call_id)
                if held is not None and code == 180:
                    held.progress(180, "Ringing")

        In a test, ``SipTestHarness.send_originate_progress(call_id, 180)``
        runs the handlers.
        """
        is_async = asyncio.iscoroutinefunction(fn)
        _registry.register("b2bua.on_originate_progress", None, fn, is_async)
        return fn

    @staticmethod
    def on_answer(fn: Callable) -> Callable:
        """Register handler for call answered (200 OK on B-leg).

        Handler signature: ``(call, reply) -> None``
        """
        is_async = asyncio.iscoroutinefunction(fn)
        _registry.register("b2bua.on_answer", None, fn, is_async)
        return fn

    @staticmethod
    def on_failure(fn: Callable) -> Callable:
        """Register handler for a call that could not be connected.

        Handler signature: ``(call, code, reason) -> None``

        Runs once, before the caller hears anything. ``code`` is what the call
        failed on: the best of its branches' failures (RFC 3261 §16.7), ``408``
        for the ring timeout, ``503`` when the B-leg INVITE never left, no LCR
        carrier was routable, an LCR sequence ended on the ring timeout of a
        carrier that never sent a 101-199, or it moved on and none of the
        carriers left could be dialled, ``500`` when ``@b2bua.on_answer``
        raised or ended an answered call, ``420`` (``"Bad Extension"``) when the
        caller ``Require``-s an extension the call cannot honour under its
        header policy (the default response lists them in ``Unsupported``; a
        re-route under a policy that relays the extension goes through). What
        the handler leaves on ``call`` is carried out:

        - nothing, or ``call.terminate()``: the caller gets ``code``
        - ``call.reject(code, reason)``: the caller gets that response instead
          (3xx-6xx)
        - ``call.dial()``, ``call.fork()``, ``call.route()``: the call is routed
          again, and this handler runs again if that fails too (at most 10
          re-routes per call)
        - ``call.handover(app)``: the unanswered call goes to a control app
        - ``call.answer()``: siphon answers the caller itself

        A handler that raises decides nothing, and the call ends with ``code``.

        Example::

            @b2bua.on_failure
            def failed(call, code, reason):
                if code in (408, 480, 486):
                    call.dial("sip:voicemail@198.51.100.20")
        """
        is_async = asyncio.iscoroutinefunction(fn)
        _registry.register("b2bua.on_failure", None, fn, is_async)
        return fn

    @staticmethod
    def on_bye(fn: Callable) -> Callable:
        """Register handler for BYE (call ended).

        Handler signature: ``(call, initiator) -> None``

        ``initiator`` is a :class:`ByeInitiator` with a ``.side`` property
        (``"a"`` or ``"b"``).
        """
        is_async = asyncio.iscoroutinefunction(fn)
        _registry.register("b2bua.on_bye", None, fn, is_async)
        return fn

    @staticmethod
    def on_refer(fn: Callable) -> Callable:
        """Register handler for REFER (call transfer, RFC 3515).

        Handler signature is **single-arg** ``(call) -> None``.  A REFER is a
        SIP *request*, not a response, so there is **no** ``reply`` object —
        do NOT write ``(call, reply)`` and do NOT call ``rtpengine.answer()``
        here.  Read the transfer target off :attr:`Call.refer_to` (and
        :attr:`Call.refer_replaces` for an attended transfer), then decide
        with :meth:`Call.accept_refer` or :meth:`Call.reject_refer`.

        Example::

            @b2bua.on_refer
            def handle_refer(call):
                log.info(f"Transfer requested to {call.refer_to}")
                call.accept_refer()
        """
        is_async = asyncio.iscoroutinefunction(fn)
        _registry.register("b2bua.on_refer", None, fn, is_async)
        return fn

    @staticmethod
    def on_reoffer(fn: Callable) -> Callable:
        """Register handler for an in-dialog offer on a bridged call.

        Handler signature: ``(call, offer) -> None`` where ``offer`` is a
        :class:`siphon_sdk.reoffer.Reoffer`.

        Called when either party sends a re-INVITE or an UPDATE (RFC 3311,
        the early-dialog UPDATE included) that siphon would relay, before it
        is relayed. ``offer.side`` says who sent it, ``offer.sdp`` is the
        offer, ``offer.request`` the request for its headers, and
        ``offer.kind`` reads it against the session in force: ``"hold"``,
        ``"resume"``, ``"refresh"`` or ``"change"``.

        Doing nothing relays the offer. ``offer.reject(code, reason)``
        refuses it; ``offer.answer(sdp=None)`` answers it here and relays
        nothing. A handler that raises decides nothing: the offer is relayed.
        Not called for a 491 siphon answers to a crossing offer, on a call
        siphon answered itself whose media session the engine answers for, or
        on a controller bridge. Called, with nobody to relay to, for a
        conference seat and for a call merged into a room with
        ``b2bua.adopt_replaced``.

        Several handlers: every registered one runs, in registration order,
        on the same ``offer``. Each ``answer()`` / ``reject()`` replaces the
        decision before it, so the last handler to decide wins. A handler that
        raises stops the rest and the offer is relayed as it arrived, an
        earlier handler's decision dropped with it. A script with several
        should have each return early for calls that are not its own (a
        conference handler for the merged or seated calls it tracks, the hold
        handler for the rest).

        Example::

            @b2bua.on_reoffer
            def hold(call, offer):
                if offer.kind == "hold":
                    offer.answer()
        """
        is_async = asyncio.iscoroutinefunction(fn)
        _registry.register("b2bua.on_reoffer", None, fn, is_async)
        return fn

    @staticmethod
    def on_conference_change(fn: Callable) -> Callable:
        """Register handler for a change of who is seated in a conference room.

        Handler signature: ``(conference_id, owner_call_id, change, call_id,
        roster) -> None``, sync or ``async``.

        Called once for each seat that comes in (``rtpengine.conference_join``
        / ``conference_answer``, a successful ``b2bua.adopt_replaced``) and
        once for each seat that goes out, whatever the reason (a delete,
        ``rtpengine.conference_leave``, the adopted call's BYE, the conference
        dialog ending the calls it adopted: one ``"left"`` per seat).

        * ``change`` is ``"joined"`` or ``"left"``.
        * ``call_id`` is the SIP Call-ID of the seat that changed.
        * ``owner_call_id`` is the SIP Call-ID of the conference dialog that
          adopted that seat; for a joined seat, the dialog the adopted seats
          in the room agree on, else ``None``.
        * ``roster`` is the room after the change, the dicts of
          ``b2bua.conference_roster(conference_id)``.

        A raise is swallowed (siphon logs it) and changes nothing. In the
        mock the handler runs to completion before the call that caused the
        change returns; siphon runs it off the SIP message path.

        Example::

            @b2bua.on_conference_change
            async def changed(conference_id, owner_call_id, change, call_id, roster):
                for handle in proxy.subscribe_state.for_resource(focus_uri(conference_id), "conference"):
                    await handle.notify(body=conference_info(roster),
                                        content_type="application/conference-info+xml")
        """
        is_async = asyncio.iscoroutinefunction(fn)
        _registry.register("b2bua.on_conference_change", None, fn, is_async)
        return fn

    @staticmethod
    def on_reoffer_answered(fn: Callable) -> Callable:
        """Register handler for the final response to an in-dialog offer.

        Handler signature: ``(call, offer) -> None``.

        Called once the party that sent a re-INVITE or an UPDATE on a bridged
        call has its final response, whoever gave it:
        ``offer.status_code``, ``offer.answer_sdp``,
        ``offer.answer_direction`` and ``offer.answered_locally`` say how it
        ended. A notification: a raise changes nothing.

        Example::

            @b2bua.on_reoffer_answered
            async def held(call, offer):
                if offer.kind == "hold" and offer.side == "a" and offer.status_code == 200:
                    await rtpengine.play_media(call, file="/srv/moh.wav",
                                               repeat="inf", wait=False)
        """
        is_async = asyncio.iscoroutinefunction(fn)
        _registry.register("b2bua.on_reoffer_answered", None, fn, is_async)
        return fn

    @staticmethod
    def on_info(fn: Callable) -> Callable:
        """Register handler for an in-dialog INFO (RFC 6086) on a call siphon
        answered itself, or from either party of a bridged call.

        Handler signature: ``(call, request) -> None``, or
        ``(call, request, leg) -> None``. ``leg`` is passed only to a handler
        that declares it (a ``leg`` parameter or ``**kwargs``): ``"caller"``
        for an INFO from the A-leg party, ``"callee"`` from the B-leg party,
        the names ``b2bua.send_info(leg=)`` takes. Unlike comparing the INFO's
        Call-ID with ``call.call_id`` it holds under ``call.keep_call_id()``.

        Read ``request.body``, ``request.content_type`` and
        ``request.get_header("Info-Package")``; answer with
        ``request.set_reply_body(body, content_type)`` (optional),
        ``request.set_reply_header(name, value)`` (optional) and
        ``request.reply(code, reason)``, a final status. Without a handler,
        or when it answers nothing, siphon answers a bare ``200 OK`` on a call
        with no far leg and relays the INFO on one with a far leg. A
        retransmission gets the same response without running the handler
        again. On a call with a far leg the handler sees an INFO from either
        party; one it answers is not relayed, one it leaves is relayed. A DTMF
        INFO is surfaced to ``@rtpengine.on_dtmf`` whichever way it goes.

        ``call.state`` is the call's own: ``"calling"``, ``"ringing"`` or
        ``"answered"`` (an INFO before the answer is possible on an early
        dialog, and a script may refuse it).

        An ``async def`` handler that starts follow-up work replies first and
        then ``asyncio.create_task(...)``; the answer goes out when the
        handler returns.

        Example::

            @b2bua.on_info
            async def info(call, request, leg):
                if request.content_type == "application/example+xml":
                    request.set_reply_body(b"<ok/>", "application/example+xml")
                    request.reply(200, "OK")
                else:
                    request.reply(415, "Unsupported Media Type")

        In the SDK, ``SipTestHarness.send_info()`` delivers an INFO to the
        handlers and returns the answer.
        """
        is_async = asyncio.iscoroutinefunction(fn)
        _registry.register("b2bua.on_info", None, fn, is_async)
        return fn

    @staticmethod
    def on_cancel(fn: Callable) -> Callable:
        """Register handler for a CANCELled call (RFC 3261 §9).

        Handler signature: ``(call) -> None``

        Fires once, with the Call object, when an unanswered call
        (Calling/Ringing) is CANCELled — the teardown that ``on_failure``
        (B-leg error) and ``on_bye`` (answered call) never cover. A 2xx that
        wins the CANCEL/answer glare is ACK+BYE'd by the framework and never
        delivers ``on_answer``, so this hook only ever sees a genuinely
        abandoned call. Use it to release per-call resources that no BYE will
        clear: rtpengine media anchors, QoS sessions.

        Example::

            @b2bua.on_cancel
            async def handle_cancel(call):
                await rtpengine.delete(call)
        """
        is_async = asyncio.iscoroutinefunction(fn)
        _registry.register("b2bua.on_cancel", None, fn, is_async)
        return fn

    @staticmethod
    def on_route_failure(fn: Callable) -> Callable:
        """Register handler for one failed carrier of an LCR sequence.

        Handler signature: ``(call, route, code) -> None``

        Fires once per failed attempt of a ``call.route(...)`` sequential
        failover — including the last one, and for every non-2xx a carrier
        returns (a definitive ``486`` as much as a ``503``) plus a ring
        timeout, reported as ``408``. That is the same set
        :attr:`~siphon_sdk.call.Call.route_attempts` records, so the two can
        never disagree; filter on ``code`` for whatever you count as the
        carrier's fault.

        Purely a notification: the failover decision is already made by the
        time this runs, and unlike ``@b2bua.on_answer`` raising here does not
        change the call's outcome. Use it to count a carrier out, alert, or
        feed your own health view.

        Example::

            @b2bua.on_route_failure
            def carrier_failed(call, route, code):
                if code in (408, 503):
                    log.warn(f"carrier {route.carrier_id} failed {code}")
        """
        is_async = asyncio.iscoroutinefunction(fn)
        _registry.register("b2bua.on_route_failure", None, fn, is_async)
        return fn


# ---------------------------------------------------------------------------
# Registrar namespace
# ---------------------------------------------------------------------------

def _received_of(request: Any) -> str:
    """Source address a REGISTER arrived from, as the engine records it.

    The production registrar stamps every binding with the transport-level
    source address so scripts can route on ``contact.received`` rather than
    the (possibly private / NATed) Contact URI.  It stores it as a SIP URI —
    ``"sip:<ip>:<port>;transport=<proto>"``, the OpenSIPS ``received_avp``
    shape — so the value can go straight into ``fork()`` / ``relay()``.
    Mirror that exactly here, or a script that tests green against the mock
    would fork to something the engine never produces.

    Falls back to port 5060 / ``udp`` for duck-typed request stand-ins that
    only model ``source_ip``.
    """
    port = getattr(request, "source_port", 5060)
    transport = getattr(request, "transport", "udp") or "udp"
    return f"sip:{request.source_ip}:{port};transport={transport}"


# The engine's ``registrar:`` limits when siphon.yaml leaves them out.
def _push_params_of(uri: str) -> Optional[dict]:
    """The RFC 8599 ``pn-provider`` / ``pn-prid`` / ``pn-param`` URI
    parameters of ``uri``, ``%XX``-decoded, or ``None`` without a provider."""
    from urllib.parse import unquote

    text = str(uri).strip().lstrip("<").rstrip(">").split("?", 1)[0]
    params: dict[str, str] = {}
    for part in text.split(";")[1:]:
        name, _, value = part.partition("=")
        params.setdefault(name.strip().lower(), unquote(value.strip()))
    provider = params.get("pn-provider")
    if not provider:
        return None
    return {
        "provider": provider.lower(),
        "prid": params.get("pn-prid") or None,
        "param": params.get("pn-param") or None,
    }


_REGISTRAR_DEFAULTS = {
    "default_expires": 3600,
    "max_expires": 7200,
    "min_expires": 60,
    "max_contacts": 10,
}


def _header_values(request: Any, name: str) -> list[str]:
    """Every value of a request header, tolerating duck-typed stand-ins."""
    get_headers = getattr(request, "get_headers", None)
    if callable(get_headers):
        return [str(value) for value in get_headers(name)]
    get_header = getattr(request, "get_header", None)
    if callable(get_header):
        value = get_header(name)
        return [str(value)] if value is not None else []
    return []


# ``integrity-protected`` values meaning the P-CSCF received the REGISTER over
# a security association (3GPP TS 24.229).  Mirrors the engine.
_PROTECTED_VALUES = ("yes", "tls-yes", "ip-assoc-yes")


def _auth_scheme_and_params(value: str) -> tuple[str, str]:
    """``("Digest", "username=..., realm=...")`` from an auth header value."""
    parts = str(value).strip().split(None, 1)
    if not parts:
        return "", ""
    return parts[0], parts[1] if len(parts) > 1 else ""


def _auth_param(value: str, name: str) -> Optional[str]:
    """One parameter of an ``Authorization``-style header, unquoted.

    Splits on top-level commas first, as the engine does, so a ``name=`` that
    sits inside another parameter's quoted value never matches.
    """
    _, params = _auth_scheme_and_params(value)
    for token in _split_outside_quotes(params, ","):
        key, separator, raw = token.partition("=")
        if separator and key.strip().lower() == name.lower():
            raw = raw.strip()
            if len(raw) >= 2 and raw.startswith('"') and raw.endswith('"'):
                raw = raw[1:-1]
            return raw
    return None


# Digest algorithm name -> hashlib name.  The ``-sess`` variants fold a cnonce
# into H(A1) rather than changing the hash, so they share their base entry
# (RFC 7616 §3.4.2).  An absent ``algorithm=`` means MD5 (RFC 2617 §3.2.1).
_DIGEST_HASHES = {
    "": "md5",
    "MD5": "md5",
    "MD5-SESS": "md5",
    "SHA-256": "sha256",
    "SHA256": "sha256",
    "SHA-256-SESS": "sha256",
    "SHA256-SESS": "sha256",
    "SHA-512-256": "sha512_256",
    "SHA512-256": "sha512_256",
    "SHA-512-256-SESS": "sha512_256",
    "SHA512-256-SESS": "sha512_256",
}


def _digest_hash(algorithm: Optional[str], data: str) -> str:
    """Lowercase hex of ``data`` under the digest ``algorithm``.

    Matching is case-insensitive and tolerates ``_`` for ``-``, as the engine's
    parser does.  An algorithm this Python's ``hashlib`` cannot provide raises
    rather than returning a mismatch: ``sha512_256`` is in
    ``hashlib.algorithms_available`` but not ``algorithms_guaranteed``, and a
    silent ``False`` there would be the same "the test proves nothing" trap this
    verifier exists to close.
    """
    name = (algorithm or "").upper().replace("_", "-")
    hash_name = _DIGEST_HASHES.get(name)
    if hash_name is None:
        raise ValueError(
            f"unknown digest algorithm {algorithm!r} — "
            f"expected one of MD5, SHA-256, SHA-512-256 (or a -sess variant)"
        )
    try:
        digest = hashlib.new(hash_name)
    except ValueError as error:  # pragma: no cover - platform-dependent
        raise ValueError(
            f"digest algorithm {algorithm!r} needs hashlib {hash_name!r}, "
            f"which this Python does not provide: {error}"
        ) from error
    digest.update(data.encode("utf-8"))
    return digest.hexdigest()


def _with_integrity_protected(value: str, protected: str) -> str:
    """``value`` carrying exactly one ``integrity-protected="<protected>"``."""
    scheme, params = _auth_scheme_and_params(value)
    kept = [
        token.strip()
        for token in _split_outside_quotes(params, ",")
        if token.strip()
        and token.partition("=")[0].strip().lower() != "integrity-protected"
    ]
    kept.append(f'integrity-protected="{protected}"')
    return f"{scheme} {', '.join(kept)}"


# The values of ``integrity-protected`` (3GPP TS 24.229 table 7.2A.2).
_INTEGRITY_PROTECTED_VALUES = (
    "yes", "no", "tls-pending", "tls-yes", "ip-assoc-pending", "ip-assoc-yes",
    "auth-done", "tls-connected",
)


def _without_integrity_protected(value: str) -> str:
    """``value`` without any ``integrity-protected`` parameter."""
    scheme, params = _auth_scheme_and_params(value)
    kept = [
        token.strip()
        for token in _split_outside_quotes(params, ",")
        if token.strip()
        and token.partition("=")[0].strip().lower() != "integrity-protected"
    ]
    return f"{scheme} {', '.join(kept)}" if kept else scheme


def _replace_header_values(request: Any, name: str, values: list[str]) -> None:
    """Replace every value of a request header, keeping its spelling."""
    headers = getattr(request, "_headers", None)
    if isinstance(headers, dict):
        key = next((held for held in headers if held.lower() == name.lower()), name)
        headers[key] = list(values) if len(values) > 1 else values[0]
        return
    request.set_header(name, values[0])


def _split_outside_quotes(value: str, separator: str) -> list[str]:
    """Split on ``separator`` wherever it is not inside ``"..."`` or ``<...>``."""
    parts: list[str] = []
    current: list[str] = []
    quoted = False
    depth = 0
    for char in value:
        if char == '"':
            quoted = not quoted
        elif not quoted and char == "<":
            depth += 1
        elif not quoted and char == ">" and depth:
            depth -= 1
        if char == separator and not quoted and depth == 0:
            parts.append("".join(current))
            current = []
            continue
        current.append(char)
    parts.append("".join(current))
    return [part.strip() for part in parts if part.strip()]


def _parse_contact(entry: str) -> Optional[tuple[str, list[tuple[str, Optional[str]]]]]:
    """Split one Contact value into its URI and its header parameters.

    Both ``<uri>;params`` and a bare ``uri;params`` parse.  Parameter names are
    lowercased (RFC 3261 §7.3.1); values are kept verbatim, quotes included.
    """
    entry = entry.strip()
    if "<" in entry:
        start = entry.index("<")
        end = entry.find(">", start)
        if end < 0:
            return None
        uri, rest = entry[start + 1:end].strip(), entry[end + 1:]
    else:
        uri, _, rest = entry.partition(";")
        uri = uri.strip()
    if not uri:
        return None
    params = []
    for raw in _split_outside_quotes(rest, ";"):
        name, has_value, value = raw.partition("=")
        params.append((name.strip().lower(), value.strip() if has_value else None))
    return uri, params


def _as_number(value: Any, kind: Callable, default: Any) -> Any:
    try:
        return kind(str(value).strip())
    except (TypeError, ValueError):
        return default


def _is_storage_key_safe(aor: str) -> bool:
    """Mirror of ``crate::registrar::is_aor_key_safe``."""
    return not aor.startswith("state:") and not any(
        ord(char) < 0x20 or ord(char) == 0x7F for char in aor
    )


class MockRegistrar:
    """Mock registrar with an in-memory contact store.

    Pre-populate contacts for testing::

        from siphon import registrar
        registrar.add_contact("sip:alice@example.com",
                              Contact(uri="sip:alice@192.168.1.5:5060"))

    Then your script's ``registrar.lookup()`` will find them.
    """

    def __init__(self) -> None:
        self._store: dict[str, list[Contact]] = {}
        #: ``(aor, contact_uri, reason)`` per binding :meth:`network_deregister` ended.
        self.network_deregistrations: list[tuple[str, str, str]] = []
        self._asserted_identities: dict[str, str] = {}
        self._service_routes: dict[str, list[str]] = {}
        self._associated_uris: dict[str, list[str]] = {}
        # Alias AoR → primary AoR.  Derived index over ``_associated_uris``,
        # mirrors the Rust ``Registrar::aliases`` map.
        self._aliases: dict[str, str] = {}
        # Opaque flow-token → AoR.  Mirrors the Rust ``Registrar::tokens``
        # reverse index used for Path-token MT routing
        # (RFC 3327 §5 / TS 24.229 §5.2.7.2).
        self._tokens: dict[str, str] = {}
        self._on_change_callbacks: list[Callable] = []
        # The number the last registration change was delivered with; see
        # ``on_change``. Shared with nothing else, as in the engine.
        self._sequence: int = 0
        #: This process's boot epoch: the ``instance_epoch`` stamped on the
        #: bindings it accepts, new at every start. ``sequence`` restarts with
        #: it, so a consumer that sees it change knows the numbers began again.
        #: An identifier, not an order. ``None`` in the engine without a
        #: registrar identity.
        self.instance_epoch: Optional[str] = str(uuid.uuid4())
        # The ``registrar:`` limits save() enforces; see configure().
        self._default_expires: int = _REGISTRAR_DEFAULTS["default_expires"]
        self._max_expires: int = _REGISTRAR_DEFAULTS["max_expires"]
        self._min_expires: int = _REGISTRAR_DEFAULTS["min_expires"]
        self._max_contacts: int = _REGISTRAR_DEFAULTS["max_contacts"]
        # ``registrar.push`` (RFC 8599): listed providers and their lifetime cap,
        # ``None`` when not configured (pn-* parameters are then opaque).
        self._push_providers: Optional[list[str]] = None
        self._push_max_expires: int = 604800

    @staticmethod
    def _normalize_aor(uri: str) -> str:
        """Mirror of ``crate::registrar::normalize_aor`` (RFC 3261 §10.3 step 5).

        Strip angle brackets, prepend ``sip:`` if no scheme, drop the URI
        parameters / headers that follow the host, lowercase scheme and host,
        decode escapes of unreserved characters in the user part (reserved
        ones stay escaped, hex uppercased) and drop the scheme's own default
        port (``:5060`` on ``sip:``, ``:5061`` on ``sips:``). Any other port is
        kept, even the other scheme's default.
        """
        s = str(uri).strip().lstrip("<").rstrip(">")
        lowered = s.lower()
        if lowered.startswith("sips:"):
            scheme, rest = "sips:", s[5:]
        elif lowered.startswith("sip:"):
            scheme, rest = "sip:", s[4:]
        else:
            scheme, rest = "sip:", s
        user, at, host = rest.rpartition("@")
        host = host.split(";", 1)[0].split("?", 1)[0].lower()
        default_port = ":5061" if scheme == "sips:" else ":5060"
        if host.endswith(default_port):
            host = host[: -len(default_port)]
        if not at:
            return f"{scheme}{host}"
        return f"{scheme}{_unescape_aor_user(user)}@{host}"

    def _resolve_alias(self, aor: str) -> str:
        return self._aliases.get(aor, aor)

    def configure(
        self,
        *,
        default_expires: Optional[int] = None,
        max_expires: Optional[int] = None,
        min_expires: Optional[int] = None,
        max_contacts: Optional[int] = None,
        push_providers: Optional[list[str]] = None,
        push_max_expires: Optional[int] = None,
    ) -> None:
        """Set the registrar limits :meth:`save` enforces (test helper).

        Mirrors the ``registrar:`` block of ``siphon.yaml``.  A limit not
        passed keeps its current value.  :func:`reset` (and :meth:`clear`)
        restore the engine's defaults for a YAML that leaves them out:
        ``default_expires=3600``, ``max_expires=7200``, ``min_expires=60``,
        ``max_contacts=10``.

        Args:
            default_expires: Lifetime granted when the REGISTER asks for none.
            max_expires: Longest lifetime granted; a longer ask is capped.
            min_expires: Shortest lifetime accepted; a shorter ask is answered
                ``423 Interval Too Brief``.
            max_contacts: Bindings one AoR may hold; a new binding past it is
                answered ``503 Service Unavailable``.
            push_providers: ``registrar.push.providers`` (RFC 8599): the
                ``pn-provider`` values a push binding may name.  Once set, a
                Contact URI naming another provider is answered ``555 Push
                Notification Service Not Supported``, and the ``200 OK`` to a
                push binding carries ``Feature-Caps: *;+sip.pns="<provider>"``.
            push_max_expires: ``registrar.push.max_expires``: the longest
                lifetime a push binding is granted (default 604800).

        Example::

            harness.registrar.configure(max_contacts=1)
            result = harness.send_request(
                "REGISTER", "sip:example.com", from_uri="sip:alice@example.com",
                headers={"Contact": "<sip:alice@192.0.2.11:5060>"},
            )
            assert result.status_code == 503
        """
        if default_expires is not None:
            self._default_expires = default_expires
        if max_expires is not None:
            self._max_expires = max_expires
        if min_expires is not None:
            self._min_expires = min_expires
        if max_contacts is not None:
            self._max_contacts = max_contacts
        if push_providers is not None:
            self._push_providers = [provider.lower() for provider in push_providers]
        if push_max_expires is not None:
            self._push_max_expires = push_max_expires

    def _push_cap(self, uri: str) -> Optional[int]:
        """``push_max_expires`` when ``uri`` names a listed ``pn-provider``;
        ``-1`` when it names one that is not listed; ``None`` otherwise."""
        provider = _push_params_of(uri)
        if self._push_providers is None or provider is None:
            return None
        if provider["provider"] in self._push_providers:
            return self._push_max_expires
        return -1

    def is_asleep(self, contact: Contact) -> bool:
        """Whether ``contact`` is an asleep RFC 8599 push binding: nothing
        is sent to it until the app registers again."""
        return bool(getattr(contact, "asleep", False))

    def sleep(self, aor: Union[str, SipUri]) -> int:
        """Close the connection of ``aor``'s push bindings (test helper).

        What siphon does when a suspended app's TCP/TLS connection closes and
        ``registrar.push`` lists its provider: each push binding is kept, its
        :attr:`~siphon_sdk.types.Contact.flow` cleared and
        :attr:`~siphon_sdk.types.Contact.asleep` set, and
        ``@registrar.on_change`` fires with ``"asleep"``.  Bindings that are not
        push bindings are left alone.  Returns how many went to sleep.

        Example::

            registrar.configure(push_providers=["apns"])
            harness.send_request("REGISTER", ..., headers={
                "Contact": "<sip:1001@192.0.2.20;transport=tcp;pn-provider=apns;pn-prid=ab>"})
            registrar.sleep("sip:1001@example.com")
            assert registrar.lookup("sip:1001@example.com") == []
            assert registrar.lookup("sip:1001@example.com", include_asleep=True)[0].asleep
        """
        key = self._resolve_alias(self._normalize_aor(str(aor)))
        count = 0
        for contact in self._store.get(key, []):
            if self._push_cap(contact.uri) not in (None, -1) and not contact.asleep:
                contact.asleep = True
                contact.flow = None
                count += 1
        if count:
            self._fire_on_change(key, "asleep")
        return count

    def save(
        self,
        request: Any,
        force: bool = False,
        aliases: Optional[list[str]] = None,
        flow_token: Optional[str] = None,
    ) -> bool:
        """Save contact bindings from a REGISTER request and answer it.

        Stores the REGISTER's Contacts under the AoR from its ``To`` header
        and sends the ``200 OK``.  The script must **not** call
        ``request.reply(200, "OK")`` afterwards.  Each Contact replaces the
        binding with the same ``+sip.instance`` (RFC 5627), else the one with
        the same URI, and ``expires=0`` removes it.  Its lifetime is the
        Contact's ``expires`` parameter, else the ``Expires`` header, else
        ``default_expires``, capped at ``max_expires``.  ``Contact: *``
        with ``Expires: 0`` removes every binding; a ``*`` alongside another
        Contact entry, or with an ``Expires`` other than zero or none at all,
        is answered ``400 Bad Request`` and returns ``False`` with the bindings
        untouched (RFC 3261 §10.3 step 6).  Bindings are stamped with
        :attr:`~siphon_sdk.types.Contact.received` from the request's source
        address, as the engine does, so ``contact.received or contact.uri``
        resolves the same way it will there.

        When the registrar refuses the binding, ``save()`` answers the
        REGISTER itself and returns ``False``, so the script just returns:

        - ``Expires`` below ``min_expires``: ``423 Interval Too Brief`` with a
          ``Min-Expires`` header (RFC 3261 §10.3 step 7).
        - A new binding past ``max_contacts``: ``503 Service Unavailable`` with
          ``Retry-After`` set to the seconds until the soonest held binding
          expires (at least 1, at most ``max_expires``, and ``max_expires``
          when none is held).  503 rather than 403: a UA takes a 403 to its
          REGISTER as a bad credential and would only re-authenticate.
        - An AoR that is not a safe storage key: ``404 Not Found``.
        - A Contact entry that cannot be parsed: ``400 Bad Request``
          (RFC 3261 §10.3 step 6).  A quoted parameter value may hold commas
          and semicolons, as in several ICSIs in one ``+g.3gpp.icsi-ref``
          (RFC 3840 §9); that is one entry, not several.

        A refused REGISTER stores nothing: none of its Contacts, and with
        ``force=True`` the existing bindings stay.  No ``@registrar.on_change``
        handler fires for it.  Set the limits with :meth:`configure`.

        Mock only: a REGISTER with no ``Contact`` header at all binds a
        synthetic ``sip:<ruri user>@<source ip>:5060`` contact, so fixtures
        that never modelled a Contact keep registering something.  On the
        engine such a REGISTER is a query and stores nothing.

        Args:
            request: The REGISTER request object.
            force: If ``True``, replace all existing contacts, once the
                REGISTER has been accepted.
            aliases: IMS implicit registration set (3GPP TS 23.228) —
                every URI in the list becomes an alias of this AoR, so
                subsequent ``registrar.lookup(alias)`` calls resolve to
                the same contacts.  Empty / ``None`` is a no-op; clear
                an existing set with
                ``registrar.set_associated_uris(aor, [])``.
            flow_token: Opaque proxy-side token to attach to every
                contact saved by this call.  Captures the inbound flow
                so subsequent ``registrar.lookup_by_token(flow_token)``
                resolves back to this binding and the script can
                ``request.relay(flow=binding.flow)`` for P-CSCF MT
                routing (RFC 3327 §5 / TS 24.229 §5.2.7.2).

        Returns:
            ``True`` when the REGISTER was accepted and ``200 OK`` sent;
            ``False`` when the registrar refused it and the refusal above was
            sent instead.

        Example::

            if request.method == "REGISTER":
                if not await auth.require_digest(request, realm=DOMAIN):
                    return
                # Generate an opaque token, write it into Path so MT
                # requests come back with it on the topmost Route.
                token = secrets.token_urlsafe(16)
                request.add_pcscf_path(token)
                if not registrar.save(request, flow_token=token):
                    return          # the refusal is already answered
                return
        """
        raw_aor = str(request.to_uri) if request.to_uri else str(request.ruri)
        aor = self._resolve_alias(self._normalize_aor(raw_aor))
        contact_values = _header_values(request, "Contact")

        # RFC 3261 §10.3 step 6: ``*`` removes every binding only as the sole
        # Contact entry and with ``Expires: 0``; otherwise 400, nothing changes.
        entries = [
            entry.strip()
            for value in contact_values
            for entry in _split_outside_quotes(value, ",")
            if entry.strip()
        ]
        if "*" in entries:
            expires_header = _header_values(request, "Expires")
            expires = (
                _as_number(expires_header[0], int, None) if expires_header else None
            )
            if len(entries) != 1 or expires != 0:
                if hasattr(request, "reply"):
                    request.reply(400, "Bad Request")
                return False
            self._drop_bindings(aor)
            if hasattr(request, "reply"):
                request.reply(200, "OK")
            self._fire_on_change(aor, "deregistered", exchange=self._exchange_of(request))
            return True

        # A Contact entry the registrar cannot parse: 400, nothing changes
        # (RFC 3261 §10.3 step 6, §21.4.1), never a 200 that binds nothing.
        if any(_parse_contact(entry) is None for entry in entries):
            if hasattr(request, "reply"):
                request.reply(400, "Bad Request")
            return False

        updates = self._contact_updates(request, contact_values)
        staged: list[Contact] = []
        events: list[str] = []
        refusal: Optional[str] = None
        if updates:
            if not _is_storage_key_safe(aor):
                refusal = "invalid_aor"
            else:
                staged = [] if force else list(self._store.get(aor, []))
                refusal = self._stage(staged, updates, events, request, flow_token)
        if refusal is not None:
            self._answer_refusal(request, aor, refusal)
            return False

        # Accepted: only now does force clear, and the staged list replace the
        # stored one.
        if force:
            self._drop_bindings(aor)
        if updates:
            if staged:
                self._store[aor] = staged
            else:
                self._store.pop(aor, None)
        if flow_token is not None and any(c.flow_token == flow_token for c in staged):
            self._tokens[flow_token] = aor
        if aliases:
            self.set_associated_uris(aor, list(aliases))
        # RFC 8599 §5.3.1: a REGISTER that bound a push binding learns the
        # push services this registrar supports.
        if (
            any(asked > 0 and self._push_cap(uri) not in (None, -1)
                for uri, asked, *_ in updates)
            and hasattr(request, "set_reply_header")
        ):
            request.set_reply_header("Feature-Caps", self._feature_caps())
        # Automatically reply 200 OK on behalf of the script — matches the
        # real Rust registrar.save() behaviour (the script must NOT also
        # call request.reply()).
        if hasattr(request, "reply"):
            request.reply(200, "OK")
        # `@registrar.on_change` runs once the reply is out, as in the engine.
        exchange = self._exchange_of(request)
        for event in events:
            self._fire_on_change(aor, event, exchange=exchange)
        return True

    def restore(
        self,
        aor: str,
        contact: str,
        *,
        expires: int,
        path: Optional[list[str]] = None,
        call_id: Optional[str] = None,
        cseq: Optional[int] = None,
        auth_user: Optional[str] = None,
        aliases: Optional[list[str]] = None,
    ) -> bool:
        """Rebuild a binding no REGISTER reached this node for: IMS
        restoration (TS 23.380 §4.3.2, §4.4.2), from the
        SCSCF-Restoration-Info the HSS returned.

        Each Contact in ``contact`` is bound to ``aor`` for ``expires``
        seconds (capped at ``max_expires``), with its ``+sip.instance``,
        ``reg-id`` and other parameters, the RFC 3327 ``path``, and
        ``auth_user`` as the identity that authenticated it.  ``aliases`` is
        the implicit registration set, as for :meth:`save`.  ``call_id`` and
        ``cseq`` are what the registrar compares a later refresh against; the
        mock keeps no CSeq state and accepts them.

        Returns:
            ``True`` when the binding was stored, ``False`` when the registrar
            refused it (an AoR that is not a safe storage key).

        Raises:
            ValueError: ``contact`` is not a Contact header field value, or
                ``expires`` is 0.
        """
        if expires == 0:
            raise ValueError("restore: expires is 0, there is nothing to restore")
        parsed = [entry for entry in (_parse_contact(value)
                                      for value in _split_outside_quotes(contact, ","))
                  if entry is not None]
        if not parsed:
            raise ValueError(f"restore: not a Contact header field value: {contact}")
        key = self._resolve_alias(self._normalize_aor(aor))
        if not _is_storage_key_safe(key):
            return False
        lifetime = min(expires, self._max_expires)
        held = list(self._store.get(key, []))
        event = "refreshed" if held else "registered"
        for uri, params in parsed:
            named = dict(params)
            instance = named.get("+sip.instance")
            held = [binding for binding in held
                    if not (instance and binding._sip_instance == instance)
                    and binding.uri != uri]
            held.append(Contact(
                uri=uri,
                q=_as_number(named.get("q"), float, 1.0),
                expires=lifetime,
                path=[entry for entry in path or [] if entry],
                params=[(name, value) for name, value in params
                        if name not in ("expires", "q", "tag", "+sip.instance", "reg-id")],
                reg_id=_as_number(named.get("reg-id"), int, None),
                _sip_instance=instance,
                auth_user=auth_user,
            ))
        self._store[key] = held
        self._fire_on_change(key, event)
        if aliases:
            self.set_associated_uris(key, list(aliases))
        return True

    def _contact_updates(
        self, request: Any, contact_values: list[str]
    ) -> list[tuple[str, int, float, Optional[str], list[tuple[str, Optional[str]]], Optional[int]]]:
        """``(uri, asked expires, q, +sip.instance, other params, reg-id)`` per
        Contact."""
        expires_header = _header_values(request, "Expires")
        default_expires = (
            _as_number(expires_header[0], int, None) if expires_header else None
        )
        if default_expires is None:
            default_expires = self._default_expires
        if not contact_values:
            asked = getattr(request, "contact_expires", None)
            user = getattr(getattr(request, "ruri", None), "user", None) or "user"
            uri = f"sip:{user}@{request.source_ip}:5060"
            return [(uri, default_expires if asked is None else asked, 1.0, None, [], None)]
        updates = []
        for value in contact_values:
            for entry in _split_outside_quotes(value, ","):
                parsed = _parse_contact(entry)
                if parsed is None:
                    continue
                uri, params = parsed
                named = dict(params)
                expires = _as_number(named.get("expires"), int, None)
                updates.append((
                    uri,
                    default_expires if expires is None else expires,
                    _as_number(named.get("q"), float, 1.0),
                    named.get("+sip.instance"),
                    [
                        (name, param)
                        for name, param in params
                        if name not in ("expires", "q", "tag", "+sip.instance", "reg-id")
                    ],
                    _as_number(named.get("reg-id"), int, None),
                ))
        return updates

    def _stage(
        self,
        staged: list[Contact],
        updates: list[tuple[str, int, float, Optional[str], list[tuple[str, Optional[str]]], Optional[int]]],
        events: list[str],
        request: Any,
        flow_token: Optional[str],
    ) -> Optional[str]:
        """Apply Contacts to ``staged`` in order, as the engine does.

        Returns the refusal reason, or ``None`` when every Contact was
        accepted.  ``staged`` is a copy; on a refusal the caller drops it.
        """
        for uri, asked, q, instance, params, reg_id in updates:
            push_cap = self._push_cap(uri)
            expires = min(asked, push_cap if push_cap not in (None, -1) else self._max_expires)
            if 0 < expires < self._min_expires:
                return "interval_too_brief"
            if expires > 0 and push_cap == -1:
                return "push_not_supported"
            staged[:] = [held for held in staged if held.expires > 0]
            if expires == 0:
                staged[:] = [
                    held for held in staged
                    if not (getattr(held, "kind", "ue") == "ue" and held.uri == uri)
                ]
                if not any(getattr(held, "kind", "ue") == "ue" for held in staged):
                    staged.clear()
                events.append("deregistered")
                continue
            binding = Contact(
                uri=uri,
                q=q,
                expires=expires,
                received=_received_of(request),
                params=params,
                reg_id=reg_id,
                _sip_instance=instance,
                # Whoever authenticated this REGISTER, and nobody else: no
                # carry-over from the binding it replaces, as in the engine.
                auth_user=getattr(request, "auth_user", None),
                # The digest credential itself, untouched by a rewritten auth_user.
                auth_username=getattr(request, "auth_username", None),
                # Descriptive: what the UE spoke to a front, when one said so.
                # The binding still routes by its flow and Contact URI.
                client_transport=getattr(request, "client_transport", None),
            )
            if flow_token is not None:
                binding.flow_token = flow_token
                # Reconstitute the Flow view from request context.
                from siphon_sdk.types import Flow as _Flow
                # Carry the connection id through as well: it is what makes
                # `contact.flow == call.flow` an RFC 5626 connection-reuse test
                # rather than an address comparison. A request that already
                # carries a flow contributes its id, so a test can register and
                # then call on the same (or a different) connection.
                inbound = getattr(request, "_flow", None)
                binding.flow = _Flow(
                    transport=request.transport,
                    remote_addr=f"{request.source_ip}:{request.source_port}",
                    local_addr=getattr(request, "_local_addr", "0.0.0.0:0"),
                    connection_id=getattr(inbound, "connection_id", 0),
                )
            index = None
            if instance is not None:
                index = next(
                    (i for i, held in enumerate(staged)
                     if getattr(held, "_sip_instance", None) == instance),
                    None,
                )
            if index is None:
                index = next(
                    (i for i, held in enumerate(staged) if held.uri == uri), None
                )
            if index is not None:
                staged[index] = binding
                events.append("refreshed")
            elif len(staged) >= self._max_contacts:
                return "too_many_contacts"
            else:
                staged.append(binding)
                events.append("registered")
            staged.sort(key=lambda held: held.q, reverse=True)
        return None

    def _answer_refusal(self, request: Any, aor: str, reason: str) -> None:
        """Send the response the engine sends for a refused REGISTER."""
        header = None
        if reason == "interval_too_brief":
            code, phrase = 423, "Interval Too Brief"
            header = ("Min-Expires", str(self._min_expires))
        elif reason == "too_many_contacts":
            code, phrase = 503, "Service Unavailable"
            ceiling = max(self._max_expires, 1)
            live = [held.expires for held in self._store.get(aor, []) if held.expires > 0]
            retry_after = min(max(min(live), 1), ceiling) if live else ceiling
            header = ("Retry-After", str(retry_after))
        elif reason == "push_not_supported":
            # RFC 8599 §5.2, naming the services that are supported.
            code, phrase = 555, "Push Notification Service Not Supported"
            header = ("Feature-Caps", self._feature_caps())
        else:
            code, phrase = 404, "Not Found"
        if header is not None and hasattr(request, "set_reply_header"):
            request.set_reply_header(*header)
        if hasattr(request, "reply"):
            request.reply(code, phrase)

    def _feature_caps(self) -> str:
        """``*;+sip.pns="apns";+sip.pns="fcm"``: the listed push services
        (RFC 8599 §5.3.1)."""
        return "*" + "".join(f';+sip.pns="{provider}"' for provider in self._push_providers or [])

    def _drop_bindings(self, aor: str) -> None:
        """Remove an AoR's bindings and the flow tokens pointing at it."""
        self._store.pop(aor, None)
        self._tokens = {
            token: owner for token, owner in self._tokens.items() if owner != aor
        }

    def save_proxy(
        self,
        request: Any,
        reply: Any,
        aliases: Optional[list[str]] = None,
        flow_token: Optional[str] = None,
    ) -> bool:
        """Cache a binding on a proxy after the upstream registrar accepted it.

        Use on a proxy (e.g. P-CSCF in IMS) that wants a local copy of a
        UE's binding for routing terminating requests, where the actual
        REGISTER was forwarded to a registrar of record (e.g. S-CSCF)
        and a 200 OK has just come back.

        Differs from :meth:`save` in three ways:

        1. Each contact's lifetime is the **reply's** grant (RFC 3261
           §10.3 step 8), not the request's (the UE's ask): the
           ``expires`` parameter on the reply's Contact for that binding
           (matched by URI), else the reply's ``Expires`` header.  A
           Contact the reply gives ``expires=0`` is removed, so the 2xx
           to a de-REGISTER that carries only
           ``Contact: <...>;expires=0`` clears the binding.  UEs commonly
           ask for ``600000`` s; the registrar caps to a sensible value,
           and mirroring that cap locally is incorrect — the proxy must
           trust the upstream's decision.
        2. The local ``max_expires`` cap is **not** applied.  The
           registrar of record has already capped, and a tighter local
           cap would expire the proxy cache before the upstream binding,
           opening a window where MT requests would 404 against an entry
           the registrar still considers live.
        3. No 200 OK is generated — the proxy will relay the upstream's
           response itself.

        Like :meth:`save`, the cached binding is stamped with
        :attr:`~siphon_sdk.types.Contact.received` from the REGISTER's
        source address.

        A grace of ~32 s (RFC 3261 Timer F = 64·T1) is added on top so
        a ``NOTIFY[reg-event;state=terminated]`` from the registrar at
        expiry has a transaction-timer window to land before the proxy
        forgets.

        ``Expires: 0`` on the reply with no Contact ``expires``
        parameter clears the binding too (de-REGISTER path).

        Args:
            request: The original REGISTER (read for AoR + Contact list).
            reply: The upstream 200 OK (read for each Contact's
                ``expires`` parameter and the ``Expires`` header).
            aliases: IMS implicit registration set, same shape as
                :meth:`save` ``aliases=`` — see that method's docs.

        Raises:
            ValueError: when the reply gives a contact no expiration at
                all: no ``expires`` parameter on its Contact and no
                ``Expires`` header.  Nothing is cached then.

        Example::

            @proxy.on_reply
            def on_reply(request, reply):
                if request.method == "REGISTER" and reply.status_code == 200:
                    registrar.save_proxy(request, reply,
                                         aliases=raw_uris or [])
                reply.relay()
        """
        # The grant: the reply Contact's ``expires`` parameter, else its
        # Expires header.  The mock caches one contact per AoR, so it takes
        # the longest grant any reply Contact carries.  Mirrors the engine's
        # refusal so scripts fail identically in unit tests.
        granted_raw = None
        if hasattr(reply, "get_header"):
            granted_raw = reply.get_header("Expires")
        contact_grants = [
            int(match.group(1))
            for value in _header_values(reply, "Contact")
            for match in re.finditer(r">[^,]*?;\s*expires=(\d+)", value, re.I)
        ]
        if contact_grants:
            granted = max(contact_grants)
        elif granted_raw is not None:
            granted = int(granted_raw)
        else:
            raise ValueError(
                "save_proxy: the reply gives no expiration for the contact: "
                "no expires parameter on its Contact and no Expires header "
                "(RFC 3261 §10.3 step 8)"
            )

        raw_aor = str(request.to_uri) if request.to_uri else str(request.ruri)
        aor = self._resolve_alias(self._normalize_aor(raw_aor))

        if granted == 0:
            self._store.pop(aor, None)
            return True

        contacts = self._store.setdefault(aor, [])
        default_uri = f"sip:{request.ruri.user or 'user'}@{request.source_ip}:5060"
        already_exists = any(c.uri == default_uri for c in contacts)
        if not already_exists:
            contacts.append(
                Contact(uri=default_uri, received=_received_of(request))
            )
        event_type = "refreshed" if already_exists else "registered"
        self._fire_on_change(aor, event_type)
        if aliases:
            self.set_associated_uris(aor, list(aliases))
        return True

    def _is_registered_by(self, uri: str, auth_user: str) -> bool:
        """Whether a live UE binding of ``uri`` was saved by ``auth_user``.

        Mirrors the engine's ``Registrar::is_registered_by``, which
        ``auth.verify_integrity_protected`` consults.
        """
        return any(
            binding.auth_user == auth_user and binding.expires > 0
            for binding in self.lookup(uri)
        )

    def lookup(self, uri: Union[str, SipUri], include_asleep: bool = False) -> list[Contact]:
        """Look up routable contacts for an address-of-record.

        An asleep RFC 8599 push binding (:attr:`Contact.asleep`: its
        connection closed and nothing reaches it until the app registers
        again) is left out unless ``include_asleep=True``, which is how a
        script finds the apps to push::

            for contact in registrar.lookup(aor, include_asleep=True):
                if contact.asleep:
                    wake(contact.push["provider"], contact.push["prid"])

        Returns only UE-side bindings (``kind == "ue"``).  AS-side
        capability records — captured via :meth:`save_as_contact` —
        are excluded so a misrouted MT INVITE never goes to an AS
        (TS 24.229 §5.4.2.1.2).  See :func:`registrar.reginfo_xml` for
        the merged view that surfaces AS feature tags.

        If the URI is an alias of an IMS implicit registration set,
        resolves to the primary's contacts (matching production
        ``registrar.lookup`` behaviour).

        Args:
            uri: AoR as string or :class:`SipUri`.
            include_asleep: Also return asleep push bindings.

        Returns:
            List of UE-side :class:`Contact` objects sorted by q-value
            (descending).  Empty list if no UE contacts registered.
        """
        key = self._resolve_alias(self._normalize_aor(str(uri)))
        contacts = [
            c for c in self._store.get(key, [])
            if getattr(c, "kind", "ue") == "ue"
            and (include_asleep or not self.is_asleep(c))
        ]
        return sorted(contacts, key=lambda c: c.q, reverse=True)

    def lookup_contact(self, uri: Union[str, SipUri]) -> list[Contact]:
        """Reverse lookup by **Contact** URI.

        :meth:`lookup` resolves a *logical* address (``user@domain``);
        this resolves a *physical* one — it returns every registered
        UE-side binding whose stored Contact matches ``uri`` (user, host
        compared case-insensitively, and port; URI parameters and default
        ports are ignored). siphon answers it from an index, so its cost
        does not grow with the number of registrations.

        Use it on the terminating edge when the only thing you have is
        the contact. A common case: a PBX in front of siphon retargets
        the INVITE straight at the cached Contact and loose-routes it
        back, so ``call.ruri`` is the contact
        (``sip:1001@203.0.113.7:17514``), not the registration AoR
        (``sip:1001@pbx.example``). ``lookup()`` keys on the AoR and
        misses; ``lookup_contact()`` matches the binding regardless of
        the AoR domain::

            @b2bua.on_invite
            def route(call):
                if not registrar.lookup_contact(str(call.ruri)):
                    call.reject(404, "No extension Found")
                    return
                call.dial(str(call.ruri))

        Args:
            uri: Contact URI as string or :class:`SipUri`.

        Returns:
            List of matching UE-side :class:`Contact` objects sorted by
            q-value (descending). AS-side capability records are
            excluded, matching :meth:`lookup`. Empty list if no binding
            has that contact.
        """
        def device(text: str) -> str:
            # Mirrors `same_contact` in src/registrar/mod.rs: scheme, user and
            # host (case-insensitively) and port, a missing port equal to the
            # scheme's default. The AoR key folds exactly those.
            return self._normalize_aor(text)

        target = device(str(uri))
        matches = [
            c
            for contacts in self._store.values()
            for c in contacts
            if getattr(c, "kind", "ue") == "ue"
            and device(str(c.uri)) == target
            and not self.is_asleep(c)
        ]
        return sorted(matches, key=lambda c: c.q, reverse=True)

    def save_as_contact(
        self,
        aor: Union[str, SipUri],
        reply: Any,
        expires_secs: Optional[int] = None,
    ) -> bool:
        """Save AS-side capability contacts from a 3PR 200 OK
        (3GPP TS 24.229 §5.4.2.1.2).

        The S-CSCF runs iFC, fires a third-party REGISTER at each
        matched AS, and receives a 200 OK whose ``Contact:`` header
        carries the AS's URI plus RFC 3840 feature tags
        (``+g.3gpp.smsip``, ``+g.3gpp.icsi-ref``, …).  Calling this from
        ``@proxy.on_reply`` (or after a
        ``proxy.send_request(..., wait_for_response=True)``) caches
        every such Contact alongside the UE's own bindings so the next
        reg-event NOTIFY surfaces them to watchers.

        AS contacts are stored with ``kind="as"`` and **excluded** from
        :meth:`lookup` — they only exist to be advertised in reg-event
        NOTIFY bodies (no MT INVITE ever routes to them).

        Args:
            aor: IMPU the AS responded for.
            reply: 200 OK from the AS.  Its ``Contact:`` headers are
                walked; ``+sip.instance`` / ``reg-id`` are NOT broken
                out (no GRUU semantic on the AS side).
            expires_secs: lifetime for the cached AS contact.  When
                ``None``, falls back to the reply's ``Expires`` header
                (raises ``ValueError`` if absent).

        Returns:
            ``True`` if at least one Contact was stored; ``False`` if
            the reply had no Contact headers, or the AoR has no UE-side
            binding (the registrar refuses to store an AS capability
            record against an unregistered user).

        Example::

            @proxy.on_reply
            def on_reply(request, reply):
                if request.method == "REGISTER" and reply.status_code == 200:
                    registrar.save_as_contact(str(request.to_uri), reply)
                reply.relay()
        """
        # Lifetime: explicit arg wins, else fall back to the reply's
        # Expires header.
        if expires_secs is None:
            if hasattr(reply, "get_header"):
                raw = reply.get_header("Expires")
            else:
                raw = None
            if raw is None:
                raise ValueError(
                    "save_as_contact: pass expires_secs= explicitly or "
                    "include an Expires header on the AS's 200 OK"
                )
            expires_secs = int(raw)

        key = self._resolve_alias(self._normalize_aor(str(aor)))
        contacts = self._store.get(key, [])
        has_ue = any(
            getattr(c, "kind", "ue") == "ue" for c in contacts
        )
        if not has_ue:
            return False

        # Walk every Contact header on the reply.  The mock keeps a
        # very simple structure — single Contact value, no NameAddr
        # parsing — so script tests should pass the AS URI directly via
        # a Contact header on the synthesized reply.
        if not hasattr(reply, "get_header"):
            return False
        contact_raw = reply.get_header("Contact")
        if contact_raw is None:
            return False

        # Minimal Contact parser sufficient for the mock: strip angle
        # brackets, split on ';' to collect params.
        raw = contact_raw.strip()
        if "<" in raw and ">" in raw:
            uri_part = raw.split("<", 1)[1].split(">", 1)[0]
            after = raw.split(">", 1)[1]
        else:
            head = raw.split(";", 1)
            uri_part = head[0].strip()
            after = ";" + head[1] if len(head) > 1 else ""
        params: list = []
        for chunk in after.split(";"):
            chunk = chunk.strip()
            if not chunk:
                continue
            if "=" in chunk:
                name, value = chunk.split("=", 1)
                name = name.strip().lower()
                if name in ("tag", "q", "expires"):
                    continue
                params.append((name, value.strip()))
            else:
                name = chunk.lower()
                if name in ("tag", "q", "expires"):
                    continue
                params.append((name, None))

        # Replace any AS contact with the same URI; never collide with
        # a UE contact even if URIs happen to match.
        retained = [
            c for c in contacts
            if not (getattr(c, "kind", "ue") == "as" and c.uri == uri_part)
        ]
        retained.append(Contact(uri=uri_part, expires=int(expires_secs)))
        retained[-1].kind = "as"
        retained[-1].params = params
        self._store[key] = retained
        return True

    def lookup_by_token(self, token: str) -> Optional[Contact]:
        """Resolve an opaque flow-token previously attached via
        ``registrar.save(flow_token=...)`` to its bound contact.

        Returns ``None`` when the token is unknown, the binding has
        expired, or no contact in the resolved AoR carries this token.

        Used by P-CSCF MT routing (RFC 3327 §5 / TS 24.229 §5.2.7.2):
        the proxy advertised a Path URI of the form
        ``<sip:TOKEN@pcscf;lr>``; on the MT request, after
        ``loose_route()`` consumed that Route,
        ``request.consumed_route_user`` exposes the token and this
        method resolves it back to the binding so the script can call
        ``request.relay(flow=binding.flow)``.

        Args:
            token: Opaque token previously passed to
                ``registrar.save(flow_token=...)``.

        Returns:
            The matching :class:`Contact` (with ``.flow`` populated)
            or ``None``.
        """
        aor = self._tokens.get(token)
        if aor is None:
            return None
        for contact in self._store.get(aor, []):
            if contact.flow_token == token and not self.is_asleep(contact):
                return contact
        return None

    def is_registered(self, uri: Union[str, SipUri]) -> bool:
        """Check if a URI has any registered UE-side contacts.

        Mirrors the Rust-side semantic — AS capability records don't
        register a user.

        Args:
            uri: AoR as string or :class:`SipUri`.
        """
        return len(self.lookup(uri)) > 0

    def is_registered_contact(self, uri: Union[str, SipUri]) -> bool:
        """Whether any registered binding has a **Contact** URI matching ``uri``.

        Contact-keyed twin of :meth:`is_registered`; see
        :meth:`lookup_contact` for when the terminating edge needs to
        match on the contact rather than the AoR.

        Args:
            uri: Contact URI as string or :class:`SipUri`.
        """
        return len(self.lookup_contact(uri)) > 0

    async def aor_count(self) -> int:
        """Number of currently registered AoRs across the deployment.

        Async — when a persistent backend (Redis, Postgres) is configured
        the Rust implementation queries the backend so the count is
        authoritative across all siphon instances sharing it.  Without a
        backend it returns the local in-memory count.

        The mock simply counts the in-memory store.

        Returns:
            Number of distinct AoRs that currently have at least one
            non-expired contact binding.

        Example::

            from siphon import registrar, metrics, timer

            gauge = metrics.gauge("siphon_aors_registered",
                                  "Currently registered AoRs")

            @timer.every(seconds=15)
            async def publish_aor_count():
                gauge.set(await registrar.aor_count())
        """
        return sum(1 for contacts in self._store.values() if contacts)

    def expire(self, uri: Union[str, SipUri]) -> None:
        """Force-expire all contacts for a URI.

        Args:
            uri: AoR to expire.
        """
        primary = self._resolve_alias(self._normalize_aor(str(uri)))
        self._store.pop(primary, None)
        self._associated_uris.pop(primary, None)
        self._service_routes.pop(primary, None)
        self._asserted_identities.pop(primary, None)
        # Drop alias entries pointing at this primary.
        self._aliases = {k: v for k, v in self._aliases.items() if v != primary}

    def remove(self, uri: Union[str, SipUri]) -> None:
        """Remove all contacts for a URI (deregistration).

        Alias for :meth:`expire` -- used from RTR handlers.

        Args:
            uri: AoR to remove.
        """
        self.expire(uri)

    def remove_contact(
        self,
        aor: Union[str, SipUri],
        contact: Union[str, SipUri, Contact],
    ) -> bool:
        """Remove one binding of an AoR, leaving its other contacts registered.

        For a reg-event NOTIFY (RFC 3680) or a Cx RTR that ends one contact
        of a multi-contact AoR, where :meth:`remove` would drop them all.
        Covers bindings stored by :meth:`save` and :meth:`save_proxy` alike.

        ``contact`` matches a UE binding the way a REGISTER's ``expires=0``
        matches the binding it removes: by the stored Contact URI, angle
        brackets allowed, so the ``contact.uri`` a :meth:`lookup` reported
        always matches. AS capability records are never matched. The removal
        is written through to the registrar backend and fires
        ``@registrar.on_change`` with ``"deregistered"``. Removing the last
        binding removes the AoR as :meth:`remove` does, its AS records,
        Service-Route, P-Asserted-Identity, P-Associated-URI and aliases with
        it::

            # a reg-event NOTIFY reports one <contact state="terminated">
            if not registrar.remove_contact(aor, contact_uri):
                log.warn(f"no binding of {aor} at {contact_uri}")

        Args:
            aor: The AoR (or one of its implicit-set aliases).
            contact: The Contact URI to remove, as string, :class:`SipUri` or
                a :class:`Contact` from :meth:`lookup`.

        Returns:
            ``True`` when a binding was removed, ``False`` when none matched.
        """
        def bare(text: str) -> str:
            return str(text).strip().lstrip("<").rstrip(">")

        primary = self._resolve_alias(self._normalize_aor(str(aor)))
        held = self._store.get(primary)
        if not held:
            return False
        target = bare(getattr(contact, "uri", contact))
        kept = [
            c for c in held
            if getattr(c, "kind", "ue") != "ue" or bare(c.uri) != target
        ]
        if len(kept) == len(held):
            return False
        removed = [c for c in held if c not in kept]
        for gone in removed:
            token = getattr(gone, "flow_token", None)
            if token is not None:
                self._tokens.pop(token, None)
        if not any(getattr(c, "kind", "ue") == "ue" for c in kept):
            self.expire(primary)
        else:
            self._store[primary] = kept
        self._fire_on_change(primary, "deregistered")
        return True

    async def network_deregister(
        self,
        aor: Union[str, SipUri],
        source: Optional[tuple[str, int]] = None,
        reason: str = "network-initiated",
    ) -> int:
        """End a registration on the network's word, as a P-CSCF does when it
        learns the UE's access is gone (3GPP TS 24.229 clause 5.2.8), e.g. the
        PCF terminating the AF session of the UE's signalling path.

        Each UE binding of ``aor`` registered from ``source`` (``(ip, port)``),
        or every one when ``source`` is ``None``, goes: siphon de-registers a
        ``save_proxy()`` binding at the S-CSCF with a REGISTER (``Expires: 0``)
        over its Service-Route, fires ``@registrar.on_change`` with
        ``"deregistered"`` and shortens or removes the UE's security
        associations. The mock removes the bindings and records each in
        :attr:`network_deregistrations`::

            gone = await registrar.network_deregister(aor, (ip, port), "access lost")

        Returns:
            How many bindings were de-registered.
        """
        wanted = None
        if source is not None:
            ipaddress.ip_address(source[0])
            wanted = f"{source[0]}:{source[1]}"
        primary = self._resolve_alias(self._normalize_aor(str(aor)))
        doomed = [
            c for c in self._store.get(primary, [])
            if getattr(c, "kind", "ue") == "ue"
            and (wanted is None
                 or str(getattr(getattr(c, "flow", None), "remote_addr", "")) == wanted)
        ]
        for contact in doomed:
            self.remove_contact(primary, contact)
            self.network_deregistrations.append((primary, str(contact.uri), reason))
        return len(doomed)

    def save_pending(self, request: Any) -> None:
        """Save contacts in pending state (IMS: awaiting SAR confirmation).

        Every Contact is parsed before any is stored; one that cannot be
        parsed stores nothing and raises ``ValueError``.

        Args:
            request: The REGISTER request to extract contacts from.

        Raises:
            ValueError: A Contact entry cannot be parsed.
        """
        entries = [
            entry.strip()
            for value in _header_values(request, "Contact")
            for entry in _split_outside_quotes(value, ",")
            if entry.strip()
        ]
        for entry in entries:
            if entry != "*" and _parse_contact(entry) is None:
                raise ValueError(f"save_pending: unparsable Contact {entry!r}")
        self.save(request)

    def confirm_pending(self, uri: Union[str, SipUri]) -> None:
        """Confirm pending contacts (IMS: SAR succeeded).

        Args:
            uri: AoR to confirm.
        """
        pass  # In mock, save_pending already saves as active

    def asserted_identity(self, uri: Union[str, SipUri]) -> Optional[str]:
        """Look up stored P-Asserted-Identity for a URI.

        Returns:
            Identity string if stored, otherwise ``None``.
        """
        return self._asserted_identities.get(str(uri))

    def set_asserted_identity(self, aor: str, identity: str) -> None:
        """Store P-Asserted-Identity for an AoR (test helper).

        Args:
            aor: Address-of-record.
            identity: P-Asserted-Identity value.
        """
        self._asserted_identities[aor] = identity

    def set_service_routes(self, aor: str, routes: list[str]) -> None:
        """Store Service-Route headers for an AoR (RFC 3608).

        Called after SAR success in the S-CSCF to record the routes that
        subsequent requests from this UE should traverse.

        Args:
            aor: Address-of-record string.
            routes: List of Route URI strings.
        """
        if routes:
            self._service_routes[str(aor)] = list(routes)
        else:
            self._service_routes.pop(str(aor), None)

    def service_route(self, uri: Union[str, SipUri]) -> list[str]:
        """Get stored Service-Route headers for a URI (RFC 3608).

        Args:
            uri: AoR as string or :class:`SipUri`.

        Returns:
            List of Route URI strings, or empty list.
        """
        return list(self._service_routes.get(str(uri), []))

    def set_associated_uris(self, aor: str, uris: list[str]) -> None:
        """Store P-Associated-URI list for an AoR and rebuild the
        derived alias index.

        Each URI in ``uris`` becomes an alias of ``aor``, so subsequent
        ``registrar.lookup(alias)`` / ``registrar.is_registered(alias)``
        calls resolve to ``aor``'s contacts.  Empty list clears both the
        AU list and every alias entry pointing at this primary.

        Args:
            aor: Address-of-record string (or any alias of it — the
                call is resolved to the primary).
            uris: List of P-Associated-URI strings.
        """
        primary = self._resolve_alias(self._normalize_aor(str(aor)))
        # Drop existing alias entries pointing at this primary.
        self._aliases = {k: v for k, v in self._aliases.items() if v != primary}
        # Re-install one entry per URI in the new list (skip self-aliases).
        for uri in uris or []:
            alias = self._normalize_aor(uri)
            if alias != primary:
                self._aliases[alias] = primary
        if uris:
            self._associated_uris[primary] = list(uris)
        else:
            self._associated_uris.pop(primary, None)

    def associated_uris(self, uri: Union[str, SipUri]) -> list[str]:
        """Get stored P-Associated-URI list for a URI.

        Args:
            uri: AoR as string or :class:`SipUri`.

        Returns:
            List of P-Associated-URI strings, or empty list.
        """
        return list(self._associated_uris.get(str(uri), []))

    @staticmethod
    def on_change(fn: Callable) -> Callable:
        """Register a handler for registration state changes.

        The handler receives ``(aor, event_type, contacts)`` where:
          - ``aor``: str — Address of Record
          - ``event_type``: str — ``"registered"``, ``"refreshed"``,
            ``"deregistered"``, ``"expired"``, or ``"snapshot"``
          - ``contacts``: list[Contact] — current contact bindings

        A handler that also takes a ``sequence`` keyword (named, or through
        ``**kwargs``) is passed it: a per-process number, one higher on every
        change, the same number the control plane's ``RegistrationChanged``
        carries as ``seq``. Handlers can overlap (one still running past the
        engine's 10 s event-handler window), so a script mirroring state keeps
        the highest number per AoR. A three-argument handler is called as
        before. The number restarts with the process; see
        ``registrar.instance_epoch``::

            @registrar.on_change
            def on_reg_change(aor, event_type, contacts, sequence=None):
                ...

        ``"snapshot"`` is not a change: when the handler fell so far behind
        the registrar that events were lost (a registration storm against a
        slow handler), siphon re-reports every registered AoR with its current
        contacts under ``"snapshot"``, so a script that keeps its own copy is
        whole again. An AoR whose bindings went away among the lost events is
        not in the snapshot. A handler that only reacts to changes can ignore
        it.

        Usage::

            @registrar.on_change
            def on_reg_change(aor, event_type, contacts):
                ...
        """
        is_async = asyncio.iscoroutinefunction(fn)
        _registry.register("registrar.on_change", None, fn, is_async)
        return fn

    def reginfo_xml(self, aor: str, state: str = "full",
                    version: int = 0, include_as_contacts: bool = False) -> str:
        """Generate RFC 3680 reginfo XML for an AoR.

        Returns the XML document as a string.  Lists what the **user**
        registered: AS-side capability records (from
        :meth:`save_as_contact`) are excluded by default, because RFC 3680
        §5.2 defines ``<contact>`` as a contact registered for the address
        of record and an AS that answered a third-party REGISTER has not
        registered one (TS 24.229 §5.4.1.7).  Emitting them showed the UE
        contacts against its own IMPU that it never created.  The
        iFC-matched capability set reaches the UE through RFC 6809
        ``Feature-Caps`` on the REGISTER 200 OK instead.

        Registration state is ``"active"`` when at least one UE-side
        contact exists, otherwise ``"terminated"`` (AS-only AoRs don't
        register a user).

        Args:
            aor: Address of Record (e.g. ``"sip:alice@example.com"``).
            state: ``"full"`` or ``"partial"`` (default ``"full"``).
            version: reginfo version counter (default 0).
            include_as_contacts: also emit AS capability records as
                ``<contact>`` elements, with their RFC 3840 feature tags as
                ``<unknown-param>`` children (RFC 3680 §5.3.2).  Default
                ``False`` — only for a watcher known to want them, never
                for a UE.

        Returns:
            XML string conforming to RFC 3680.
        """
        contacts = self._store.get(aor, [])
        has_ue = any(getattr(c, "kind", "ue") == "ue" for c in contacts)
        reg_state = "active" if has_ue else "terminated"

        def _xml_escape(value: str) -> str:
            return (
                value.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace('"', "&quot;")
                .replace("'", "&apos;")
            )

        contacts_xml = ""
        # UE-first then AS, each sorted by q descending.
        ue = [c for c in contacts if getattr(c, "kind", "ue") == "ue"]
        as_ = [c for c in contacts if getattr(c, "kind", "ue") == "as"]
        ue.sort(key=lambda c: c.q, reverse=True)
        as_.sort(key=lambda c: c.q, reverse=True)
        if not include_as_contacts:
            as_ = []
        for contact in (*ue, *as_):
            params_xml = ""
            for name, value in getattr(contact, "params", []) or []:
                if value is None:
                    params_xml += (
                        f'        <unknown-param name="{_xml_escape(name)}"/>\n'
                    )
                else:
                    params_xml += (
                        f'        <unknown-param name="{_xml_escape(name)}">'
                        f'{_xml_escape(value)}</unknown-param>\n'
                    )
            contacts_xml += (
                f'      <contact id="c-{hash(contact.uri) & 0xFFFF:04x}" '
                f'state="active" event="registered">\n'
                f'        <uri>{_xml_escape(contact.uri)}</uri>\n'
                f'{params_xml}'
                f'      </contact>\n'
            )

        return (
            f'<?xml version="1.0"?>\n'
            f'<reginfo xmlns="urn:ietf:params:xml:ns:reginfo" '
            f'version="{version}" state="{state}">\n'
            f'  <registration aor="{aor}" state="{reg_state}">\n'
            f'{contacts_xml}'
            f'  </registration>\n'
            f'</reginfo>\n'
        )

    # -- Test helpers ----------------------------------------------------------

    def add_contact(self, aor: str, contact: Contact) -> None:
        """Add a contact binding directly (test helper).

        Args:
            aor: Address-of-record string (e.g. ``"sip:alice@example.com"``).
            contact: :class:`Contact` object to register.
        """
        self._store.setdefault(aor, []).append(contact)

    def clear(self) -> None:
        """Remove all registrations and restore the default limits (test helper)."""
        aors = list(self._store.keys())
        self._store.clear()
        self._asserted_identities.clear()
        self._service_routes.clear()
        self._associated_uris.clear()
        self._aliases.clear()
        self._tokens.clear()
        self.configure(**_REGISTRAR_DEFAULTS)
        self._push_providers = None
        self._push_max_expires = 604800
        for aor in aors:
            self._fire_on_change(aor, "deregistered")

    @staticmethod
    def _exchange_of(request: Any) -> Optional[Any]:
        """The :class:`RegisterExchange` a ``save()`` of ``request`` hands the
        ``on_change`` handlers: its ``wire`` as the request, and no response
        (the mock does not build one). ``None`` for a request without ``wire``."""
        from siphon_sdk.types import RegisterExchange

        wire = getattr(request, "wire", None)
        return RegisterExchange(wire) if wire is not None else None

    def _fire_on_change(
        self, aor: str, event_type: str, exchange: Optional[Any] = None
    ) -> None:
        """Invoke all on_change handlers registered via decorator.

        Handles both sync and async handlers — async ones are driven on a
        per-call event loop so callers don't need to maintain one (matches
        how the harness drives ``@proxy.on_request`` async handlers).

        A handler that names an ``exchange`` parameter is passed ``exchange``
        (``None`` where no REGISTER is behind the change); every other handler
        is called as it always was.
        """
        contacts = self._store.get(aor, [])
        self._sequence += 1
        for _, fn, is_async, _meta in _registry.handlers.get("registrar.on_change", []):
            keywords = {"sequence": self._sequence} if _takes_sequence(fn) else {}
            if _takes_exchange(fn):
                keywords["exchange"] = exchange
            if is_async:
                _run_async(fn(aor, event_type, contacts, **keywords))
            else:
                fn(aor, event_type, contacts, **keywords)


# ---------------------------------------------------------------------------
# Auth namespace
# ---------------------------------------------------------------------------


def _record_verified(target: Any, username: Optional[str]) -> None:
    """Record a verified digest the way siphon does: ``auth_user`` (which the
    script may rewrite) and, on a Request, ``auth_username`` (which it cannot,
    and which ``registrar.save()`` keeps on the binding)."""
    target.auth_user = username
    if hasattr(target, "_auth_username"):
        target._auth_username = username

class MockAuth:
    """Mock authentication namespace.

    Control auth behavior in tests::

        from siphon import auth
        auth._allow = True   # all auth checks pass
        auth._allow = False  # all auth checks fail (challenge sent)
    """

    def __init__(self) -> None:
        self._allow: bool = False
        self._credentials: dict[str, dict[str, str]] = {}
        # Seconds a minted nonce stays valid, mirroring the engine's
        # `auth.nonce_ttl_secs` default. Tests override it to exercise expiry
        # without sleeping.
        self._nonce_ttl_secs: int = 300

    def generate_nonce(self) -> str:
        """Mint a digest challenge nonce.

        Shape is ``{unix_seconds:016x}.{tag}``, matching the engine, which
        embeds the timestamp rather than storing it so any instance in a fleet
        can reject a stale nonce without shared state.

        A script that builds its own ``WWW-Authenticate`` /
        ``Proxy-Authenticate`` header — because it verifies credentials itself
        rather than through a configured backend — mints the nonce here::

            nonce = auth.generate_nonce()
            request.set_reply_header(
                "WWW-Authenticate",
                f'Digest realm="{realm}", nonce="{nonce}", algorithm=MD5, qop="auth"',
            )
            request.reply(401, "Unauthorized")

        The mock uses a random tag (the engine does too when no
        ``auth.nonce_secret`` is configured); it does not compute the HMAC
        variant, so a mock-minted nonce is not interchangeable with a real one.
        """
        return f"{int(time.time()):016x}.{uuid.uuid4().hex}"

    def validate_nonce(self, nonce: str) -> bool:
        """Whether ``nonce`` is well-formed and still fresh.

        Mirrors the engine's freshness rules: a well-formed
        ``{timestamp}.{tag}``, no older than the TTL, and not implausibly
        future-dated (60 s of clock skew allowed).  This is what bounds replay
        of a captured ``Authorization`` for a script doing its own digest
        check::

            if not auth.validate_nonce(nonce_from_the_header):
                await auth.require_www_digest(request, realm)   # stale — re-challenge
                return

        The mock checks freshness only — it has no shared secret, so it cannot
        verify the engine's HMAC tag.
        """
        timestamp_hex, separator, _tag = nonce.partition(".")
        if not separator:
            return False
        try:
            timestamp = int(timestamp_hex, 16)
        except ValueError:
            return False

        now = int(time.time())
        if now - timestamp > self._nonce_ttl_secs:
            return False
        if timestamp - now > 60:  # clock skew
            return False
        return True

    def add_user(self, realm: str, username: str, password: str) -> None:
        """Add credentials for testing (test helper).

        Args:
            realm: Auth realm (e.g. ``"example.com"``).
            username: Username.
            password: Password.
        """
        self._credentials.setdefault(realm, {})[username] = password

    @staticmethod
    def _challenge(target: Any, code: int, reason: str) -> None:
        """Arm the challenge response on whichever object was passed.

        A ``Request`` replies; a B2BUA ``Call`` has no ``reply()`` — its
        deferred reject is what the dispatcher turns into the 401/407 on the
        A-leg, so the caller never reaches a B-leg.
        """
        reply = getattr(target, "reply", None)
        if callable(reply):
            reply(code, reason)
            return
        reject = getattr(target, "reject", None)
        if callable(reject):
            reject(code, reason)
            return
        raise TypeError(
            "auth digest methods take a Request (@proxy.on_request) or a Call "
            "(@b2bua.on_invite)"
        )

    def require_www_digest(self, target: Any, realm: Optional[str] = None,
                           password: Optional[str] = None,
                           ha1: Optional[str] = None) -> bool:
        """Challenge with 401 WWW-Authenticate, or verify existing credentials.

        If credentials are valid: sets ``target.auth_user``, returns ``True``.
        Otherwise: arms a 401 response, returns ``False``.

        Args:
            target: The SIP ``Request`` (``@proxy.on_request``) or B2BUA
                ``Call`` (``@b2bua.on_invite``).
            realm: Auth realm (e.g. ``"example.com"``).
            password: Verify against this plaintext secret instead of the
                configured backend.  Mutually exclusive with ``ha1``.
            ha1: Verify against this already-computed H(A1) instead of the
                configured backend.  Mutually exclusive with ``password``.

        Returns:
            ``True`` if authenticated, ``False`` if challenge was sent.
        """

        # Validated at the call, as siphon does: the kwargs are resolved before
        # the future is built, so supplying both raises where you called it.
        self._resolve_supplied(password, ha1)

        async def _run():
            return self._digest_verdict(
                target, "Authorization", 401, "Unauthorized", realm, password, ha1
            )

        return _run()

    def _digest_verdict(self, target: Any, header_name: str, code: int, reason: str,
                        realm: Optional[str], password: Optional[str],
                        ha1: Optional[str]) -> bool:
        """The digest decision itself, with no awaiting.

        Shared so a method that is awaitable in siphon and one that is not can
        both reach it. ``require_aka_digest`` is the second kind — local
        Milenage, no I/O, so siphon never made it awaitable — and it used to
        delegate to ``require_www_digest``. Once that returned a coroutine the
        delegation silently authenticated everyone, because a coroutine is
        truthy and ``if not auth.require_aka_digest(...)`` was therefore never
        taken.
        """
        if password is not None or ha1 is not None:
            return self._challenge_with_supplied(
                target, header_name, code, reason, realm, password, ha1
            )
        if self._allow:
            # Derive auth_user from From URI when auto-allowing.
            user = getattr(target.from_uri, "user", None) if target.from_uri else None
            _record_verified(target, user or "mock_user")
            return True
        # Check if the message carries an Authorization header
        auth_header = target.get_header(header_name)
        if auth_header and self._check_auth(auth_header, realm):
            _record_verified(target, self._extract_username(auth_header))
            return True
        self._challenge(target, code, reason)
        return False

    def _challenge_with_supplied(self, target: Any, header_name: str,
                                 code: int, reason: str,
                                 realm: Optional[str],
                                 password: Optional[str],
                                 ha1: Optional[str]) -> bool:
        """Verify against a script-supplied credential, else arm the challenge.

        The shared tail of ``require_www_digest`` / ``require_proxy_digest``
        when the script passed ``password=`` / ``ha1=``.  Unlike the backend
        path it never consults ``_allow``: the script handed over a credential
        to check, so a wrong one has to be refused or the test proves nothing.
        """
        auth_header = target.get_header(header_name)
        if auth_header is not None and self._verify_supplied(
            target, auth_header, realm, password, ha1
        ):
            _record_verified(target, self._extract_username(auth_header))
            return True
        self._challenge(target, code, reason)
        return False

    def require_proxy_digest(self, target: Any,
                             realm: Optional[str] = None,
                             password: Optional[str] = None,
                             ha1: Optional[str] = None) -> bool:
        """Challenge with 407 Proxy-Authenticate.

        Same as :meth:`require_www_digest` but uses 407.  This is the challenge
        an INVITE normally gets, including from a B2BUA authenticating its own
        A-leg::

            @b2bua.on_invite
            async def new_call(call):
                if not await auth.require_proxy_digest(call, realm="example.com"):
                    return          # 407 armed; siphon answers the A-leg
                call.dial(call.ruri)

        Args:
            target: The SIP ``Request`` or B2BUA ``Call``.
            realm: Auth realm.
            password: Verify against this plaintext secret instead of the
                configured backend.  Mutually exclusive with ``ha1``.
            ha1: Verify against this already-computed H(A1) instead of the
                configured backend.  Mutually exclusive with ``password``.
        """

        # Validated at the call, as siphon does: the kwargs are resolved before
        # the future is built, so supplying both raises where you called it.
        self._resolve_supplied(password, ha1)

        async def _run():
            if password is not None or ha1 is not None:
                return self._challenge_with_supplied(
                    target, "Proxy-Authorization", 407,
                    "Proxy Authentication Required", realm, password, ha1,
                )
            if self._allow:
                user = getattr(target.from_uri, "user", None) if target.from_uri else None
                _record_verified(target, user or "mock_user")
                return True
            auth_header = target.get_header("Proxy-Authorization")
            if auth_header and self._check_auth(auth_header, realm):
                _record_verified(target, self._extract_username(auth_header))
                return True
            self._challenge(target, 407, "Proxy Authentication Required")
            return False

        return _run()

    def require_digest(self, target: Any,
                       realm: Optional[str] = None,
                       password: Optional[str] = None,
                       ha1: Optional[str] = None) -> bool:
        """Convenience alias for :meth:`require_www_digest`."""

        async def _run():
            return await self.require_www_digest(target, realm=realm, password=password, ha1=ha1)

        return _run()

    def require_ims_digest(self, request: Any,
                          realm: Optional[str] = None,
                          server_name: Optional[str] = None,
                          nonce_lifetime: int = 3600) -> bool:
        """IMS authentication via Diameter Cx MAR/MAA: IMS AKA or SIP Digest.

        Sends a Multimedia-Auth-Request to the HSS the Cx route names and uses
        what it returns to challenge or verify the UE. The mock has no HSS, so
        it checks the request against the test's users.

        In siphon the mechanism is the one TS 24.229 clause 5.4.1.1 selects
        from the REGISTER:

        - ``integrity-protected`` ``yes`` or ``no``: asks the HSS for
          ``Digest-AKAv1-MD5`` and challenges with ``AKAv1-MD5``;
        - ``tls-pending``, ``tls-yes``, ``ip-assoc-pending`` or
          ``ip-assoc-yes``: asks for ``SIP Digest`` and challenges with
          ``Digest``;
        - an Authorization header without the parameter: asks for ``Unknown``
          and challenges in the scheme the HSS answers with;
        - no Authorization header and a P-Access-Network-Info with
          ``network-provided`` naming a non-3GPP access: ``SIP Digest``;
        - no Authorization header otherwise: ``Unknown``;
        - ``tls-connected`` or ``auth-done``: refused with 403, the HSS is
          not asked.

        A REGISTER that answers a challenge siphon issued is handled under the
        mechanism of that challenge. So IMS AKA needs a P-CSCF that calls
        :meth:`stamp_integrity_protected` on every REGISTER.

        For SIP Digest (TS 33.203 Annex N) the HSS returns H(A1) and the 401
        carries one ``Digest`` challenge per algorithm it sent a hash for,
        SHA-256 before MD5, with a nonce siphon generates, the realm of the
        HSS and ``qop="auth"``. A response that verifies sets
        ``Authentication-Info`` (``qop``, ``rspauth``, ``cnonce``, ``nc``) on
        the 200. The nonce then stays valid for ``nonce_lifetime`` seconds as
        long as each REGISTER raises ``nc``. A response that does not verify
        is refused with 403. One under an expired nonce, or with an ``nc``
        that is not higher than the last, is challenged again with
        ``stale=true``.

        The request names the public user identity of the To header (TS
        24.229 clause 5.4.1.2.1). A successful answer in another scheme than
        the one named, or without the vector or the H(A1) of its scheme, is
        not turned into a challenge.

        Args:
            request: The REGISTER.
            realm: Digest realm of an IMS AKA challenge. A SIP Digest
                challenge carries the realm of the HSS.
            server_name: This S-CSCF's SIP URI, sent as Server-Name. The MAR
                requires it (TS 29.229 clause 6.1.7), so pass the URI given to
                ``diameter.cx_sar``. The mock accepts and ignores it.
            nonce_lifetime: Seconds a SIP Digest nonce stays valid after a
                response under it verified. The mock accepts and ignores it.

        Takes a ``Request`` only — unlike :meth:`require_www_digest` /
        :meth:`require_proxy_digest`, IMS and AKA digest are REGISTER-time
        procedures and REGISTER never reaches the B2BUA path, so the engine
        does not accept a ``Call`` here either.

        Returns:
            ``True`` if credentials are valid, ``False`` if a 401 challenge was
            sent or a 403 was set.

        Raises:
            RuntimeError: in siphon, when no Diameter connection is available,
                the request got no answer, or the answer carries another
                authentication scheme than the one asked for or nothing to
                challenge with.
        """

        # Raised at the call, as siphon does: PyO3 refuses a Call when it
        # extracts the argument, before any future exists.
        self._reject_call_target(request, "require_ims_digest")

        async def _run():
            return await self.require_www_digest(request, realm=realm)

        return _run()

    def require_aka_digest(self, request: Any,
                           realm: Optional[str] = None) -> bool:
        """IMS AKA digest authentication using local Milenage credentials.

        Uses locally-configured K/OP/AMF credentials (from ``auth.aka_credentials``
        in siphon.yaml) to generate AKA authentication vectors — no Diameter HSS
        connection needed. The nonce contains base64(RAND || AUTN) per 3GPP TS 33.203.

        The 401 carries ``ck=`` and ``ik=`` in ``WWW-Authenticate``, exactly as
        the HSS path does, so a P-CSCF in front can set up the IPsec SAs.  That
        P-CSCF must strip them with ``reply.take_av()`` before relaying the 401
        to the UE.

        Each subscriber has its own SQN, starting at the credential's optional
        ``sqn`` (12 hex chars, default ``000000000001``) and advancing with every
        challenge (TS 33.102 annex C). An ``Authorization`` carrying ``auts=``
        (the UE found the SQN out of range) is checked against the RAND of the
        challenge it answers: a valid MAC-S re-bases the SQN and a fresh 401
        goes out, an invalid one is answered 403 (TS 33.102 6.3.5). The mock
        does not model SQN or AUTS.

        Example::

            if not auth.require_aka_digest(request, realm="ims.test"):
                log.info("sent 401 AKA challenge")
                return

        Takes a ``Request`` only, for the same reason as
        :meth:`require_ims_digest`.

        Returns:
            ``True`` if credentials are valid, ``False`` if a 401 or 403 was set.
        """
        self._reject_call_target(request, "require_aka_digest")
        # Not awaitable in siphon (local Milenage, no I/O), so it must not
        # return a coroutine here either.
        return self._digest_verdict(
            request, "Authorization", 401, "Unauthorized", realm, None, None
        )

    def stamp_integrity_protected(self, request: Any) -> Optional[str]:
        """P-CSCF: stamp ``integrity-protected`` into every ``Authorization`` header.

        3GPP TS 24.229 has the P-CSCF tell the S-CSCF whether a REGISTER came
        in over the IPsec SA it set up with the UE, by writing
        ``integrity-protected`` into the ``Authorization`` header.  The S-CSCF
        then accepts a protected re-/de-REGISTER of a registered user without
        a new AKA challenge (:meth:`verify_integrity_protected`).  So the
        P-CSCF writes it on every REGISTER, overwriting whatever the UE sent:
        a ``"yes"`` the UE forged is replaced, never passed through.

        Each header gets ``"yes"`` only when the request arrived over an SA
        (:attr:`Request.matched_sa`) **and** that SA was negotiated for the
        header's ``username``, i.e. the private identity (IMPI) of the
        REGISTER whose 401 keyed the SA.  Anything else gets ``"no"``.  The
        IMPI check is what stops a UE holding a valid SA of its own from
        claiming protection under another subscriber's IMPI.  Every other
        parameter of the header is kept as it was.

        Call it on every REGISTER, before relaying it::

            @proxy.on_request("REGISTER")
            def handle_register(request):
                ...
                auth.stamp_integrity_protected(request)
                request.relay()

        A REGISTER with no ``Authorization`` header is left alone.

        Args:
            request: The REGISTER ``Request``.

        Returns:
            ``"yes"`` or ``"no"`` as stamped on the first ``Authorization``
            header, or ``None`` when the request has none.
        """
        self._reject_call_target(request, "stamp_integrity_protected")
        values = _header_values(request, "Authorization")
        if not values:
            return None
        matched = getattr(request, "matched_sa", None)
        sa_impi = getattr(matched, "impi", None) if matched is not None else None
        decisions = []
        stamped = []
        for value in values:
            username = _auth_param(value, "username")
            protected = "yes" if sa_impi is not None and sa_impi == username else "no"
            decisions.append(protected)
            stamped.append(_with_integrity_protected(value, protected))
        _replace_header_values(request, "Authorization", stamped)
        return decisions[0]

    def set_integrity_protected(self, request: Any, value: Optional[str]) -> bool:
        """P-CSCF: set or remove ``integrity-protected`` in every ``Authorization`` header.

        For the mechanisms :meth:`stamp_integrity_protected` does not decide.
        With SIP Digest the P-CSCF writes (3GPP TS 24.229 clauses 5.2.2.3 and
        5.2.2.4):

        - nothing on a REGISTER without a challenge response that maps to no
          IP association or TLS session: pass ``None``, which also removes
          what the UE sent (clause 5.2.2.1 step 4B);
        - ``"ip-assoc-pending"`` on one with a challenge response and no IP
          association yet, ``"ip-assoc-yes"`` on one that maps to an existing
          IP association;
        - ``"tls-pending"`` and ``"tls-yes"`` for the same two cases over TLS.

        Example::

            authorization = request.get_header("Authorization") or ""
            answered = 'response="' in authorization and 'response=""' not in authorization
            auth.set_integrity_protected(
                request, "ip-assoc-pending" if answered else None)
            request.relay()

        Args:
            request: The REGISTER ``Request``.
            value: One of ``"yes"``, ``"no"``, ``"tls-pending"``, ``"tls-yes"``,
                ``"ip-assoc-pending"``, ``"ip-assoc-yes"``, ``"auth-done"``,
                ``"tls-connected"``, or ``None`` to remove the parameter.

        Returns:
            ``False``, changing nothing, when the request has no
            ``Authorization`` header; ``True`` otherwise.

        Raises:
            ValueError: for a value table 7.2A.2 does not list.
        """
        self._reject_call_target(request, "set_integrity_protected")
        if value is not None and value not in _INTEGRITY_PROTECTED_VALUES:
            raise ValueError(
                "integrity-protected is one of "
                f"{', '.join(_INTEGRITY_PROTECTED_VALUES)}, not \"{value}\"")
        values = _header_values(request, "Authorization")
        if not values:
            return False
        if value is None:
            rewritten = [_without_integrity_protected(item) for item in values]
        else:
            rewritten = [_with_integrity_protected(item, value) for item in values]
        _replace_header_values(request, "Authorization", rewritten)
        return True

    def verify_integrity_protected(self, request: Any) -> bool:
        """S-CSCF: accept a protected re-/de-REGISTER without challenging it again.

        The counterpart of :meth:`stamp_integrity_protected`.  3GPP TS 24.229
        lets the S-CSCF skip the AKA challenge on a re-REGISTER or
        de-REGISTER the P-CSCF received over the UE's IPsec SA.  Returns
        ``True`` only when both of these hold:

        - the first ``Authorization`` header carrying ``integrity-protected``
          says ``"yes"``, ``"tls-yes"`` or ``"ip-assoc-yes"``, and
        - that header's ``username`` is the identity that authenticated a
          live binding of the ``To`` AoR (:attr:`Contact.auth_user`, with
          implicit-set aliases resolved the way ``registrar.lookup`` does).

        The second check is what stops a UE with its own SA and its own IMPI
        from re-registering or de-registering someone else's public identity.
        The first is only as good as the P-CSCF in front, so use this behind a
        P-CSCF that always stamps the header.

        On ``True`` it sets ``request.auth_user`` to that username, so the rest
        of the handler reads it exactly as after a digest check.  On ``False``
        nothing changes, and the handler falls back to the challenge::

            @proxy.on_request("REGISTER")
            def handle_register(request):
                if not auth.verify_integrity_protected(request):
                    if not auth.require_aka_digest(request, realm=REALM):
                        return
                registrar.save(request)

        An initial REGISTER never passes: there is no binding for its IMPI
        yet, so it is challenged.  Neither does one whose binding was saved
        without an authenticated user.

        Args:
            request: The REGISTER ``Request``.

        Returns:
            ``True`` when the REGISTER may be accepted without a challenge.
        """
        self._reject_call_target(request, "verify_integrity_protected")
        for value in _header_values(request, "Authorization"):
            protected = _auth_param(value, "integrity-protected")
            if protected is None:
                continue
            username = _auth_param(value, "username")
            to_uri = getattr(request, "to_uri", None)
            if protected not in _PROTECTED_VALUES or not username or to_uri is None:
                return False
            if not _registrar._is_registered_by(str(to_uri), username):
                return False
            _record_verified(request, username)
            return True
        return False

    @staticmethod
    def _reject_call_target(target: Any, method: str) -> None:
        """Raise if a B2BUA ``Call`` is passed to a REGISTER-only helper.

        Mirrors the engine, which types these two on ``Request`` — without this
        the mock would silently accept a ``Call`` and a script that passes one
        would only fail in production.
        """
        if hasattr(target, "dial") and not hasattr(target, "reply"):
            raise TypeError(
                f"auth.{method}() takes a Request; IMS/AKA digest is a "
                "REGISTER-time procedure and REGISTER never reaches the B2BUA "
                "path"
            )

    def verify_digest(self, target: Any,
                      realm: Optional[str] = None,
                      password: Optional[str] = None,
                      ha1: Optional[str] = None) -> bool:
        """Verify credentials without sending a challenge.

        By default the credential comes from the configured backend.  Pass
        ``password=`` or ``ha1=`` (not both) to verify against a credential the
        script supplies instead, which short-circuits the backend lookup
        entirely — a deployment that derives credentials in-process then needs
        no credential source configured at all::

            secret = await cache.fetch("secrets", request.auth_user)
            if not await auth.verify_digest(request, realm, password=secret):
                await auth.require_www_digest(request, realm)
                return

        ``ha1=`` takes an already-computed H(A1) verbatim, so a deployment can
        hold the hash rather than the plaintext.  It is algorithm-specific by
        construction: a client answering with an algorithm other than the one
        the hash was computed for will not verify, where ``password=`` covers
        MD5, SHA-256 and SHA-512-256 from one secret, because H(A1) is derived
        with whatever algorithm the client actually used (RFC 7616 §3.4.3).

        The anti-replay nonce check runs either way in the engine: a supplied
        credential changes where the secret comes from, never whether a captured
        ``Authorization`` may be replayed.

        **What the mock does and does not do.**  With ``password=`` or ``ha1=``
        it performs the real RFC 7616 arithmetic — H(A1), H(A2) and the response
        under the algorithm the ``Authorization`` header names — so a wrong
        password returns ``False`` and a right one returns ``True``, and a test
        that delegates verification to the engine keeps its accept/reject
        assertions.  With neither kwarg it still answers from the preset
        ``_allow`` flag, because there is no credential source in the mock to
        look one up from.

        It deliberately does **not** replay-check the nonce, which the engine
        does first: a fixture's hand-written nonce would otherwise fail every
        test for the wrong reason.  ``validate_nonce`` covers that separately.

        Args:
            target: The SIP ``Request`` or B2BUA ``Call``.
            realm: Auth realm.  When ``None``, the realm in the header is used.
            password: Plaintext secret to verify against.  Mutually exclusive
                with ``ha1``.
            ha1: Already-computed H(A1) to verify against.  Mutually exclusive
                with ``password``.

        Returns:
            ``True`` if valid credentials are present.

        Raises:
            ValueError: if both ``password`` and ``ha1`` are given, or if the
                header names a digest algorithm this Python cannot compute.
        """

        async def _run():
            self._resolve_supplied(password, ha1)
            auth_header = (
                target.get_header("Authorization")
                or target.get_header("Proxy-Authorization")
            )

            # A supplied credential is something the mock can actually check, so it
            # checks it rather than falling through to the preset flag.
            if password is not None or ha1 is not None:
                if auth_header is None:
                    return False
                return self._verify_supplied(target, auth_header, realm, password, ha1)

            if self._allow:
                return True
            return auth_header is not None and self._check_auth(auth_header, realm)

        return _run()

    def _verify_supplied(self, target: Any, auth_header: str,
                         realm: Optional[str],
                         password: Optional[str],
                         ha1: Optional[str]) -> bool:
        """The RFC 7616 §3.4 response check, mirroring the engine's verifier.

        H(A1) is the supplied hash verbatim, or ``H(username:realm:password)``.
        ``realm`` is the caller's argument when given — the engine uses the realm
        the script passed, not the one the client echoed back, so a client cannot
        pick the realm its credential is checked against.
        """
        algorithm = _auth_param(auth_header, "algorithm")
        username = _auth_param(auth_header, "username") or ""
        nonce = _auth_param(auth_header, "nonce") or ""
        digest_uri = _auth_param(auth_header, "uri") or ""
        response = _auth_param(auth_header, "response") or ""
        qop = _auth_param(auth_header, "qop")
        effective_realm = realm if realm is not None else (
            _auth_param(auth_header, "realm") or ""
        )

        if ha1 is not None:
            # Algorithm-specific by construction (RFC 7616 §3.4.3): a hash
            # computed for MD5 cannot answer a SHA-256 challenge, and that
            # mismatch has to show up as a failed verification, not a pass.
            secret_hash = ha1
        else:
            secret_hash = _digest_hash(
                algorithm, f"{username}:{effective_realm}:{password}"
            )

        # The engine takes the method from the request start line and defaults
        # to REGISTER for anything that is not one (a B2BUA Call).
        method = getattr(target, "method", None) or "REGISTER"
        ha2 = _digest_hash(algorithm, f"{method}:{digest_uri}")

        if qop == "auth":
            nonce_count = _auth_param(auth_header, "nc") or "00000001"
            cnonce = _auth_param(auth_header, "cnonce") or ""
            expected = _digest_hash(
                algorithm,
                f"{secret_hash}:{nonce}:{nonce_count}:{cnonce}:auth:{ha2}",
            )
        else:
            expected = _digest_hash(algorithm, f"{secret_hash}:{nonce}:{ha2}")

        return expected.lower() == response.strip().lower()

    @staticmethod
    def _resolve_supplied(password: Optional[str], ha1: Optional[str]) -> None:
        """Mirror the engine's rejection of both credential kwargs at once.

        Supplying both is a script bug, not a fallback chain — one of them is
        being silently ignored and the author cannot tell which — so the engine
        raises rather than picking, and so does the mock.
        """
        if password is not None and ha1 is not None:
            raise ValueError("pass either password= or ha1=, not both")

    def _check_auth(self, auth_header: str, realm: Optional[str]) -> bool:
        """Simple mock auth check."""
        return self._allow

    def _extract_username(self, auth_header: str) -> str:
        """Extract username from an Authorization/Proxy-Authorization header.

        Mirrors the engine's ``extract_username``: scan for ``username=``
        anywhere in the value, case-insensitively.  Splitting on ``,`` and
        matching the start of each part misses the very common
        ``Digest username="alice", realm=…`` because the first part carries the
        ``Digest`` scheme token.
        """
        lowered = auth_header.lower()
        position = lowered.find("username=")
        if position < 0:
            return "unknown"
        rest = auth_header[position + len("username="):]
        if rest.startswith('"'):
            end = rest.find('"', 1)
            return rest[1:end] if end > 0 else "unknown"
        return rest.split(",", 1)[0].strip()


# ---------------------------------------------------------------------------
# Log namespace
# ---------------------------------------------------------------------------

class MockLog:
    """Mock logging namespace — captures log messages for test assertions.

    Access captured messages via ``log.messages``::

        from siphon import log
        log.info("hello")
        assert ("info", "hello") in log.messages
    """

    def __init__(self) -> None:
        self.messages: list[tuple[str, str]] = []
        """List of ``(level, message)`` tuples captured during the test."""

    def debug(self, msg: str) -> None:
        """Log at DEBUG level."""
        self.messages.append(("debug", msg))

    def info(self, msg: str) -> None:
        """Log at INFO level."""
        self.messages.append(("info", msg))

    def warn(self, msg: str) -> None:
        """Log at WARN level."""
        self.messages.append(("warn", msg))

    def warning(self, msg: str) -> None:
        """Alias for :meth:`warn`."""
        self.warn(msg)

    def error(self, msg: str) -> None:
        """Log at ERROR level."""
        self.messages.append(("error", msg))

    def clear(self) -> None:
        """Clear all captured messages (test helper)."""
        self.messages.clear()


# ---------------------------------------------------------------------------
# Cache namespace
# ---------------------------------------------------------------------------

class MockCache:
    """Mock cache namespace with an in-memory dict backend.

    Pre-populate::

        from siphon import cache
        cache.set_data("cnam", {"msisdn_display:1234": "Sales"})

    Then ``await cache.fetch("cnam", "msisdn_display:1234")`` returns ``"Sales"``.
    """

    def __init__(self) -> None:
        self._stores: dict[str, dict[str, str]] = {}

    async def fetch(self, name: str, key: str) -> Optional[str]:
        """Fetch a value from a named cache.

        Args:
            name: Cache name (from ``siphon.yaml`` ``cache:`` list).
            key: Cache key string.

        Returns:
            Cached value or ``None`` if not found.
        """
        store = self._stores.get(name)
        if store is None:
            return None
        return store.get(key)

    async def store(
        self, name: str, key: str, value: str, ttl: Optional[int] = None
    ) -> bool:
        """Store a value in a named cache with optional TTL.

        Args:
            name: Cache name.
            key: Cache key.
            value: Value to store.
            ttl: Optional TTL in seconds. Mirrors the real ``cache.store``
                signature; the mock is in-memory and does not expire keys,
                so the value is accepted and ignored.

        Returns:
            ``True`` if stored, ``False`` if the cache name is unknown or the
            Redis write failed (the local LRU, when configured, still holds
            the value). The mock never fails a write.
        """
        if name not in self._stores:
            return False
        self._stores[name][key] = value
        return True

    def has_cache(self, name: str) -> bool:
        """Check if a named cache exists."""
        return name in self._stores

    async def delete(self, name: str, key: str) -> bool:
        """Delete a key.

        Returns:
            ``True`` if the delete reached the backend (the key may or may not
            have existed), ``False`` if the cache name is unknown or the Redis
            delete failed. The mock never fails a delete.
        """
        if name not in self._stores:
            return False
        self._stores[name].pop(key, None)
        return True

    async def exists(self, name: str, key: str) -> bool:
        """Check if ``key`` is present in the named cache."""
        return key in self._stores.get(name, {})

    async def list_push(self, name: str, key: str, item: str) -> Optional[int]:
        """Append ``item`` to a list under ``key``. Returns the new
        length, or ``None`` if the cache name is unknown.

        The mock stores lists as Python ``list[str]`` under the same
        keyspace as scalars — fine for tests, but a real script would
        not mix scalar and list values on the same key.
        """
        if name not in self._stores:
            return None
        existing = self._stores[name].get(key)
        if existing is None:
            new_list: list[str] = []
        elif isinstance(existing, list):
            new_list = existing
        else:
            new_list = []
        new_list.append(item)
        self._stores[name][key] = new_list  # type: ignore[assignment]
        return len(new_list)

    async def list_pop_all(self, name: str, key: str) -> list[str]:
        """Atomically read and clear a list. Returns the items in FIFO
        order, empty list when the key was absent or the cache is
        unknown."""
        store = self._stores.get(name)
        if store is None:
            return []
        existing = store.pop(key, None)
        if isinstance(existing, list):
            return list(existing)
        return []

    async def list_len(self, name: str, key: str) -> Optional[int]:
        """Return the length of the list under ``key`` (``0`` for a
        missing key), or ``None`` if the cache name is unknown."""
        store = self._stores.get(name)
        if store is None:
            return None
        existing = store.get(key)
        if isinstance(existing, list):
            return len(existing)
        return 0

    async def list_len_sum(self, name: str, prefix: str) -> Optional[int]:
        """Sum the lengths of every list whose key starts with
        ``prefix``. Returns ``0`` when nothing matches, ``None`` if the
        cache name is unknown. Raises ``ValueError`` on an empty prefix
        (which would scan the entire keyspace)."""
        if not prefix:
            raise ValueError("prefix must not be empty")
        store = self._stores.get(name)
        if store is None:
            return None
        total = 0
        for key, value in store.items():
            if key.startswith(prefix) and isinstance(value, list):
                total += len(value)
        return total

    async def expire(self, name: str, key: str, ttl: int) -> bool:
        """Mock TTL — records the call on ``self.expirations`` for
        assertions and returns ``True`` when the key currently exists
        in the cache. The mock does not actually time out entries."""
        if not hasattr(self, "expirations"):
            self.expirations = []
        self.expirations.append({"name": name, "key": key, "ttl": ttl})
        store = self._stores.get(name)
        return store is not None and key in store

    # -- Test helpers ----------------------------------------------------------

    def set_data(self, name: str, data: Optional[dict[str, str]] = None) -> None:
        """Create/replace a named cache with test data (test helper).

        Args:
            name: Cache name.
            data: Initial key-value pairs (default: empty dict).
        """
        self._stores[name] = dict(data) if data else {}

    def clear(self) -> None:
        """Remove all caches (test helper)."""
        self._stores.clear()
        if hasattr(self, "expirations"):
            self.expirations.clear()


# ---------------------------------------------------------------------------
# RTPEngine namespace
# ---------------------------------------------------------------------------

def _resolve_media_target(
    target: Any,
) -> tuple[Optional[str], Optional[str]]:
    """Resolve ``(call_id, from_tag)`` from a media-verb target.

    Mirrors the runtime's ``resolve_call_from_tag``: a media verb may be handed
    a SIP object (``Request``/``Reply``/``Call``), a ``(call_id, from_tag)``
    pair, or a bare ``call_id`` string — the latter two let an
    ``@rtpengine.on_dtmf`` handler (which receives ``call_id``/``from_tag``
    strings) drive media without a SIP message. Tolerant of ``None`` (returns
    ``(None, None)``) so existing ``play_media(None, …)`` unit tests keep working.
    """
    # Bare call_id string → empty from_tag. Checked before the pair form so a
    # 2-char id is never misread as a pair.
    if isinstance(target, str):
        return target, ""
    # (call_id, from_tag) pair of strings.
    if (
        isinstance(target, (tuple, list))
        and len(target) == 2
        and all(isinstance(item, str) for item in target)
    ):
        return target[0], target[1]
    # SIP object → best-effort from its call_id / from_tag attributes.
    return getattr(target, "call_id", None), getattr(target, "from_tag", None)


_MEDIA_SCOPE = re.compile(r"[A-Za-z0-9_-]{1,64}")


def _media_scope(scope: Optional[str], targets: tuple[Any, ...], verb: str) -> Optional[str]:
    """Validate a media verb's ``scope=`` the way the runtime does.

    A scope is 1-64 ASCII letters, digits, ``-`` and ``_`` (the rule
    ``media.siphon_rtp.scope`` follows). It names one leg of a call a proxy
    anchors twice under one Call-ID, so a B2BUA ``Call`` (whose legs have
    Call-IDs of their own) is refused; the runtime also refuses a Reply that
    carries a B2BUA A-leg reference.
    """
    if scope is None:
        return None
    if not isinstance(scope, str) or not _MEDIA_SCOPE.fullmatch(scope):
        raise ValueError(
            f"rtpengine.{verb}: scope= may hold only 1-64 ASCII letters, "
            f"digits, '-' and '_', got {scope!r}"
        )
    from siphon_sdk.call import Call

    for target in targets:
        if isinstance(target, Call):
            raise ValueError(
                f"rtpengine.{verb}(scope=...) names one leg of a call a proxy "
                "anchors twice under one Call-ID; a B2BUA call's legs have "
                "Call-IDs of their own, so pass no scope"
            )
    return scope


def _call_bridge_handler(fn: Any, arguments: tuple, keywords: dict[str, Optional[str]]) -> Any:
    """Call a bridge event handler the way the runtime does: each keyword with a
    value (``scope``, ``party``, ``mode``, ``whisper_to``) goes to a handler that
    accepts it, by name or through ``**kwargs``, judged one at a time, so a
    handler written before they existed is called exactly as before."""
    accepted: dict[str, str] = {}
    for name, value in keywords.items():
        if value is None:
            continue
        try:
            inspect.signature(fn).bind(*arguments, **{name: value})
        except (TypeError, ValueError):
            continue
        accepted[name] = value
    return fn(*arguments, **accepted)


_BRIDGE_PARTIES = ("offerer", "answerer")
_BRIDGE_MODES = ("takeover", "join", "whisper")


def _bridge_event_party(party: Optional[str], mode: Optional[str]) -> Optional[str]:
    """The party a bridge event reports: on a takeover the engine's word, or the
    offerer when it named none; on a join or a whisper whatever it named."""
    if mode in (None, "takeover"):
        return party or "offerer"
    return party


def _check_bridge_shape(
    party: Optional[str], mode: Optional[str], whisper_to: Optional[str]
) -> None:
    """Refuse what siphon refuses before the engine is touched: a name that is
    not a party or a mode, and the combinations the engine refuses (with its
    token)."""
    for argument, value, allowed in (
        ("party", party, _BRIDGE_PARTIES),
        ("mode", mode, _BRIDGE_MODES),
        ("whisper_to", whisper_to, _BRIDGE_PARTIES),
    ):
        if value is not None and value not in allowed:
            raise ValueError(
                f"{argument}: must be {' or '.join(repr(name) for name in allowed)}, got {value!r}"
            )
    effective = mode or "takeover"
    if effective == "whisper" and whisper_to is None:
        raise ValueError(
            "whisper_to: ws-takeover-whisper-to-missing: a whisper needs whisper_to"
        )
    if effective != "whisper" and whisper_to is not None:
        raise ValueError(
            "whisper_to: ws-takeover-whisper-to-unexpected: whisper_to applies to a whisper only"
        )
    if effective != "takeover" and party is not None:
        raise ValueError(
            "party: ws-takeover-join-party: a bot that joins or whispers takes no party"
        )


def _call_media_handler(fn: Any, arguments: tuple, scope: Optional[str]) -> Any:
    """Call a media event handler the way the runtime does.

    A leg anchored under a per-call scope reports its events under the SIP
    Call-ID; ``scope=`` is added only for such a leg and only to a handler that
    accepts it (named, or through ``**kwargs``), so a handler written without
    it is called exactly as before.
    """
    if scope is not None:
        try:
            inspect.signature(fn).bind(*arguments, scope=scope)
        except (TypeError, ValueError):
            return fn(*arguments)
        return fn(*arguments, scope=scope)
    return fn(*arguments)


def _media_overrides(
    beep_detection: Optional[bool],
    beep_cadence_guard_ms: Optional[int],
    ws_sample_rate: Optional[int],
    ws_tee_sample_rate: Optional[int],
    ws_vad_engine: Optional[str],
    ws_vad_min_speech_ms: Optional[int],
) -> dict[str, Any]:
    """Validate and collect the per-call media overrides for offer/answer.

    Mirrors the runtime's ``MediaOverrides::parse``: the two wire rates and the
    VAD-engine name are rejected here rather than at the engine, because the
    engine *fails the whole offer* on a bad value instead of clamping or
    falling back -- a script that passed one would get a call that answers and
    never carries media.
    """
    if ws_sample_rate is not None:
        _validate_ws_sample_rate("ws_sample_rate", ws_sample_rate)
    if ws_tee_sample_rate is not None:
        _validate_ws_sample_rate("ws_tee_sample_rate", ws_tee_sample_rate)
    if ws_vad_engine is not None and ws_vad_engine.strip().lower() not in ("energy", "neural"):
        raise ValueError(
            f"ws_vad_engine must be one of energy / neural, got {ws_vad_engine!r}"
        )
    return {
        "beep_detection": beep_detection,
        "beep_cadence_guard_ms": beep_cadence_guard_ms,
        "ws_sample_rate": ws_sample_rate,
        "ws_tee_sample_rate": ws_tee_sample_rate,
        "ws_vad_engine": ws_vad_engine,
        "ws_vad_min_speech_ms": ws_vad_min_speech_ms,
    }


def _validate_ws_sample_rate(field: str, rate: int) -> None:
    """Validate an L16 wire sample rate the way the media engine does.

    The engine **fails** the offer/answer/attach on a bad rate rather than
    clamping it, so a value that slips through produces a call that answers and
    never carries media. Checked here so a script learns at the call site.
    """
    if rate < 8000 or rate > 48000 or rate % 1000 != 0:
        raise ValueError(
            f"{field} must be a multiple of 1000 within 8000-48000 Hz, got {rate}"
        )


def _resolve_play_repeat(
    repeat: Union[int, str, None], wait: bool = False
) -> Union[int, str, None]:
    """Validate ``repeat`` the way the runtime does and return it normalised.

    A total play count (a non-negative integer) or ``"inf"`` to play until
    stopped. Anything else raises ``ValueError`` rather than playing once, and
    an endless play cannot be waited for.
    """
    if repeat is None:
        return None
    if isinstance(repeat, bool):
        return int(repeat)
    if isinstance(repeat, int) and repeat >= 0:
        return repeat
    if isinstance(repeat, str) and repeat.lower() == "inf":
        if wait:
            raise ValueError(
                'repeat="inf" never finishes, so wait=True would never return '
                "-- pass wait=False"
            )
        return "inf"
    raise ValueError(
        "repeat must be a total play count (a non-negative integer) or "
        '"inf" to play until stopped'
    )


def _resolve_play_source(
    file: Optional[str],
    blob: Optional[bytes],
    db_id: Optional[int],
    tone: Optional[str],
    url: Optional[str],
) -> str:
    """Validate the exactly-one play-source rule and name the chosen source.

    Mirrors the runtime's ``resolve_play_media_source``, including the two
    checks it performs before the command leaves siphon: a ``tone`` is passed
    through verbatim (the engine tells a preset name from a cadence spec by the
    ``/``, and siphon deliberately keeps no copy of the preset table, which
    would go stale the first time the engine adds one), and a ``url`` must be
    ``http://`` or ``https://`` because those are the only schemes the engine
    fetches.
    """
    count = sum(1 for x in (file, blob, db_id, tone, url) if x is not None)
    if count != 1:
        raise ValueError(
            "play_media requires exactly one of file=, blob=, db_id=, tone=, or url="
        )
    if tone is not None:
        if not tone.strip():
            raise ValueError(
                'play_media tone= must be a preset name (e.g. "ringback_eu") or a '
                'cadence spec (e.g. "425/1000,0/4000*inf"), not an empty string'
            )
        return "tone"
    if url is not None:
        if not url.strip().lower().startswith(("http://", "https://")):
            raise ValueError(
                f"play_media url= must be an http:// or https:// URL, got {url!r}"
            )
        return "http"
    if file is not None:
        return "file"
    if blob is not None:
        return "blob"
    return "db-id"


def _check_typed_profile(profile: Optional[str]) -> None:
    """Refuse a ``profile=`` that names a generated ``base#webrtc-...`` form.

    ``#`` is reserved in a profile name: ``base#webrtc-offer``, ``-answer`` and
    ``-both`` are what siphon resolves a ``webrtc: auto`` profile to, and a
    script names the base. The runtime raises ``ValueError``, and so does the
    mock, before it records anything.
    """
    if profile is not None and "#" in profile:
        raise ValueError(
            f"unknown RTP profile '{profile}': '#' is reserved for the forms a "
            "webrtc: auto profile resolves to; name the base profile"
        )


class MockRtpEngine(_WsSplitMixin, _FaxMixin):
    """Mock RTPEngine namespace — records media operations for assertions.

    Example::

        from siphon import rtpengine
        # After running handler:
        assert rtpengine.operations == [("offer", "srtp_to_rtp")]

    Media-injection operations (``play_media``, ``stop_media``, ``play_dtmf``,
    ``silence_media``, ``unsilence_media``, ``block_media``, ``unblock_media``,
    ``echo``) are also captured in ``operations`` as ``(name, detail)`` tuples so
    downstream apps can unit-test MMTEL announcement flows without a live
    rtpengine. Full parameter dicts are available on ``media_calls``.

    Every media verb's ``target`` accepts three forms (like the runtime's
    ``resolve_call_from_tag``): a SIP object (``Request``/``Reply``/``Call``), a
    ``(call_id, from_tag)`` pair, or a bare ``call_id`` string — so an
    ``@rtpengine.on_dtmf`` handler can drive media from the ``call_id`` /
    ``from_tag`` it was handed. The resolved ``call_id`` / ``from_tag`` are
    recorded on each ``media_calls`` entry.

    Valid profiles: ``"srtp_to_rtp"``, ``"ws_to_rtp"``, ``"wss_to_rtp"``,
    ``"rtp_passthrough"``.

    A ``profile=`` names a built-in or ``media.profiles`` entry. ``#`` is
    reserved in a profile name: ``base#webrtc-offer``, ``-answer`` and ``-both``
    are what siphon resolves a ``webrtc: auto`` profile to, and a script that
    names one gets a ``ValueError``. Name ``base`` instead.
    """

    def __init__(self) -> None:
        self.operations: list[tuple[str, Optional[str]]] = []
        """List of ``(operation, profile_or_detail)`` tuples recorded."""
        self.media_calls: list[dict[str, Any]] = []
        """Full parameter dicts for each media-injection call."""
        self.ws_uris: list[tuple[str, Optional[str]]] = []
        """``(operation, resolved_ws_uri)`` per offer/answer/answer_local.

        The URI is post-templating, so a test asserts the value the media engine
        would actually be handed. ``None`` means no WebSocket bridge was
        requested for that call.
        """
        self._healthy = True
        self._released_call_ids: set[str] = set()
        self._play_media_duration_ms: Optional[int] = None
        self._answer_local_sdp: str = "v=0\r\nm=audio 40000 RTP/AVP 8 101\r\n"
        self._answer_local_no_codec: bool = False
        self._subscribe_request_sdp: bytes = b""
        self._subscribe_answer_sdp: bytes = b""
        self._dtmf_handlers: list[dict[str, Any]] = []
        self._media_timeout_handlers: list[dict[str, Any]] = []
        self._ws_tee_started_handlers: list[dict[str, Any]] = []
        self._ws_tee_ended_handlers: list[dict[str, Any]] = []
        self._recording_finished_handlers: list[dict[str, Any]] = []
        self._play_finished_handlers: list[dict[str, Any]] = []
        self._ws_bridge_started_handlers: list[dict[str, Any]] = []
        self._ws_bridge_ended_handlers: list[dict[str, Any]] = []
        self._text_handlers: list[dict[str, Any]] = []
        self._beep_handlers: list[dict[str, Any]] = []
        self._media_started_handlers: list[dict[str, Any]] = []
        self._play_overlay_id: Optional[int] = 1
        self.conferences: dict[str, dict[str, dict[str, Any]]] = {}
        """Live rooms: ``{conference_id: {from_tag: seat}}``.

        Each seat is ``{"call_id", "role", "target", "whisper_target",
        "profile"}``. A room appears on its first :meth:`conference_join` and
        goes with its last :meth:`conference_leave`, as on the engine.
        """
        self.conference_bridges: list[tuple[str, str, str]] = []
        """``(conference_a, conference_b, direction)`` per live bridge."""
        self.conference_plays: dict[int, dict[str, Any]] = {}
        """Running room playbacks by ``play_id``."""
        self._conference_play_id = 1
        self._conference_join_sdp: str = "v=0\r\nm=audio 40002 RTP/AVP 0 101\r\na=sendrecv\r\n"
        self.conference_offers: dict[tuple[str, str], dict[str, Any]] = {}
        """Seats offered by :meth:`conference_offer` and not yet answered,
        by ``(conference_id, seat_tag)``."""
        self._conference_offer_sdp: str = (
            "v=0\r\nc=IN IP4 203.0.113.7\r\nm=audio 40004 RTP/AVP 0 8 101\r\n"
            "a=rtpmap:0 PCMU/8000\r\na=rtpmap:8 PCMA/8000\r\n"
            "a=rtpmap:101 telephone-event/8000\r\na=sendrecv\r\n"
        )
        self._conference_join_no_codec: bool = False
        # b2bua.adopt_replaced: whether the engine serves conference_seat,
        # and the reason it refuses the next seat with.
        self._conference_seat_supported: bool = True
        # Whether the engine lists conference_dtmf (digit forwarding).
        self._conference_dtmf_supported: bool = True
        self._conference_seat_refusal: Optional[str] = None
        self._active_speaker_handlers: list[dict[str, Any]] = []
        self._ws_split_init()
        self._fax_init()
        self.media_scopes: list[tuple[str, Optional[str]]] = []
        """``(operation, scope)`` per media verb (offer, answer, delete, delete_call,
        and every verb that addresses a call's media): the per-call scope the verb
        addressed, ``None`` for the node's own. For a verb that names no scope it
        is the scope the runtime resolves (the call's one scoped leg)."""
        self._scoped_profiles: dict[str, str] = {}
        self._anchored_legs: dict[str, set[Optional[str]]] = {}
        self.media_overrides: list[tuple[str, dict[str, Any]]] = []
        """``(operation, overrides)`` per offer/answer/answer_local.

        The per-call media knobs (``beep_detection``, ``ws_sample_rate``,
        ``ws_vad_engine``, ...) a script passed for that call, already
        validated. ``None`` values mean "leave the profile's value alone".
        """

    @property
    def active_sessions(self) -> int:
        """Number of active media sessions (mock: count of offer - delete)."""
        offers = sum(1 for op, _ in self.operations if op == "offer")
        deletes = sum(1 for op, _ in self.operations if op == "delete")
        return max(0, offers - deletes)

    @property
    def instance_count(self) -> int:
        """Number of configured RTPEngine instances (mock: always 1)."""
        return 1

    _WS_URI_PLACEHOLDERS = ("call_id", "from_tag", "from_user", "to_user")

    def _expand_ws_uri(self, template: str, target: Any) -> str:
        """Expand ``{call_id}`` / ``{from_tag}`` / ``{from_user}`` /
        ``{to_user}`` in a ``ws_uri``, mirroring the real implementation.

        ``{call_id}`` is the SIP Call-ID of the leg ``target`` names, which may
        be a SIP object, a ``(call_id, from_tag)`` pair or a bare ``call_id``
        (the last two supply no user parts). An unknown placeholder, or one the
        call has no value for, raises ``ValueError`` rather than passing
        through as a literal — a typo'd ``{callid}`` would otherwise reach the
        media engine as part of the URI path. Each value is percent-encoded as
        one URI component (every byte outside RFC 3986 unreserved becomes
        ``%XX``), so a Call-ID with ``+``, ``/`` or ``&`` arrives intact.
        """
        if "{" not in template:
            return template

        call_id, from_tag = _resolve_media_target(target)
        values = {
            "call_id": call_id,
            "from_tag": from_tag,
        }
        for name, attribute in (("from_user", "from_uri"), ("to_user", "to_uri")):
            uri = getattr(target, attribute, None)
            values[name] = getattr(uri, "user", None) if uri is not None else None

        expanded = template
        for name in re.findall(r"\{([^}]*)\}", template):
            if name not in self._WS_URI_PLACEHOLDERS:
                raise ValueError(
                    f"ws_uri has unknown placeholder {{{name}}}; supported: "
                    + ", ".join(f"{{{p}}}" for p in self._WS_URI_PLACEHOLDERS)
                )
            if values.get(name) is None:
                raise ValueError(
                    f"ws_uri placeholder {{{name}}} has no value on this call"
                )
            expanded = expanded.replace(
                "{" + name + "}", urllib.parse.quote(str(values[name]), safe="")
            )
        return expanded

    def _forget_legs(self, call_id: Optional[str], scope: Optional[str]) -> None:
        """A delete ends the leg ``scope`` names, or without one every leg."""
        legs = self._anchored_legs.get(call_id or "")
        if legs is None:
            return
        if scope is None:
            legs.clear()
        else:
            legs.discard(scope)
        if not legs:
            self._anchored_legs.pop(call_id or "", None)

    def _leg_scope(self, scope: Optional[str], target: Any, call_id: Optional[str],
                   verb: str) -> Optional[str]:
        """The per-call scope a media verb addresses, recorded in
        :attr:`media_scopes`: ``scope`` (validated as the runtime does), or
        without one the call's one scoped leg when it has no unscoped session,
        else ``None`` (the node's call)."""
        scope = _media_scope(scope, (target,) if target is not None else (), verb)
        if scope is None:
            legs = self._anchored_legs.get(call_id or "", set())
            if len(legs) == 1 and None not in legs:
                scope = next(iter(legs))
        self.media_scopes.append((verb, scope))
        return scope

    def _resolve_ws_uri(self, ws_uri: Optional[str], target: Any) -> Optional[str]:
        """Resolve the bridge URI for a call: explicit argument, else the one
        recorded by the matching ``offer``.

        The real implementation has a third step — the resolved profile's own
        ``ws_uri`` from ``media.profiles`` — which this mock cannot see, since it
        holds no profile registry. Pass ``ws_uri=`` explicitly in tests.
        """
        if ws_uri is None:
            for op, recorded in reversed(self.ws_uris):
                if op == "offer":
                    return recorded
            return None
        return self._expand_ws_uri(ws_uri, target)

    async def offer(self, request: Any,
                    profile: Optional[str] = None,
                    ws_uri: Optional[str] = None,
                    beep_detection: Optional[bool] = None,
                    beep_cadence_guard_ms: Optional[int] = None,
                    ws_sample_rate: Optional[int] = None,
                    ws_tee_sample_rate: Optional[int] = None,
                    ws_vad_engine: Optional[str] = None,
                    ws_vad_min_speech_ms: Optional[int] = None,
                    sdp: Union[str, bytes, None] = None,
                    scope: Optional[str] = None) -> Union[bool, str]:
        """Send ``offer`` command to RTPEngine.

        Two ways to hand it the offer:

        * **A SIP message** (the usual case): the SDP comes off the body of
          ``request``, the body is replaced with the rewritten SDP, and the
          call resolves to ``True``.
        * **Raw SDP** with ``sdp=``: for an offering party's SDP that reached
          the script some other way, such as one party's new SDP on an access
          transfer, which arrives in a dialog of its own. ``request`` then
          only names the offerer. No message body is read or written; the call
          resolves to the rewritten SDP as ``str`` for the script to send
          itself.

        The profile's two halves describe the two parties of the call, not
        the two commands: the ``offer`` half is what the callee is sent and
        the ``answer`` half what the caller is sent. On the call's first
        INVITE the rewritten offer goes to the callee, so it is shaped by the
        ``offer`` half, and ``received_from`` (the request's source address)
        is applied when that half asks for it, since the SDP is the caller's.

        On a call already anchored the command is a re-offer (a re-INVITE or
        an UPDATE) and follows whoever sent it. From the caller it is as
        above. From the callee the rewritten offer goes to the caller, so it
        is shaped by the ``answer`` half, and the callee is pinned to the
        request's source when the ``answer`` half asks for it: the half the
        callee was set up under. Pass the same ``profile=`` as on the first
        offer and each party keeps the transport, direction and
        ``received_from`` policy it started with, whoever re-offers. The mock
        records the profile name and rewrites nothing.

        A raw re-offer names its party by tag: the tag of the party that made
        the first offer, or the tag its answer recorded for the other party.
        It is shaped by the same rule and goes to the engine as ``reoffer`` on
        the call-id the engine knows the call by. The other party's answer can
        be handed back raw too, with ``answer((call_id, offerer_tag),
        sdp=..., to_tag=answerer_tag)``. On a call siphon has not anchored, a
        raw offer is the call's first offer and records the session.

        Args:
            request: Request or Call object with SDP body. With ``sdp=`` it
                     only names the offerer: a ``Call``, ``Request`` or
                     ``Reply``, or a ``(call_id, from_tag)`` tuple. A bare
                     ``call_id`` string names no party and raises
                     ``TypeError``.
            profile: RTP profile name. Defaults to ``"rtp_passthrough"``.
            ws_uri: Bridge this leg's audio to an external WebSocket media
                    server (``siphon-rtp`` backend only), overriding the
                    profile's own ``ws_uri`` for this call. Supports
                    ``{call_id}``, ``{from_tag}``, ``{from_user}`` and
                    ``{to_user}`` placeholders. The resolved URI is recorded on
                    the media session, so a later ``answer`` reuses it
                    automatically.
            sdp: The offering party's SDP (``str`` or ``bytes``). Switches to
                 raw mode. Blank raises ``ValueError``. No source address is
                 carried, so a profile's ``received_from`` does not gate the
                 party's media.
            scope: Anchor this leg as an engine call of its own, for a proxy
                   that anchors both legs of one call under one Call-ID (the
                   originating and the terminating leg of a call between two
                   of its users), e.g. ``"orig"`` and ``"term"``. 1-64 ASCII
                   letters, digits, ``-`` and ``_``. Pass the same scope to
                   that leg's ``answer``; a ``delete`` without one ends every
                   leg. Omitted: the node's own scope, exactly as before.
                   ``ValueError`` on a B2BUA ``Call``.

        Returns:
            ``True``, or the rewritten SDP as ``str`` when ``sdp=`` was passed.
            The mock rewrites nothing and returns ``sdp`` as given.

        Example::

            # A proxy anchoring both legs of a call between two of its users.
            @proxy.on_request("INVITE")
            async def invite(request):
                leg = "term" if request.ruri.is_local else "orig"
                await rtpengine.offer(request, profile="access", scope=leg)
                request.relay()

            @b2bua.on_invite
            async def on_invite(call):
                sdp = await rtpengine.answer_local(
                    call,
                    profile="voice_ai",
                    ws_uri=f"wss://ai.example.com/stream/{call.call_id}",
                )

            # Re-point the far party of an anchored call at an SDP that
            # arrived in another dialog, then hand its answer back raw.
            sdp = await rtpengine.offer((call_id, far_tag), sdp=new_sdp)
        """
        _check_typed_profile(profile)
        # Validate before recording anything: the runtime refuses these before
        # a command reaches the engine.
        scope = _media_scope(scope, (request,), "offer")
        sdp_text: Optional[str] = None
        if sdp is not None:
            if isinstance(sdp, bytes):
                sdp_text = sdp.decode("utf-8", errors="replace")
            elif isinstance(sdp, str):
                sdp_text = sdp
            else:
                raise TypeError("rtpengine.offer(sdp=...) must be str or bytes")
            if not sdp_text.strip():
                raise ValueError("rtpengine.offer(sdp=...) is empty")
            if isinstance(request, str):
                raise TypeError(
                    "rtpengine.offer(sdp=...) needs the offerer's tag: pass the "
                    "Call, Request or Reply, or a (call_id, from_tag) tuple, "
                    "not a bare call_id"
                )

        resolved_profile = profile or "rtp_passthrough"
        self.operations.append(("offer", resolved_profile))
        self.media_scopes.append(("offer", scope))
        offered_call_id, _ = _resolve_media_target(request)
        if offered_call_id:
            self._anchored_legs.setdefault(offered_call_id, set()).add(scope)
        if scope is not None:
            self._scoped_profiles[scope] = resolved_profile
        self.ws_uris.append(("offer", self._resolve_ws_uri(ws_uri, request)))
        self.media_overrides.append(("offer", _media_overrides(
            beep_detection, beep_cadence_guard_ms, ws_sample_rate,
            ws_tee_sample_rate, ws_vad_engine, ws_vad_min_speech_ms,
        )))
        if sdp_text is None:
            return True
        call_id, from_tag = _resolve_media_target(request)
        self.media_calls.append({
            "op": "offer",
            "call_id": call_id,
            "from_tag": from_tag,
            "sdp": sdp_text,
            "profile": resolved_profile,
        })
        return sdp_text

    async def answer(self, reply: Any,
                     profile: Optional[str] = None,
                     call: Any = None,
                     ws_uri: Optional[str] = None,
                     beep_detection: Optional[bool] = None,
                     beep_cadence_guard_ms: Optional[int] = None,
                     ws_sample_rate: Optional[int] = None,
                     ws_tee_sample_rate: Optional[int] = None,
                     ws_vad_engine: Optional[str] = None,
                     ws_vad_min_speech_ms: Optional[int] = None,
                     sdp: Union[str, bytes, None] = None,
                     to_tag: Optional[str] = None,
                     scope: Optional[str] = None) -> Union[bool, str]:
        """Send ``answer`` command to RTPEngine.

        Two ways to hand it the answer:

        * **A SIP reply** (the usual proxy / B2BUA case): the SDP and To-tag
          come off ``reply``, its body is replaced with the rewritten SDP, and
          the call resolves to ``True``.
        * **Raw SDP** with ``sdp=``: for a far side that is not a SIP agent and
          hands over its answer some other way (a media server behind its own
          API). No message body is read or written; the call resolves to the
          rewritten SDP as ``str`` for the script to send itself.

        Profile precedence (matches the real implementation):

        1. Explicit ``profile=`` argument (script override).
        2. Profile recorded by the matching ``offer`` (looked up by A-leg
           Call-ID). Lets ``@b2bua.on_answer`` / ``@b2bua.on_early_media``
           call ``rtpengine.answer(reply)`` with no ``profile=`` and still
           get the directional flags from the offer-side profile.
        3. ``"rtp_passthrough"`` when no offer was ever recorded.

        Delayed offer (RFC 3264 §4): when the INVITE carried no SDP, the
        reply's SDP is the offer, not an answer. It goes to the engine as an
        ``offer`` from the replying party's side, and siphon completes it with
        the caller's answer from the ACK itself, so a script calls ``answer``
        the same way for both. A raw ``sdp=`` is always an answer.

        Whose SDP, and for whom. The SDP in a reply is the replying party's,
        and the rewritten SDP goes to the other party:

        * The callee replies (the 2xx or an 18x to the INVITE, or a delayed
          offer). The result goes to the caller, shaped by the profile's
          ``answer`` half.
        * The caller replies to a re-INVITE or an UPDATE from the callee. The
          result goes to the callee, shaped by the ``offer`` half, which is
          what the callee has been sent since the call was set up. The tags
          recorded for the two parties are not changed by it.

        ``received_from`` is stamped with the address the reply arrived from,
        never the address of the ``call=`` object, which is the other party's.
        Whether it is stamped is the replying party's own policy: the
        ``answer`` half's for the callee, the ``offer`` half's for the caller.

        Either command is addressed by the call-id the engine knows the call
        by, which differs from the SIP Call-ID after a siphon-terminated
        transfer re-anchored the call.

        Args:
            reply: Reply or Call object with SDP body. With ``sdp=`` it only
                   names the offer being answered: a ``Call``, ``Request`` or
                   ``Reply``, or a ``(call_id, from_tag)`` tuple. A bare
                   ``call_id`` string names no from-tag and raises
                   ``TypeError``.
            profile: Optional explicit RTP profile name. When omitted, the
                     profile recorded by the matching offer is used.
            call: Optional Call object — when provided, Call-ID and
                  From-tag are taken from this object (matching the earlier
                  ``offer``), while To-tag and SDP body still come from
                  ``reply``.
            ws_uri: WebSocket bridge URI override for this call (``siphon-rtp``
                    backend only). When omitted, the URI recorded by the
                    matching ``offer`` is reused — the same precedence as
                    ``profile``.
            sdp: The far side's answer SDP (``str`` or ``bytes``). Switches to
                 raw mode. Blank raises ``ValueError``. No source address is
                 carried for the far side: siphon never heard from it, so a
                 profile's ``received_from`` does not gate its media.
            to_tag: Tag naming the answering party to the engine. Raw mode only
                    (``ValueError`` without ``sdp=``). When omitted: the To-tag
                    on ``reply`` if it carries one, else the tag an earlier
                    answer on this call recorded (so a re-answer reaches the
                    same party), else a new one. The mock records what was
                    passed, ``None`` when omitted.
            scope: The per-call scope the leg's ``offer`` named; its recorded
                   profile and tags are that leg's own. Omitted: the node's
                   own scope. ``ValueError`` on a B2BUA reply or ``Call``.

        Returns:
            ``True``, or the rewritten SDP as ``str`` when ``sdp=`` was passed.
            The mock rewrites nothing and returns ``sdp`` as given.

        Example::

            @b2bua.on_invite
            async def on_invite(call):
                await rtpengine.offer(call, profile="rtp_passthrough")
                far_sdp = await my_media_server.connect(call.body)  # not SIP
                sdp = await rtpengine.answer(call, sdp=far_sdp)
                call.answer(200, "OK", body=sdp, content_type="application/sdp")
        """
        _check_typed_profile(profile)
        # Validate before recording anything: the runtime refuses these before
        # a command reaches the engine.
        scope = _media_scope(scope, (reply, call), "answer")
        sdp_text: Optional[str] = None
        if sdp is None:
            if to_tag is not None:
                raise ValueError(
                    "rtpengine.answer(to_tag=...) needs sdp=: a reply's own "
                    "To-tag names its answerer"
                )
        else:
            if isinstance(sdp, bytes):
                sdp_text = sdp.decode("utf-8", errors="replace")
            elif isinstance(sdp, str):
                sdp_text = sdp
            else:
                raise TypeError("rtpengine.answer(sdp=...) must be str or bytes")
            if not sdp_text.strip():
                raise ValueError("rtpengine.answer(sdp=...) is empty")
            if to_tag == "":
                raise ValueError("rtpengine.answer(to_tag=...) is empty")
            if isinstance(reply, str):
                raise TypeError(
                    "rtpengine.answer(sdp=...) needs the offer's from-tag: pass "
                    "the Call, Request or Reply, or a (call_id, from_tag) tuple, "
                    "not a bare call_id"
                )

        if profile is None and scope is not None:
            # A scoped leg reuses its own leg's offer profile.
            profile = self._scoped_profiles.get(scope)
        if profile is None:
            # Mirror real behavior: recover from last recorded offer.
            for op, recorded in reversed(self.operations):
                if op == "offer":
                    profile = recorded
                    break
            else:
                profile = "rtp_passthrough"
        self.operations.append(("answer", profile))
        self.media_scopes.append(("answer", scope))
        self._track_answered(_resolve_media_target(call if call is not None else reply)[0], scope=scope)
        resolved_ws_uri = self._resolve_ws_uri(ws_uri, call or reply)
        self.ws_uris.append(("answer", resolved_ws_uri))
        if resolved_ws_uri is not None:
            # A takeover negotiated at offer/answer: the engine refuses a split
            # over it, and it goes with the call like an attached one.
            self._record_takeover(
                _resolve_media_target(call if call is not None else reply)[0], scope, True
            )
        self.media_overrides.append(("answer", _media_overrides(
            beep_detection, beep_cadence_guard_ms, ws_sample_rate,
            ws_tee_sample_rate, ws_vad_engine, ws_vad_min_speech_ms,
        )))
        if sdp_text is None:
            return True
        call_id, from_tag = _resolve_media_target(call if call is not None else reply)
        self.media_calls.append({
            "op": "answer",
            "call_id": call_id,
            "from_tag": from_tag,
            "to_tag": to_tag,
            "sdp": sdp_text,
            "profile": profile,
        })
        return sdp_text

    async def answer_local(
        self,
        call: Any,
        profile: Optional[str] = None,
        auto_reject: bool = True,
        ws_uri: Optional[str] = None,
        beep_detection: Optional[bool] = None,
        beep_cadence_guard_ms: Optional[int] = None,
        ws_sample_rate: Optional[int] = None,
        ws_tee_sample_rate: Optional[int] = None,
        ws_vad_engine: Optional[str] = None,
        ws_vad_min_speech_ms: Optional[int] = None,
        scope: Optional[str] = None,
    ) -> Optional[str]:
        """Single-leg UAS answer — synthesise an RFC 3264 answer for the
        caller's **own** offer, with the media engine as the far side (IVR /
        echo / announcement server).

        Unlike :meth:`answer`, this takes the offer (INVITE), not a peer's
        reply: there is no far leg, so the engine picks one encodable codec
        from the offer and returns the answer SDP for the script to put in its
        own 2xx.

        Profile precedence matches :meth:`answer` (explicit ``profile=`` →
        profile recorded by a matching ``offer`` → ``"rtp_passthrough"``).

        When the offer has no encodable codec (primed in tests via
        :meth:`set_answer_local_no_codec`), the engine cannot answer:

        * with ``auto_reject=True`` (default) and a ``Call`` target, a deferred
          ``488 Not Acceptable Here`` is recorded on the call
          (``call.reject(488, "Not Acceptable Here")``) and the coroutine
          resolves to ``None``;
        * with ``auto_reject=False`` (or a non-``Call`` target) it raises
          ``ValueError`` instead.

        Native ``siphon-rtp`` backend only.

        Args:
            call: A ``Call`` (B2BUA) — or ``Request`` — carrying the INVITE
                  offer whose Call-ID / From-tag drive the single-leg answer.
            profile: Optional explicit RTP profile name. When omitted, the
                     profile recorded by a matching offer is used.
            auto_reject: When ``True`` (default) and ``call`` is a ``Call``, a
                         no-encodable-codec result records a deferred 488 and
                         returns ``None``. When ``False`` it raises
                         ``ValueError``.
            ws_uri: Bridge this leg's audio to an external WebSocket media
                    server instead of a far SIP leg — the shape a voice-AI
                    answer takes, since the WS server *is* the far side.
                    Overrides the profile's own ``ws_uri``; supports the same
                    placeholders as :meth:`offer`.
            scope: Answer this leg as an engine call of its own, as
                   :meth:`offer` anchors one; pass it to the leg's later
                   verbs. ``ValueError`` on a B2BUA ``Call``.

        Returns:
            The answer SDP as ``str`` on success, or ``None`` when the offer had
            no encodable codec and it was auto-rejected with a 488.

        Example::

            @b2bua.on_invite
            async def on_invite(call):
                sdp = await rtpengine.answer_local(call, profile="ivr")
                if sdp is not None:
                    call.answer(200, "OK", body=sdp, content_type="application/sdp")
                    await rtpengine.play_media(call, file="/prompts/welcome.wav")
        """
        _check_typed_profile(profile)
        scope = _media_scope(scope, (call,), "answer_local")
        self.media_scopes.append(("answer_local", scope))
        if profile is None and scope is not None:
            profile = self._scoped_profiles.get(scope)
        if profile is None:
            # Mirror real behavior: recover from the last recorded offer.
            for op, recorded in reversed(self.operations):
                if op == "offer":
                    profile = recorded
                    break
            else:
                profile = "rtp_passthrough"

        # Resolved before the no-codec branch so a bad template raises
        # regardless of whether the engine could answer, as it does for real.
        resolved_ws_uri = self._resolve_ws_uri(ws_uri, call)

        if self._answer_local_no_codec:
            can_reject = auto_reject and hasattr(call, "reject")
            if can_reject:
                call.reject(488, "Not Acceptable Here")
                self.operations.append(("answer_local", None))
                self.media_calls.append({
                    "op": "answer_local",
                    "profile": profile,
                    "auto_reject": auto_reject,
                    "answered": False,
                    "ws_uri": resolved_ws_uri,
                })
                return None
            raise ValueError("no encodable codec in offer")

        self.operations.append(("answer_local", profile))
        answered_call_id, _ = _resolve_media_target(call)
        if answered_call_id:
            self._anchored_legs.setdefault(answered_call_id, set()).add(scope)
        self._track_answered(answered_call_id, locally=True, scope=scope)
        self.ws_uris.append(("answer_local", resolved_ws_uri))
        self.media_overrides.append(("answer_local", _media_overrides(
            beep_detection, beep_cadence_guard_ms, ws_sample_rate,
            ws_tee_sample_rate, ws_vad_engine, ws_vad_min_speech_ms,
        )))
        self.media_calls.append({
            "op": "answer_local",
            "profile": profile,
            "auto_reject": auto_reject,
            "answered": True,
            "ws_uri": resolved_ws_uri,
        })
        return self._answer_local_sdp

    async def delete(self, request: Any, scope: Optional[str] = None) -> bool:
        """Send ``delete`` command to tear down media session.

        On a call seated in a conference room (:meth:`conference_join`) this
        leaves the room. Without ``scope`` it also ends every leg an
        ``offer(..., scope=...)`` anchored under the Call-ID, so one BYE ends
        both legs a proxy anchored; with ``scope`` only that leg goes.

        Args:
            request: Request or Call object (uses Call-ID + From-tag).
            scope: Delete only the leg anchored under this per-call scope.
                   ``ValueError`` on a B2BUA ``Call``.

        Returns:
            ``True`` on success.

        Example::

            @proxy.on_request("BYE")
            async def bye(request):
                await rtpengine.delete(request)  # both scoped legs go
                request.relay()
        """
        scope = _media_scope(scope, (request,), "delete")
        self.media_scopes.append(("delete", scope))
        call_id, _ = _resolve_media_target(request)
        self._forget_legs(call_id, scope)
        self._forget_call(call_id, scope)
        seated = self.conference_seat(call_id) if call_id else None
        if seated is not None:
            self._leave_seat(*seated)
            self.operations.append(("conference_leave", seated[0]))
        self.operations.append(("delete", None))
        return True

    async def delete_call(self, call_id: str, from_tag: Optional[str] = None,
                          scope: Optional[str] = None) -> bool:
        """Tear down a call's media by Call-ID, without a SIP message in hand.

        For a call that ends outside any SIP transaction: an Rx Abort-Session
        (``@diameter.on_request``), an N5 termination (``@sbi.on_terminate``),
        a periodic sweep. :meth:`delete` needs a request, reply or call to read
        the tags from; this needs only the Call-ID::

            @sbi.on_terminate
            async def bearer_gone(termination):
                call_id = await cache.fetch("n5", termination["resUri"])
                if call_id:
                    await rtpengine.delete_call(call_id)

        A call this process anchored is deleted with its own engine call-id
        and From-tag. ``from_tag`` overrides the tracked tag. With neither,
        the whole call is deleted by id (rtpengine; siphon-rtp limits it to
        calls this node created). rtpproxy cannot address a call without a
        tag, so there an untracked call needs ``from_tag``.

        Args:
            call_id: The SIP Call-ID the media was anchored under.
            from_tag: The From-tag to delete with, if not the tracked one.
            scope: Release only the leg an ``offer(..., scope=...)`` anchored
                   under this scope. Omitted: the call's own media and every
                   leg anchored under the Call-ID, each under its own scope.

        Returns:
            ``True`` when the engine released the call, ``False`` when it no
            longer held it (already timed out, or never anchored). The mock
            answers ``False`` for a Call-ID it already released.

        Raises:
            ValueError: ``call_id`` is empty.
            RuntimeError: the engine could not be reached or refused the delete.
        """
        if not call_id:
            raise ValueError("call_id is empty")
        scope = _media_scope(scope, (), "delete_call")
        self.media_scopes.append(("delete_call", scope))
        self._forget_legs(call_id, scope)
        self._forget_call(call_id, scope)
        seated = self.conference_seat(call_id)
        if seated is not None:
            self._leave_seat(*seated)
            self.operations.append(("conference_leave", seated[0]))
        self.operations.append(("delete_call", call_id))
        if call_id in self._released_call_ids:
            return False
        self._released_call_ids.add(call_id)
        return True

    async def ping(self) -> bool:
        """Health check: ping RTPEngine instance(s).

        Returns:
            ``True`` if healthy.
        """
        return self._healthy

    async def play_media(
        self,
        target: Any,
        file: Optional[str] = None,
        blob: Optional[bytes] = None,
        db_id: Optional[int] = None,
        tone: Optional[str] = None,
        url: Optional[str] = None,
        repeat: Union[int, str, None] = None,
        start_ms: Optional[int] = None,
        duration_ms: Optional[int] = None,
        gain_decibels: Optional[int] = None,
        to_tag: Optional[str] = None,
        wait: bool = True,
        scope: Optional[str] = None,
    ) -> Optional[int]:
        """Inject an audio prompt toward a party, replacing what it receives.

        Exactly one of ``file``/``blob``/``db_id``/``tone``/``url`` must be
        supplied. The party whose tag ``target`` gives hears the prompt: the
        engine plays toward that leg (siphon-rtp ``play_media``, "Play audio
        toward a leg"), and the other party keeps hearing it live. A SIP
        object gives the From-tag, so ``play_media(call)`` plays to the
        caller; ``(call_id, callee_tag)`` plays to the callee. Pass ``to_tag``
        to scope to a specific peer in MPTY scenarios.

        Requires rtpengine built with ``--with-transcoding`` and launched
        with ``--audio-player=on-demand``. AMR-NB/WB prompts need licensed
        codec plugins; G.711 and Opus prompts work without them.

        Args:
            target: Request, Reply, or Call object.
            file: Absolute path to an audio file on the rtpengine host.
            blob: Raw audio bytes to play (e.g. TTS output).
            db_id: Reference to a prompt stored in rtpengine's prompt DB.
            tone: A synthesised call-progress tone, with no audio file to
                provision. Either a preset name (``"ringback_eu"``,
                ``"busy_na"``, ``"dial_uk"``, ...) or an explicit cadence spec
                in the engine's tone grammar (``"425/1000,0/4000*inf"`` is
                425 Hz one second on, four seconds off, forever). The two are
                told apart by the ``/``. Rendered at the leg's codec rate, so
                never resampled. Native **siphon-rtp** backend only.
            url: An ``http://`` / ``https://`` WAV the **engine** fetches from
                its own network position. The fetch is bounded engine-side
                (connect, first-byte, deadline, size cap, redirect cap) and runs
                off the media path, so a URL that never answers ends the
                *playback*, never the leg. The accept carries no duration, since
                the length is unknown until the body arrives. Native
                **siphon-rtp** backend only.
            repeat: Total number of times to play the prompt (default once),
                or ``"inf"`` to play until stopped -- music on hold. ``"inf"``
                needs ``wait=False`` (an endless play never finishes) and the
                native **siphon-rtp** backend. Anything else raises
                ``ValueError``.
            start_ms: Offset into the file at which to start (ms).
            duration_ms: Cap on playback length (ms).
            gain_decibels: Playout gain in whole decibels relative to the
                source's own level, clamped engine-side to -60..=+12. Native
                **siphon-rtp** backend only.
            to_tag: Optional peer tag for MPTY scoping.
            wait: When ``True`` (default, native siphon-rtp backend), the real
                runtime blocks until the prompt finishes playing so a script can
                sequence a following action (e.g. ``echo()``) after it. The
                coroutine parks while it waits. ``wait=False`` returns as soon as
                the engine accepts the prompt (fire-and-forget). In this mock the
                call always returns immediately (the completion event is a runtime
                behavior); ``wait`` is recorded for assertions.
            scope: The per-call scope the leg was offered under
                (``offer(..., scope=)``), for a proxy anchoring two legs of
                one Call-ID. Omitted: the node's call, or the call's one
                scoped leg when only one is anchored and the call has no
                session of its own. ``ValueError`` when invalid, or on a
                B2BUA ``Call``.

        Returns:
            Prompt duration in ms if rtpengine reports one (mock returns
            the value set via :meth:`set_play_media_duration`, else ``None``).

        Example::

            @b2bua.on_invite
            async def on_invite(call):
                await rtpengine.offer(call, profile="ivr")
                call.answer(200, "OK", body=call.body, content_type="application/sdp")
                await rtpengine.play_media(call, file="/prompts/welcome.wav")  # wait=True
                await rtpengine.echo(call)                                     # after prompt
        """
        source = _resolve_play_source(file, blob, db_id, tone, url)
        repeat = _resolve_play_repeat(repeat, wait)
        call_id, resolved_from_tag = _resolve_media_target(target)
        scope = self._leg_scope(scope, target, call_id, "play_media")
        self.operations.append(("play_media", source))
        self.media_calls.append({
            "op": "play_media",
            "call_id": call_id,
            "from_tag": resolved_from_tag,
            "file": file,
            "blob": blob,
            "db_id": db_id,
            "tone": tone,
            "url": url,
            "repeat": repeat,
            "start_ms": start_ms,
            "duration_ms": duration_ms,
            "gain_decibels": gain_decibels,
            "overlay": False,
            "to_tag": to_tag,
            "wait": wait,
        })
        return self._play_media_duration_ms

    async def play_overlay(
        self,
        target: Any,
        file: Optional[str] = None,
        blob: Optional[bytes] = None,
        db_id: Optional[int] = None,
        tone: Optional[str] = None,
        url: Optional[str] = None,
        repeat: Union[int, str, None] = None,
        start_ms: Optional[int] = None,
        duration_ms: Optional[int] = None,
        gain_decibels: Optional[int] = None,
        to_tag: Optional[str] = None,
        scope: Optional[str] = None,
    ) -> Optional[int]:
        """Start an **overlay** playback and return its ``play_id`` handle.

        The additive twin of :meth:`play_media`: audio is mixed *under* the
        party's live egress instead of replacing it. Where ``play_media``
        answers "how long did it play", this answers "which playback is it",
        because that is what an overlay is for -- a music bed you will duck
        with :meth:`set_play_gain` and stop individually with
        ``stop_media(target, play_id=...)``.

        Up to **four** overlays run concurrently per direction, each with its
        own ``play_id`` and its own completion. Starting a fifth is rejected
        rather than displacing one, since a script that lost a playback it
        believes is running has no way to notice. An overlay never supersedes
        anything, including another overlay.

        Returns on the engine's accept: an overlay is background audio, so
        there is no ``wait``. Native **siphon-rtp** backend only.

        Args:
            target: Request, Reply, or Call object.
            file: Absolute path to an audio file on the engine host.
            blob: Raw audio bytes to play.
            db_id: Reference to a prompt in the engine's prompt DB.
            tone: A preset name or cadence spec, as for :meth:`play_media`.
            url: An ``http://`` / ``https://`` WAV the engine fetches.
            repeat: Total number of times to play, or ``"inf"`` to play
                until stopped. Anything else raises ``ValueError``.
            start_ms: Offset into the source at which to start (ms).
            duration_ms: Hard playout cap -- the only bound, short of a stop,
                on an endless (``*inf``) tone.
            gain_decibels: Playout gain relative to the source's own level.
            to_tag: Optional peer tag for MPTY scoping.
            scope: The per-call scope the leg was offered under
                (``offer(..., scope=)``), for a proxy anchoring two legs of
                one Call-ID. Omitted: the node's call, or the call's one
                scoped leg when only one is anchored and the call has no
                session of its own. ``ValueError`` when invalid, or on a
                B2BUA ``Call``.

        Returns:
            The ``play_id`` of the started overlay (mock returns the value set
            via :meth:`set_play_overlay_id`, default ``1``).

        Example::

            bed = await rtpengine.play_overlay(
                call, file="/prompts/hold.wav", repeat="inf")
            await rtpengine.play_media(call, file="/prompts/agent.wav")
            await rtpengine.set_play_gain(call, bed, -18)
            await rtpengine.stop_media(call, play_id=bed)
        """
        source = _resolve_play_source(file, blob, db_id, tone, url)
        repeat = _resolve_play_repeat(repeat)
        call_id, resolved_from_tag = _resolve_media_target(target)
        scope = self._leg_scope(scope, target, call_id, "play_overlay")
        self.operations.append(("play_overlay", source))
        self.media_calls.append({
            "op": "play_overlay",
            "call_id": call_id,
            "from_tag": resolved_from_tag,
            "file": file,
            "blob": blob,
            "db_id": db_id,
            "tone": tone,
            "url": url,
            "repeat": repeat,
            "start_ms": start_ms,
            "duration_ms": duration_ms,
            "gain_decibels": gain_decibels,
            "overlay": True,
            "to_tag": to_tag,
        })
        return self._play_overlay_id

    async def start_recording(self, target: Any, path: Optional[str] = None,
                              direction: str = "ingress", channels: str = "mono",
                              max_duration_ms: Optional[int] = None,
                              silence_ms: Optional[int] = None, scope: Optional[str] = None,
                              format: str = "wav",
                              bitrate_bps: Optional[int] = None) -> str:
        """Start recording the call's decoded audio to a file.

        Returns on the engine's accept with the ``recording_id``; the recording
        runs until :meth:`stop_recording`, ``max_duration_ms``, ``silence_ms``
        or the end of the call. ``format`` is ``"wav"`` (16-bit PCM, the
        default) or ``"ogg_opus"`` (Opus in Ogg, about a seventh of the size);
        ``bitrate_bps`` sets the Opus target, 6000 to 510000, and is refused
        with ``"wav"``. Works on a call the engine answered itself
        (``answer_local``), which is what a voicemail box is, and on a relayed
        call, where ``channels="stereo"`` puts each party on its own channel.
        ``direction`` is ``"ingress"`` (default), ``"egress"`` or ``"both"``;
        ``channels`` ``"mono"`` or ``"stereo"``. Native **siphon-rtp** backend
        only, and ``ogg_opus`` needs siphon-rtp 0.15.0 or later.

        In the mock the id is ``"rec-<n>"`` and the recording is pending until
        the test calls :meth:`finish_recording`.

        ``scope``: the per-call scope the leg was offered under
        (``offer(..., scope=)``); omitted, the call's one scoped leg when
        only one is anchored, else the node's call. ``ValueError`` when
        invalid, or on a B2BUA ``Call``.
        """
        if format not in ("wav", "ogg_opus"):
            raise ValueError(f"format {format!r} is wav or ogg_opus")
        if bitrate_bps is not None:
            if format != "ogg_opus":
                raise ValueError("bitrate_bps is an ogg_opus setting")
            if not 6_000 <= bitrate_bps <= 510_000:
                raise ValueError(f"bitrate_bps {bitrate_bps} is outside 6000 to 510000")
        if direction not in ("ingress", "egress", "both"):
            raise ValueError(f"direction {direction!r} is ingress, egress or both")
        if channels not in ("mono", "stereo"):
            raise ValueError(f"channels {channels!r} is mono or stereo")
        call_id, from_tag = _resolve_media_target(target)
        self._recording_serial = getattr(self, "_recording_serial", 0) + 1
        recording_id = f"rec-{self._recording_serial}"
        scope = self._leg_scope(scope, target, call_id, "start_recording")
        self.operations.append(("start_recording", recording_id))
        self.media_calls.append({
            "op": "start_recording", "call_id": call_id, "from_tag": from_tag,
            "recording_id": recording_id, "path": path, "direction": direction,
            "channels": channels, "max_duration_ms": max_duration_ms,
            "silence_ms": silence_ms, "format": format, "bitrate_bps": bitrate_bps,
        })
        return recording_id

    def finish_recording(self, recording_id: str, *, path: Optional[str] = None,
                         duration_ms: int = 0, reason: str = "stopped",
                         scope: Optional[str] = None) -> int:
        """Test helper: the engine reports ``recording_id`` ended and closed.

        Resolves a :meth:`wait_recording` on it and fires the matching
        :meth:`on_recording_finished` handlers with the call and tag the
        recording was started on. Returns how many handlers fired.
        """
        finished = getattr(self, "finished_recordings", {})
        finished[recording_id] = {
            "recording_id": recording_id, "path": path,
            "duration_ms": duration_ms, "reason": reason,
        }
        self.finished_recordings = finished
        started = next((call for call in self.media_calls
                        if call.get("op") == "start_recording"
                        and call.get("recording_id") == recording_id), None)
        if started is None:
            return 0
        return self.fire_recording_finished(
            started["call_id"], started["from_tag"], recording_id,
            path=path, reason=reason, duration_ms=duration_ms, scope=scope)

    async def wait_recording(self, target: Any, recording_id: str,
                             timeout_ms: int = 3_600_000, scope: Optional[str] = None) -> Optional[dict]:
        """Wait until a recording ended and its file is closed.

        Returns ``{"recording_id", "path", "duration_ms", "reason"}`` (reason
        ``"stopped"``, ``"max_duration"``, ``"silence"``, ``"call_ended"`` or
        ``"error"``), or ``None`` when no end was reported in ``timeout_ms``.
        In the mock: what :meth:`finish_recording` set, else ``None``.

        ``scope``: the per-call scope the leg was offered under
        (``offer(..., scope=)``); omitted, the call's one scoped leg when
        only one is anchored, else the node's call. ``ValueError`` when
        invalid, or on a B2BUA ``Call``.
        """
        call_id, _ = _resolve_media_target(target)
        scope = self._leg_scope(scope, target, call_id, "wait_recording")
        return getattr(self, "finished_recordings", {}).get(recording_id)

    async def record(self, target: Any, path: Optional[str] = None,
                     direction: str = "ingress", channels: str = "mono",
                     max_duration_ms: Optional[int] = None,
                     silence_ms: Optional[int] = None,
                     timeout_ms: Optional[int] = None, scope: Optional[str] = None,
                     format: str = "wav",
                     bitrate_bps: Optional[int] = None) -> Optional[dict]:
        """Record and wait for the closed file: :meth:`start_recording` then
        :meth:`wait_recording`.

        Example::

            message = await rtpengine.record(call, path="/spool/m1.wav",
                                             max_duration_ms=120000,
                                             silence_ms=5000)

        ``scope``: the per-call scope the leg was offered under
        (``offer(..., scope=)``); omitted, the call's one scoped leg when
        only one is anchored, else the node's call. ``ValueError`` when
        invalid, or on a B2BUA ``Call``.
        """
        recording_id = await self.start_recording(
            target, path=path, direction=direction, channels=channels,
            max_duration_ms=max_duration_ms, silence_ms=silence_ms, scope=scope,
            format=format, bitrate_bps=bitrate_bps)
        return await self.wait_recording(target, recording_id, scope=scope)

    async def stop_recording(self, target: Any,
                             recording_id: Optional[str] = None, scope: Optional[str] = None) -> bool:
        """Stop one recording, or every recording on the call.

        ``scope``: the per-call scope the leg was offered under
        (``offer(..., scope=)``); omitted, the call's one scoped leg when
        only one is anchored, else the node's call. ``ValueError`` when
        invalid, or on a B2BUA ``Call``.
        """
        call_id, from_tag = _resolve_media_target(target)
        scope = self._leg_scope(scope, target, call_id, "stop_recording")
        self.operations.append(("stop_recording", recording_id))
        self.media_calls.append({
            "op": "stop_recording", "call_id": call_id, "from_tag": from_tag,
            "recording_id": recording_id,
        })
        return True

    def key_digits(self, call_id: str, digits: str) -> None:
        """Test helper: queue digits the caller keys on ``call_id``, read by the
        next :meth:`read_digits` calls."""
        keyed = getattr(self, "keyed_digits", {})
        keyed.setdefault(call_id, []).extend(digits)
        self.keyed_digits = keyed

    async def read_digits(self, target: Any, terminators: str = "#",
                          max_digits: Optional[int] = None,
                          timeout_ms: int = 5000,
                          inter_digit_timeout_ms: int = 3000, scope: Optional[str] = None) -> tuple:
        """Collect the digits the caller keys (RFC 4733) until a terminator
        (not included), ``max_digits``, ``timeout_ms`` with nothing keyed or
        ``inter_digit_timeout_ms`` after the last digit.

        Returns ``(digits, reason)``, reason ``"terminator"``,
        ``"max_digits"``, ``"timeout"``, ``"inter_digit_timeout"`` or
        ``"interrupted"``. Digits a read takes are not also
        ``@rtpengine.on_dtmf`` events. In the mock the digits come from
        :meth:`key_digits`.

        ``scope``: the per-call scope the leg was offered under
        (``offer(..., scope=)``); omitted, the call's one scoped leg when
        only one is anchored, else the node's call. ``ValueError`` when
        invalid, or on a B2BUA ``Call``.
        """
        if max_digits == 0:
            raise ValueError("max_digits is at least 1 when given")
        call_id, _ = _resolve_media_target(target)
        scope = self._leg_scope(scope, target, call_id, "read_digits")
        queue = getattr(self, "keyed_digits", {}).get(call_id, [])
        digits = ""
        while queue:
            digit = queue.pop(0)
            if digit in terminators:
                return digits, "terminator"
            digits += digit
            if max_digits is not None and len(digits) >= max_digits:
                return digits, "max_digits"
        return digits, "inter_digit_timeout" if digits else "timeout"

    async def stop_media(self, target: Any, play_id: Optional[int] = None, scope: Optional[str] = None) -> bool:
        """Stop prompt playback on the selected monologue.

        Args:
            target: Request, Reply, or Call object.
            play_id: Stop one specific playback (an individual overlay slot,
                from :meth:`play_overlay`). Omitting it stops everything
                playing on the leg. Native **siphon-rtp** backend only: the
                other backends have no handle on an individual playback and
                raise rather than widening this into "stop everything", which
                would kill playbacks the script meant to keep running.
            scope: The per-call scope the leg was offered under
                (``offer(..., scope=)``), for a proxy anchoring two legs of
                one Call-ID. Omitted: the node's call, or the call's one
                scoped leg when only one is anchored and the call has no
                session of its own. ``ValueError`` when invalid, or on a
                B2BUA ``Call``.

        Returns:
            ``True`` on success.
        """
        call_id, from_tag = _resolve_media_target(target)
        scope = self._leg_scope(scope, target, call_id, "stop_media")
        self.operations.append(("stop_media", play_id))
        self.media_calls.append({
            "op": "stop_media",
            "call_id": call_id,
            "from_tag": from_tag,
            "play_id": play_id,
        })
        return True

    async def set_play_gain(
        self,
        target: Any,
        play_id: int,
        gain_decibels: int,
        to_tag: Optional[str] = None,
        scope: Optional[str] = None,
    ) -> bool:
        """Retune the playout gain of a playback that is already running.

        How a script ducks a music bed under a prompt and lifts it again. A
        separate verb rather than a field on :meth:`play_media` because
        ``play_media`` is a *start*: reusing it would mean "start another
        playback", not "change this one". ``play_id`` is already the contract's
        handle on a running playback, so gain is addressed the same way.

        The engine answers an error when no playback on the call holds that
        ``play_id``, so a stale handle raises rather than silently doing
        nothing. Native **siphon-rtp** backend only.

        Args:
            target: Request, Reply, or Call object.
            play_id: The running playback to retune, from :meth:`play_overlay`.
            gain_decibels: New gain in whole decibels, clamped engine-side to
                -60..=+12.
            to_tag: Optional peer tag for MPTY scoping.
            scope: The per-call scope the leg was offered under
                (``offer(..., scope=)``), for a proxy anchoring two legs of
                one Call-ID. Omitted: the node's call, or the call's one
                scoped leg when only one is anchored and the call has no
                session of its own. ``ValueError`` when invalid, or on a
                B2BUA ``Call``.

        Returns:
            ``True`` on success.
        """
        call_id, from_tag = _resolve_media_target(target)
        scope = self._leg_scope(scope, target, call_id, "set_play_gain")
        self.operations.append(("set_play_gain", play_id))
        self.media_calls.append({
            "op": "set_play_gain",
            "call_id": call_id,
            "from_tag": from_tag,
            "play_id": play_id,
            "gain_decibels": gain_decibels,
            "to_tag": to_tag,
        })
        return True

    # -- Conference rooms (siphon-rtp's mixer) ------------------------------

    _CONFERENCE_ROLES = ("talker", "listener", "muted", "whisper", "monitor")

    @staticmethod
    def _check_dtmf(dtmf: Optional[str]) -> Optional[str]:
        """Validate ``dtmf=``: ``None``, ``"events"`` or ``"forward"``."""
        if dtmf not in (None, "events", "forward"):
            raise ValueError(f'dtmf must be "events" or "forward", got {dtmf!r}')
        return dtmf

    def _conference_dtmf(self, dtmf: Optional[str], route: bool = False) -> str:
        """The digit forwarding a seat is given, or kept (``""`` on a route that
        names none). An engine that does not list ``conference_dtmf`` would drop
        the digits, so ``"forward"`` (and any explicit route ``dtmf``) is refused
        there with nothing recorded."""
        self._check_dtmf(dtmf)
        needed = dtmf is not None if route else dtmf == "forward"
        if needed and not self._conference_dtmf_supported:
            raise RuntimeError(
                "rtpengine conference seat dtmf forwarding failed: not supported by the "
                "siphon-rtp (an engine that does not list conference_dtmf) media backend"
            )
        return (dtmf or "") if route else (dtmf or "events")

    @staticmethod
    def _conference_role(
        role: str, target: Optional[str], whisper_target: Optional[str]
    ) -> dict[str, Any]:
        """Validate ``role`` and its targets the way the runtime does."""
        if role not in MockRtpEngine._CONFERENCE_ROLES:
            raise ValueError(
                f"role must be one of {', '.join(MockRtpEngine._CONFERENCE_ROLES)}, got {role!r}"
            )
        if role in ("whisper", "monitor") and target is None:
            raise ValueError(f"role {role!r} needs target= (the seat's from-tag it applies to)")
        if role in ("talker", "listener", "muted") and (target or whisper_target):
            raise ValueError(f"role {role!r} takes no target= or whisper_target=")
        if role == "whisper" and whisper_target is not None:
            raise ValueError("role 'whisper' takes no whisper_target=")
        return {"role": role, "target": target, "whisper_target": whisper_target}

    @staticmethod
    def _conference_seat_of(target: Any) -> tuple[str, str]:
        """``(call_id, from_tag)`` of the seat a verb names.

        A ``Request`` carries its From-tag; a mock ``Call`` carries one only in
        a ``From`` header passed to it, so without one the mock seats the call
        under its Call-ID instead. A ``(call_id, from_tag)`` pair names the
        seat directly; a bare string names none.
        """
        if isinstance(target, str):
            raise TypeError(
                "a conference seat is addressed by a Request/Call or a (call_id, from_tag) pair"
            )
        call_id, from_tag = _resolve_media_target(target)
        if not from_tag and hasattr(target, "header"):
            match = re.search(r";\s*tag=([^;>\s]+)", target.header("From") or "")
            from_tag = match.group(1) if match else None
        return call_id or "", from_tag or call_id or ""

    def _conference_room(self, conference_id: str, verb: str) -> dict[str, dict[str, Any]]:
        if not conference_id:
            raise ValueError(f"rtpengine.{verb}(conference_id) is empty")
        room = self.conferences.get(conference_id)
        if room is None:
            raise RuntimeError(f"rtpengine.{verb} failed: unknown conference: {conference_id}")
        return room

    def conference_seat(self, call_id: str) -> Optional[tuple[str, str]]:
        """``(conference_id, from_tag)`` of the seat ``call_id`` holds, or
        ``None`` (test helper)."""
        for conference_id, room in self.conferences.items():
            for from_tag, seat in room.items():
                if seat["call_id"] == call_id:
                    return conference_id, from_tag
        return None

    def _roster(self, conference_id: str) -> list[dict]:
        """The room as ``b2bua.conference_roster`` reads it."""
        room = self.conferences.get(conference_id, {})
        return [
            {
                "call_id": seat.get("sip_call_id", seat["call_id"]),
                "from_tag": from_tag,
                "party_uri": seat.get("party_uri"),
                "role": seat.get("role", "talker"),
                "dtmf": seat.get("dtmf", "events"),
                "joined_at": seat.get("joined_at", 0.0),
                "kind": seat.get("kind", "joined"),
                "owner_call_id": seat.get("owner_call_id"),
            }
            for from_tag, seat in room.items()
        ]

    def _seat_in(self, conference_id: str, from_tag: str, seat: dict[str, Any]) -> None:
        """Seat a participant and report it to ``@b2bua.on_conference_change``."""
        seat.setdefault("kind", "joined")
        seat.setdefault("joined_at", time.time())
        seat.setdefault("owner_call_id", None)
        self.conferences.setdefault(conference_id, {})[from_tag] = seat
        self._conference_changed(conference_id, "joined", seat)

    def _conference_changed(self, conference_id: str, change: str, seat: dict[str, Any]) -> None:
        """Tell ``@b2bua.on_conference_change`` handlers of a seat that came
        in or went out, with the room as it is now, and carry out
        ``on_last_leave="end_owner"``."""
        roster = self._roster(conference_id)
        owner = seat.get("owner_call_id")
        if owner is None:
            owners = {other["owner_call_id"] for other in roster if other["owner_call_id"]}
            owner = owners.pop() if len(owners) == 1 else None
        call_id = seat.get("sip_call_id", seat["call_id"])
        errors = get_b2bua().conference_change_errors
        for fn, is_async in _registry.get("b2bua.on_conference_change"):
            try:
                if is_async:
                    _run_to_completion(fn(conference_id, owner, change, call_id, roster))
                else:
                    fn(conference_id, owner, change, call_id, roster)
            except Exception as error:
                errors.append(error)
        if (change == "left" and seat.get("kind") == "adopted"
                and seat.get("on_last_leave") == "end_owner"):
            self._end_owner_when_alone(conference_id, seat, roster)

    def _end_owner_when_alone(self, conference_id: str, seat: dict[str, Any],
                              roster: list[dict]) -> None:
        owner_call_id = seat["owner_call_id"]
        b2bua = get_b2bua()
        if owner_call_id in b2bua._ended_owners:
            return
        if any(other["call_id"] != owner_call_id for other in roster):
            return
        b2bua._ended_owners.add(owner_call_id)
        b2bua.terminates.append({"call_id": owner_call_id, "reason": "Q.850;cause=16"})
        owner_seat = self.conference_seat(owner_call_id)
        if owner_seat is not None:
            self._leave_seat(*owner_seat)
            self.operations.append(("conference_leave", owner_seat[0]))

    def _leave_seat(self, conference_id: str, from_tag: str) -> None:
        room = self.conferences.get(conference_id, {})
        seat = room.pop(from_tag, None)
        if not room:
            # The room dies with its last seat, and its bridges and playbacks
            # with it.
            self.conferences.pop(conference_id, None)
            self.conference_bridges = [
                bridge for bridge in self.conference_bridges
                if conference_id not in (bridge[0], bridge[1])
            ]
            self.conference_plays = {
                play_id: play for play_id, play in self.conference_plays.items()
                if play["conference_id"] != conference_id
            }
        if seat is not None:
            self._conference_changed(conference_id, "left", seat)

    async def conference_join(
        self,
        conference_id: str,
        call: Any,
        role: str = "talker",
        target: Optional[str] = None,
        whisper_target: Optional[str] = None,
        profile: Optional[str] = None,
        dtmf: Optional[str] = None,
    ) -> str:
        """Seat a call in a conference room and resolve to the answer SDP for
        the script's own 2xx.

        The media engine mixes: every seat hears the room minus itself. The
        first join of a ``conference_id`` creates the room and the last
        :meth:`conference_leave` ends it, so the script owns the id (a
        conference factory URI, RFC 4579 section 5.2, mints one per room).
        The engine answers the participant's offer with its own endpoint and
        the participant's codec, as :meth:`answer_local` does for a call it
        answers alone.

        A seat is the participant's From-tag. That is the name
        :meth:`on_active_speaker` and a room's :meth:`on_dtmf` hand back (a
        room's DTMF arrives with the room id as ``call_id``), so a roster keyed
        by From-tag reads them directly.

        Roles (``role=``), who hears whom:

        * ``"talker"`` hears the room minus itself and is heard (default);
        * ``"listener"`` and ``"muted"`` hear the room and are heard by no one;
        * ``"whisper"`` is heard only by ``target`` (a seat's From-tag);
        * ``"monitor"`` hears ``target`` alone, unknown to it, and may whisper
          to ``whisper_target``.

        Limits of the engine (siphon-rtp 0.14.0): 64 seats a room; the offer's
        **first** audio codec is the seat's codec, and the engine must be able
        to decode it and encode the mix back into it (AMR needs an ``amr``
        build of the engine, G.729 a ``g729`` one, and EVS is not
        implemented). The engine
        does not apply a profile's codec policy, WebSocket bridge or tee,
        recording or DSP knobs to a seat, so a profile that sets one raises
        ``ValueError`` rather than seating the call without it. A call holds
        one seat: a second join raises ``ValueError``; leave first.

        ``rtpengine.delete(call)`` on a seated call leaves its room.

        Native **siphon-rtp** backend only; the other backends raise
        ``RuntimeError`` ("not supported by the ... media backend").

        Args:
            conference_id: The room.
            call: The ``Call`` / ``Request`` carrying the participant's offer
                (INVITE).
            role: See above.
            target: The seat a ``"whisper"`` / ``"monitor"`` role applies to.
            whisper_target: The seat a ``"monitor"`` also whispers to.
            profile: RTP profile name, resolved as for :meth:`answer_local`.
            dtmf: ``"events"`` (default, also ``None``): the seat's RFC 4733
                digits only raise ``@rtpengine.on_dtmf``. ``"forward"``: the
                room also regenerates them toward every other seat, each in
                that seat's own payload type and clock. An engine that does not
                list ``conference_dtmf`` refuses ``"forward"``
                (``RuntimeError``; prime it with
                :meth:`set_conference_dtmf_supported`). Anything else raises
                ``ValueError``. The seat's setting is on the roster.

        Returns:
            The answer SDP as ``str``.

        Raises:
            ValueError: the engine cannot encode the room mix in the
                participant's codec (primed in tests with
                :meth:`set_conference_join_no_codec`), the call is already
                seated, or ``role`` / targets do not fit.

        Example::

            @b2bua.on_invite
            async def on_invite(call):
                sdp = await rtpengine.conference_join("room-1", call)
                call.answer(200, "OK", body=sdp, content_type="application/sdp")
        """
        _check_typed_profile(profile)
        if not conference_id:
            raise ValueError("rtpengine.conference_join(conference_id) is empty")
        seat_role = self._conference_role(role, target, whisper_target)
        seat_dtmf = self._conference_dtmf(dtmf)
        call_id, from_tag = self._conference_seat_of(call)
        seated = self.conference_seat(call_id)
        if seated is not None:
            raise ValueError(
                f"call {call_id} is already seated in conference {seated[0]!r}; "
                "conference_leave it first"
            )
        if self._conference_join_no_codec:
            raise ValueError("no encodable codec in offer")
        self.operations.append(("conference_join", conference_id))
        self.media_calls.append({
            "op": "conference_join",
            "conference_id": conference_id,
            "call_id": call_id,
            "from_tag": from_tag,
            "profile": profile,
            **seat_role,
        })
        self._seat_in(conference_id, from_tag, {
            "call_id": call_id, "profile": profile, "dtmf": seat_dtmf,
            "party_uri": _party_uri(call), **seat_role,
        })
        return self._conference_join_sdp

    async def conference_leave(self, conference_id: str, call: Any) -> bool:
        """Free a call's seat; the room ends with its last seat.

        ``call`` is the ``Call`` / ``Request`` that joined, or a
        ``(call_id, from_tag)`` pair. A seat the room does not hold raises
        ``RuntimeError``, as the engine refuses it.

        Returns:
            ``True`` on success.
        """
        call_id, from_tag = self._conference_seat_of(call)
        if self.conference_offers.pop((conference_id, from_tag), None) is not None:
            # An offered seat never answered: freed, as the engine frees it.
            self.media_calls.append({
                "op": "conference_leave",
                "conference_id": conference_id,
                "call_id": call_id,
                "from_tag": from_tag,
            })
            return True
        room = self._conference_room(conference_id, "conference_leave")
        if from_tag not in room:
            raise RuntimeError(
                "rtpengine.conference_leave failed: no such conference participant"
            )
        self._leave_seat(conference_id, from_tag)
        self.operations.append(("conference_leave", conference_id))
        self.media_calls.append({
            "op": "conference_leave",
            "conference_id": conference_id,
            "call_id": call_id,
            "from_tag": from_tag,
        })
        return True

    async def conference_route(
        self,
        conference_id: str,
        call: Any,
        role: str,
        target: Optional[str] = None,
        whisper_target: Optional[str] = None,
        dtmf: Optional[str] = None,
    ) -> bool:
        """Change who a seat hears and who hears it, live (no re-INVITE):
        ``role``, ``target`` and ``whisper_target`` as for
        :meth:`conference_join`. Muting a participant is
        ``conference_route(room, call, "muted")``.

        ``dtmf`` switches the seat's digit forwarding (``"events"`` or
        ``"forward"``); ``None`` keeps it. An engine that does not list
        ``conference_dtmf`` refuses an explicit ``dtmf``. A seat the room does
        not hold raises ``RuntimeError``, as the engine answers an error for
        it.

        Returns:
            ``True`` on success.
        """
        seat_role = self._conference_role(role, target, whisper_target)
        seat_dtmf = self._conference_dtmf(dtmf, route=True)
        room = self._conference_room(conference_id, "conference_route")
        _, from_tag = self._conference_seat_of(call)
        if from_tag not in room:
            raise RuntimeError(
                "rtpengine.conference_route failed: no such conference or participant"
            )
        room[from_tag].update(seat_role)
        if seat_dtmf:
            room[from_tag]["dtmf"] = seat_dtmf
        self.operations.append(("conference_route", role))
        self.media_calls.append({
            "op": "conference_route",
            "conference_id": conference_id,
            "from_tag": from_tag,
            **seat_role,
            "dtmf": seat_dtmf or None,
        })
        return True

    async def conference_bridge(
        self, conference_a: str, conference_b: str, direction: str = "both"
    ) -> bool:
        """Link two live rooms, so one hears the other or each hears the other.

        ``direction`` is ``"both"`` (default), ``"a_to_b"`` (room A's
        participants are heard in room B) or ``"b_to_a"``. This is what
        merging two conferences is. Both rooms run at 16 kHz while bridged,
        and :meth:`conference_unbridge` unlinks them; a bridge also ends with
        either room.

        Returns:
            ``True`` on success.
        """
        if direction not in ("both", "a_to_b", "b_to_a"):
            raise ValueError(
                f"direction must be one of both, a_to_b, b_to_a, got {direction!r}"
            )
        if conference_a == conference_b:
            raise ValueError(
                "rtpengine.conference_bridge links two rooms; both ids name the same one"
            )
        if conference_a not in self.conferences or conference_b not in self.conferences:
            raise RuntimeError(
                "rtpengine.conference_bridge failed: one or both conferences do not exist"
            )
        self.conference_bridges.append((conference_a, conference_b, direction))
        self.operations.append(("conference_bridge", direction))
        self.media_calls.append({
            "op": "conference_bridge",
            "conference_a": conference_a,
            "conference_b": conference_b,
            "direction": direction,
        })
        return True

    async def conference_unbridge(self, conference_a: str, conference_b: str) -> bool:
        """Unlink two rooms :meth:`conference_bridge` linked, in both
        directions, whichever way the link was made. Splitting two merged
        conferences again.

        Returns:
            ``True`` on success.

        Raises:
            ValueError: both ids name one room, or one is empty.
            RuntimeError: the rooms are not linked.
        """
        if not conference_a or not conference_b:
            raise ValueError("rtpengine.conference_unbridge(conference_a/b) is empty")
        if conference_a == conference_b:
            raise ValueError(
                "rtpengine.conference_unbridge unlinks two rooms; both ids name the same one"
            )
        pair = {conference_a, conference_b}
        linked = [bridge for bridge in self.conference_bridges if {bridge[0], bridge[1]} == pair]
        if not linked:
            raise RuntimeError(
                "rtpengine.conference_unbridge failed: the two conferences are not bridged"
            )
        self.conference_bridges = [
            bridge for bridge in self.conference_bridges if bridge not in linked
        ]
        self.operations.append(("conference_unbridge", conference_a))
        self.media_calls.append({
            "op": "conference_unbridge",
            "conference_a": conference_a,
            "conference_b": conference_b,
        })
        return True

    async def conference_offer(
        self,
        conference_id: str,
        seat_tag: str,
        role: str = "talker",
        target: Optional[str] = None,
        whisper_target: Optional[str] = None,
        profile: Optional[str] = None,
        dtmf: Optional[str] = None,
    ) -> str:
        """Offer a seat for a participant the focus calls out, and resolve to
        the offer SDP for the INVITE (RFC 4579 section 5.5, a REFER to the
        focus naming a user; TS 24.605 CONF).

        The engine allocates the seat and offers every codec the room can mix
        (plain RTP/AVP; a profile's codec flags edit the list). The seat joins
        the room on :meth:`conference_answer`; one never answered is freed by
        :meth:`conference_leave` with ``(call_id, seat_tag)`` or by the
        engine's setup timeout.

        Args:
            conference_id: The room; created on its first seat.
            seat_tag: The seat's name, a SIP token unique in the room. The
                engine names the seat by it where it names a joined seat by
                its From-tag (:meth:`on_active_speaker`, a room's DTMF).
            role: The seat's role, as for :meth:`conference_join`.
            target: As for :meth:`conference_join`.
            whisper_target: As for :meth:`conference_join`.
            profile: The RTP profile whose offer half shapes the seat.
            dtmf: As for :meth:`conference_join`.

        Returns:
            The offer SDP as ``str``.

        Example::

            sdp = await rtpengine.conference_offer(room, tag)
            call_id = b2bua.originate(target, sdp=sdp)
            # in @b2bua.on_answer(call, reply):
            await rtpengine.conference_answer(room, (call.call_id, tag), reply.body)
        """
        _check_typed_profile(profile)
        if not conference_id:
            raise ValueError("rtpengine.conference_offer(conference_id) is empty")
        if not seat_tag or not re.fullmatch(r"[A-Za-z0-9.!%*_+`'~-]+", seat_tag):
            raise ValueError(
                f"rtpengine.conference_offer(seat_tag) must be a SIP token (a From-tag), got {seat_tag!r}"
            )
        seat_role = self._conference_role(role, target, whisper_target)
        seat_dtmf = self._conference_dtmf(dtmf)
        key = (conference_id, seat_tag)
        if key in self.conference_offers or seat_tag in self.conferences.get(conference_id, {}):
            raise RuntimeError(
                f"rtpengine.conference_offer failed: {seat_tag} is already offered or seated"
            )
        self.conference_offers[key] = {"profile": profile, "dtmf": seat_dtmf, **seat_role}
        self.operations.append(("conference_offer", conference_id))
        self.media_calls.append({
            "op": "conference_offer",
            "conference_id": conference_id,
            "from_tag": seat_tag,
            "profile": profile,
            "dtmf": seat_dtmf,
            **seat_role,
        })
        return self._conference_offer_sdp

    async def conference_answer(
        self,
        conference_id: str,
        call: Any,
        answer_sdp: Union[str, bytes],
        received_from: Optional[str] = None,
    ) -> bool:
        """Seat a participant the focus called out, on its answer to the offer
        :meth:`conference_offer` made.

        ``call`` names the seat: the ``(call_id, seat_tag)`` pair of the call
        that carried the offer (its teardown, ``rtpengine.delete(call)``, then
        leaves the room). ``answer_sdp`` is the participant's answer, e.g.
        ``reply.body`` in ``@b2bua.on_answer``. ``received_from`` is the IP the
        answer came from (``reply.source_ip``), for a participant behind NAT
        whose ``c=`` is private: the seat takes its media from there and sends
        the mix there. Recorded on the seat as ``received_from``.

        Returns:
            ``True`` once seated.

        Raises:
            ValueError: no offer is pending for the seat, the answer is empty,
                ``received_from`` is not an IP address, or the engine refused
                it (a codec it did not offer, a rejected stream); the offered
                seat is freed.
        """
        if not conference_id:
            raise ValueError("rtpengine.conference_answer(conference_id) is empty")
        if received_from is not None:
            import ipaddress

            try:
                ipaddress.ip_address(received_from)
            except ValueError:
                raise ValueError(
                    "rtpengine.conference_answer(received_from) is an IP address, "
                    f"got {received_from!r}"
                ) from None
        call_id, seat_tag = self._conference_seat_of(call)
        if not answer_sdp:
            raise ValueError("rtpengine.conference_answer needs the participant's answer SDP")
        offered = self.conference_offers.pop((conference_id, seat_tag), None)
        if offered is None:
            raise ValueError(
                "rtpengine.conference_answer refused: no offer is pending for this seat"
            )
        self.operations.append(("conference_answer", conference_id))
        self.media_calls.append({
            "op": "conference_answer",
            "conference_id": conference_id,
            "call_id": call_id,
            "from_tag": seat_tag,
        })
        self._seat_in(conference_id, seat_tag, {
            "call_id": call_id, **offered, "received_from": received_from,
            "party_uri": _party_uri(call, answered=True),
        })
        return True

    async def conference_play(
        self,
        conference_id: str,
        file: Optional[str] = None,
        blob: Optional[bytes] = None,
        tone: Optional[str] = None,
        repeat: Any = None,
        start_ms: Optional[int] = None,
        duration_ms: Optional[int] = None,
        gain_decibels: Optional[int] = None,
    ) -> int:
        """Play audio into a room and resolve to its ``play_id``.

        Every seat hears it and nobody is mixed-minus-self against it, which
        is what an entry tone, "this conference is being recorded" or music
        for a lone participant need. Exactly one of ``file`` (a WAV on the
        engine host), ``blob`` (WAV bytes) or ``tone`` (a preset or a cadence,
        as for :meth:`play_media`). siphon-rtp plays no URL into a room. Up to
        four run at once.

        Accept-on-start: the end arrives as :meth:`on_play_finished` with the
        room id as ``call_id`` and an empty ``from_tag`` (fire it in tests with
        :meth:`fire_play_finished`). Retune with
        :meth:`conference_set_play_gain`, end with
        :meth:`conference_stop_play`.

        Args:
            conference_id: The room, which must exist.
            file: A WAV on the engine host (exactly one of the three sources).
            blob: WAV bytes.
            tone: A tone preset name or cadence spec.
            repeat: Total play count, or ``"inf"`` until stopped.
            start_ms: Offset into the source.
            duration_ms: Hard playout cap.
            gain_decibels: Gain relative to the source, -60..=+12.

        Returns:
            The ``play_id``.
        """
        self._conference_room(conference_id, "conference_play")
        sources = {"file": file, "blob": blob, "tone": tone}
        given = [name for name, value in sources.items() if value is not None]
        if len(given) != 1:
            raise ValueError(
                "rtpengine.conference_play needs exactly one of file, blob or tone"
            )
        if repeat is not None and not (
            (isinstance(repeat, int) and repeat >= 0)
            or (isinstance(repeat, str) and repeat.lower() == "inf")
        ):
            raise ValueError(
                'repeat must be a total play count (a non-negative integer) or "inf"'
            )
        play_id = self._conference_play_id
        self._conference_play_id += 1
        play = {
            "op": "conference_play",
            "conference_id": conference_id,
            "play_id": play_id,
            "source": given[0],
            given[0]: sources[given[0]],
            "repeat": repeat,
            "start_ms": start_ms,
            "duration_ms": duration_ms,
            "gain_decibels": gain_decibels,
        }
        self.conference_plays[play_id] = play
        self.operations.append(("conference_play", given[0]))
        self.media_calls.append(play)
        return play_id

    async def conference_stop_play(
        self, conference_id: str, play_id: Optional[int] = None
    ) -> bool:
        """Stop one room playback by ``play_id``, or every one in the room.

        A ``play_id`` that is not running raises ``RuntimeError``, as the
        engine refuses it.

        Returns:
            ``True`` on success.
        """
        self._conference_room(conference_id, "conference_stop_play")
        if play_id is not None:
            play = self.conference_plays.get(play_id)
            if play is None or play["conference_id"] != conference_id:
                raise RuntimeError(
                    f"rtpengine.conference_stop_play failed: no playback {play_id} in the room"
                )
            del self.conference_plays[play_id]
        else:
            self.conference_plays = {
                running: play for running, play in self.conference_plays.items()
                if play["conference_id"] != conference_id
            }
        self.operations.append(("conference_stop_play", conference_id))
        self.media_calls.append({
            "op": "conference_stop_play",
            "conference_id": conference_id,
            "play_id": play_id,
        })
        return True

    async def conference_set_play_gain(
        self, conference_id: str, play_id: int, gain_decibels: int
    ) -> bool:
        """Retune a running room playback's gain, -60..=+12 dB: how an
        announcement ducks under the conversation rather than burying it.

        Returns:
            ``True`` on success.
        """
        self._conference_room(conference_id, "conference_set_play_gain")
        play = self.conference_plays.get(play_id)
        if play is None or play["conference_id"] != conference_id:
            raise RuntimeError(
                f"rtpengine.conference_set_play_gain failed: no playback {play_id} in the room"
            )
        play["gain_decibels"] = gain_decibels
        self.operations.append(("conference_set_play_gain", conference_id))
        self.media_calls.append({
            "op": "conference_set_play_gain",
            "conference_id": conference_id,
            "play_id": play_id,
            "gain_decibels": gain_decibels,
        })
        return True

    async def conference_start_recording(
        self, conference_id: str, path: Optional[str] = None,
        max_duration_ms: Optional[int] = None, silence_ms: Optional[int] = None,
    ) -> str:
        """Record a room's listener mix (its seats, any bridged room, any room
        playback) to a 16 kHz 16-bit PCM WAV. Returns on the engine's accept
        with the ``recording_id``; it runs until
        :meth:`conference_stop_recording`, ``max_duration_ms``, ``silence_ms``
        or the end of the room. ``path``'s directory must exist.

        In the mock the id is ``"rec-<n>"`` and the recording is pending until
        the test calls :meth:`finish_recording`.
        """
        if max_duration_ms == 0 or silence_ms == 0:
            raise ValueError("max_duration_ms and silence_ms are positive when given")
        self._conference_room(conference_id, "conference_start_recording")
        self._recording_serial = getattr(self, "_recording_serial", 0) + 1
        recording_id = f"rec-{self._recording_serial}"
        self.operations.append(("conference_start_recording", conference_id))
        self.media_calls.append({
            "op": "conference_start_recording", "conference_id": conference_id,
            "recording_id": recording_id, "path": path,
            "max_duration_ms": max_duration_ms, "silence_ms": silence_ms,
        })
        return recording_id

    async def conference_stop_recording(
        self, conference_id: str, recording_id: Optional[str] = None
    ) -> bool:
        """Stop one room recording, or every recording of the room."""
        self._conference_room(conference_id, "conference_stop_recording")
        self.operations.append(("conference_stop_recording", conference_id))
        self.media_calls.append({
            "op": "conference_stop_recording", "conference_id": conference_id,
            "recording_id": recording_id,
        })
        return True

    async def conference_wait_recording(
        self, conference_id: str, recording_id: str,
        timeout_ms: Optional[int] = None,
    ) -> Optional[dict]:
        """Wait until a room recording has ended and its file is closed: the
        dict :meth:`wait_recording` returns, or ``None`` after ``timeout_ms``
        (default an hour). In the mock: what :meth:`finish_recording` set."""
        return getattr(self, "finished_recordings", {}).get(recording_id)

    def set_conference_join_no_codec(self, no_codec: bool = True) -> None:
        """Prime :meth:`conference_join` to model an offer whose codec the
        room cannot encode (test helper): the next join raises
        ``ValueError``."""
        self._conference_join_no_codec = no_codec

    def set_conference_seat_supported(self, supported: bool = True) -> None:
        """Model an engine that does (or, with ``False``, does not) list
        ``conference_seat`` in its features, or a backend other than
        siphon-rtp: :meth:`MockB2bua.adopt_replaced` then resolves ``501``
        (test helper)."""
        self._conference_seat_supported = supported

    def set_conference_dtmf_supported(self, supported: bool = True) -> None:
        """Model an engine that does (or, with ``False``, does not) list
        ``conference_dtmf``: ``dtmf="forward"`` on :meth:`conference_join`,
        :meth:`conference_offer` and ``b2bua.adopt_replaced``, and an explicit
        ``dtmf`` on :meth:`conference_route`, are then refused with nothing
        done (``RuntimeError``, ``501`` for the merge) (test helper)."""
        self._conference_dtmf_supported = supported

    def refuse_conference_seat(self, reason: Optional[str] = "room full") -> None:
        """Prime the engine to refuse ``conference_seat`` (a full room, a
        codec it cannot mix, a draining node): :meth:`MockB2bua.adopt_replaced`
        then resolves ``488``. ``None`` clears it (test helper)."""
        self._conference_seat_refusal = reason

    def set_conference_join_sdp(self, sdp: str) -> None:
        """Set the answer SDP :meth:`conference_join` resolves to (test
        helper)."""
        self._conference_join_sdp = sdp

    async def play_dtmf(
        self,
        target: Any,
        code: str,
        duration_ms: Optional[int] = None,
        volume_dbm0: Optional[int] = None,
        pause_ms: Optional[int] = None,
        to_tag: Optional[str] = None,
        scope: Optional[str] = None,
    ) -> bool:
        """Inject DTMF tone(s) into the call.

        Args:
            target: Request, Reply, or Call object.
            code: A single digit (``"0"``–``"9"``, ``"*"``, ``"#"``,
                ``"A"``–``"D"``) or a string sequence of digits.
            duration_ms: Tone duration per digit.
            volume_dbm0: Tone volume in dBm0 (typically ``-8``).
            pause_ms: Inter-tone gap when ``code`` is a sequence.
            to_tag: Optional peer tag for MPTY scoping.
            scope: The per-call scope the leg was offered under
                (``offer(..., scope=)``), for a proxy anchoring two legs of
                one Call-ID. Omitted: the node's call, or the call's one
                scoped leg when only one is anchored and the call has no
                session of its own. ``ValueError`` when invalid, or on a
                B2BUA ``Call``.

        Example::

            await rtpengine.play_dtmf(call, "123#", duration_ms=100)
        """
        call_id, resolved_from_tag = _resolve_media_target(target)
        scope = self._leg_scope(scope, target, call_id, "play_dtmf")
        self.operations.append(("play_dtmf", code))
        self.media_calls.append({
            "op": "play_dtmf",
            "call_id": call_id,
            "from_tag": resolved_from_tag,
            "code": code,
            "duration_ms": duration_ms,
            "volume_dbm0": volume_dbm0,
            "pause_ms": pause_ms,
            "to_tag": to_tag,
        })
        return True

    async def silence_media(self, target: Any, scope: Optional[str] = None) -> bool:
        """Replace outgoing audio on the selected monologue with silence.

        Pair with :meth:`unsilence_media` to restore the original stream.

        ``scope``: the per-call scope the leg was offered under
        (``offer(..., scope=)``); omitted, the call's one scoped leg when
        only one is anchored, else the node's call. ``ValueError`` when
        invalid, or on a B2BUA ``Call``.
        """
        call_id, from_tag = _resolve_media_target(target)
        scope = self._leg_scope(scope, target, call_id, "silence_media")
        self.operations.append(("silence_media", None))
        self.media_calls.append({"op": "silence_media", "call_id": call_id, "from_tag": from_tag})
        return True

    async def unsilence_media(self, target: Any, scope: Optional[str] = None) -> bool:
        """Stop replacing outgoing audio with silence (undo :meth:`silence_media`).

        ``scope``: the per-call scope the leg was offered under
        (``offer(..., scope=)``); omitted, the call's one scoped leg when
        only one is anchored, else the node's call. ``ValueError`` when
        invalid, or on a B2BUA ``Call``.
        """
        call_id, from_tag = _resolve_media_target(target)
        scope = self._leg_scope(scope, target, call_id, "unsilence_media")
        self.operations.append(("unsilence_media", None))
        self.media_calls.append({"op": "unsilence_media", "call_id": call_id, "from_tag": from_tag})
        return True

    async def block_media(self, target: Any, scope: Optional[str] = None) -> bool:
        """Drop outgoing packets on the selected monologue entirely.

        Pair with :meth:`unblock_media` to resume.

        ``scope``: the per-call scope the leg was offered under
        (``offer(..., scope=)``); omitted, the call's one scoped leg when
        only one is anchored, else the node's call. ``ValueError`` when
        invalid, or on a B2BUA ``Call``.
        """
        call_id, from_tag = _resolve_media_target(target)
        scope = self._leg_scope(scope, target, call_id, "block_media")
        self.operations.append(("block_media", None))
        self.media_calls.append({"op": "block_media", "call_id": call_id, "from_tag": from_tag})
        return True

    async def unblock_media(self, target: Any, scope: Optional[str] = None) -> bool:
        """Resume forwarding the selected monologue's packets.

        ``scope``: the per-call scope the leg was offered under
        (``offer(..., scope=)``); omitted, the call's one scoped leg when
        only one is anchored, else the node's call. ``ValueError`` when
        invalid, or on a B2BUA ``Call``.
        """
        call_id, from_tag = _resolve_media_target(target)
        scope = self._leg_scope(scope, target, call_id, "unblock_media")
        self.operations.append(("unblock_media", None))
        self.media_calls.append({"op": "unblock_media", "call_id": call_id, "from_tag": from_tag})
        return True

    async def echo(self, target: Any, enabled: bool = True, scope: Optional[str] = None) -> bool:
        """Toggle echo-test mode on a call — reflect the caller's ingress audio
        back to itself (single-leg IVR echo).

        ``enabled=False`` stops echoing. Native ``siphon-rtp`` backend only;
        DTMF and media-timeout events still fire while echoing.

        ``scope``: the per-call scope the leg was offered under
        (``offer(..., scope=)``); omitted, the call's one scoped leg when
        only one is anchored, else the node's call. ``ValueError`` when
        invalid, or on a B2BUA ``Call``.
        """
        call_id, from_tag = _resolve_media_target(target)
        scope = self._leg_scope(scope, target, call_id, "echo")
        self.operations.append(("echo", enabled))
        self.media_calls.append({
            "op": "echo",
            "enabled": enabled,
            "call_id": call_id,
            "from_tag": from_tag,
        })
        return True

    async def subscribe_request(
        self,
        call_id: str,
        from_tag: str,
        to_tag: str,
        sdp: Optional[bytes] = None,
        profile: Optional[str] = None,
        scope: Optional[str] = None,
    ) -> bytes:
        """Create a new subscription to an existing call's media (MPTY / MRF
        conference focus).

        Args:
            call_id: rtpengine call-id of the source session.
            from_tag: source monologue tag whose outgoing audio is subscribed.
            to_tag: subscriber tag to create.
            sdp: Optional inbound SDP for the subscriber.
            profile: RTP profile name (defaults to ``"rtp_passthrough"``).
            scope: The per-call scope the leg was offered under
                (``offer(..., scope=)``), for a proxy anchoring two legs of
                one Call-ID. Omitted: the node's call, or the call's one
                scoped leg when only one is anchored and the call has no
                session of its own. ``ValueError`` when invalid, or on a
                B2BUA ``Call``.

        Returns:
            The subscriber SDP as ``bytes``.
        """
        _check_typed_profile(profile)
        scope = self._leg_scope(scope, None, call_id, "subscribe_request")
        self.operations.append(("subscribe_request", to_tag))
        self.media_calls.append({
            "op": "subscribe_request",
            "call_id": call_id,
            "from_tag": from_tag,
            "to_tag": to_tag,
            "sdp": sdp,
            "profile": profile,
        })
        return self._subscribe_request_sdp

    async def subscribe_answer(
        self,
        call_id: str,
        from_tag: str,
        to_tag: str,
        sdp: bytes,
        profile: Optional[str] = None,
        scope: Optional[str] = None,
    ) -> bytes:
        """Complete the SDP negotiation for a subscription created via
        :meth:`subscribe_request`.

        Returns:
            The rewritten SDP as ``bytes`` (may be empty).

        ``scope``: the per-call scope the leg was offered under
        (``offer(..., scope=)``); omitted, the call's one scoped leg when
        only one is anchored, else the node's call. ``ValueError`` when
        invalid, or on a B2BUA ``Call``.
        """
        _check_typed_profile(profile)
        scope = self._leg_scope(scope, None, call_id, "subscribe_answer")
        self.operations.append(("subscribe_answer", to_tag))
        self.media_calls.append({
            "op": "subscribe_answer",
            "call_id": call_id,
            "from_tag": from_tag,
            "to_tag": to_tag,
            "sdp": sdp,
            "profile": profile,
        })
        return self._subscribe_answer_sdp

    async def unsubscribe(
        self,
        call_id: str,
        from_tag: str,
        to_tag: str,
        scope: Optional[str] = None,
    ) -> bool:
        """Tear down a subscription created via :meth:`subscribe_request`.

        ``scope``: the per-call scope the leg was offered under
        (``offer(..., scope=)``); omitted, the call's one scoped leg when
        only one is anchored, else the node's call. ``ValueError`` when
        invalid, or on a B2BUA ``Call``.
        """
        scope = self._leg_scope(scope, None, call_id, "unsubscribe")
        self.operations.append(("unsubscribe", to_tag))
        self.media_calls.append({
            "op": "unsubscribe",
            "call_id": call_id,
            "from_tag": from_tag,
            "to_tag": to_tag,
        })
        return True

    async def attach_ws_tee(
        self,
        target: Any,
        ws_uri: str,
        direction: str = "both",
        channels: Optional[int] = None,
        sample_rate: Optional[int] = None,
        scope: Optional[str] = None,
    ) -> bool:
        """Attach a **WebSocket tee** to a live call — stream a copy of its
        decoded audio to a WebSocket media server while the call keeps relaying.

        The distinction from the ``ws_uri`` media-profile flag matters:

        * ``ws_uri`` is a **takeover** — the WebSocket server *becomes* leg A's
          far side and the A↔B relay is not wired.  That is the voice-AI
          answer-the-call shape.
        * A tee is **send-only and additive** — the call relays (or transcodes)
          normally *and* streams a copy of its audio out.  Any SIPREC
          subscription and recording on the same leg keep running untouched.

        Use a tee for live transcription, agent-assist, sentiment or compliance
        monitoring on a call that is otherwise a normal two-party call.

        A tee never affects the call: the engine drops frames rather than
        stalling the media path if the consumer cannot keep up, and a failure
        raises rather than tearing anything down — catch it and carry on.

        Requires ``media.backend: siphon-rtp``; the rtpengine and rtpproxy
        backends raise rather than silently doing nothing.

        Args:
            target: Request, Reply, or Call object, a ``(call_id, from_tag)``
                pair, or a bare ``call_id``.
            ws_uri: ``ws://`` or ``wss://`` URI the engine dials as a client.
                ``{call_id}`` (the SIP Call-ID), ``{from_tag}``,
                ``{from_user}`` and ``{to_user}`` expand as they do on a
                profile's ``ws_uri``.
            direction: Which leg(s) to stream — ``"both"`` (default),
                ``"caller"`` (the offerer) or ``"callee"`` (the answerer).
            channels: Wire channel count — ``2`` interleaves caller/callee as
                stereo, ``1`` mixes them to mono. Only meaningful with
                ``direction="both"``; a single-leg tee is always mono. ``None``
                (default) leaves the engine's choice: 2 for both legs, 1 for one.
            sample_rate: L16 wire sample rate in Hz, independent of the legs'
                codec rates -- the engine resamples the teed copy into it. Must
                be a multiple of 1000 within 8000-48000; the engine *fails* the
                attach on anything else rather than clamping, so it is checked
                here first. ``None`` (default) leaves the engine's choice.
            scope: The per-call scope the leg was offered under
                (``offer(..., scope=)``), for a proxy anchoring two legs of
                one Call-ID. Omitted: the node's call, or the call's one
                scoped leg when only one is anchored and the call has no
                session of its own. ``ValueError`` when invalid, or on a
                B2BUA ``Call``.

        Returns:
            ``True`` on success.

        Example::

            @b2bua.on_answer
            async def on_answer(call, reply):
                await rtpengine.answer(reply)
                try:
                    await rtpengine.attach_ws_tee(call, f"wss://asr.internal/{call.call_id}")
                except RuntimeError as error:
                    log.warn(f"transcription tee unavailable: {error}")
        """
        if direction not in ("both", "caller", "callee"):
            raise ValueError(
                "attach_ws_tee direction must be one of both / caller / callee, "
                f"got {direction!r}"
            )
        if channels is not None and channels not in (1, 2):
            raise ValueError(
                f"attach_ws_tee channels must be 1 or 2, got {channels}"
            )
        if sample_rate is not None:
            _validate_ws_sample_rate("attach_ws_tee sample_rate", sample_rate)
        ws_uri = self._expand_ws_uri(ws_uri, target)
        call_id, from_tag = _resolve_media_target(target)
        scope = self._leg_scope(scope, target, call_id, "attach_ws_tee")
        self.operations.append(("attach_ws_tee", ws_uri))
        self.media_calls.append({
            "op": "attach_ws_tee",
            "call_id": call_id,
            "from_tag": from_tag,
            "ws_uri": ws_uri,
            "direction": direction,
            "channels": channels,
            "sample_rate": sample_rate,
        })
        return True

    async def detach_ws_tee(self, target: Any, scope: Optional[str] = None) -> bool:
        """Detach a call's **WebSocket tee**, closing its stream.

        Idempotent — detaching a call with no tee is not an error. A tee is
        also torn down automatically when the call ends, so an explicit detach
        is only needed to stop streaming mid-call.

        Requires ``media.backend: siphon-rtp``.

        Args:
            target: Request, Reply, or Call object.
            scope: The per-call scope the leg was offered under
                (``offer(..., scope=)``), for a proxy anchoring two legs of
                one Call-ID. Omitted: the node's call, or the call's one
                scoped leg when only one is anchored and the call has no
                session of its own. ``ValueError`` when invalid, or on a
                B2BUA ``Call``.

        Returns:
            ``True`` on success.

        Example::

            await rtpengine.detach_ws_tee(call)
        """
        call_id, from_tag = _resolve_media_target(target)
        scope = self._leg_scope(scope, target, call_id, "detach_ws_tee")
        self.operations.append(("detach_ws_tee", None))
        self.media_calls.append({
            "op": "detach_ws_tee",
            "call_id": call_id,
            "from_tag": from_tag,
        })
        return True

    async def attach_ws_bridge(
        self, target: Any, ws_uri: str, profile: Optional[str] = None,
        scope: Optional[str] = None, party: Optional[str] = None,
        mode: Optional[str] = None, whisper_to: Optional[str] = None,
    ) -> bool:
        """Attach a **WebSocket takeover bridge** to a live call, or re-point an
        existing one at a different server.

        The opposite of :meth:`attach_ws_tee` in what it does to the call. A tee
        is *additive* — the call keeps relaying and a copy is streamed out. A
        bridge is a *takeover*: the WebSocket server becomes this leg's far side
        and A<->B is unwired for as long as the bridge lives.

        Calling it on a call that already has a bridge **re-points** it rather
        than failing, and the media path never drops in between — which is what
        lets one party be moved from one media server to another without the
        other party hearing a gap.

        Requires ``media.backend: siphon-rtp``.

        Pass ``profile=`` to give the bridge a media profile's bridge settings
        (``ws_sample_rate``, ``noise_suppression``, ``echo_cancellation``,
        ``ws_vad``, ``ws_barge_in``), read as an answer with ``ws_uri`` reads
        them. Without it the engine runs the bridge at the leg's own rate with
        uplink processing off (a re-point keeps what the bridge had), so a bot
        attached after a greeting gets no barge-in and 8 kHz on a G.711 leg.

        ``party="answerer"`` takes the callee (the to-tag leg) over instead of
        the caller; the caller is parked and hears what :meth:`play_media`
        sends it. ``mode="join"`` adds the bot to the call instead (both
        parties keep talking and hear it), and ``mode="whisper",
        whisper_to="offerer"`` lets one party hear it alone. Each needs an
        engine that lists the feature (``ws_takeover_party``,
        ``ws_bridge_join``) and raises without it rather than taking the
        offerer over.

        Args:
            target: Request, Reply, or Call object, a ``(call_id, from_tag)``
                pair, or a bare ``call_id``.
            ws_uri: ``ws://`` or ``wss://`` URI the engine dials as a client,
                templated as for :meth:`attach_ws_tee`.
            profile: Name of a media profile (built-in such as ``"voice_ai"``,
                or one from ``media.profiles``). siphon raises ``ValueError``
                for an unknown name before anything reaches the engine.
            party: ``"offerer"`` (the default) or ``"answerer"``: who a
                takeover takes. ``ValueError`` for any other value, and with
                ``mode="join"`` or ``"whisper"``.
            mode: ``"takeover"`` (the default), ``"join"`` or ``"whisper"``.
            whisper_to: ``"offerer"`` or ``"answerer"``, the party that hears
                a whisper. Required with ``mode="whisper"``, refused otherwise.
            scope: The per-call scope the leg was offered under
                (``offer(..., scope=)``), for a proxy anchoring two legs of
                one Call-ID. Omitted: the node's call, or the call's one
                scoped leg when only one is anchored and the call has no
                session of its own. ``ValueError`` when invalid, or on a
                B2BUA ``Call``.

        Returns:
            ``True`` on success.

        Raises:
            ValueError: an unknown ``party`` / ``mode`` / ``whisper_to``, or a
                combination the engine refuses (its token in the message).
            RuntimeError: the engine refused the attach; the exception's
                ``token`` attribute carries its token
                (``ws-takeover-no-answerer``, ``ws-takeover-mode-mismatch``, ...).

        Example::

            # Greet first, then hand the caller to the assistant with the
            # settings it would have had at the answer:
            await rtpengine.attach_ws_bridge(call, "wss://ai.internal/session-1",
                                             profile="voice_ai")
            # ... later, hand the same caller to a different model session:
            await rtpengine.attach_ws_bridge(call, "wss://ai.internal/session-2")
            # A coach only the caller hears:
            await rtpengine.attach_ws_bridge(call, "wss://coach.example.com/s",
                                             mode="whisper", whisper_to="offerer")
        """
        _check_bridge_shape(party, mode, whisper_to)
        ws_uri = self._expand_ws_uri(ws_uri, target)
        call_id, from_tag = _resolve_media_target(target)
        scope = self._leg_scope(scope, target, call_id, "attach_ws_bridge")
        self._record_takeover(call_id, scope, True)
        self.operations.append(("attach_ws_bridge", ws_uri))
        self.media_calls.append({
            "op": "attach_ws_bridge",
            "call_id": call_id,
            "from_tag": from_tag,
            "ws_uri": ws_uri,
            "profile": profile,
            "party": party,
            "mode": mode,
            "whisper_to": whisper_to,
        })
        return True

    async def detach_ws_bridge(self, target: Any, scope: Optional[str] = None) -> bool:
        """Detach a call's **WebSocket takeover bridge**, putting its media path
        back the way it was.

        Not idempotent, unlike :meth:`detach_ws_tee`. The engine refuses a
        detach when there is no relay to return the call to — a bridge
        negotiated through ``ws_uri`` on the media profile *is* the call's media
        path, and a single-leg (``answer_local``) takeover has no second party
        that could ever be relayed to. Both raise rather than answering success,
        because the alternative is a live call with no audio path at all.
        Re-point those with :meth:`attach_ws_bridge`, or end the call.

        Requires ``media.backend: siphon-rtp``.

        Args:
            target: Request, Reply, or Call object.
            scope: The per-call scope the leg was offered under
                (``offer(..., scope=)``), for a proxy anchoring two legs of
                one Call-ID. Omitted: the node's call, or the call's one
                scoped leg when only one is anchored and the call has no
                session of its own. ``ValueError`` when invalid, or on a
                B2BUA ``Call``.

        Returns:
            ``True`` on success.

        Example::

            await rtpengine.detach_ws_bridge(call)   # back to relaying A<->B
        """
        call_id, from_tag = _resolve_media_target(target)
        scope = self._leg_scope(scope, target, call_id, "detach_ws_bridge")
        self._record_takeover(call_id, scope, False)
        self.operations.append(("detach_ws_bridge", None))
        self.media_calls.append({
            "op": "detach_ws_bridge",
            "call_id": call_id,
            "from_tag": from_tag,
        })
        return True

    def on_dtmf(self, func_or_none: Any = None, *,
                call_id: Optional[str] = None,
                from_tag: Optional[str] = None) -> Any:
        """Register a handler for inbound DTMF events from rtpengine.

        Usage::

            @rtpengine.on_dtmf
            def handle_any(call_id, from_tag, digit, duration_ms, volume):
                ...

            @rtpengine.on_dtmf(call_id="abc", from_tag="ftag1")
            def handle_specific(call_id, from_tag, digit, duration_ms, volume):
                ...

        A digit on a leg anchored under a per-call scope
        (``offer(..., scope=)``) arrives under the SIP Call-ID, and a handler
        that takes a ``scope`` keyword is also given the scope. Every media
        event decorator works this way; a handler without the keyword is
        called as before::

            @rtpengine.on_dtmf
            def handle_leg(call_id, from_tag, digit, duration_ms, volume, scope=None):
                if scope == "term":
                    ...
        """
        def decorator(fn: Any) -> Any:
            self._dtmf_handlers.append({
                "fn": fn,
                "call_id": call_id,
                "from_tag": from_tag,
            })
            return fn
        if func_or_none is not None:
            return decorator(func_or_none)
        return decorator

    def fire_dtmf(self, call_id: str, from_tag: str, digit: str,
                  duration_ms: int = 0, volume: int = 0, scope: Optional[str] = None) -> int:
        """Test helper: fire a DTMF event.  Returns the number of handlers
        that matched (and were invoked).

        ``scope``: fire it as an event of a leg anchored under that
        per-call scope; a handler that accepts a ``scope`` keyword is
        given it, any other is called as before.
        """
        fired = 0
        for entry in self._dtmf_handlers:
            if entry["call_id"] is not None and entry["call_id"] != call_id:
                continue
            if entry["from_tag"] is not None and entry["from_tag"] != from_tag:
                continue
            _call_media_handler(entry["fn"], (call_id, from_tag, digit, duration_ms, volume), scope)
            fired += 1
        return fired

    def on_media_timeout(self, func_or_none: Any = None, *,
                         call_id: Optional[str] = None,
                         from_tag: Optional[str] = None) -> Any:
        """Register a handler for media-timeout events from the media engine.

        The engine reaps a call whose media went dead and pushes a
        media-timeout event; the handler releases the per-call state no BYE
        will now clear (Rx/N5 QoS, charging, dialog).

        Usage::

            @rtpengine.on_media_timeout
            def handle_any(call_id, from_tag):
                ...

            @rtpengine.on_media_timeout(call_id="abc", from_tag="ftag1")
            def handle_specific(call_id, from_tag):
                ...
        """
        def decorator(fn: Any) -> Any:
            self._media_timeout_handlers.append({
                "fn": fn,
                "call_id": call_id,
                "from_tag": from_tag,
            })
            return fn
        if func_or_none is not None:
            return decorator(func_or_none)
        return decorator

    def fire_media_timeout(self, call_id: str, from_tag: str, scope: Optional[str] = None) -> int:
        """Test helper: fire a media-timeout event.  Returns the number of
        handlers that matched (and were invoked).

        ``scope``: fire it as an event of a leg anchored under that
        per-call scope; a handler that accepts a ``scope`` keyword is
        given it, any other is called as before.
        """
        fired = 0
        for entry in self._media_timeout_handlers:
            if entry["call_id"] is not None and entry["call_id"] != call_id:
                continue
            if entry["from_tag"] is not None and entry["from_tag"] != from_tag:
                continue
            _call_media_handler(entry["fn"], (call_id, from_tag), scope)
            fired += 1
        return fired

    def on_text(self, func_or_none: Any = None, *,
                call_id: Optional[str] = None,
                from_tag: Optional[str] = None) -> Any:
        """Register a handler for **RFC 4103 real-time text** (T.140) increments.

        Fires once per increment the engine's text processor recovers on the
        call's ``m=text`` stream, carrying the UTF-8 text that packet newly
        delivered. Only non-empty increments are reported — a duplicate, a
        reordered packet or an idle keepalive produces no event — so the handler
        firing always means new characters arrived. A ``\ufffd`` in the text is
        a gap RED redundancy could not repair (RFC 4103 §5.3), left in place so
        a consumer sees where loss occurred rather than silently reading a
        shorter message.

        Requires the call's media profile to set ``text_events``. Delivered by
        the native **siphon-rtp** backend only.

        Usage::

            @rtpengine.on_text
            def transcript(call_id, from_tag, to_tag, text, direction):
                log.info(f"[{call_id}] {direction}: {text}")

            @rtpengine.on_text(call_id="abc", from_tag="ftag1")
            def transcript_specific(call_id, from_tag, to_tag, text, direction):
                ...
        """
        def decorator(fn: Any) -> Any:
            self._text_handlers.append({
                "fn": fn,
                "call_id": call_id,
                "from_tag": from_tag,
            })
            return fn
        if func_or_none is not None:
            return decorator(func_or_none)
        return decorator

    def fire_text(self, call_id: str, from_tag: str, text: str,
                  to_tag: Optional[str] = None,
                  direction: Optional[str] = "a_to_b", scope: Optional[str] = None) -> int:
        """Test helper: fire a real-time text event.  Returns the number of
        handlers that matched (and were invoked).

        ``scope``: fire it as an event of a leg anchored under that
        per-call scope; a handler that accepts a ``scope`` keyword is
        given it, any other is called as before.
        """
        fired = 0
        for entry in self._text_handlers:
            if entry["call_id"] is not None and entry["call_id"] != call_id:
                continue
            if entry["from_tag"] is not None and entry["from_tag"] != from_tag:
                continue
            _call_media_handler(entry["fn"], (call_id, from_tag, to_tag, text, direction), scope)
            fired += 1
        return fired

    def on_beep(self, func_or_none: Any = None, *,
                call_id: Optional[str] = None,
                from_tag: Optional[str] = None) -> Any:
        """Register a handler for **record-tone ("voicemail beep")** events.

        Fires when the engine hears the short single tone an answering machine
        plays before it starts recording, on a leg whose media profile set
        ``beep_detection``. This is the *media* half of answering-machine
        detection: a script can abort an attended transfer here instead of
        bridging the caller into a voicemail box.

        Arm it **per leg** -- the profile used toward the callee is what watches
        the party that might be a machine. It fires **once per leg per call**
        (the engine drops the detector after the first tone, so a handler never
        has to de-duplicate, and there is no mid-call re-arm).

        ``offset_ms`` is how much decoded audio was seen on the leg before the
        tone **started** -- the offset of the tone itself, *not* of this event.
        The event trails it by roughly the profile's ``beep_cadence_guard_ms``
        (4500 ms by default), which is the detector's cadence guard *and* its
        detection latency.

        Delivered by the native **siphon-rtp** backend only.

        Usage::

            @rtpengine.on_beep
            def machine(call_id, from_tag, to_tag, frequency_hz, duration_ms, offset_ms):
                log.info(f"{call_id}: answering machine ({frequency_hz:.0f} Hz)")
                b2bua.terminate(call_id, "Answering machine detected")

            @rtpengine.on_beep(call_id="abc", from_tag="ftag1")
            def machine_specific(call_id, from_tag, to_tag, frequency_hz, duration_ms, offset_ms):
                ...
        """
        def decorator(fn: Any) -> Any:
            self._beep_handlers.append({
                "fn": fn,
                "call_id": call_id,
                "from_tag": from_tag,
            })
            return fn
        if func_or_none is not None:
            return decorator(func_or_none)
        return decorator

    def fire_beep(self, call_id: str, from_tag: str,
                  to_tag: Optional[str] = None,
                  frequency_hz: float = 1000.0,
                  duration_ms: int = 420,
                  offset_ms: int = 7300, scope: Optional[str] = None) -> int:
        """Test helper: fire a record-tone event.  Returns the number of
        handlers that matched (and were invoked).

        The defaults describe a typical voicemail beep: a ~1 kHz tone a few
        hundred milliseconds long, several seconds into the leg's audio.

        ``scope``: fire it as an event of a leg anchored under that
        per-call scope; a handler that accepts a ``scope`` keyword is
        given it, any other is called as before.
        """
        fired = 0
        for entry in self._beep_handlers:
            if entry["call_id"] is not None and entry["call_id"] != call_id:
                continue
            if entry["from_tag"] is not None and entry["from_tag"] != from_tag:
                continue
            _call_media_handler(entry["fn"], (call_id, from_tag, to_tag, frequency_hz, duration_ms,
                        offset_ms), scope)
            fired += 1
        return fired

    def on_active_speaker(self, func_or_none: Any = None, *,
                          conference_id: Optional[str] = None) -> Any:
        """Register a handler for a conference room's **active speaker**.

        Called with ``(conference_id, from_tag)`` when the loudest speaking
        seat of a room changes, and with ``from_tag=None`` when the floor goes
        silent: what floor control or a roster's speaking indicator (the
        RFC 4575 ``<media>`` status of a focus) reads. The seat is the
        participant's From-tag, as :meth:`conference_join` seated it.
        ``conference_id=`` filters on one room.

        Delivered by the native **siphon-rtp** backend only.

        Usage::

            @rtpengine.on_active_speaker
            def floor(conference_id, from_tag):
                log.info(f"{conference_id}: {from_tag or 'nobody'} has the floor")
        """
        def decorator(fn: Any) -> Any:
            self._active_speaker_handlers.append({
                "fn": fn,
                "conference_id": conference_id,
            })
            return fn
        if func_or_none is not None:
            return decorator(func_or_none)
        return decorator

    def fire_active_speaker(self, conference_id: str,
                            from_tag: Optional[str]) -> int:
        """Test helper: fire an active-speaker change.  Returns the number of
        handlers that matched (and were invoked)."""
        fired = 0
        for entry in self._active_speaker_handlers:
            if entry["conference_id"] is not None and entry["conference_id"] != conference_id:
                continue
            entry["fn"](conference_id, from_tag)
            fired += 1
        return fired

    def on_media_started(self, func_or_none: Any = None, *,
                         call_id: Optional[str] = None,
                         from_tag: Optional[str] = None) -> Any:
        """Register a handler for **media started** events.

        Fires when the first packet on one of a call's engine legs clears the
        engine's source gate, within about 20 ms of it arriving: media is
        flowing toward the engine on that leg. Once per leg, so a two-party
        call raises two, and not again on a re-latch or a re-offer.

        ``leg`` is ``"near"`` (the offerer's side, ``from_tag``) or ``"far"``
        (the answerer's, ``to_tag``). It names the engine leg rather than a
        party: before an answer the far leg carries the callee's early media on
        a relayed call. ``source`` is the ``"ip:port"`` the engine latched and
        ``signalled`` the one the SDP gave; they differ behind a NAT. Either is
        ``None`` when the engine did not report it.

        Delivered by the native **siphon-rtp** backend only.

        Usage::

            @rtpengine.on_media_started
            def flowing(call_id, from_tag, to_tag, leg, source, signalled):
                if source and signalled and source != signalled:
                    log.info(f"{call_id}: {leg} leg is behind a NAT ({source})")

            @rtpengine.on_media_started(call_id="abc", from_tag="ftag1")
            def flowing_specific(call_id, from_tag, to_tag, leg, source, signalled):
                ...
        """
        def decorator(fn: Any) -> Any:
            self._media_started_handlers.append({
                "fn": fn,
                "call_id": call_id,
                "from_tag": from_tag,
            })
            return fn
        if func_or_none is not None:
            return decorator(func_or_none)
        return decorator

    def fire_media_started(self, call_id: str, from_tag: str,
                           to_tag: Optional[str] = None,
                           leg: str = "near",
                           source: Optional[str] = None,
                           signalled: Optional[str] = None, scope: Optional[str] = None) -> int:
        """Test helper: fire a media-started event.  Returns the number of
        handlers that matched (and were invoked).

        ``leg`` must be ``"near"`` or ``"far"``, the only two the engine sends.

        ``scope``: fire it as an event of a leg anchored under that
        per-call scope; a handler that accepts a ``scope`` keyword is
        given it, any other is called as before.
        """
        if leg not in ("near", "far"):
            raise ValueError(f"leg must be 'near' or 'far', got {leg!r}")
        fired = 0
        for entry in self._media_started_handlers:
            if entry["call_id"] is not None and entry["call_id"] != call_id:
                continue
            if entry["from_tag"] is not None and entry["from_tag"] != from_tag:
                continue
            _call_media_handler(entry["fn"], (call_id, from_tag, to_tag, leg, source, signalled), scope)
            fired += 1
        return fired

    def on_ws_tee_started(self, func_or_none: Any = None, *,
                          call_id: Optional[str] = None,
                          from_tag: Optional[str] = None) -> Any:
        """Register a handler for **WebSocket tee started** events.

        Fires once the engine has dialled the tee's WebSocket server, sent its
        ``start`` envelope, and begun streaming. The handler receives the
        negotiated wire shape, so it can decode the binary frames without
        guessing — ``stream_id`` is the correlator between this control event
        and the media stream on the socket.

        Delivered by the native **siphon-rtp** backend only.

        Usage::

            @rtpengine.on_ws_tee_started
            def tee_up(call_id, from_tag, stream_id, ws_uri, direction, channels, sample_rate):
                log.info(f"tee {stream_id}: {channels}ch @ {sample_rate}Hz -> {ws_uri}")

            @rtpengine.on_ws_tee_started(call_id="abc", from_tag="ftag1")
            def tee_up_specific(call_id, from_tag, stream_id, ws_uri, direction, channels, sample_rate):
                ...
        """
        def decorator(fn: Any) -> Any:
            self._ws_tee_started_handlers.append({
                "fn": fn,
                "call_id": call_id,
                "from_tag": from_tag,
            })
            return fn
        if func_or_none is not None:
            return decorator(func_or_none)
        return decorator

    def fire_ws_tee_started(self, call_id: str, from_tag: str, stream_id: str,
                            ws_uri: str, direction: str = "both",
                            channels: int = 2, sample_rate: int = 8000, scope: Optional[str] = None) -> int:
        """Test helper: fire a ws-tee-started event.  Returns the number of
        handlers that matched (and were invoked).

        ``scope``: fire it as an event of a leg anchored under that
        per-call scope; a handler that accepts a ``scope`` keyword is
        given it, any other is called as before.
        """
        fired = 0
        for entry in self._ws_tee_started_handlers:
            if entry["call_id"] is not None and entry["call_id"] != call_id:
                continue
            if entry["from_tag"] is not None and entry["from_tag"] != from_tag:
                continue
            _call_media_handler(entry["fn"], (call_id, from_tag, stream_id, ws_uri, direction,
                        channels, sample_rate), scope)
            fired += 1
        return fired

    def on_ws_tee_ended(self, func_or_none: Any = None, *,
                        call_id: Optional[str] = None,
                        from_tag: Optional[str] = None) -> Any:
        """Register a handler for **WebSocket tee ended** events.

        Fires exactly once per started tee, **including when the server ends
        it**. That is the point of the hook: ``"server_closed"``,
        ``"server_stopped"`` and ``"transport_error"`` mean the audio stream
        died while the call is still up, which is otherwise invisible — the
        call carries on and nothing reaches the consumer. Re-attach, fail
        over, or alert from here.

        ``reason`` is one of ``"detached"`` (the script or the call teardown
        asked for it), ``"call_ended"`` (the call ended under it — an ordinary
        hang-up), ``"server_closed"``, ``"server_stopped"`` or
        ``"transport_error"``. The first two are the orderly ends.

        ``frames_dropped`` non-zero means the consumer could not keep up; the
        call itself was never affected.

        Delivered by the native **siphon-rtp** backend only.

        Usage::

            @rtpengine.on_ws_tee_ended
            async def tee_down(call_id, from_tag, stream_id, reason, frames_sent, frames_dropped):
                if reason not in ("detached", "call_ended"):
                    log.warn(f"tee {stream_id} died: {reason}")
        """
        def decorator(fn: Any) -> Any:
            self._ws_tee_ended_handlers.append({
                "fn": fn,
                "call_id": call_id,
                "from_tag": from_tag,
            })
            return fn
        if func_or_none is not None:
            return decorator(func_or_none)
        return decorator

    def fire_ws_tee_ended(self, call_id: str, from_tag: str, stream_id: str,
                          reason: str = "detached",
                          frames_sent: Optional[int] = None,
                          frames_dropped: Optional[int] = None, scope: Optional[str] = None) -> int:
        """Test helper: fire a ws-tee-ended event.  Returns the number of
        handlers that matched (and were invoked).

        ``scope``: fire it as an event of a leg anchored under that
        per-call scope; a handler that accepts a ``scope`` keyword is
        given it, any other is called as before.
        """
        fired = 0
        for entry in self._ws_tee_ended_handlers:
            if entry["call_id"] is not None and entry["call_id"] != call_id:
                continue
            if entry["from_tag"] is not None and entry["from_tag"] != from_tag:
                continue
            _call_media_handler(entry["fn"], (call_id, from_tag, stream_id, reason, frames_sent,
                        frames_dropped), scope)
            fired += 1
        return fired

    def on_recording_finished(self, func_or_none: Any = None, *,
                              call_id: Optional[str] = None,
                              from_tag: Optional[str] = None) -> Any:
        """Register a handler for **recording finished** events: a recording's
        file is closed and can be read, moved or uploaded.

        Fires once per recording the engine accepted, whoever started it and
        however it ended. ``reason`` is ``"stopped"``, ``"max_duration"``,
        ``"silence"``, ``"call_ended"``, ``"bridged"`` or ``"error"``; ``path``
        is ``None`` only when the recording aborted before a file existed.
        ``call_id`` is the SIP Call-ID of the party the recording was on.

        Delivered by the native **siphon-rtp** backend only.

        Usage::

            @rtpengine.on_recording_finished
            async def closed(call_id, from_tag, recording_id, path, reason, duration_ms):
                if path and duration_ms > 0:
                    await archive(call_id, path)
        """
        def decorator(fn: Any) -> Any:
            self._recording_finished_handlers.append({
                "fn": fn,
                "call_id": call_id,
                "from_tag": from_tag,
            })
            return fn
        if func_or_none is not None:
            return decorator(func_or_none)
        return decorator

    def fire_recording_finished(self, call_id: str, from_tag: str, recording_id: str,
                                path: Optional[str] = None, reason: str = "stopped",
                                duration_ms: int = 0, scope: Optional[str] = None) -> int:
        """Test helper: fire a recording-finished event.  Returns the number of
        handlers that matched (and were invoked).

        ``scope``: fire it as an event of a leg anchored under that
        per-call scope; a handler that accepts a ``scope`` keyword is
        given it, any other is called as before.
        """
        fired = 0
        for entry in self._recording_finished_handlers:
            if entry["call_id"] is not None and entry["call_id"] != call_id:
                continue
            if entry["from_tag"] is not None and entry["from_tag"] != from_tag:
                continue
            # A handler that picks the file up is usually async; it runs to
            # completion here, as the runtime runs it.
            _run_async(_call_media_handler(entry["fn"], (call_id, from_tag, recording_id, path,
                                                         reason, duration_ms), scope))
            fired += 1
        return fired

    def on_play_finished(self, func_or_none: Any = None, *,
                         call_id: Optional[str] = None,
                         from_tag: Optional[str] = None) -> Any:
        """Register a handler for **playback finished** events.

        Fires when a playback the engine accepted ends — for *every* play,
        including a fire-and-forget one. A blocking ``play_media(wait=True)``
        already learns the outcome as its return value; this is for everything
        else, and it is what an announcement-then-act flow hangs on instead of a
        timer that a stop or a decode error would make wrong.

        ``reason`` is one of ``completed``, ``stopped``, ``superseded`` or
        ``error``. Only ``completed`` means the prompt was heard in full.
        ``play_id`` correlates with the accept and with ``PlayStarted``.

        Delivered by the native **siphon-rtp** backend only.

        Usage::

            @rtpengine.on_play_finished
            async def prompt_done(call_id, from_tag, play_id, reason, played_ms):
                if reason == "completed":
                    await rtpengine.play_dtmf(call_id, "1")
        """
        def decorator(fn: Any) -> Any:
            self._play_finished_handlers.append({
                "fn": fn,
                "call_id": call_id,
                "from_tag": from_tag,
            })
            return fn
        if func_or_none is not None:
            return decorator(func_or_none)
        return decorator

    def fire_play_finished(self, call_id: str, from_tag: str, play_id: int,
                           reason: str = "completed",
                           played_ms: Optional[int] = None, scope: Optional[str] = None) -> int:
        """Test helper: fire a play-finished event.  Returns the number of
        handlers that matched (and were invoked).

        ``scope``: fire it as an event of a leg anchored under that
        per-call scope; a handler that accepts a ``scope`` keyword is
        given it, any other is called as before.
        """
        fired = 0
        for entry in self._play_finished_handlers:
            if entry["call_id"] is not None and entry["call_id"] != call_id:
                continue
            if entry["from_tag"] is not None and entry["from_tag"] != from_tag:
                continue
            _call_media_handler(entry["fn"], (call_id, from_tag, play_id, reason, played_ms), scope)
            fired += 1
        return fired

    def on_ws_bridge_started(self, func_or_none: Any = None, *,
                             call_id: Optional[str] = None,
                             from_tag: Optional[str] = None) -> Any:
        """Register a handler for **WebSocket takeover bridge started** events.

        Fires once the engine has dialled the bridge's WebSocket server and the
        leg's far side *is* that server — A<->B is unwired for the bridge's
        lifetime. ``stream_id`` is the correlator between this control event and
        the media stream on the socket.

        A re-point (``attach_ws_bridge`` on a call that already had one) ends
        the old bridge and starts a new one, so it delivers an ``ended`` with
        reason ``detached`` followed by a fresh ``started`` carrying the new
        ``stream_id``.

        A handler that takes them (by name or ``**kwargs``) also gets
        ``party`` (``"offerer"`` / ``"answerer"``, the party a takeover took),
        ``mode`` (``"join"`` / ``"whisper"`` for a bot that joined) and
        ``whisper_to``; one that does not is called as it always was.

        Delivered by the native **siphon-rtp** backend only.

        Usage::

            @rtpengine.on_ws_bridge_started
            def bridge_up(call_id, from_tag, stream_id, ws_uri, sample_rate, party=None):
                log.info(f"bridge {stream_id} @ {sample_rate}Hz -> {ws_uri} ({party})")
        """
        def decorator(fn: Any) -> Any:
            self._ws_bridge_started_handlers.append({
                "fn": fn,
                "call_id": call_id,
                "from_tag": from_tag,
            })
            return fn
        if func_or_none is not None:
            return decorator(func_or_none)
        return decorator

    def fire_ws_bridge_started(self, call_id: str, from_tag: str,
                               stream_id: str, ws_uri: str,
                               sample_rate: int = 8000, scope: Optional[str] = None,
                               party: Optional[str] = None, mode: Optional[str] = None,
                               whisper_to: Optional[str] = None) -> int:
        """Test helper: fire a ws-bridge-started event.  Returns the number of
        handlers that matched (and were invoked).

        ``scope``: fire it as an event of a leg anchored under that
        per-call scope; a handler that accepts a ``scope`` keyword is
        given it, any other is called as before.

        ``party`` / ``mode`` / ``whisper_to``: what the bridge was, as the
        engine reports it (``mode`` ``"join"`` or ``"whisper"`` for a bot that
        joined). A takeover that names no party reports ``party="offerer"``,
        as the runtime does. Each goes to a handler that accepts it.
        """
        keywords = {
            "scope": scope,
            "party": _bridge_event_party(party, mode),
            "mode": mode,
            "whisper_to": whisper_to,
        }
        fired = 0
        for entry in self._ws_bridge_started_handlers:
            if entry["call_id"] is not None and entry["call_id"] != call_id:
                continue
            if entry["from_tag"] is not None and entry["from_tag"] != from_tag:
                continue
            _call_bridge_handler(
                entry["fn"], (call_id, from_tag, stream_id, ws_uri, sample_rate), keywords
            )
            fired += 1
        return fired

    def on_ws_bridge_ended(self, func_or_none: Any = None, *,
                           call_id: Optional[str] = None,
                           from_tag: Optional[str] = None) -> Any:
        """Register a handler for **WebSocket takeover bridge ended** events.

        Fires exactly once per started bridge, including when the *server* ends
        it. ``reason`` is one of ``detached``, ``server_closed``,
        ``server_stopped``, ``call_ended``, ``transport_error`` or
        ``restored`` (a standby took the call over without the bot that had
        joined it). ``party``, ``mode`` and ``whisper_to`` come as on
        :meth:`on_ws_bridge_started`; a bot that joined leaves the call
        relaying however it ends.

        ``detached`` and ``call_ended`` (the call was torn down, taking the
        bridge with it) are orderly. Every other reason leaves a **live call
        with no media far side** — both parties are up and hearing nothing — so
        unlike the tee's equivalent this handler usually has to act: re-point
        with ``attach_ws_bridge``, fall back with ``detach_ws_bridge``, or tear
        the call down. siphon logs an unexpected end at WARN even when no
        handler is registered.

        Delivered by the native **siphon-rtp** backend only.

        Usage::

            @rtpengine.on_ws_bridge_ended
            async def bridge_down(call_id, from_tag, stream_id, reason):
                if reason not in ("detached", "call_ended"):
                    log.warn(f"{call_id}: bridge died ({reason})")
        """
        def decorator(fn: Any) -> Any:
            self._ws_bridge_ended_handlers.append({
                "fn": fn,
                "call_id": call_id,
                "from_tag": from_tag,
            })
            return fn
        if func_or_none is not None:
            return decorator(func_or_none)
        return decorator

    def fire_ws_bridge_ended(self, call_id: str, from_tag: str, stream_id: str,
                             reason: str = "detached", scope: Optional[str] = None,
                             party: Optional[str] = None, mode: Optional[str] = None,
                             whisper_to: Optional[str] = None) -> int:
        """Test helper: fire a ws-bridge-ended event.  Returns the number of
        handlers that matched (and were invoked).

        ``scope``: fire it as an event of a leg anchored under that
        per-call scope; a handler that accepts a ``scope`` keyword is
        given it, any other is called as before.

        ``party`` / ``mode`` / ``whisper_to``: as on
        :meth:`fire_ws_bridge_started`.
        """
        keywords = {
            "scope": scope,
            "party": _bridge_event_party(party, mode),
            "mode": mode,
            "whisper_to": whisper_to,
        }
        fired = 0
        for entry in self._ws_bridge_ended_handlers:
            if entry["call_id"] is not None and entry["call_id"] != call_id:
                continue
            if entry["from_tag"] is not None and entry["from_tag"] != from_tag:
                continue
            _call_bridge_handler(entry["fn"], (call_id, from_tag, stream_id, reason), keywords)
            fired += 1
        return fired

    def set_subscribe_request_sdp(self, sdp: bytes) -> None:
        """Configure the SDP returned by :meth:`subscribe_request` (test helper)."""
        self._subscribe_request_sdp = sdp

    def set_subscribe_answer_sdp(self, sdp: bytes) -> None:
        """Configure the SDP returned by :meth:`subscribe_answer` (test helper)."""
        self._subscribe_answer_sdp = sdp

    def set_play_media_duration(self, duration_ms: Optional[int]) -> None:
        """Configure the duration returned by :meth:`play_media` (test helper)."""
        self._play_media_duration_ms = duration_ms

    def set_play_overlay_id(self, play_id: Optional[int]) -> None:
        """Configure the ``play_id`` returned by :meth:`play_overlay` (test
        helper).

        Set it to ``None`` to model an engine that accepted the overlay without
        assigning a handle, which is what a script's "can I duck this later"
        branch has to cope with.
        """
        self._play_overlay_id = play_id

    def set_answer_local_sdp(self, sdp: str) -> None:
        """Configure the answer SDP returned by :meth:`answer_local` (test helper)."""
        self._answer_local_sdp = sdp

    def set_answer_local_no_codec(self, no_codec: bool = True) -> None:
        """Prime :meth:`answer_local` to model a no-encodable-codec offer (test
        helper) — the next ``answer_local`` records a deferred 488 (auto-reject)
        or raises ``ValueError`` (``auto_reject=False``)."""
        self._answer_local_no_codec = no_codec

    def clear(self) -> None:
        """Clear recorded operations and registered event handlers (test helper)."""
        self.operations.clear()
        self.media_calls.clear()
        self.media_overrides.clear()
        self._dtmf_handlers.clear()
        self._media_timeout_handlers.clear()
        self._ws_tee_started_handlers.clear()
        self._ws_tee_ended_handlers.clear()
        self._recording_finished_handlers.clear()
        self._fax_init()
        self._play_finished_handlers.clear()
        self._ws_bridge_started_handlers.clear()
        self._ws_bridge_ended_handlers.clear()
        self._text_handlers.clear()
        self._beep_handlers.clear()
        self._media_started_handlers.clear()
        self._active_speaker_handlers.clear()
        self._answer_local_no_codec = False
        self.conferences.clear()
        self.conference_bridges.clear()
        self.conference_offers.clear()
        self.conference_plays.clear()
        self._conference_join_no_codec = False
        self._conference_seat_supported = True
        self._conference_dtmf_supported = True
        self._conference_seat_refusal = None
        self._anchored_legs.clear()
        self.ws_uris.clear()
        self._ws_split_clear()


# ---------------------------------------------------------------------------
# Dispatcher namespace
# ---------------------------------------------------------------------------

def _ip_of_address(address: str) -> Optional[str]:
    """Extract the bare IP from a ``host:port`` (or bare-host) address string.

    Handles ``"10.0.0.1:5060"`` → ``"10.0.0.1"``, ``"[::1]:5060"`` → ``"::1"``,
    and bare literals unchanged.  Returns ``None`` only for the empty string.
    Used by :meth:`MockGateway.contains_source` to model the Rust engine's
    IP-only source membership.
    """
    if not address:
        return None
    if address.startswith("["):
        end = address.find("]")
        if end != -1:
            return address[1:end]
    # "10.0.0.1:5060" (one colon) → strip the port; a bare IPv6 (many colons,
    # no port) or a bare IPv4 is returned unchanged.
    if address.count(":") == 1:
        return address.rsplit(":", 1)[0]
    return address


# ``set_probe_result`` takes a ``time`` argument, which shadows the module.
_wall_clock = time.time


class ProbeResult(NamedTuple):
    """The outcome of a destination's last health probe
    (``Destination.last_probe``). Unpacks as ``status, time = dest.last_probe``.

    Attributes:
        status: The response's status code, or ``None`` when nothing answered
            (a timeout or a connect / transport failure).
        time: When the probe completed, as Unix time in seconds.

    Example::

        probe = dest.last_probe
        if probe is not None and probe.status is None:
            log.warn(f"{dest.uri}: no answer to the last probe")
    """

    status: Optional[int]
    time: float


class RejectedDestination(NamedTuple):
    """A configured or provisioned destination that could not be built
    (``gateway.rejected()``). Unpacks as ``group, uri, reason = row``.

    Attributes:
        group: The group it was meant for.
        uri: Its SIP URI as configured or provisioned.
        reason: Why it was left out (a host that does not resolve, a transport
            siphon cannot dial, a secret without a username).
    """

    group: str
    uri: str
    reason: str


#: The values of ``Destination.state``.
DESTINATION_STATES = ("unknown", "up", "down", "unprobed")


class MockDestination:
    """A destination returned by ``gateway.select()`` or ``gateway.list()``.

    Attributes:
        uri: SIP URI to route to (e.g. ``"sip:gw1.carrier.com:5060"``).
        address: Socket address string (e.g. ``"10.0.0.1:5060"``).
        state: ``"unknown"`` (its group is probed but no probe has answered
            yet), ``"up"``, ``"down"``, or ``"unprobed"`` (its group is not
            health-checked). An unknown destination is a last resort:
            ``gateway.select()`` returns one only when nothing in the group is
            up.
        healthy: ``True`` for ``"up"`` and ``"unprobed"``, ``False`` for
            ``"unknown"`` and ``"down"``.
        last_probe: The last health probe's outcome as a :class:`ProbeResult`,
            or ``None`` before the first.
        weight: Weight for load balancing.
        priority: Priority tier (lower = higher priority).
        attrs: User-defined attributes dict.
        next_hop: The destination's outbound proxy as a URI with its transport
            (``"sip:127.0.0.1:5090;transport=tcp"``), or ``None`` without one.

    Example::

        gw = gateway.select("carriers")
        if gw:
            request.relay(gw.uri)
            print(gw.attrs.get("region"))

    With a ``proxy``, several destinations can share one ``uri`` (one carrier
    behind two SBCs). To send to exactly the one selected, pin its edge host::

        call.dial(gw.uri, next_hop=gw.next_hop)
    """

    def __init__(
        self,
        uri: str,
        address: str = "",
        healthy: bool = True,
        weight: int = 1,
        priority: int = 1,
        attrs: Optional[dict[str, str]] = None,
        next_hop: Optional[str] = None,
        state: Optional[str] = None,
        last_probe: Optional[ProbeResult] = None,
    ) -> None:
        if state is not None and state not in DESTINATION_STATES:
            raise ValueError(f"state is {state!r}; it must be one of {DESTINATION_STATES}")
        self.uri = uri
        self.next_hop = next_hop
        self.address = address or uri
        self.state: str = state or ("unprobed" if healthy else "down")
        self.last_probe: Optional[ProbeResult] = last_probe
        self.weight = weight
        self.priority = priority
        self.attrs: dict[str, str] = attrs or {}

    @property
    def healthy(self) -> bool:
        """``True`` when up, or in a group that is not health-checked."""
        return self.state in ("up", "unprobed")

    @healthy.setter
    def healthy(self, value: bool) -> None:
        self.state = "up" if value else "down"

    def __str__(self) -> str:
        return self.uri

    def __repr__(self) -> str:
        return (
            f"Destination(uri={self.uri}, state={self.state}, "
            f"weight={self.weight}, priority={self.priority})"
        )

    def __bool__(self) -> bool:
        """True unless down, so ``if gw:`` after ``select()`` holds for a
        last-resort destination no probe has answered yet."""
        return self.state != "down"


class InboundLimit:
    """One inbound call limit and the calls held against it — the harness's
    model of ``b2bua.inbound_limit`` and of a gateway group's
    ``inbound_limit``.

    Test-side state, not part of the ``siphon`` script API: a script cannot
    read or change a limit. Tests set one with
    :meth:`siphon_sdk.testing.SipTestHarness.set_inbound_limit` or
    :meth:`MockGateway.set_inbound_limit`.
    """

    def __init__(
        self,
        max_concurrent_calls: Optional[int] = None,
        max_calls_per_second: Optional[int] = None,
        reject_code: int = 503,
        retry_after_secs: int = 1,
    ) -> None:
        if not 400 <= reject_code <= 699:
            raise ValueError(
                f"reject_code is {reject_code} — it must be a failure response, 400 to 699."
            )
        self.max_concurrent_calls: int = max_concurrent_calls or 0
        self.max_calls_per_second: int = max_calls_per_second or 0
        self.reject_code: int = reject_code
        self.retry_after_secs: int = retry_after_secs
        self.calls: set[str] = set()
        self._arrival: float = 0.0

    @property
    def active(self) -> int:
        """Calls currently holding a slot."""
        return len(self.calls)

    def has_slot(self) -> bool:
        """Whether one more call fits under ``max_concurrent_calls``."""
        return not self.max_concurrent_calls or len(self.calls) < self.max_concurrent_calls

    def take_rate(self, clock: float) -> bool:
        """Whether a call arriving at ``clock`` conforms to the rate, spending
        its place in the schedule if it does.

        The generic cell rate algorithm siphon uses: a call conforms while the
        next due time is no further ahead than the burst, which is one second's
        worth of calls.
        """
        rate = self.max_calls_per_second
        if not rate:
            return True
        interval = 1.0 / rate
        tolerance = interval * (rate - 1)
        if self._arrival > clock + tolerance + 1e-9:
            return False
        self._arrival = max(self._arrival, clock) + interval
        return True


class MockGateway:
    """Mock gateway namespace — manages named groups of SIP destinations.

    Pre-populate groups for testing::

        from siphon import gateway
        gateway.add_group("carriers", [
            {"uri": "sip:gw1.carrier.com:5060", "address": "10.0.0.1:5060", "weight": 3},
            {"uri": "sip:gw2.carrier.com:5060", "address": "10.0.0.2:5060"},
        ], algorithm="weighted")

    Then in your script::

        gw = gateway.select("carriers")
        gw = gateway.select("sbc-pool", key=request.call_id)
        gw = gateway.select("carriers", attrs={"region": "us-east"})
    """

    def __init__(self) -> None:
        self._groups: dict[str, list[MockDestination]] = {}
        self._algorithms: dict[str, str] = {}
        self._counters: dict[str, int] = {}
        self._inbound_limits: dict[str, InboundLimit] = {}
        self._rejected: list[RejectedDestination] = []

    # -- inbound limit (gateway.groups[].inbound_limit) — test-side ----------

    def set_inbound_limit(
        self,
        group_name: str,
        max_concurrent_calls: Optional[int] = None,
        max_calls_per_second: Optional[int] = None,
        reject_code: int = 503,
        retry_after_secs: int = 1,
    ) -> None:
        """Give a group the inbound limit siphon enforces for::

            gateway:
              groups:
                - name: "carrier-a"
                  inbound_limit:
                    max_concurrent_calls: 300
                    max_calls_per_second: 30
                    reject_code: 486

        **Test-side, not a script API.** The limit is configuration
        (``siphon.yaml``, or the ``inbound_*`` fields of a provisioned
        :class:`siphon_sdk.gateways.GatewayRow`); ``gateway.add_group()`` in a
        script cannot set one.

        It caps the calls arriving *from* the group — from a source address
        :meth:`contains_source` calls a member — in B2BUA mode. With it set,
        :meth:`siphon_sdk.testing.SipTestHarness.send_invite` refuses a call
        from such a source once the group is at its ceiling, **before**
        ``@b2bua.on_invite`` runs, and before the instance-wide limit is
        consulted. A source two limited groups admit is counted against both.
        Calls *to* the group are not counted.

        Example::

            harness.gateway.add_group("carrier-a", [
                {"uri": "sip:gw1.carrier.example", "address": "203.0.113.10:5060"},
            ])
            harness.gateway.set_inbound_limit("carrier-a", max_concurrent_calls=1)
            harness.send_invite(source_ip="203.0.113.10")
            refused = harness.send_invite(source_ip="203.0.113.10")
            assert refused.was_refused
            assert refused.refusal_gateway_group == "carrier-a"

        Args:
            group_name: A group added with :meth:`add_group`.
            max_concurrent_calls: Calls up at once. ``None`` or ``0`` is
                unlimited.
            max_calls_per_second: New calls per second, with a burst of one
                second's worth. ``None`` or ``0`` is unlimited.
            reject_code: Status a refused call is answered with (400-699).
            retry_after_secs: ``Retry-After`` on the refusal; ``0`` omits it.

        Raises:
            KeyError: No group of that name.
            ValueError: ``reject_code`` is not a failure response.
        """
        if group_name not in self._groups:
            raise KeyError(f"no gateway group named {group_name!r}")
        limit = InboundLimit(
            max_concurrent_calls, max_calls_per_second, reject_code, retry_after_secs
        )
        # A changed limit applies to the calls already up, as it does in siphon.
        existing = self._inbound_limits.get(group_name)
        if existing is not None:
            limit.calls = existing.calls
        self._inbound_limits[group_name] = limit

    def clear_inbound_limit(self, group_name: str) -> None:
        """Remove a group's inbound limit (test helper)."""
        self._inbound_limits.pop(group_name, None)

    def inbound_calls_active(self, group_name: str) -> Optional[int]:
        """Calls up from the group's sources — what siphon reports as
        ``siphon_gateway_inbound_calls_active{group}``. ``None`` for a group
        with no inbound limit, which keeps no count."""
        limit = self._inbound_limits.get(group_name)
        return limit.active if limit is not None else None

    def inbound_limits_admitting(self, source_ip: str) -> "list[tuple[str, InboundLimit]]":
        """The limit of every limited group that admits ``source_ip``, by group
        name. What the harness holds an inbound call to (test helper)."""
        return [
            (name, self._inbound_limits[name])
            for name in sorted(self._inbound_limits)
            if self.contains_source(name, source_ip)
        ]

    def select(
        self,
        group_name: str,
        /,
        key: Optional[str] = None,
        attrs: Optional[dict[str, str]] = None,
    ) -> Optional[MockDestination]:
        """Select a destination from a named group.

        Args:
            group_name: Name of the gateway group (e.g. ``"carriers"``).
            key: Optional hash key for sticky sessions (e.g. ``call_id``).
                Used by the ``"hash"`` algorithm.
            attrs: Optional dict of attribute filters. Only destinations
                matching **all** key-value pairs are considered.

        Returns:
            A :class:`MockDestination` object, or ``None`` if nothing matches.
            Healthy destinations (``"up"`` / ``"unprobed"``) come first; one
            still ``"unknown"`` is returned only when no healthy one matches,
            and a ``"down"`` one never.

        Example::

            gw = gateway.select("carriers")
            gw = gateway.select("sbc-pool", key=request.call_id)
            gw = gateway.select("carriers", attrs={"region": "us-east"})
        """
        dests = self._groups.get(group_name)
        if not dests:
            return None

        if attrs:
            dests = [
                d for d in dests
                if all(d.attrs.get(k) == v for k, v in attrs.items())
            ]
        candidates = [d for d in dests if d.healthy]
        if not candidates:
            candidates = [d for d in dests if d.state == "unknown"]
        if not candidates:
            return None

        algorithm = self._algorithms.get(group_name, "weighted")

        if algorithm == "hash" and key is not None:
            index = hash(key) % len(candidates)
            return candidates[index]

        # round_robin / weighted — simple rotation in mock
        counter = self._counters.get(group_name, 0)
        self._counters[group_name] = counter + 1
        return candidates[counter % len(candidates)]

    def contains_source(self, group_name: str, source_ip: str) -> bool:
        """True when ``source_ip`` is a member IP of the named group.

        Mirrors the Rust ``DispatcherManager::source_in_group`` — the backing
        check for ``request.from_gateway`` / ``call.from_gateway``.  Matches on
        IP only (destination port ignored) against every destination's
        ``address``.  Returns ``False`` (never raises) for an unknown group or
        an unparseable ``source_ip``, so callers stay infallible.

        In the mock, membership is the set of destination-address IP literals
        you registered via :meth:`add_group` (no DNS is performed — give
        destinations literal IP addresses to model resolved gateways).

        Example::

            gateway.add_group("teams", [
                {"uri": "sip:sip.trunk.example.com", "address": "203.0.113.10:5061"},
            ])
            gateway.contains_source("teams", "203.0.113.10")  # True
        """
        dests = self._groups.get(group_name)
        if not dests:
            return False
        try:
            needle = ipaddress.ip_address(source_ip)
        except ValueError:
            return False
        for dest in dests:
            host = _ip_of_address(dest.address)
            if host is None:
                continue
            try:
                if ipaddress.ip_address(host) == needle:
                    return True
            except ValueError:
                # Non-literal host (a hostname) — the mock does no DNS; skip.
                continue
        return False

    def list(self, group_name: str) -> list[MockDestination]:
        """List all destinations in a group.

        Returns:
            List of :class:`MockDestination` objects (healthy and unhealthy).
        """
        return list(self._groups.get(group_name, []))

    def status(self, group_name: str) -> list[tuple[str, bool]]:
        """Get status of all destinations in a group.

        Returns:
            List of ``(uri, is_healthy)`` tuples.
        """
        return [(d.uri, d.healthy) for d in self._groups.get(group_name, [])]

    def rejected(self) -> list[RejectedDestination]:
        """Destinations that were configured or provisioned but could not be
        built, and why: a host that does not resolve, a transport siphon
        cannot dial, a secret without a username. They are in no group, so
        :meth:`list` never shows them.

        In siphon, ``gateway.groups`` entries are recorded once at start-up and
        the gateway source's rows are replaced on every poll, so a row drops
        off this list on the first poll it builds. In the mock, set them with
        :meth:`set_rejected`.

        Returns:
            List of :class:`RejectedDestination` (``group``, ``uri``,
            ``reason``; unpacks as a 3-tuple).

        Example::

            for group, uri, reason in gateway.rejected():
                log.warn(f"{group}: {uri} not in service: {reason}")
        """
        return list(self._rejected)

    def set_rejected(self, rows: "list[tuple[str, str, str]]") -> None:
        """Set what :meth:`rejected` returns, as ``(group, uri, reason)``
        tuples (test helper, not a script API)."""
        self._rejected = [RejectedDestination(*row) for row in rows]

    def set_probe_result(
        self,
        group_name: str,
        uri: str,
        status: Optional[int],
        time: Optional[float] = None,
    ) -> bool:
        """Record a health probe of a destination and move its state, as
        siphon's prober does (test helper, not a script API).

        Any answer but ``503`` makes it ``"up"``; a ``503`` or no answer
        (``status=None``) makes it ``"down"``. siphon takes an up destination
        down only after ``failure_threshold`` failed probes in a row; the mock
        does not count them, so call this once per probe that crosses it.

        Args:
            group_name: The destination's group.
            uri: The destination's ``uri``.
            status: The response's status code, or ``None`` for a timeout or
                connect failure.
            time: Unix time of the probe; defaults to now.

        Returns:
            ``True`` if the destination was found.

        Example::

            gateway.add_group("carriers", [{"uri": "sip:gw1.example.com"}], probe=True)
            gateway.set_probe_result("carriers", "sip:gw1.example.com", 200)
            assert gateway.list("carriers")[0].state == "up"
        """
        for d in self._groups.get(group_name, []):
            if d.uri == uri:
                d.last_probe = ProbeResult(status, time if time is not None else _wall_clock())
                d.state = "up" if status is not None and status != 503 else "down"
                return True
        return False

    def groups(self) -> list[str]:
        """List all group names."""
        return list(self._groups.keys())

    def add_group(
        self,
        name: str,
        destinations: list[dict[str, Any]],
        /,
        algorithm: str = "weighted",
        probe: bool = False,
    ) -> None:
        """Dynamically add a new gateway group.

        Args:
            name: Group name.
            destinations: List of dicts with keys:
                ``uri`` (required), ``address``, ``proxy``, ``weight``,
                ``priority``, ``transport``, ``attrs``.  ``proxy`` is a SIP URI
                (``sip:host[:port][;transport=udp|tcp|tls]``, ``sips:`` is TLS)
                requests to the destination are sent to instead of the host of
                ``uri``, which stays the Request-URI and is never resolved; it
                wins over ``address``.  ``transport`` is ``"udp"`` (default),
                ``"tcp"`` or ``"tls"``, case-insensitive; anything else raises
                ``ValueError`` because siphon dials no outbound SCTP association
                and no WebSocket.
            algorithm: Load-balancing algorithm: ``"round_robin"``,
                ``"weighted"`` (default), ``"hash"``.
            probe: Enable health probing. Its destinations start ``"unknown"``
                (a last resort for :meth:`select`) until a probe answers; move
                them with :meth:`set_probe_result`. Without probing they are
                ``"unprobed"``.

        Raises:
            ValueError: when a destination's ``transport`` is not udp/tcp/tls —
                mirroring the Rust binding, which used to fall through to udp and
                dial a TLS destination in the clear.

        Example::

            gateway.add_group("overflow", [
                {"uri": "sip:gw3.carrier.com", "address": "10.0.0.3:5060", "weight": 2},
                {"uri": "sip:gw4.carrier.com", "address": "10.0.0.4:5060"},
            ], algorithm="weighted")
        """
        dests = []
        for d in destinations:
            transport = d.get("transport")
            if transport is not None and transport.lower() not in ("udp", "tcp", "tls"):
                raise ValueError(
                    f"gateway.add_group({name!r}) destination {d['uri']!r}: "
                    f"{transport!r} is not a transport siphon can dial — use "
                    "'udp', 'tcp' or 'tls'"
                )
            proxy = _check_outbound_proxy(
                f"gateway.add_group({name!r}) destination {d['uri']!r} proxy",
                d.get("proxy"),
            )
            dests.append(MockDestination(
                uri=d["uri"],
                address=proxy or d.get("address", d["uri"]),
                next_hop=_proxy_next_hop(proxy, transport),
                state="unknown" if probe else "unprobed",
                weight=d.get("weight", 1),
                priority=d.get("priority", 1),
                attrs=d.get("attrs", {}),
            ))
        self._groups[name] = dests
        self._algorithms[name] = algorithm

    def remove_group(self, name: str) -> bool:
        """Remove a group by name.

        Returns:
            ``True`` if the group existed and was removed.
        """
        if name in self._groups:
            del self._groups[name]
            self._algorithms.pop(name, None)
            self._counters.pop(name, None)
            self._inbound_limits.pop(name, None)
            return True
        return False

    def mark_down(self, group_name: str, uri: str) -> bool:
        """Manually mark a destination as down.

        Returns:
            ``True`` if the destination was found.
        """
        for d in self._groups.get(group_name, []):
            if d.uri == uri:
                d.healthy = False
                return True
        return False

    def mark_up(self, group_name: str, uri: str) -> bool:
        """Manually mark a destination as up.

        Returns:
            ``True`` if the destination was found.
        """
        for d in self._groups.get(group_name, []):
            if d.uri == uri:
                d.healthy = True
                return True
        return False

    def clear(self) -> None:
        """Remove all groups (test helper)."""
        self._groups.clear()
        self._algorithms.clear()
        self._counters.clear()
        self._inbound_limits.clear()
        self._rejected.clear()


# ---------------------------------------------------------------------------
# CDR mock
# ---------------------------------------------------------------------------


class MockCdr:
    """Mock ``cdr`` namespace — call detail record writing from scripts.

    Usage::

        from siphon import cdr

        cdr.write(request, extra={"billing_id": "B-12345"})  # proxy handler
        cdr.write(call, extra={"billing_id": "B-12345"})     # b2bua handler
        cdr.enabled  # True if CDR system is active

    Test helper::

        from siphon_sdk.mock_module import get_cdr
        cdrs = get_cdr().records  # list of written CDR dicts

    With ``cdr.auto_emit`` on, the engine does not write a second record: it
    merges ``extra`` into the record it is already tracking for the call, so the
    fields are emitted once at teardown alongside the timings and the disconnect
    side.  Set ``auto_emit = True`` on the mock to test a script against that
    shape::

        cdr_mock = get_cdr()
        cdr_mock.auto_emit = True
        ...                                     # run the handler
        assert cdr_mock.pending[call.id]["billing_id"] == "B-12345"
        cdr_mock.finalize(call)                 # stands in for the BYE
        assert cdr_mock.records[0]["billing_id"] == "B-12345"
    """

    def __init__(self) -> None:
        self._enabled: bool = True
        self.records: list[dict] = []
        # Mirrors `cdr.auto_emit` in siphon.yaml (off by default, as in the
        # engine): when on, `write()` attaches to the tracked record instead of
        # queueing one of its own.
        self.auto_emit: bool = False
        # Fields attached to a call whose record has not been emitted yet,
        # keyed the way the engine keys `cdr_sessions`.
        self.pending: dict[str, dict] = {}

    @property
    def enabled(self) -> bool:
        """Whether the CDR system is enabled."""
        return self._enabled

    @property
    def typed_records(self) -> list[CallDetailRecord]:
        """The written records as :class:`siphon_sdk.cdr.CallDetailRecord` — the
        same type a collector receives from the HTTP/file sinks.

        Assert against this rather than raw dicts when the test cares about the
        shape the outside world sees::

            record = get_cdr().typed_records[-1]
            assert record.extra["billing_id"] == "B-12345"
        """
        return [CallDetailRecord.from_dict(record) for record in self.records]

    @staticmethod
    def session_key(source: "Any") -> str:
        """The key the engine tracks this call's auto-emit record under.

        A B2BUA call is keyed on its internal call id (one record for two
        dialogs); a proxy call on ``<Call-ID>\\0<From-tag>``.
        """
        if hasattr(source, "id") and hasattr(source, "state"):
            return str(source.id)
        from_tag = getattr(source, "from_tag", "") or ""
        return f"{getattr(source, 'call_id', '')}\0{from_tag}"

    def finalize(self, source: "Any", **fields: "Any") -> "dict | None":
        """Emit the record tracked for ``source`` — the mock's stand-in for the
        BYE that ends the call.  Returns the emitted record, or ``None`` when
        nothing was tracked.
        """
        record = self.pending.pop(self.session_key(source), None)
        if record is None:
            return None
        record.update(fields)
        self.records.append(record)
        return record

    def write(self, source: "Any", extra: "dict[str, str] | None" = None) -> bool:
        """Write a CDR for the given request or B2BUA call — or attach the
        fields to the record siphon is already keeping for it.

        With ``cdr.auto_emit`` on (``auto_emit = True`` on this mock), ``extra``
        is merged into the tracked record instead of queueing a second one, so
        the fields are emitted once at teardown on the record that also carries
        the timings, ``duration_secs``, ``response_code`` and
        ``disconnect_initiator``.  A standalone record is still written when
        there is nothing to merge into.

        Args:
            source: The SIP ``Request`` (proxy handlers) OR the B2BUA ``Call``
                (``@b2bua.on_answer`` / ``on_bye`` / … handlers).  Both carry
                the Call-ID, From/To/R-URI and source IP the CDR needs.
            extra: Optional dict of extra fields to include in the CDR.

        Returns:
            True if the fields reached a CDR — merged into the tracked record,
            or queued as a record of their own.

        Raises:
            TypeError: if ``source`` is neither a ``Request`` nor a ``Call``.

        Example::

            from siphon import cdr

            @proxy.on_request("INVITE")
            def route(request):
                cdr.write(request, extra={"billing_id": "B-12345"})

            @b2bua.on_answer
            def answered(call, reply):
                cdr.write(call, extra={"billing_id": "B-12345"})
        """
        # A Request exposes `.method`; a B2BUA Call does not.  The Call is
        # always INVITE-driven and its transport comes off the A-leg, mirroring
        # the engine's `cdr_method()` / `cdr_transport()` accessors.
        if hasattr(source, "method"):
            method = getattr(source, "method", "")
            transport = getattr(source, "transport", "")
        elif hasattr(source, "id") and hasattr(source, "state"):
            method = "INVITE"
            transport = getattr(source, "_transport", "udp")
        else:
            raise TypeError("cdr.write() expects a Request or Call object")

        if not self._enabled:
            return False

        record: dict = {
            "call_id": getattr(source, "call_id", ""),
            "method": method,
            "from_uri": str(getattr(source, "from_uri", "")),
            "to_uri": str(getattr(source, "to_uri", "")),
            "ruri": str(getattr(source, "ruri", "")),
            "source_ip": getattr(source, "source_ip", ""),
            "transport": transport,
        }
        if extra:
            record.update({str(k): str(v) for k, v in extra.items()})

        if self.auto_emit:
            # Attach to the record the call is already accumulating; it is
            # emitted when the call ends, not here.
            tracked = self.pending.setdefault(self.session_key(source), record)
            if tracked is not record and extra:
                tracked.update({str(k): str(v) for k, v in extra.items()})
            return True

        self.records.append(record)
        return True

    def clear(self) -> None:
        """Reset CDR records (test helper)."""
        self.records.clear()
        self.pending.clear()
        self.auto_emit = False
        self._enabled = True


# ---------------------------------------------------------------------------
# LI (Lawful Intercept) namespace
# ---------------------------------------------------------------------------

class MockLi:
    """Mock ``li`` namespace — lawful intercept operations for testing.

    .. note::
        **Interception is not triggered from a script.** siphon matches every
        SIP message against the warrants the ADMF provisioned over ETSI X1, in
        the dispatcher, on every leg — a warrant applies whether or not a
        script calls anything here. This namespace is for *visibility* (is this
        call warranted?) and for operator-driven SIPREC recording, which is not
        a warrant.

        ``intercept()`` and ``stop_intercept()`` are kept so existing scripts
        keep working, but they only **report** whether a warrant matched. If
        they still triggered, a script that called them would produce duplicate
        IRI records for one event.

    Pre-configure targets for testing::

        from siphon_sdk.mock_module import get_li
        li = get_li()
        li.add_target("sip:alice@example.com")

    Then in your script::

        from siphon import li
        if li.is_target(request):
            log.info("this call is subject to a warrant")

    Test assertions::

        li = get_li()
        assert li.is_target(request)
        assert li.events == [("record", "call-1@example.com")]
    """

    def __init__(self) -> None:
        self._enabled: bool = True
        self._targets: list[str] = []
        self._events: list[tuple[str, str]] = []
        self._task_count: int = 0
        self._destination_count: int = 0

    @property
    def is_enabled(self) -> bool:
        """Whether the LI subsystem is enabled.

        In the mock, returns ``True`` if ``_enabled`` is set and targets
        are configured.
        """
        return self._enabled

    def is_target(self, request: Any) -> bool:
        """Check if a request matches an active intercept target.

        Matches From URI, To URI, or RURI against configured targets.

        Args:
            request: The SIP request object.

        Returns:
            ``True`` if the request matches any configured target.
        """
        if not self._enabled or not self._targets:
            return False
        uris = [
            str(getattr(request, "from_uri", "")),
            str(getattr(request, "to_uri", "")),
            str(getattr(request, "ruri", "")),
        ]
        return any(t in uris for t in self._targets)

    def intercept(self, request: Any) -> bool:
        """Report whether this request is being intercepted.

        Args:
            request: The SIP request object.

        Returns:
            ``True`` if a provisioned warrant matches.

        .. note::
            Retained for compatibility. This does **not** trigger
            interception — the dispatcher has already emitted the IRI record
            for any matching message before a script handler runs. Calling it
            is harmless and changes nothing.
        """
        return self.is_target(request)

    def record(self, target: Any) -> bool:
        """Start SIPREC recording for a request or call.

        Accepts either a ``Request`` (proxy mode) or ``Call`` (B2BUA mode).
        In B2BUA mode, the dispatcher will start SIPREC recording on answer
        using the SRS URI from ``lawful_intercept.siprec.srs_uri`` config.

        SIPREC is a recording feature, not lawful interception: it produces no
        X2 record and is not tied to a provisioned warrant.

        Args:
            target: A ``Request`` or ``Call`` object.

        Returns:
            ``True`` if recording was initiated.

        Example::

            @b2bua.on_invite
            def on_invite(call):
                li.record(call)       # B2BUA mode
                call.dial("sip:bob@example.com")

            @proxy.on_request("INVITE")
            def on_invite(request):
                li.record(request)    # proxy mode
                request.relay()
        """
        if not self._enabled:
            return False
        call_id = getattr(target, "call_id", "unknown")
        self._events.append(("record", call_id))
        return True

    def stop_intercept(self, request: Any) -> bool:
        """Report whether this request is being intercepted.

        Args:
            request: The SIP request object.

        Returns:
            ``True`` if a provisioned warrant matches.

        .. note::
            Retained for compatibility. Session teardown records are emitted by
            the dispatcher when the dialog ends; this does not emit one.
        """
        return self.is_target(request)

    @property
    def task_count(self) -> int:
        """How many intercept tasks the ADMF has provisioned over X1.

        Read-only: warrants are provisioned by the ADMF, never by a script.
        """
        return self._task_count

    @property
    def destination_count(self) -> int:
        """How many delivery destinations the ADMF has provisioned over X1."""
        return self._destination_count

    def set_provisioned_counts(self, tasks: int, destinations: int) -> None:
        """Test helper: set what ``task_count`` / ``destination_count`` report.

        Not part of the siphon API — the real counts come from what the ADMF
        provisioned.
        """
        self._task_count = tasks
        self._destination_count = destinations

    def stop_recording(self, target: Any) -> bool:
        """Stop SIPREC recording for a request or call.

        Accepts either a ``Request`` or ``Call`` object.

        Args:
            target: A ``Request`` or ``Call`` object.

        Returns:
            ``True`` if a stop event was emitted.
        """
        if not self._enabled:
            return False
        call_id = getattr(target, "call_id", "unknown")
        self._events.append(("stop_recording", call_id))
        return True

    # -- Test helpers ----------------------------------------------------------

    def add_target(self, uri: str) -> None:
        """Add a target URI for intercept matching (test helper).

        Args:
            uri: SIP URI to match against (e.g. ``"sip:alice@example.com"``).
        """
        if uri not in self._targets:
            self._targets.append(uri)

    @property
    def events(self) -> list[tuple[str, str]]:
        """List of ``(operation, target_or_call_id)`` tuples recorded.

        Operations: ``"intercept"``, ``"record"``, ``"stop_intercept"``,
        ``"stop_recording"``.
        """
        return self._events

    @property
    def targets(self) -> list[str]:
        """List of currently configured target URIs."""
        return list(self._targets)

    def clear(self) -> None:
        """Reset targets, events, and enabled state (test helper)."""
        self._targets.clear()
        self._events.clear()
        self._enabled = True


# ---------------------------------------------------------------------------
# Registration namespace (outbound REGISTER)
# ---------------------------------------------------------------------------

class MockRegistration:
    """Mock outbound registration namespace.

    Manages outbound REGISTER bindings to upstream carriers/SBCs, and the
    soft-UE case of one process registering many IMS UEs, each from its own
    address (``local_addr``).

    Example::

        from siphon import registration

        registration.add("sip:bob@carrier.com", "sip:registrar.carrier.com",
                          user="bob", password="pass123", interval=3600)
        registration.remove("sip:bob@carrier.com")

        for reg in registration.list():
            log.info(f"{reg['aor']}: {reg['state']}")

    Many UEs, each from its own address::

        # One entry per UE. The protected ports may repeat across entries:
        # the SAs are told apart by address.
        registration.add(
            "sip:001010000000001@ims.mnc01.mcc001.3gppnetwork.org",
            "sip:198.51.100.10:5060",
            user="001010000000001@ims.mnc01.mcc001.3gppnetwork.org",
            auth="aka", k=k, opc=opc,
            ipsec=True, ue_port_c=6100, ue_port_s=6101,
            local_addr="192.0.2.77",
            refresh_window=(0.4, 0.6),   # spread refreshes over the fleet
        )
        registration.set_local_addr(impu, "192.0.2.78")   # the UE moved
        aor = registration.find_by_local(call.flow.local_addr)  # MT: which UE?
        log.info(str(registration.counts()))
    """

    #: Every state ``status()`` / ``list()`` / ``counts()`` can report.
    STATES: tuple[str, ...] = (
        "unregistered",
        "registering",
        "challenging",
        "registered",
        "failed",
        "awaiting_address",
    )

    # Headers siphon builds itself on a REGISTER (lower case; compact forms
    # are folded to these). Mirrors the Rust binding's refused set.
    _REGISTER_OWNED_HEADERS = frozenset({
        "via", "from", "to", "call-id", "cseq", "contact", "expires",
        "max-forwards", "route", "record-route", "content-length",
        "content-type", "authorization", "proxy-authorization",
        "security-client", "security-verify", "security-server", "require",
        "proxy-require", "supported", "allow", "user-agent",
    })

    def __init__(self) -> None:
        self._entries: dict[str, dict] = {}
        self._sequence: int = 0
        # The plain (unprotected) SIP port an entry with a local_addr uses:
        # siphon's first UDP listener port. 5060 in the mock; a test can set it.
        self._plain_port: int = 5060

    def add(self, aor: str, registrar: str, *, user: str, password: str = "",
            interval: Optional[int] = None, realm: Optional[str] = None,
            contact: Optional[str] = None, transport: Optional[str] = None,
            auth: Optional[str] = None, k: Optional[str] = None,
            op: Optional[str] = None, opc: Optional[str] = None,
            amf: Optional[str] = None, sqn: Optional[str] = None,
            ipsec: bool = False, ue_port_c: Optional[int] = None,
            ue_port_s: Optional[int] = None, ipsec_alg: Optional[str] = None,
            ipsec_ealg: Optional[str] = None,
            ipsec_offer: Optional[list[tuple[str, str]]] = None,
            imei: Optional[str] = None,
            ims_features: Optional[list[str]] = None,
            register_body: Optional[tuple[str, Union[bytes, str]]] = None,
            register_headers: Optional[dict[str, str]] = None,
            local_addr: Optional[str] = None,
            require_local_addr: bool = False,
            refresh_window: Optional[tuple[float, float]] = None,
            proxy: Optional[str] = None,
            contact_user: Optional[str] = None) -> None:
        """Add a new outbound registration (re-adding an AoR replaces it).

        Args:
            aor: Address-of-Record (e.g. "sip:alice@carrier.com"). For IMS AKA
                this is the IMPU (e.g.
                "sip:001010000000001@ims.mnc01.mcc001.3gppnetwork.org").
            registrar: Registrar URI (e.g. "sip:registrar.carrier.com:5060").
                For IMS this is the P-CSCF.
            user: Authentication username. For IMS AKA this is the IMPI.
            password: Authentication password (digest only; unused for AKA).
            interval: Registration interval in seconds.
            realm: Optional realm hint (the home domain for IMS).
            contact: Optional Contact URI.
            transport: Transport protocol: "udp" (default), "tcp", "tls"
                (case-insensitive). Anything else raises ValueError: siphon
                dials no outbound SCTP association and no WebSocket, so a
                trunk naming one could never register.
            auth: "digest" (default) or "aka" for IMS AKAv1-MD5
                (RFC 3310 / 3GPP TS 33.203).
            k: Subscriber key K as 32 hex chars (required when auth="aka").
            op: Operator variant OP as 32 hex chars (supply op OR opc for AKA).
            opc: Pre-computed OPc as 32 hex chars (supply op OR opc for AKA).
            amf: Authentication Management Field as 4 hex chars (default "8000").
            sqn: Initial stored sequence number SQN_MS as 12 hex chars
                (default all-zeros — correct for a fresh soft-UE).
            ipsec: True to establish IPsec sec-agree with the P-CSCF
                (3GPP TS 33.203). Requires auth="aka", ue_port_c, ue_port_s.
            ue_port_c: UE protected client port (must also be a listen.udp port).
            ue_port_s: UE protected server port (must also be a listen.udp port).
            ipsec_alg: Preferred integrity algorithm — "hmac-sha-1-96"
                (default), "hmac-md5-96", or "hmac-sha-256-128" (a siphon
                extension, not a 3GPP Annex H transform). Without
                `ipsec_offer` the Security-Client offers it first, then
                "hmac-sha-1-96" and "hmac-md5-96", each with `ipsec_ealg`, so
                the defaults offer exactly two mechanisms (sha-1 and md5,
                both ``ealg=null``).
            ipsec_ealg: Encryption algorithm paired with those: "null"
                (default), "aes-cbc" or "des-ede3-cbc".
            ipsec_offer: The Security-Client offer, explicitly: a non-empty
                list of ``(alg, ealg)`` pairs, one ``ipsec-3gpp`` mechanism
                each, in the order given (3GPP TS 33.203 clause 6.1,
                RFC 3329). ``[("hmac-sha-1-96", "aes-cbc")]`` offers one
                mechanism; ``[("hmac-sha-1-96", "null"), ("hmac-md5-96",
                "null")]`` is the default offer. alg is "hmac-sha-1-96",
                "hmac-md5-96" or "hmac-sha-256-128"; ealg is "null",
                "aes-cbc" or "des-ede3-cbc". A pair may be a tuple or a
                two-item list. Needs ipsec=True and replaces `ipsec_alg` /
                `ipsec_ealg` (naming both is an error).
            imei: IMEI for the Contact +sip.instance (urn:gsma:imei), e.g.
                "01234567-000001-0". None: no instance tag.
            ims_features: Contact feature tags to advertise: any of "mmtel",
                "video", "smsip", "mcptt" (case-insensitive; anything else
                raises ValueError). "mcptt" adds ``+g.3gpp.mcptt`` and the
                MCPTT ICSI to the Contact (3GPP TS 24.379 clause 7.2.1); with
                "mmtel" both ICSIs share one ``+g.3gpp.icsi-ref`` parameter
                (``"...icsi.mmtel,...icsi.mcptt"``, TS 24.229 clause 7.9.2).
                siphon adds no P-Preferred-Service to a REGISTER (TS 24.379
                7.2.1 asks for none); pass one in `register_headers` if the
                core wants it.
            register_body: ``(content_type, body)`` carried by every REGISTER
                that registers: the initial one, each refresh, the answer to
                a 401 (digest or AKA, protected or not) and the protected
                re-REGISTER. `body` is ``bytes`` or ``str`` (UTF-8);
                Content-Type and Content-Length are set from it. The
                de-REGISTER (Expires 0) carries none: TS 24.379 7.2.1 asks
                for it to authorise a binding, not to remove one. The MCPTT
                service authorisation goes here as
                ``("application/vnd.3gpp.mcptt-info+xml", xml)``.
            register_headers: ``{name: value}`` added, in order, to the same
                REGISTERs as `register_body`. A header siphon builds on a
                REGISTER (Via, From, To, Call-ID, CSeq, Contact, Expires,
                Max-Forwards, Route, Content-Type, Content-Length,
                Authorization, Security-Client/Verify, Require, Supported,
                Allow, User-Agent, ...) raises ValueError, as does a name that
                is not a header field name or a value with a line break.
            local_addr: The IP this entry registers from (an address, no
                port): the Via/Contact host, the UDP source, and with ipsec
                the UE side of its SAs. siphon opens the sockets itself, so
                the address need not exist on the host yet. transport "udp"
                or "tcp": over TCP siphon listens on ue_port_s (the plain
                port without ipsec) for the P-CSCF's connection and connects
                from ue_port_c. Over UDP with ipsec it also accepts TCP on
                ue_port_s while an SA set stands (the P-CSCF's over-MTU
                requests), and with ``listen.mtu`` set sends a REGISTER over
                the SA set that exceeds mtu - 200 over TCP from ue_port_c
                (UDP if the connect fails). None (default): the process's own
                address.
            require_local_addr: Never register from the process's address.
                Without a local_addr the entry waits in state
                "awaiting_address" until :meth:`set_local_addr` gives it one.
                Implied by local_addr.
            refresh_window: ``(low, high)`` fractions of the granted Expires
                to refresh within, drawn per refresh, with
                ``0 < low <= high < 1``. Must be a tuple. None: the
                registrant default (half the grant).
            proxy: Outbound proxy, a SIP URI
                ``sip:host[:port][;transport=udp|tcp|tls]`` (``sips:`` is
                TLS). Every request of the entry (REGISTER, refresh, the
                answer to a challenge, de-REGISTER) is sent to it instead of
                the registrar's host; the Request-URI stays `registrar` and
                To/From stay `aor`. The registrar is never resolved, so it may
                be a domain with no DNS record. The URI's transport wins over
                `transport`; with none in the URI, `transport` applies. None
                or ``""``: requests go to `registrar`.
            contact_user: User part of the Contact siphon generates, in place
                of `user` (e.g. the trunk's number, ``"+15550100100"``), for a
                provider that routes inbound calls by the Contact user. The
                address, transport and node token stay generated. Must be an
                RFC 3261 user part (no ``@``); None or ``""``: `user`. Ignored
                when `contact` is given (`contact` is used as is).

        Raises:
            ValueError: when `ipsec_offer` is empty, names an unknown alg or
                ealg or the same pair twice, is given without ipsec=True, or
                comes with `ipsec_alg` / `ipsec_ealg`; when `ims_features`
                names an unknown tag; when
                `register_headers` names a header siphon owns on a REGISTER or
                `register_body`'s content type is not a MIME type; when
                `transport` is not udp/tcp/tls; when auth="aka"
                but `k` or an operator key (`op`/`opc`) is missing; when
                ipsec=True without auth="aka" / ue_port_c / ue_port_s; when
                `local_addr` is not an IP address, or is given with
                transport tls (udp and tcp take one); when another AoR already registers
                from the same ``(local_addr, ue_port_c)`` (``ue_port_c`` is
                None without ipsec, so two non-ipsec entries cannot share an
                address); when `refresh_window` breaks
                ``0 < low <= high < 1``; or once the process is shutting down
                (it de-registered everything and registers nothing again) —
                mirroring the Rust binding.
            TypeError: when `refresh_window` is not a tuple of two numbers,
                or `ipsec_offer` is not a list of ``(alg, ealg)`` str pairs.

        Example::

            # A UE whose address is not known yet: it waits, never
            # registering from the process's own address.
            registration.add(impu, "sip:198.51.100.10:5060", user=impi,
                             auth="aka", k=k, opc=opc,
                             ipsec=True, ue_port_c=6100, ue_port_s=6101,
                             require_local_addr=True)
            assert registration.status(impu) == "awaiting_address"
            registration.set_local_addr(impu, "192.0.2.77")

            # An MCPTT client: feature tags in the Contact and the service
            # authorisation in the body of every REGISTER.
            registration.add(impu, "sip:198.51.100.10:5060", user=impi,
                             auth="aka", k=k, opc=opc,
                             ims_features=["mmtel", "mcptt"],
                             register_body=("application/vnd.3gpp.mcptt-info+xml",
                                            mcptt_info_xml),
                             register_headers={"P-Preferred-Service":
                                 "urn:urn-7:3gpp-service.ims.icsi.mcptt"})
        """
        features = [feature.lower() for feature in (ims_features or [])]
        for feature in features:
            if feature not in ("mmtel", "video", "smsip", "mcptt"):
                raise ValueError(
                    f"unknown ims feature {feature!r} (mmtel, video, smsip, mcptt)"
                )
        body_bytes: Optional[bytes] = None
        if register_body is not None:
            content_type, body = register_body
            if ("/" not in content_type or content_type.strip() != content_type
                    or any(c in content_type for c in "\r\n\0")):
                raise ValueError(
                    f"register_body content type {content_type!r} is not a MIME type"
                )
            if isinstance(body, str):
                body_bytes = body.encode("utf-8")
            elif isinstance(body, (bytes, bytearray)):
                body_bytes = bytes(body)
            else:
                raise TypeError("register_body is (content_type, body) with body bytes or str")
        compact_forms = {"v": "via", "f": "from", "t": "to", "i": "call-id",
                         "m": "contact", "l": "content-length",
                         "c": "content-type", "k": "supported"}
        extra_headers: list[tuple[str, str]] = []
        for name, value in (register_headers or {}).items():
            if (not name or any(c in name for c in " \t:\r\n\0")
                    or any(c in value for c in "\r\n\0")):
                raise ValueError(f"register_headers: {name!r} is not a usable header")
            canonical = compact_forms.get(name.lower(), name.lower())
            if canonical in self._REGISTER_OWNED_HEADERS:
                raise ValueError(
                    f"{name} cannot be set by register_headers: siphon owns it on a REGISTER"
                )
            extra_headers.append((name, value))
        if transport is not None and transport.lower() not in ("udp", "tcp", "tls"):
            raise ValueError(
                f"registration.add(transport=): {transport!r} is not one siphon can "
                "register over — use 'udp', 'tcp' or 'tls'"
            )
        is_aka = auth is not None and auth.lower() == "aka"
        if is_aka:
            if not k:
                raise ValueError("auth='aka' requires the subscriber key `k`")
            if not op and not opc:
                raise ValueError("auth='aka' requires either `op` or `opc`")
        if ipsec:
            if not is_aka:
                raise ValueError("ipsec=True requires auth='aka'")
            if ue_port_c is None:
                raise ValueError("ipsec=True requires ue_port_c")
            if ue_port_s is None:
                raise ValueError("ipsec=True requires ue_port_s")
        address = None if local_addr is None else self._parse_ip(local_addr, "local_addr")
        window = None if refresh_window is None else self._check_refresh_window(refresh_window)
        proxy = _check_outbound_proxy("registration.add(proxy=)", proxy)
        contact_user = _check_contact_user("registration.add(contact_user=)", contact_user)
        normalized_transport = (transport or "udp").lower()
        if address is not None and normalized_transport not in ("udp", "tcp"):
            raise ValueError(self._transport_error(aor, normalized_transport))
        offer = self._check_ipsec_offer(ipsec, ipsec_offer, ipsec_alg, ipsec_ealg)
        port_c = ue_port_c if ipsec else None
        if address is not None:
            self._refuse_taken(aor, address, port_c)
        requires_address = bool(require_local_addr) or address is not None
        awaiting = requires_address and address is None
        self._entries[aor] = {
            "aor": aor,
            "registrar": registrar,
            "user": user,
            "password": password,
            "interval": interval or 3600,
            "realm": realm,
            "contact": contact,
            "transport": transport or "udp",
            "auth": "aka" if is_aka else "digest",
            "k": k,
            "op": op,
            "opc": opc,
            "amf": amf or "8000",
            "sqn": sqn or "000000000000",
            "ipsec": bool(ipsec),
            "ue_port_c": ue_port_c,
            "ue_port_s": ue_port_s,
            "ipsec_alg": ipsec_alg or "hmac-sha-1-96",
            "ipsec_ealg": ipsec_ealg or "null",
            "ipsec_offer": offer,
            "imei": imei,
            "ims_features": features,
            "register_body": (register_body[0], body_bytes) if register_body else None,
            "register_headers": extra_headers,
            "local_addr": address,
            "require_local_addr": requires_address,
            "refresh_window": window,
            "proxy": proxy,
            "contact_user": contact_user,
            "state": "awaiting_address" if awaiting else "registered",
            "expires_in": 0 if awaiting else (interval or 3600),
            "failure_count": 0,
            "last_failure_status": None,
            # Captured from the 200 OK on a real run (IMS); empty in the mock.
            "service_route": [],
            "associated_uris": [],
        }
        self._fire_on_change(aor, "awaiting_address" if awaiting else "registered")

    _IPSEC_ALGS = ("hmac-sha-1-96", "hmac-md5-96", "hmac-sha-256-128")
    _IPSEC_EALGS = ("null", "aes-cbc", "des-ede3-cbc")

    @classmethod
    def _check_ipsec_offer(cls, ipsec, offer, alg, ealg):
        """Validate `ipsec_offer` as the Rust binding does; return the pairs
        (lower-cased) or None when no offer was given."""
        if offer is None:
            return None
        if isinstance(offer, (str, bytes)):
            raise TypeError("ipsec_offer is a list of (alg, ealg) pairs of str")
        pairs = []
        for item in offer:
            if (isinstance(item, (str, bytes)) or len(item) != 2
                    or not all(isinstance(token, str) for token in item)):
                raise TypeError("ipsec_offer is a list of (alg, ealg) pairs of str")
            pairs.append((item[0].strip().lower(), item[1].strip().lower()))
        if alg is not None or ealg is not None:
            raise ValueError(
                "ipsec_offer names the algorithms offered; drop ipsec_alg / ipsec_ealg"
            )
        if not ipsec:
            raise ValueError("ipsec_offer requires ipsec=True")
        if not pairs:
            raise ValueError("the ipsec offer needs at least one (alg, ealg) pair")
        for pair_alg, pair_ealg in pairs:
            if pair_alg not in cls._IPSEC_ALGS:
                raise ValueError(
                    f"unknown ipsec alg {pair_alg!r} (one of {', '.join(cls._IPSEC_ALGS)})"
                )
            if pair_ealg not in cls._IPSEC_EALGS:
                raise ValueError(
                    f"unknown ipsec ealg {pair_ealg!r} (one of {', '.join(cls._IPSEC_EALGS)})"
                )
        if len(set(pairs)) != len(pairs):
            raise ValueError("the ipsec offer names the same (alg, ealg) pair twice")
        return pairs

    def set_local_addr(self, aor: str, local_addr: Optional[str]) -> bool:
        """Move a registration to another address, or take its address away.

        Args:
            aor: The registration's AoR.
            local_addr: The IP it registers from now (no port), or None for
                none.

        Returns:
            False when there is no such registration, else True.

        Restating the current address changes nothing (returns True, state
        untouched), so this can run on a timer for every UE. A real move
        starts the entry over: state "unregistered" (due now), failure count,
        Service-Route and P-Associated-URI cleared, and from then on the entry
        requires an address of its own. ``None`` leaves an entry that has had
        an address (or was added with ``require_local_addr=True``) in
        "awaiting_address", firing ``@registration.on_change`` with that
        event; any other entry falls back to the process's address as
        "unregistered".

        Raises:
            ValueError: `local_addr` is not an IP address; another AoR already
                registers from it with the same ``ue_port_c``; the entry's
                transport is tls (udp and tcp take an address); or the
                process is shutting down and the address would change (a move
                starts a fresh registration).

        Example::

            @timer.every(seconds=30)
            def follow_addresses():
                for impu, address in current_ue_addresses().items():
                    registration.set_local_addr(impu, address)  # None: detached
        """
        address = None if local_addr is None else self._parse_ip(local_addr, "local_addr")
        entry = self._entries.get(aor)
        if entry is None:
            return False
        if entry.get("local_addr") == address:
            return True
        if address is not None and entry["transport"].lower() not in ("udp", "tcp"):
            raise ValueError(self._transport_error(aor, entry["transport"].lower()))
        if address is not None:
            self._refuse_taken(aor, address, entry["ue_port_c"] if entry["ipsec"] else None)
            entry["require_local_addr"] = True
        entry["local_addr"] = address
        awaiting = address is None and entry.get("require_local_addr", False)
        entry["state"] = "awaiting_address" if awaiting else "unregistered"
        entry["expires_in"] = 0
        entry["failure_count"] = 0
        entry["last_failure_status"] = None
        entry["service_route"] = []
        entry["associated_uris"] = []
        if awaiting:
            self._fire_on_change(aor, "awaiting_address")
        return True

    def find_by_local(self, local: str) -> Optional[str]:
        """The AoR registering from an address, for routing an MT request to
        the UE it arrived for.

        Args:
            local: ``"ip"``, ``"ip:port"`` or ``"[v6]:port"``, e.g.
                ``call.flow.local_addr``. With a port: the entry on that
                address owning that port (its plain port, the first UDP
                listener port, 5060 in the mock; or its ``ue_port_c`` /
                ``ue_port_s``). Without a port: the first entry on the
                address.

        Returns:
            The AoR, or None when no entry registers from there.

        Raises:
            ValueError: `local` is not an IP address or IP:port.

        Example::

            @b2bua.on_invite
            def on_invite(call):
                impu = registration.find_by_local(call.flow.local_addr)
                if impu is None:
                    call.reject(404, "Not Found")
                    return
                call.dial(route_for(impu))
        """
        address, port = self._parse_local(local)
        for entry in self._entries.values():
            own = entry.get("local_addr")
            if own is None or own != address:
                continue
            if port is None:
                return entry["aor"]
            owned = {self._plain_port}
            if entry.get("ipsec"):
                owned.update((entry.get("ue_port_c"), entry.get("ue_port_s")))
            if port in owned:
                return entry["aor"]
        return None

    def counts(self) -> dict[str, int]:
        """How many registrations are in each state.

        Returns:
            A dict with every state as a key (``"unregistered"``,
            ``"registering"``, ``"challenging"``, ``"registered"``,
            ``"failed"``, ``"awaiting_address"``), zero when none is in it.

        Example::

            @timer.every(seconds=60)
            def report():
                states = registration.counts()
                ue_registered.set(states["registered"])
                ue_waiting.set(states["awaiting_address"])
        """
        result = {state: 0 for state in self.STATES}
        for entry in self._entries.values():
            result[entry["state"]] = result.get(entry["state"], 0) + 1
        return result

    def remove(self, aor: str) -> bool:
        """Remove an outbound registration by AoR."""
        removed = self._entries.pop(aor, None) is not None
        if removed:
            self._fire_on_change(aor, "deregistered")
        return removed

    def refresh(self, aor: str) -> bool:
        """Force an immediate re-registration for an AoR.

        Returns:
            False when there is no such registration, and for every AoR once
            the process is shutting down (no registration starts then).
        """
        return aor in self._entries

    def list(self) -> list[dict]:
        """List all registrations with their current state.

        Returns:
            List of dicts with keys: ``aor``, ``state``, ``expires_in``,
            ``local_addr`` (str, or None on the process's address),
            ``failure_count`` (int) and ``last_failure_status`` (int, or
            None once an attempt succeeded).

        Example::

            for reg in registration.list():
                if reg["state"] == "failed":
                    log.warn(f"{reg['aor']} from {reg['local_addr']}: "
                             f"{reg['last_failure_status']} "
                             f"x{reg['failure_count']}")
        """
        return [
            {
                "aor": entry["aor"],
                "state": entry["state"],
                "expires_in": entry["expires_in"],
                "local_addr": entry.get("local_addr"),
                "failure_count": entry.get("failure_count", 0),
                "last_failure_status": entry.get("last_failure_status"),
            }
            for entry in self._entries.values()
        ]

    def status(self, aor: str) -> Optional[str]:
        """Get the state of a specific registration.

        Returns:
            One of :attr:`STATES` (including ``"awaiting_address"``), or None
            when the AoR is unknown.
        """
        entry = self._entries.get(aor)
        return entry["state"] if entry else None

    def count(self) -> int:
        """Number of configured registrations."""
        return len(self._entries)

    def service_route(self, aor: str) -> list[str]:
        """The captured Service-Route set (RFC 3608) for an AoR — the Route a
        B2BUA prepends to MO calls so they traverse the originating S-CSCF.
        Empty in the mock unless populated on the entry dict by a test."""
        entry = self._entries.get(aor)
        return list(entry.get("service_route", [])) if entry else []

    def associated_uris(self, aor: str) -> list[str]:
        """The P-Associated-URI list (implicit registration set) for an AoR."""
        entry = self._entries.get(aor)
        return list(entry.get("associated_uris", [])) if entry else []

    def flow(self, aor: str, ue_ip: Optional[str] = None) -> "Optional[Flow]":
        """A :class:`Flow` over the UE→P-CSCF IPsec SA for MO ``call.dial``.

        Args:
            aor: The registration's AoR.
            ue_ip: siphon's own address on the SA (the IP the protected ports
                are bound to). Defaults to the entry's ``local_addr``;
                required for an entry without one.

        Returns:
            The Flow, or None for an unknown AoR. Real runtime also returns
            None until the sec-agree handshake completes; the mock returns a
            Flow whenever the entry was added with ``ipsec=True`` (so MO
            handlers can be unit-tested), else None.

        Raises:
            ValueError: `ue_ip` is not an IP address, or is omitted for an
                entry without a ``local_addr``.

        Example::

            flow = registration.flow(impu)   # the entry's own local_addr
            if flow is None:
                call.reject(503, "Service Unavailable")
            else:
                call.dial(target, flow=flow)
        """
        entry = self._entries.get(aor)
        if ue_ip is not None:
            address = self._parse_ip(ue_ip, "ue_ip")
        elif entry is None:
            return None
        elif entry.get("local_addr") is None:
            raise ValueError(f"{aor} registers from the process's address: pass ue_ip")
        else:
            address = entry["local_addr"]
        if not entry or not entry.get("ipsec"):
            return None
        from .types import Flow
        host = f"[{address}]" if ":" in address else address
        return Flow(
            transport=entry["transport"].lower(),
            local_addr=f"{host}:{entry.get('ue_port_c')}",
        )

    @staticmethod
    def on_change(fn: Callable) -> Callable:
        """Register a handler for outbound registration state changes.

        The handler receives ``(aor, event_type, state)`` where:
          - ``aor``: str -- Address of Record (e.g. "sip:trunk@carrier.com")
          - ``event_type``: str -- ``"registered"``, ``"refreshed"``,
            ``"failed"``, ``"deregistered"``, ``"stood_down"`` (a registrant
            source's trunk stopped registering when its ``hold_secs`` ran out
            with the source unreadable; nothing was sent),
            ``"awaiting_address"`` (the
            entry needs an address of its own and has none: added with
            ``require_local_addr=True`` and no ``local_addr``, or its address
            taken away with ``set_local_addr(aor, None)``), or ``"snapshot"``
          - ``state``: dict -- ``{"expires_in": int, "failure_count": int,
            "registrar": str, "state": str | None, "sequence": int,
            "status_code": int}`` (``sequence`` is a per-process number, one
            higher on every change, the ``seq`` of the control plane's
            ``RegistrantChanged``; keep the highest per AoR, since handlers can
            overlap)
            (``status_code`` present when ``event_type`` is ``"failed"``,
            and on a ``"snapshot"`` of a registration whose last attempt
            failed; ``state`` is the registration's current state,
            ``"unregistered"``, ``"registering"``, ``"challenging"``,
            ``"registered"``, ``"failed"`` or ``"awaiting_address"``,
            ``None`` once it was removed)

        ``"snapshot"`` is not a change: when the handler fell so far behind
        that events were lost, siphon re-reports every outbound registration
        under ``"snapshot"``, with its current ``state``.

        Usage::

            @registration.on_change
            def on_trunk_change(aor, event_type, state):
                if event_type == "awaiting_address":
                    log.warn(f"{aor} has no address to register from")
        """
        is_async = asyncio.iscoroutinefunction(fn)
        _registry.register("registration.on_change", None, fn, is_async)
        return fn

    def clear(self) -> None:
        """Reset all registrations (test helper)."""
        aors = list(self._entries.keys())
        self._entries.clear()
        for aor in aors:
            self._fire_on_change(aor, "deregistered")

    @staticmethod
    def _parse_ip(text: str, argument: str) -> str:
        """Normalise an IP argument, naming the argument in the error."""
        try:
            return str(ipaddress.ip_address(str(text).strip()))
        except ValueError:
            raise ValueError(f"{argument} '{text}' is not an IP address") from None

    @staticmethod
    def _parse_local(text: str) -> tuple[str, Optional[int]]:
        """Parse ``ip``, ``[v6]``, ``ip:port`` or ``[v6]:port`` like the
        runtime's LocalAddrQuery: ``(normalised ip, port or None)``."""
        value = str(text).strip()
        error = ValueError(f"'{value}' is not an IP address or IP:port")
        if value.startswith("["):
            closing = value.find("]")
            if closing < 0:
                raise error
            host, rest = value[1:closing], value[closing + 1:]
            if rest == "":
                port_text = None
            elif rest.startswith(":"):
                port_text = rest[1:]
            else:
                raise error
            try:
                address = ipaddress.IPv6Address(host)
            except ValueError:
                raise error from None
        else:
            try:
                return str(ipaddress.ip_address(value)), None
            except ValueError:
                pass
            host, separator, port_text = value.rpartition(":")
            if not separator:
                raise error
            try:
                address = ipaddress.IPv4Address(host)
            except ValueError:
                raise error from None
        if port_text is None:
            return str(address), None
        if not port_text.isdigit() or int(port_text) > 65535:
            raise error
        return str(address), int(port_text)

    @staticmethod
    def _check_refresh_window(window: Any) -> tuple[float, float]:
        """Validate ``(low, high)`` as the runtime's RefreshWindow does."""
        if not isinstance(window, tuple) or len(window) != 2:
            raise TypeError("refresh_window must be a (low, high) tuple")
        low, high = float(window[0]), float(window[1])
        if (not (math.isfinite(low) and math.isfinite(high))
                or low <= 0.0 or high >= 1.0 or low > high):
            raise ValueError(
                f"refresh_window [{low}, {high}] must satisfy 0 < low <= high < 1 "
                "(fractions of the granted Expires)"
            )
        return (low, high)

    @staticmethod
    def _transport_error(aor: str, transport: str) -> str:
        return (
            f"{aor}: local_addr needs transport udp or tcp, not {transport}: the UE "
            "side has no TLS client identity or TLS listener of its own"
        )

    def _refuse_taken(self, aor: str, address: str, ue_port_c: Optional[int]) -> None:
        """Raise when another AoR holds ``(address, ue_port_c)``."""
        for other in self._entries.values():
            if other["aor"] == aor or other.get("local_addr") != address:
                continue
            other_port = other.get("ue_port_c") if other.get("ipsec") else None
            if other_port != ue_port_c:
                continue
            if ue_port_c is None:
                raise ValueError(f"local_addr {address} is already used by {other['aor']}")
            raise ValueError(
                f"local_addr {address} with ue_port_c {ue_port_c} is already used "
                f"by {other['aor']}"
            )

    def _fire_on_change(self, aor: str, event_type: str, status_code: int | None = None) -> None:
        """Invoke all on_change handlers registered via decorator."""
        entry = self._entries.get(aor)
        state = {
            "expires_in": entry["expires_in"] if entry else 0,
            "failure_count": entry.get("failure_count", 0) if entry else 0,
            "registrar": entry["registrar"] if entry else "",
            "state": entry["state"] if entry else None,
        }
        self._sequence += 1
        state["sequence"] = self._sequence
        if status_code is not None:
            state["status_code"] = status_code
        for _, fn, _, _meta in _registry.handlers.get("registration.on_change", []):
            fn(aor, event_type, state)


# ---------------------------------------------------------------------------
# Diameter
# ---------------------------------------------------------------------------

class MockEventSink:
    """Mock ``diameter.event_sink`` — records emitted rows for assertions."""

    def __init__(self) -> None:
        self.rows: list = []

    def emit(self, row: Any) -> None:
        self.rows.append(row)


class MockPeer:
    """A peer handle: a :class:`MockPeerPool` pick, a
    :meth:`MockDiameter.peer_for_host` result, or ``request.peer``.

    ``host`` is the Origin-Host the peer gave in its CER or CEA, which
    ``forward_to`` records in Route-Record; empty when not known.
    """

    def __init__(self, name: str, tenant: str, connected: bool = True, host: str = "") -> None:
        self.name = name
        self.tenant = tenant
        self.addr = f"{name}.example.org:3868"
        self.transport = "tcp"
        self.host = host
        self._connected = connected

    def __bool__(self) -> bool:
        return self._connected


class MockPeerPool:
    """DNS groups in production expand to OPEN members named ``name@address``.

    Picks expose the member name; sticky picks bind to that member until it
    becomes unavailable or the affinity expires. Configure mock member names
    explicitly when testing this behavior; the mock does not resolve DNS.

    Mock backend pool. Picks return a :class:`MockPeer` for the first
    connected member; round-robin advances a cursor."""

    def __init__(self, diameter: "MockDiameter", tenant: str, names: list) -> None:
        self._diameter = diameter
        self._tenant = tenant
        self._names = list(names)
        self._cursor = 0
        self._sticky: dict = {}

    def _live(self) -> list:
        return [n for n in self._names if self._diameter._peers.get(n, False)]

    def pick_round_robin(self) -> Optional[MockPeer]:
        live = self._live()
        if not live:
            return None
        name = live[self._cursor % len(live)]
        self._cursor += 1
        return MockPeer(name, self._tenant)

    def pick_weighted(self, weights: dict) -> Optional[MockPeer]:
        return self.pick_round_robin()

    def pick_sticky(self, key: str, ttl_secs: float = 300.0) -> Optional[MockPeer]:
        name = self._sticky.get(key)
        if name is not None and self._diameter._peers.get(name, False):
            return MockPeer(name, self._tenant)
        peer = self.pick_round_robin()
        if peer is not None:
            self._sticky[key] = peer.name
        return peer

    @property
    def live_count(self) -> int:
        return len(self._live())


class MockDiameterAvp:
    """Mock ``DiameterAvp``: one AVP with its fields by name, as
    ``request.avps()`` / ``answer.avps()`` list them.

    ``iter_avps`` yields ``(code, vendor, value)`` tuples and the members of a
    grouped AVP are ``(code, value, vendor)`` tuples, so a handler that
    unpacks one in the order of the other compares a value with a vendor id.
    Here the fields are attributes, the same at every level.

    Attributes:
        code: The AVP code.
        vendor: The Vendor-Id, ``0`` for a base AVP.
        name: The dictionary name, or ``None`` for an AVP the dictionary does
            not know. The mock has no dictionary: an AVP stored under a name
            has that name and the name as its ``code``, one stored under a
            number has no name.
        value: The value as ``get_avp`` returns it, or for a grouped AVP a
            list of ``DiameterAvp``.
        flags: The flags octet of the AVP header: V ``0x80``, M ``0x40``,
            P ``0x20``. The mock gives every AVP the M bit and, for a
            non-zero vendor, the V bit, unless the test says otherwise.
        mandatory: Whether the M bit is set.
        vendor_specific: Whether the V bit is set.
    """

    def __init__(self, code: Union[int, str], vendor: int, value: Any,
                 flags: Optional[int] = None) -> None:
        if flags is None:
            flags = 0x40 | (0x80 if vendor else 0)
        self.flags = flags
        self.code = code
        self.vendor = vendor
        self.name = code if isinstance(code, str) else None
        if isinstance(value, list):
            value = [
                MockDiameterAvp(child[0], child[2] if len(child) > 2 else 0, child[1])
                for child in value
            ]
        self.value = value

    @property
    def mandatory(self) -> bool:
        return bool(self.flags & 0x40)

    @property
    def vendor_specific(self) -> bool:
        return bool(self.flags & 0x80)

    def __repr__(self) -> str:
        return (f"DiameterAvp(name={self.name!r}, code={self.code!r}, "
                f"vendor={self.vendor!r}, value={self.value!r})")


class MockDiameterAnswer:
    """Mock ``DiameterAnswer`` — the value a handler returns / forwards."""

    def __init__(self, result_code: Optional[int] = 2001, command_code: int = 0,
                 avps: Optional[dict] = None,
                 experimental_result_code: Optional[int] = None) -> None:
        self.result_code = result_code
        # The code inside Experimental-Result, where the 3GPP applications
        # put the ones they define; None when the answer has a Result-Code.
        self.experimental_result_code = experimental_result_code
        self.command_code = command_code
        # An ordered list rather than a dict: an answer can carry the same AVP
        # more than once, and the order is the order on the wire.
        self._avps = [(key, value) for key, value in (avps or {}).items()]
        # The AVPs ``DiameterRequest.answer`` copied from the request and the
        # script has not touched since: the first ``insert_avp`` of one
        # replaces the copy.
        self._copied_from_request: set = set()

    @property
    def is_error(self) -> bool:
        """Whether the header E bit is set. An answer a handler builds with
        ``request.answer`` / ``request.reject`` has it for a protocol error
        (3xxx) only: a permanent failure (5xxx) answered by a handler is an
        answer of the command (RFC 6733 section 7.1.5)."""
        return self.result_code is not None and 3000 <= self.result_code < 4000

    def get_avp(self, code: int, vendor: int = 0):
        """The value of the first AVP with this code and vendor, or ``None``."""
        for key, value in self._avps:
            if key == (code, vendor):
                return value
        return None

    def set_avp(self, code_or_name, value, vendor: int = 0) -> None:
        """Set an AVP, replacing every AVP with the same code and vendor."""
        self.remove_avp(code_or_name, vendor)
        self._avps.append(((code_or_name, vendor), value))

    def insert_avp(self, code_or_name, value, vendor: int = 0) -> None:
        """Append an AVP, keeping the ones already there with its code and vendor.

        ``set_avp`` replaces: it removes every AVP of that code and vendor
        first, so it cannot build an answer that carries the same AVP more
        than once at the top level. Call ``insert_avp`` once per occurrence
        for those, in the order they should go on the wire. The arguments are
        the ones ``set_avp`` takes::

            answer = req.answer(2001)
            answer.set_avp("SIP-Number-Auth-Items", len(vectors))
            for vector in vectors:
                answer.insert_avp("SIP-Auth-Data-Item", vector)

        One exception: the first ``insert_avp`` of an AVP that
        ``request.answer()`` copied from the request
        (Vendor-Specific-Application-Id, Auth-Session-State) replaces that
        copy, so adding it yourself does not send it twice.
        """
        if (code_or_name, vendor) in self._copied_from_request:
            self.remove_avp(code_or_name, vendor)
        self._avps.append(((code_or_name, vendor), value))

    def remove_avp(self, code: int, vendor: int = 0) -> int:
        """Remove every AVP with this code and vendor; returns how many."""
        self._copied_from_request.discard((code, vendor))
        kept = [(key, value) for key, value in self._avps if key != (code, vendor)]
        removed = len(self._avps) - len(kept)
        self._avps = kept
        return removed

    def iter_avps(self) -> list:
        """The top-level AVPs as ``(code, vendor, value)`` tuples, in wire order.

        **The members of a grouped AVP are in another order**: its ``value``
        is a list of ``(code, value, vendor)`` tuples, the shape ``set_avp``
        takes for a child. Unpacking one in the order of the other compares a
        value with a vendor id and matches nothing. :meth:`avps` lists the
        same AVPs with the fields by name.
        """
        return [(code, vendor, value) for (code, vendor), value in self._avps]

    def avps(self) -> list:
        """The top-level AVPs as :class:`MockDiameterAvp` objects, in wire
        order: ``.code``, ``.vendor``, ``.name`` and ``.value``, which for a
        grouped AVP is a list of the same objects."""
        return [MockDiameterAvp(code, vendor, value) for (code, vendor), value in self._avps]


# ── TBCD and ISDN-AddressString ─────────────────────────────────────────────
# Mirrors siphon's Rust codec so the mock decodes MSISDN / SC-Address /
# SGSN-Number / MME-Number-for-MT-SMS / MSC-Number exactly like the real
# server path.

# (code, vendor) of the AVPs the 3GPP specifications define as a TBCD-string
# with no leading nature-of-address octet (TS 29.329 6.3.2, TS 29.338 6.3.3.2,
# TS 29.272 7.3.102 and 7.3.159, TS 29.173 6.4.5), vendor 3GPP.
_TBCD_AVPS = {
    (701, 10415),   # MSISDN
    (1489, 10415),  # SGSN-Number
    (1645, 10415),  # MME-Number-for-MT-SMS
    (2403, 10415),  # MSC-Number
    (3300, 10415),  # SC-Address
}

# International, E.164 ToN/NPI octet (bit7=ext, ToN=001, NPI=0001).
TON_NPI_INTERNATIONAL_E164 = 0x91


def _encode_tbcd_digits(digits: str) -> bytes:
    """Pack a digit string as TBCD — two digits per octet, low nibble first,
    odd length padded with 0xF (TS 29.002 §17.7.8). Non-digits are dropped."""
    nibbles = [ord(c) - ord("0") for c in digits if c.isdigit()]
    out = bytearray()
    for i in range(0, len(nibbles), 2):
        lo = nibbles[i]
        hi = nibbles[i + 1] if i + 1 < len(nibbles) else 0x0F
        out.append((hi << 4) | lo)
    return bytes(out)


def _decode_tbcd_digits(data: bytes) -> str:
    """Decode TBCD octets back to a digit string (low nibble first); nibbles
    above 9 (filler/extended) are skipped, matching the Rust decoder."""
    out = []
    for byte in data:
        lo = byte & 0x0F
        hi = (byte >> 4) & 0x0F
        if lo <= 9:
            out.append(chr(ord("0") + lo))
        if hi <= 9:
            out.append(chr(ord("0") + hi))
    return "".join(out)


def encode_isdn_address_string(digits: str, ton_npi: int = TON_NPI_INTERNATIONAL_E164) -> bytes:
    """Encode an E.164 digit string as ISDN-AddressString — one ToN/NPI octet
    then the TBCD digits. A leading ``+`` is stripped."""
    return bytes([ton_npi]) + _encode_tbcd_digits(digits)


def decode_isdn_address_string(data: bytes) -> str:
    """Decode ISDN-AddressString bytes to an E.164 digit string. A first
    octet with bit 8 clear cannot be a ToN/NPI octet, so the buffer is then
    read as bare TBCD. Bare TBCD whose second digit is 8 or 9 is not
    recognised: its first octet has bit 8 set."""
    if data and (data[0] & 0x80):
        return _decode_tbcd_digits(data[1:])
    return _decode_tbcd_digits(data)


class MockDiameterRequest:
    """Mock ``DiameterRequest`` passed to ``@diameter.on_request`` in tests.

    Construct one in your test and invoke your handler with it.

    The mock has no dictionary, so the AVPs the real dictionary would not
    know are given apart, as ``unknown_avps=[(code, vendor, value,
    mandatory), ...]``: :meth:`unknown_avps` lists them and
    :meth:`reject_unsupported_avps` refuses the ones with ``mandatory``.
    """

    def __init__(self, *, application_name: str = "S6c", command_code: int = 0,
                 command_name: str = "", session_id: Optional[str] = None,
                 dest_realm: Optional[str] = None, dest_host: Optional[str] = None,
                 origin_host: Optional[str] = None, origin_realm: Optional[str] = None,
                 peer: Optional[MockPeer] = None, avps: Optional[dict] = None,
                 application_id: int = 0,
                 unknown_avps: Optional[list] = None) -> None:
        self._unknown = [tuple(entry) for entry in (unknown_avps or [])]
        self.application_id = application_id
        self.application_name = application_name
        self.command_code = command_code
        self.command_name = command_name
        self.session_id = session_id
        self.dest_realm = dest_realm
        self.dest_host = dest_host
        self.origin_host = origin_host
        self.origin_realm = origin_realm
        self.is_request = True
        self.is_proxiable = True
        self.peer = peer or MockPeer("client", "default")
        self._avps = dict(avps or {})

    def get_avp(self, code: int, vendor: int = 0):
        value = self._avps.get((code, vendor))
        # TBCD-string AVPs surface as a decoded E.164 digit string, like the
        # real server path: every octet is a pair of digits, the first one
        # included. Tolerate a test storing either raw bytes or an
        # already-decoded str.
        if value is not None and (code, vendor) in _TBCD_AVPS and isinstance(value, (bytes, bytearray)):
            return _decode_tbcd_digits(bytes(value))
        return value

    def set_avp(self, code_or_name, value, vendor: int = 0) -> None:
        self._avps[(code_or_name, vendor)] = value

    def insert_avp(self, code_or_name, value, vendor: int = 0) -> None:
        self._avps[(code_or_name, vendor)] = value

    def remove_avp(self, code: int, vendor: int = 0) -> int:
        return 1 if self._avps.pop((code, vendor), None) is not None else 0

    def iter_avps(self) -> list:
        """The top-level AVPs as ``(code, vendor, value)`` tuples, in wire order.

        **The members of a grouped AVP are in another order**: its ``value``
        is a list of ``(code, value, vendor)`` tuples, the shape ``set_avp``
        takes for a child. Unpacking one in the order of the other compares a
        value with a vendor id and matches nothing. :meth:`avps` lists the
        same AVPs with the fields by name::

            for avp in request.avps():
                if avp.name == "Deregistration-Reason":
                    reason = {member.name: member.value for member in avp.value}
        """
        return [(code, vendor, value) for (code, vendor), value in self._avps.items()]

    def avps(self) -> list:
        """The top-level AVPs as :class:`MockDiameterAvp` objects, in wire
        order: ``.code``, ``.vendor``, ``.name`` and ``.value``, which for a
        grouped AVP is a list of the same objects."""
        return [MockDiameterAvp(code, vendor, value) for (code, vendor), value in self._avps.items()]

    def extract_imsi(self) -> Optional[str]:
        return self._avps.get((1, 0))

    def unknown_avps(self) -> list:
        """The AVPs the dictionary does not define, as :class:`MockDiameterAvp`
        objects with ``name`` None and ``mandatory`` as given."""
        return [
            MockDiameterAvp(code, vendor, value,
                            flags=(0x40 if mandatory else 0) | (0x80 if vendor else 0))
            for code, vendor, value, mandatory in self._unknown
        ]

    def reject_unsupported_avps(self, understood: Optional[list] = None) -> Optional[MockDiameterAnswer]:
        """The DIAMETER_AVP_UNSUPPORTED (5001) answer, with a Failed-AVP (279)
        holding every unknown AVP with the M bit that ``understood`` does not
        list, or ``None`` when there is none (RFC 6733 sections 4.1 and
        7.1.5). ``understood`` lists codes (vendor 0) or ``(code, vendor)``
        tuples."""
        claimed = set()
        for item in understood or []:
            if isinstance(item, int):
                claimed.add((item, 0))
            elif isinstance(item, tuple) and len(item) == 2:
                claimed.add((item[0], item[1]))
            else:
                raise TypeError("understood lists AVP codes or (code, vendor) tuples")
        failed = [(code, value, vendor) for code, vendor, value, mandatory in self._unknown
                  if mandatory and (code, vendor) not in claimed]
        if not failed:
            return None
        answer = self.answer(5001)
        answer.set_avp(279, failed)
        return answer

    def answer(self, result_code: int = 2001, error_message: Optional[str] = None) -> MockDiameterAnswer:
        """Build a local answer to serve this request (HSS-style). Populate it
        with :meth:`MockDiameterAnswer.set_avp`, including grouped AVPs (pass a
        list of ``(code, value[, vendor])`` child tuples as the value), and
        with :meth:`MockDiameterAnswer.insert_avp` for an AVP the answer
        carries more than once.

        The answer starts with the request's Vendor-Specific-Application-Id
        (260) and Auth-Session-State (277) when the request has them, which
        the answers of the 3GPP applications list, unless ``result_code`` is a
        protocol error (3xxx). Setting either yourself replaces the copy. A Sy
        request (application 16777302) has neither: its answer starts with the
        request's Auth-Application-Id (258), which Sy lists as mandatory in
        every answer."""
        answer = MockDiameterAnswer(result_code=result_code, command_code=self.command_code)
        if not 3000 <= result_code < 4000:
            if self.application_id in (16777264, 16777272):
                keys = ((258, 0), (274, 0)) if self.command_code in (265, 268) else ()
            else:
                keys = ((258, 0),) if self.application_id == 16777302 else ((260, 0), (277, 0))
            for key in keys:
                if key in self._avps:
                    answer._avps.append((key, self._avps[key]))
                    answer._copied_from_request.add(key)
        return answer

    def reject(self, result_code: int, error_message: Optional[str] = None) -> MockDiameterAnswer:
        """Build an answer that refuses this request: an alias of
        :meth:`answer`, kept for readability. The header E bit is set for a
        protocol error (3xxx) and for nothing else."""
        return self.answer(result_code, error_message)

    async def forward_to(self, peer: MockPeer, identity=None,
                         timeout_secs: float = 10.0, *,
                         retransmitted: bool = False) -> MockDiameterAnswer:
        """Mock relay — returns a 2001 success answer (override in tests by
        monkeypatching if a different result is needed). ``retransmitted=True``
        sets the T flag on the forwarded request (RFC 6733 section 5.5.4)."""
        return MockDiameterAnswer(result_code=2001, command_code=self.command_code)


# Application names the Rust `dictionary::app_id_by_name` resolves.
_DIAMETER_APPLICATION_IDS = {
    "cx": 16777216, "sh": 16777217, "gx": 16777238, "rx": 16777236,
    "ro": 4, "rf": 3, "s6c": 16777312, "sgd": 16777313, "s6a": 16777251,
    "swm": 16777264, "swx": 16777265, "s6b": 16777272,
    "zh": 16777221, "zn": 16777220, "s13": 16777252, "sy": 16777302,
}

# AVPs `diameter.reauthorize` sets itself.
_REAUTHORIZE_FIXED_AVPS = {
    "session_id", "origin_host", "origin_realm", "destination_host",
    "destination_realm", "auth_application_id", "re_auth_request_type",
}


class MockRoSession:
    """Mock of the ``RoSession`` handle ``diameter.ro_session`` returns."""

    def __init__(self, diameter: "MockDiameter", answer: Optional[dict], *,
                 authorized: bool, result_code: Optional[int],
                 subscription_id: Optional[str] = None, key: Optional[str] = None,
                 call_id: Optional[str] = None, metering: str = "local",
                 on_event: Optional[Callable] = None,
                 service_context_id: Optional[str] = None,
                 vcs_information: Optional[dict] = None) -> None:
        self._diameter = diameter
        self.authorized = authorized
        self.result_code = result_code
        self.session_id = answer["session_id"] if answer else None
        self.subscription_id = subscription_id if answer else None
        self.service_context_id = service_context_id
        self.key = key if answer else None
        self.call_id = call_id if answer else None
        self.granted_time = answer["granted_time"] if answer else None
        self.validity_time = answer["validity_time"] if answer else None
        self.time_quota_threshold = None
        self.final_unit_action = answer["final_unit_action"] if answer else None
        self.tariff_time_change = None
        self.free_format_data = None
        self._metering = metering
        self._on_event = on_event
        self._vcs = dict(vcs_information or {})
        self._open = answer is not None
        self._request_number = 1
        self._reported = 0

    @property
    def open(self) -> bool:
        return self._open

    def _close(self) -> None:
        self._open = False
        if self.key is not None and self._diameter._ro_sessions_by_key.get(self.key) is self:
            del self._diameter._ro_sessions_by_key[self.key]

    def bind(self, call_id: str) -> bool:
        if not self._open:
            return False
        self.call_id = call_id
        return True

    async def answered(self) -> None:
        return None

    def _grant(self, result_code: Optional[int]) -> dict:
        return {
            "result_code": result_code, "open": self._open,
            "granted_time": self.granted_time, "validity_time": self.validity_time,
            "time_quota_threshold": self.time_quota_threshold,
            "final_unit_action": self.final_unit_action,
            "tariff_time_change": self.tariff_time_change,
            "free_format_data": self.free_format_data,
        }

    async def report(self, used_total: int, vcs_information: Optional[dict] = None) -> dict:
        if not self._open:
            raise RuntimeError("RoSession.report: no credit-control session")
        self._vcs.update(vcs_information or {})
        used = max(0, used_total - self._reported)
        answer = self._diameter._record_ccr(
            "UPDATE", source="ro_session", session_id=self.session_id,
            request_number=self._request_number, used_seconds=used,
            vcs_information=dict(self._vcs))
        self._request_number += 1
        self._reported += used
        if answer["result_code"] != 2001:
            self._close()
        return self._grant(answer["result_code"])

    async def terminate(self, cause_code: Optional[int] = 0,
                        used_total: Optional[int] = None,
                        vcs_information: Optional[dict] = None) -> None:
        if not self._open:
            return None
        self._close()
        vcs = dict(self._vcs)
        vcs.update(vcs_information or {})
        used = None
        if self._metering == "external" and used_total is not None:
            used = max(0, used_total - self._reported)
        self._diameter._record_ccr(
            "TERMINATION", source="ro_session", session_id=self.session_id,
            request_number=self._request_number, used_seconds=used,
            cause_code=cause_code, vcs_information=vcs)
        return None

    def __repr__(self) -> str:
        return (f"RoSession(session_id={self.session_id!r}, "
                f"subscription_id={self.subscription_id!r}, open={self._open})")

# AVPs `diameter.originate` sets itself, by name and by base code.
_ORIGINATE_ENVELOPE_AVPS = {
    "Session-Id", "Origin-Host", "Origin-Realm", "Destination-Host",
    "Destination-Realm", 263, 264, 296, 293, 283,
}



def _check_originate_avps(avps: list) -> None:
    """The shape checks ``diameter.originate`` makes before anything is sent,
    at every level of a group. The mock has no dictionary, so a value of the
    wrong type for its AVP is caught only by siphon itself."""
    for item in avps:
        if not isinstance(item, tuple) or not 2 <= len(item) <= 4:
            raise TypeError("an AVP is a (code_or_name, value[, vendor[, mandatory]]) tuple")
        if not isinstance(item[0], (int, str)) or isinstance(item[0], bool):
            raise TypeError("AVP must be an int code or a str name")
        if len(item) >= 3 and item[2] is not None and (
                not isinstance(item[2], int) or isinstance(item[2], bool)):
            raise TypeError("an AVP's vendor must be an int or None")
        if len(item) == 4 and not isinstance(item[3], bool):
            raise TypeError("an AVP's mandatory flag must be a bool")
        if isinstance(item[1], list):
            _check_originate_avps(item[1])
        elif not isinstance(item[1], (int, str, bytes)) or isinstance(item[1], bool):
            raise TypeError(f"AVP {item[0]}: a value is an int, str, bytes or a list of members")


class UnableToDeliver(LookupError):
    """Raised by ``diameter.originate()`` when ``destination_host`` has no
    connection and no agent relaying for its realm: DIAMETER_UNABLE_TO_DELIVER
    (3002, RFC 6733 section 6.1). Nothing is sent, and the request is not
    handed to another peer of the realm. A ``LookupError``, so
    ``except LookupError`` still catches it. Mirrors the Rust
    ``diameter.UnableToDeliver`` exception.
    """


class MockDiameter:
    """Mock Diameter namespace for testing scripts that use ``from siphon import diameter``.

    Exposes connection status and Cx/Rx methods matching the Rust ``DiameterNamespace``.

    Example::

        import asyncio
        from siphon_sdk import mock_module
        mock_module.install()
        diameter = mock_module.get_diameter()
        diameter.add_peer("hss1", connected=True)
        diameter.set_default_server_name("sip:scscf.ims.example.com:6060")

        from siphon import diameter
        assert diameter.is_connected("hss1")
        # The request methods are awaitable, as they are in siphon, so a
        # synchronous test drives one through asyncio.run.
        result = asyncio.run(diameter.cx_uar("sip:alice@ims.example.com"))
        assert result["server_name"] == "sip:scscf.ims.example.com:6060"
    """

    #: The ``diameter.UnableToDeliver`` exception type, so scripts can
    #: ``except diameter.UnableToDeliver``.
    UnableToDeliver = UnableToDeliver

    def __init__(self) -> None:
        self._peers: dict[str, bool] = {}  # peer_name -> connected
        # (tenant, lower-case Origin-Host) -> configured peer name
        self._peer_hosts: dict[tuple[str, str], str] = {}
        self.overload_reduction: int = 0
        self.overload_validity: Optional[float] = None
        self._uar_responses: dict[str, dict] = {}  # public_identity -> response
        self._mar_responses: dict[str, dict] = {}
        self._zh_mar_responses: dict[str, dict] = {}
        self._zn_bir_responses: dict[str, dict] = {}
        self.zh_mar_requests: list[dict] = []
        self.zn_bir_requests: list[dict] = []
        self._sar_responses: dict[str, dict] = {}
        self._lir_responses: dict[str, dict] = {}
        # Every cx_sar / cx_lir request, in order (test inspection).
        self.sar_requests: list[dict] = []
        self.lir_requests: list[dict] = []
        self._aar_responses: dict[str, dict] = {}  # session_id -> response
        # Every rx_aar request, in order (test inspection).
        self.aar_requests: list[dict] = []
        # Sh (AS → HSS) responses, keyed by public_identity
        self._udr_responses: dict[str, dict] = {}
        self._pur_responses: dict[str, dict] = {}
        self._snr_responses: dict[str, dict] = {}
        self._default_server_name: Optional[str] = None
        self._default_rx_result_code: int = 2001
        self._default_sh_result_code: int = 2001
        # Rf (CTF → CDF) — TS 32.299 offline charging
        self._default_rf_result_code: int = 2001
        self._default_rf_interim_interval: Optional[int] = None
        self._rf_session_counter: int = 0
        self._rf_acrs: list[dict] = []  # captured ACRs for assertions
        # Ro (CTF → OCS) — RFC 8506 / TS 32.299 online charging
        self._default_ro_result_code: int = 2001
        self._default_ro_granted_time: Optional[int] = 30
        self._default_ro_validity_time: Optional[int] = None
        self._default_ro_final_unit_action: Optional[int] = None
        self._ro_session_counter: int = 0
        self._ro_ccrs: list[dict] = []  # captured CCRs for assertions
        self._ro_sessions_by_key: dict[str, "MockRoSession"] = {}

    def is_connected(self, peer_name: str) -> bool:
        """Check if a Diameter peer is connected.

        Args:
            peer_name: Name of the peer (e.g. "hss1").

        Returns:
            ``True`` if the peer was added and is marked as connected.
        """
        return self._peers.get(peer_name, False)

    def peer_count(self) -> int:
        """Get the number of connected peers.

        Returns:
            Count of peers that are marked as connected.
        """
        return sum(1 for v in self._peers.values() if v)

    # -- ISDN-AddressString helpers (3GPP TS 29.002 §17.7.8) --

    def decode_isdn_address(self, value: Union[bytes, str]) -> str:
        """Decode an ISDN-AddressString to its E.164 digit string.

        Accepts the raw bytes (``0x91`` ToN/NPI + TBCD digits) **or** an
        already-decoded ``str``, which is returned unchanged. This is the MAP
        type. The Diameter AVPs MSISDN, SC-Address, SGSN-Number,
        MME-Number-for-MT-SMS and MSC-Number are bare TBCD with no ToN/NPI
        octet and ``get_avp`` already returns them as digits. Bare TBCD is
        only recognised here when its second digit is 0 to 7.

        Args:
            value: ``bytes`` (raw ISDN-AddressString) or ``str`` (digits).

        Returns:
            The E.164 digit string (no leading ``+``).

        Example:
            >>> diameter.decode_isdn_address(req.get_avp("MSISDN"))
            '31612345678'
        """
        if isinstance(value, str):
            return value
        if isinstance(value, (bytes, bytearray)):
            return decode_isdn_address_string(bytes(value))
        raise TypeError("decode_isdn_address expects bytes or str")

    def encode_isdn_address(self, digits: str, ton_npi: int = TON_NPI_INTERNATIONAL_E164) -> bytes:
        """Encode an E.164 digit string as an ISDN-AddressString — one ToN/NPI
        octet followed by the TBCD digit string.

        Use when building a raw OctetString AVP by hand for an unknown code.
        The Diameter AVPs MSISDN, SC-Address, SGSN-Number,
        MME-Number-for-MT-SMS and MSC-Number take a digit string and send it
        as bare TBCD, without the ToN/NPI octet this adds. A leading ``+`` is
        stripped.

        Args:
            digits: The E.164 number as a digit string.
            ton_npi: ToN/NPI byte (default ``0x91`` = international E.164).

        Returns:
            The encoded ISDN-AddressString ``bytes``.

        Example:
            >>> diameter.encode_isdn_address("31612345678")
            b'\\x91\\x13\\x16\\x32\\x54\\x76\\xf8'
        """
        return encode_isdn_address_string(digits, ton_npi)

    # -- Cx: HSS integration (I-CSCF / S-CSCF) --

    async def cx_uar(self, public_identity: str,
               visited_network_id: Optional[str] = None,
               user_auth_type: Optional[int] = None,
               user_name: Optional[str] = None) -> Optional[dict]:
        """Send a User-Authorization-Request to discover S-CSCF assignment.

        Args:
            public_identity: User's public identity (e.g. ``"sip:alice@ims.example.com"``).
            visited_network_id: Visited network identifier.
            user_auth_type: User-Authorization-Type AVP value (3GPP TS 29.229).
                ``0`` = REGISTRATION, ``1`` = DE_REGISTRATION,
                ``2`` = REGISTRATION_AND_CAPABILITIES.  Omit to not send the AVP.
            user_name: The private user identity (User-Name): the ``username``
                of the REGISTER's Authorization header. Omitted, siphon derives
                it from ``public_identity``. The mock accepts and ignores it.

        Returns:
            Dict with ``result_code``, ``server_name`` and
            ``server_capabilities`` (``None``, or a dict of ``mandatory``,
            ``optional`` and ``server_names``), or ``None``.
        """
        if public_identity in self._uar_responses:
            return dict(self._uar_responses[public_identity])
        if self._default_server_name:
            return {"result_code": 2001, "server_name": self._default_server_name,
                    "server_capabilities": None}
        return None

    async def cx_mar(self, public_identity: str,
               user_name: str,
               server_name: str,
               scheme: Optional[str] = None,
               number_auth_items: int = 1,
               authorization: Optional[bytes] = None) -> Optional[dict]:
        """Send a Multimedia-Auth-Request to fetch authentication vectors.

        Args:
            public_identity: User's public identity.
            user_name: The private user identity (User-Name).
            server_name: This S-CSCF's SIP URI (Server-Name).
            scheme: SIP-Authentication-Scheme, ``"Digest-AKAv1-MD5"`` by default.
            number_auth_items: How many vectors to ask for.
            authorization: RAND then AUTS, after an IMS AKA synchronisation
                failure only.

        Returns:
            Dict with ``result_code`` and ``auth_items`` (one dict per
            SIP-Auth-Data-Item), as configured with :meth:`set_mar_response`,
            or ``None`` when nothing is configured for the identity.

        Raises:
            ValueError: an identity or ``server_name`` is empty, or
                ``number_auth_items`` is 0.
        """
        for name, value in (("public_identity", public_identity),
                            ("user_name", user_name),
                            ("server_name", server_name)):
            if not value:
                raise ValueError(f"cx_mar: {name} must not be empty")
        if number_auth_items == 0:
            raise ValueError("cx_mar: number_auth_items must be at least 1")
        if public_identity in self._mar_responses:
            response = self._mar_responses[public_identity]
            return {
                "result_code": response["result_code"],
                "auth_items": [dict(item) for item in response["auth_items"]],
            }
        return None

    async def zh_mar(self, user_name: Optional[str] = None,
               authorization: Optional[bytes] = None,
               scheme: Optional[str] = None,
               public_identity: Optional[str] = None,
               guss_timestamp: Optional[int] = None) -> Optional[dict]:
        """Send a Zh Multimedia-Auth-Request to the HSS (GBA, TS 29.109).

        What a Bootstrapping Server Function asks for one authentication
        vector and the user's GBA security settings (clause 4.2). It is the Cx command on
        the Zh application (16777221), without Server-Name or
        SIP-Number-Auth-Items, and goes to the peer the ``zh`` route names.

        Args:
            user_name: The private identity (IMPI), sent as User-Name.
            authorization: After a synchronisation failure, RAND as sent to
                the terminal followed by the AUTS it answered with: 30 octets
                (TS 29.229 clause 6.3.11).
            scheme: SIP-Authentication-Scheme. Leave it out for IMS AKA: the
                request then carries no SIP-Auth-Data-Item, which TS 29.109
                defines as ``Digest-AKAv1-MD5``.
            public_identity: The public identity, sent as Public-Identity.
                Only bootstrapping push uses it.
            guss_timestamp: The timestamp of the GUSS already held, in Unix
                seconds. The HSS then answers ``guss``
                ``"GUSS TIMESTAMP EQUAL"`` when its copy is the same.

        Returns:
            Dict with ``result_code`` (the Result-Code, or without one the
            Experimental-Result-Code), ``experimental_result_code`` (int or
            None; 5401 is DIAMETER_ERROR_IDENTITY_UNKNOWN), ``user_name``,
            ``auth_items`` (as ``cx_mar`` returns them; the HSS sends one) and
            ``guss`` (the GBA-UserSecSettings XML or None), as configured with
            :meth:`set_zh_mar_response`. ``None`` when nothing is configured
            for the identity, which is what a script sees with no peer.

        Raises:
            ValueError: neither ``user_name`` nor ``public_identity`` is
                given, ``authorization`` is not 30 octets, or ``scheme`` is
                empty.
        """
        if not user_name and not public_identity:
            raise ValueError("zh_mar: user_name or public_identity is required")
        if authorization is not None and len(authorization) != 30:
            raise ValueError(
                "zh_mar: authorization must be RAND || AUTS, 30 octets, "
                f"got {len(authorization)}")
        if scheme is not None and not scheme:
            raise ValueError("zh_mar: scheme must not be empty")
        self.zh_mar_requests.append({
            "user_name": user_name,
            "authorization": authorization,
            "scheme": scheme,
            "public_identity": public_identity,
            "guss_timestamp": guss_timestamp,
        })
        response = self._zh_mar_responses.get(user_name or public_identity)
        if response is None:
            return None
        answer = dict(response)
        answer["auth_items"] = [dict(item) for item in response["auth_items"]]
        return answer

    async def zn_bir(self, transaction_identifier: Union[str, bytes],
                     naf_id: bytes,
                     gaa_service_identifiers: Optional[list] = None,
                     gba_u_aware: Optional[bool] = None,
                     destination_realm: Optional[str] = None,
                     destination_host: Optional[str] = None) -> Optional[dict]:
        """Send a Zn Bootstrapping-Info-Request to the BSF (GBA, TS 29.109).

        What a Network Application Function asks for the key material of a
        bootstrapping transaction (clause 5.2). It goes to the peer the ``zn`` route names.

        Args:
            transaction_identifier: The B-TID the terminal presented (str or
                bytes).
            naf_id: The NAF-Id (bytes): the FQDN of the NAF as the terminal
                used it, followed by the five octets of the Ua security
                protocol identifier (TS 33.220 annex H).
            gaa_service_identifiers: The services the settings are asked for
                (a list of str or bytes), one GAA-Service-Identifier each.
            gba_u_aware: GBA_U-Awareness-Indicator. Leave it out and the AVP
                is not sent, which means not aware.
            destination_realm: The realm of the subscriber's BSF, which is
                the part of the B-TID after the ``@``. Defaults to the peer's.
            destination_host: Destination-Host. Defaults to the peer's.

        Returns:
            Dict with ``result_code`` and ``experimental_result_code`` as
            ``zh_mar`` gives them (5403 is
            DIAMETER_ERROR_TRANSACTION_IDENTIFIER_INVALID, 5402
            DIAMETER_ERROR_NOT_AUTHORIZED), ``user_name``,
            ``me_key_material`` and ``uicc_key_material`` (bytes),
            ``key_expiry_time`` and ``bootstrap_info_creation_time`` (Unix
            seconds), ``user_sec_settings`` (the selected USSs as XML) and
            ``gba_type`` (without it the type is 0, 3G GBA), as configured
            with :meth:`set_zn_bir_response`. A key not configured is None.
            ``None`` when nothing is configured for the transaction.

        Raises:
            ValueError: ``transaction_identifier`` or ``naf_id`` is empty.
        """
        if not transaction_identifier:
            raise ValueError("zn_bir: transaction_identifier must not be empty")
        if not naf_id:
            raise ValueError("zn_bir: naf_id must not be empty")
        self.zn_bir_requests.append({
            "transaction_identifier": transaction_identifier,
            "naf_id": naf_id,
            "gaa_service_identifiers": list(gaa_service_identifiers or []),
            "gba_u_aware": gba_u_aware,
            "destination_realm": destination_realm,
            "destination_host": destination_host,
        })
        key = transaction_identifier
        if isinstance(key, (bytes, bytearray)):
            key = bytes(key).decode("utf-8", "replace")
        response = self._zn_bir_responses.get(key)
        return dict(response) if response is not None else None

    async def cx_sar(self, public_identity: str,
               server_name: Optional[str] = None,
               assignment_type: int = 1,
               user_name: Optional[str] = None,
               *,
               user_data_already_available: bool = False,
               ims_restoration: bool = False,
               restoration_info: Optional[dict] = None,
               multiple_registration: Optional[bool] = None,
               pcscf_restoration_mechanism: bool = False,
               pcscf_restoration_indication: bool = False,
               failed_pcscf: Optional[dict] = None) -> Optional[dict]:
        """Send a Server-Assignment-Request after REGISTER auth.

        Args:
            public_identity: User's public identity.
            server_name: This S-CSCF's SIP URI.
            assignment_type: Server-Assignment-Type (default 1 = REGISTRATION).
            user_name: The private user identity, sent as User-Name:
                ``request.auth_user`` after a successful authentication. TS
                29.228 Table 6.1.2.1 requires it whenever the S-CSCF has it;
                omit it and the AVP is not sent. The mock accepts and ignores
                it.
            user_data_already_available: ``True`` sends
                User-Data-Already-Available (1), as a refresh of the
                restoration information does (TS 23.380 clause 4.6.2).
            ims_restoration: ``True`` advertises IMSRestorationInd (feature
                bit 2 of Feature-List-ID 1, TS 29.229 clause 7.1.1).
            restoration_info: the SCSCF-Restoration-Info to back up (TS
                29.229 clause 6.3.46), a dict in the shape of the answer's
                ``scscf_restoration_info`` entries.
            multiple_registration: Multiple-Registration-Indication (TS
                29.229 clause 6.3.51); ``None`` leaves it out.
            pcscf_restoration_mechanism: ``True`` advertises
                P-CSCF-Restoration-mechanism (feature bit 3).
            pcscf_restoration_indication: ``True`` sets bit 0 of SAR-Flags
                (TS 29.229 clause 6.3.63).
            failed_pcscf: Failed-PCSCF (TS 29.229 clause 6.3.74), a dict with
                ``fqdn`` and/or ``ip_addresses``. The mock records each
                request in ``sar_requests``.

        Returns:
            Dict with ``result_code``, ``experimental_result_code``,
            ``user_data`` (iFC XML), ``scscf_restoration_info``,
            ``associated_registered_identities`` and ``supported_features``,
            or ``None``. A response set with :meth:`set_sar_response` is
            returned with the keys it lacks filled in.
        """
        self.sar_requests.append({
            "public_identity": public_identity, "server_name": server_name,
            "assignment_type": assignment_type, "user_name": user_name,
            "user_data_already_available": user_data_already_available,
            "ims_restoration": ims_restoration, "restoration_info": restoration_info,
            "multiple_registration": multiple_registration,
            "pcscf_restoration_mechanism": pcscf_restoration_mechanism,
            "pcscf_restoration_indication": pcscf_restoration_indication,
            "failed_pcscf": failed_pcscf,
        })
        answer = {"result_code": 2001, "experimental_result_code": None,
                  "user_data": None, "scscf_restoration_info": [],
                  "associated_registered_identities": [], "supported_features": 0}
        if public_identity in self._sar_responses:
            answer.update(self._sar_responses[public_identity])
        return answer

    async def cx_lir(self, public_identity: str,
                     user_authorization_type: Optional[int] = None) -> Optional[dict]:
        """Send a Location-Info-Request to find the serving S-CSCF.

        Args:
            public_identity: Target user's public identity.
            user_authorization_type: User-Authorization-Type, ``2``
                (REGISTRATION_AND_CAPABILITIES) to ask for the S-CSCF
                capabilities when the assigned one cannot be contacted (TS
                23.380 §4.3.3). The mock records it in ``lir_requests``.

        Returns:
            Dict with ``result_code``, ``server_name`` and
            ``server_capabilities`` (``None``, or a dict of ``mandatory``,
            ``optional`` and ``server_names``), or ``None``.
        """
        self.lir_requests.append({"public_identity": public_identity,
                                  "user_authorization_type": user_authorization_type})
        if public_identity in self._lir_responses:
            return dict(self._lir_responses[public_identity])
        if self._default_server_name:
            return {"result_code": 2001, "server_name": self._default_server_name,
                    "server_capabilities": None}
        return None

    # -- Rx: PCRF integration (P-CSCF) --

    # Specific-Action values (TS 29.214 §5.3.13) by their spec names. 0 and 5
    # are Void. Same set siphon accepts; anything else is a ValueError there.
    _RX_SPECIFIC_ACTIONS: dict[int, str] = {
        1: "CHARGING_CORRELATION_EXCHANGE",
        2: "INDICATION_OF_LOSS_OF_BEARER",
        3: "INDICATION_OF_RECOVERY_OF_BEARER",
        4: "INDICATION_OF_RELEASE_OF_BEARER",
        6: "IP-CAN_CHANGE",
        7: "INDICATION_OF_OUT_OF_CREDIT",
        8: "INDICATION_OF_SUCCESSFUL_RESOURCES_ALLOCATION",
        9: "INDICATION_OF_FAILED_RESOURCES_ALLOCATION",
        10: "INDICATION_OF_LIMITED_PCC_DEPLOYMENT",
        11: "USAGE_REPORT",
        12: "ACCESS_NETWORK_INFO_REPORT",
        13: "INDICATION_OF_RECOVERY_FROM_LIMITED_PCC_DEPLOYMENT",
        14: "INDICATION_OF_ACCESS_NETWORK_INFO_REPORTING_FAILURE",
        15: "INDICATION_OF_TRANSFER_POLICY_EXPIRED",
        16: "PLMN_CHANGE",
        17: "EPS_FALLBACK",
        18: "INDICATION_OF_REALLOCATION_OF_CREDIT",
        19: "SUCCESSFUL_QOS_UPDATE",
        20: "FAILED_QOS_UPDATE",
        21: "CN_HEALTH_MONITOR",
    }

    @classmethod
    def _check_specific_actions(cls, specific_actions: Any) -> None:
        """Refuse what siphon refuses: TypeError for anything but a list (or
        tuple) of int, OverflowError for an int past 64 bits, ValueError
        naming the first value TS 29.214 does not define."""
        if not isinstance(specific_actions, (list, tuple)):
            raise TypeError("specific_actions must be a list of int")
        for value in specific_actions:
            if not isinstance(value, int):
                raise TypeError("specific_actions must be a list of int")
            if not -(2**63) <= value < 2**63:
                raise OverflowError(f"specific_actions: {value} does not fit a 64-bit int")
            if value not in cls._RX_SPECIFIC_ACTIONS:
                raise ValueError(
                    f"specific_actions: {value} is not a Specific-Action value "
                    "TS 29.214 §5.3.13 defines (1-4, 6-21)"
                )

    @staticmethod
    def _mission_critical_identifier(name: str, value: Any) -> Optional[str]:
        """An MC identifier argument as siphon reads it: ``TypeError`` naming
        the argument unless ``None`` or a str, and ``""`` is absent."""
        if value is None:
            return None
        if not isinstance(value, str):
            raise TypeError(f"argument '{name}': must be a str")
        return value or None

    @staticmethod
    def _reservation_priority(name: str, value: Any) -> Optional[int]:
        """A reservation priority argument as siphon reads it: ``TypeError``
        unless an int (a bool is not one here), ``ValueError`` outside 0..15,
        each naming the argument."""
        if value is None:
            return None
        if isinstance(value, bool) or not isinstance(value, int):
            raise TypeError(f"{name} must be an int from 0 to 15")
        if not 0 <= value <= 15:
            raise ValueError(f"{name} must be from 0 to 15, got {value}")
        return value

    def rx_aar(self, session_id: Optional[str] = None,
               framed_ip: Optional[str] = None,
               framed_ipv6: Union[str, bytes, None] = None,
               media_components: Optional[list] = None,
               af_application_id: str = "IMS Services",
               subscription_id: Optional[tuple] = None,
               specific_actions: Optional[list[int]] = None,
               service_urn: Optional[str] = None,
               mcptt_identifier: Optional[str] = None,
               mcvideo_identifier: Optional[str] = None,
               reservation_priority: Optional[int] = None,
               call_id: Optional[str] = None,
               ) -> Awaitable[Optional[dict]]:
        """Send an Rx AA-Request for QoS resource reservation.

        Without ``session_id`` the AAR is sent as Rx-Request-Type
        INITIAL_REQUEST; with one it is UPDATE_REQUEST (TS 29.214 §4.4.1,
        §4.4.2). The Rx peer's configured ``destination_host``, if set, goes
        out as Destination-Host.

        Args:
            session_id: Reuse an existing Rx session ID (modification AAR
                per TS 29.214 §4.4.5).  ``None`` allocates a new session.
            framed_ip: UE IPv4 address (Framed-IP-Address AVP).
            framed_ipv6: UE IPv6 address (str or bytes).
            media_components: list of media-component dicts shaped per
                TS 29.214 §5.3.7 (see project docs for the full schema).
            af_application_id: AF-Application-Identifier (default
                ``"IMS Services"``).
            subscription_id: Optional ``(data, type)`` tuple identifying
                the IMS subscriber (RFC 4006 §8.47).
            specific_actions: Events the PCRF should report back, as ints.
                Each entry becomes one Specific-Action AVP
                (TS 29.214 §5.3.13). ``None`` (the default) or ``[]``
                subscribes to nothing and sends no Specific-Action AVP.
                Defined values:

                - ``1`` CHARGING_CORRELATION_EXCHANGE
                - ``2`` INDICATION_OF_LOSS_OF_BEARER
                - ``3`` INDICATION_OF_RECOVERY_OF_BEARER
                - ``4`` INDICATION_OF_RELEASE_OF_BEARER
                - ``6`` IP-CAN_CHANGE
                - ``7`` INDICATION_OF_OUT_OF_CREDIT
                - ``8`` INDICATION_OF_SUCCESSFUL_RESOURCES_ALLOCATION
                - ``9`` INDICATION_OF_FAILED_RESOURCES_ALLOCATION
                - ``10`` INDICATION_OF_LIMITED_PCC_DEPLOYMENT
                - ``11`` USAGE_REPORT
                - ``12`` ACCESS_NETWORK_INFO_REPORT
                - ``13`` INDICATION_OF_RECOVERY_FROM_LIMITED_PCC_DEPLOYMENT
                - ``14`` INDICATION_OF_ACCESS_NETWORK_INFO_REPORTING_FAILURE
                - ``15`` INDICATION_OF_TRANSFER_POLICY_EXPIRED
                - ``16`` PLMN_CHANGE
                - ``17`` EPS_FALLBACK
                - ``18`` INDICATION_OF_REALLOCATION_OF_CREDIT
                - ``19`` SUCCESSFUL_QOS_UPDATE
                - ``20`` FAILED_QOS_UPDATE
                - ``21`` CN_HEALTH_MONITOR

                ``0`` and ``5`` are void in TS 29.214. Most of these only
                take effect in the initial AAR and then hold for the whole
                Rx session (ACCESS_NETWORK_INFO_REPORT is one-time and may be
                repeated), so subscribe on the first call. The PCRF reports
                each event in an RAR carrying the matching Specific-Action,
                which reaches ``@diameter.on_request``
                (``request.command_name == "RAR"``).
            service_urn: The service URN of an emergency session, e.g.
                ``"urn:service:sos"`` or ``"urn:service:sos.police"``, sent
                as Service-URN so the PCRF applies its emergency policy
                (TS 29.214 §4.4.1). The AVP holds the URN without its
                ``urn:service:`` (§5.3.23), so ``"sos"`` is accepted too.
            mcptt_identifier: Marks the session as an MCPTT one
                (MCPTT-Identifier AVP, TS 29.214 §5.3.45), so the PCRF can
                set the PCC rules of the prioritized service (§A.13).
                The value is the namespace of the call's Resource-Priority
                header, ``"mcpttp"`` or ``"mcpttq"`` (RFC 8101), optionally
                with the name of the service provider (§A.13.2). ``None`` or
                ``""`` sends none.
            mcvideo_identifier: The same for an MCVideo session
                (MCVideo-Identifier AVP, §5.3.45A, §A.15.2).
            reservation_priority: Priority of the session, an int from ``0``
                (DEFAULT, the lowest) to ``15`` (the highest), sent as the
                Reservation-Priority AVP (ETSI TS 183 017 §7.3.9). For a
                mission critical call it is the priority value of the
                Resource-Priority header, unchanged (TS 29.214 §A.13.2).
                ``None`` sends none, which the PCRF reads as ``0``. The same
                int given to ``sbi.create_session(res_prio=...)`` goes out as
                ``PRIO_<n+1>``.
            call_id: The SIP Call-ID of the call the session is for. Not
                sent: when that call is captured (``capture.pcap``), the
                session's messages from this AAR on (the AAA, the PCRF's RAR
                and ASR, the STR) are written into the call's pcap.

        The three mission critical arguments are accepted on a modification
        too (``session_id`` set). That is how a priority change, such as a
        call upgraded to an emergency one by a re-INVITE or UPDATE, reaches the
        PCRF (§4.4.2). An initial AAR with an identifier also names the MCPTT
        or MCVideo feature in Supported-Features (§5.4.1), so pass the
        identifier on the first AAR of the session.

        Returns:
            Dict with ``result_code`` and ``session_id``, or ``None``.

        Raises:
            ValueError: A ``specific_actions`` entry is not a defined value;
                the message names it. Or ``service_urn`` has nothing after
                ``urn:service:``. Or ``reservation_priority`` is outside
                0..15.
            TypeError: ``specific_actions`` is not a list of int,
                ``reservation_priority`` is not an int, or an identifier is
                not a str.

        Example::

            result = await diameter.rx_aar(
                framed_ip=request.source_ip,
                media_components=components,
                # loss of bearer, release of bearer, failed allocation
                specific_actions=[2, 4, 9],
            )

            # An MCPTT call: "Resource-Priority: mcpttp.5"
            result = await diameter.rx_aar(
                framed_ip=request.source_ip,
                media_components=components,
                mcptt_identifier="mcpttp",
                reservation_priority=5,
            )
        """
        # Validated here rather than inside the coroutine, because siphon
        # validates here too: the media components and specific actions are
        # Python objects, which cannot cross into the future it returns, so a
        # bad value raises at the call and not on ``await``. A plain
        # ``async def`` would defer it and let a test pass against a shape
        # production rejects earlier.
        if specific_actions is not None:
            self._check_specific_actions(specific_actions)
        if service_urn is not None:
            prefix = "urn:service:"
            rest = service_urn[len(prefix):] if service_urn.lower().startswith(prefix) else service_urn
            if not rest:
                raise ValueError(f"service_urn names no service: {service_urn!r}")
        mcptt_identifier = self._mission_critical_identifier(
            "mcptt_identifier", mcptt_identifier)
        mcvideo_identifier = self._mission_critical_identifier(
            "mcvideo_identifier", mcvideo_identifier)
        reservation_priority = self._reservation_priority(
            "reservation_priority", reservation_priority)
        sid = session_id or f"mock-rx-{len(self._aar_responses) + 1}"
        # Copied, as siphon owns its arguments once the call returns: a list
        # the caller changes afterwards does not change what was sent.
        self.aar_requests.append({
            "session_id": session_id,
            "framed_ip": framed_ip,
            "framed_ipv6": framed_ipv6,
            "media_components": copy.deepcopy(media_components),
            "af_application_id": af_application_id,
            "subscription_id": subscription_id,
            "specific_actions": copy.deepcopy(specific_actions),
            "service_urn": service_urn,
            "mcptt_identifier": mcptt_identifier,
            "mcvideo_identifier": mcvideo_identifier,
            "reservation_priority": reservation_priority,
            "call_id": call_id,
        })

        async def _send() -> Optional[dict]:
            if sid in self._aar_responses:
                return dict(self._aar_responses[sid])
            return {"result_code": self._default_rx_result_code, "session_id": sid}

        return _send()

    async def rx_str(self, session_id: str) -> Optional[int]:
        """Send an Rx Session-Termination-Request.

        Args:
            session_id: The Rx session ID from the original AAR.

        Returns:
            Result code (int), or ``None``.
        """
        return self._default_rx_result_code

    # -- Sh: HSS integration (Application Server role) --

    async def sh_udr(self, public_identity: str,
               data_reference: Union[int, list[int]],
               service_indication: Optional[str] = None) -> Optional[dict]:
        """Send a Sh User-Data-Request to fetch user profile data from the HSS.

        Args:
            public_identity: Target user's public identity.
            data_reference: Data-Reference int or list[int] (TS 29.328 §7.6).
            service_indication: e.g. ``"simservs"`` for Repository-Data.

        Returns:
            Dict with ``result_code`` and ``user_data`` (XML), or ``None``.
        """
        if public_identity in self._udr_responses:
            return dict(self._udr_responses[public_identity])
        return {"result_code": self._default_sh_result_code, "user_data": None}

    async def sh_pur(self, public_identity: str,
               data_reference: int,
               xml: str,
               service_indication: Optional[str] = None) -> Optional[dict]:
        """Send a Sh Profile-Update-Request to push user profile data to the HSS.

        Args:
            public_identity: Target user's public identity.
            data_reference: Data-Reference (e.g. ``0`` = Repository-Data).
            xml: UTF-8 XML payload.
            service_indication: e.g. ``"simservs"``; required by the HSS when
                Data-Reference is Repository-Data (TS 29.328 §6.1.3).

        Returns:
            Dict with ``result_code``, or ``None``.
        """
        if public_identity in self._pur_responses:
            return dict(self._pur_responses[public_identity])
        return {"result_code": self._default_sh_result_code}

    async def sh_snr(self, public_identity: str,
               data_reference: Union[int, list[int]],
               subs_req_type: int,
               service_indication: Optional[str] = None) -> Optional[dict]:
        """Send a Sh Subscribe-Notifications-Request to the HSS.

        Args:
            public_identity: Target user's public identity.
            data_reference: Data-Reference int or list[int] to subscribe to.
            subs_req_type: ``0`` = SUBSCRIBE, ``1`` = UNSUBSCRIBE.
            service_indication: e.g. ``"simservs"``; required by the HSS when
                Data-Reference is Repository-Data (TS 29.328 §6.1.4).

        Returns:
            Dict with ``result_code``, or ``None``.
        """
        if public_identity in self._snr_responses:
            return dict(self._snr_responses[public_identity])
        return {"result_code": self._default_sh_result_code}

    # -- Test helpers --

    def add_peer(self, name: str, connected: bool = True) -> None:
        """Register a mock Diameter peer (test helper).

        Args:
            name: Peer name.
            connected: Whether the peer should appear as connected.
        """
        self._peers[name] = connected

    def add_peer_host(self, host: str, name: str, tenant: str = "default",
                      connected: bool = True) -> None:
        """Register a directly connected peer by the Origin-Host it gave in
        its CER or CEA, for :meth:`peer_for_host` (test helper).

        Args:
            host: The peer's Origin-Host.
            name: The configured peer it belongs to (``servers``,
                ``connect_to`` or ``clients``).
            tenant: Its tenant (``"default"`` for a single-domain server).
            connected: Whether its connection is open.
        """
        self._peer_hosts[(tenant, host.lower())] = name
        self._peers[name] = connected

    def set_default_server_name(self, server_name: str) -> None:
        """Set a default S-CSCF name returned by UAR/LIR when no per-user response is configured.

        Args:
            server_name: S-CSCF SIP URI (e.g. ``"sip:scscf.ims.example.com:6060"``).
        """
        self._default_server_name = server_name

    def set_mar_response(self, public_identity: str,
                         result_code: int = 2001,
                         auth_items: Optional[list] = None) -> None:
        """Configure a mock MAA response for a specific user (test helper).

        Args:
            public_identity: User's public identity.
            result_code: Diameter result code (default 2001 = SUCCESS).
            auth_items: One dict per SIP-Auth-Data-Item, with the keys
                ``diameter.cx_mar`` returns (``scheme``, ``authenticate``, ...).
        """
        self._mar_responses[public_identity] = {
            "result_code": result_code,
            "auth_items": [dict(item) for item in (auth_items or [])],
        }

    def set_zh_mar_response(self, identity: str,
                            result_code: int = 2001,
                            auth_items: Optional[list] = None,
                            guss: Optional[str] = None,
                            experimental_result_code: Optional[int] = None) -> None:
        """Configure what ``zh_mar`` answers for an identity (test helper).

        Args:
            identity: The ``user_name`` (or, without one, the
                ``public_identity``) of the request.
            result_code: Result-Code (default 2001 = SUCCESS).
            auth_items: One dict per SIP-Auth-Data-Item, with the keys
                ``diameter.cx_mar`` returns (``scheme``, ``authenticate``, ...).
            guss: The GBA-UserSecSettings XML.
            experimental_result_code: An Experimental-Result-Code, e.g. 5401.
                The answer then has no Result-Code, so ``result_code`` reads
                this value, as it does at runtime.
        """
        failed = experimental_result_code is not None
        self._zh_mar_responses[identity] = {
            "result_code": experimental_result_code if failed else result_code,
            "experimental_result_code": experimental_result_code,
            "user_name": None if failed else identity,
            "auth_items": [dict(item) for item in (auth_items or [])],
            "guss": guss,
        }

    def set_zn_bir_response(self, transaction_identifier: str,
                            result_code: int = 2001,
                            user_name: Optional[str] = None,
                            me_key_material: Optional[bytes] = None,
                            uicc_key_material: Optional[bytes] = None,
                            key_expiry_time: Optional[int] = None,
                            bootstrap_info_creation_time: Optional[int] = None,
                            user_sec_settings: Optional[str] = None,
                            gba_type: Optional[int] = None,
                            experimental_result_code: Optional[int] = None) -> None:
        """Configure what ``zn_bir`` answers for a B-TID (test helper).

        The keyword arguments are the keys of the dict ``zn_bir`` returns.
        With ``experimental_result_code`` (e.g. 5403) the answer has no
        Result-Code, so ``result_code`` reads that value.
        """
        failed = experimental_result_code is not None
        self._zn_bir_responses[transaction_identifier] = {
            "result_code": experimental_result_code if failed else result_code,
            "experimental_result_code": experimental_result_code,
            "user_name": user_name,
            "me_key_material": me_key_material,
            "uicc_key_material": uicc_key_material,
            "key_expiry_time": key_expiry_time,
            "bootstrap_info_creation_time": bootstrap_info_creation_time,
            "user_sec_settings": user_sec_settings,
            "gba_type": gba_type,
        }

    def set_uar_response(self, public_identity: str,
                         result_code: int = 2001,
                         server_name: Optional[str] = None,
                         server_capabilities: Optional[dict] = None) -> None:
        """Configure a mock UAA response for a specific user (test helper).

        Args:
            public_identity: User's public identity.
            result_code: Diameter result code (default 2001 = SUCCESS).
            server_name: Assigned S-CSCF URI.
            server_capabilities: Server-Capabilities as ``cx_uar``
                returns it: ``mandatory``, ``optional``, ``server_names``.
        """
        self._uar_responses[public_identity] = {
            "result_code": result_code,
            "server_name": server_name,
            "server_capabilities": server_capabilities,
        }

    def set_sar_response(self, public_identity: str,
                         result_code: int = 2001,
                         user_data: Optional[str] = None,
                         *,
                         experimental: bool = False,
                         scscf_restoration_info: Optional[list[dict]] = None,
                         associated_registered_identities: Optional[list[str]] = None,
                         supported_features: int = 0) -> None:
        """Configure a mock SAA response for a specific user (test helper).

        Args:
            public_identity: User's public identity.
            result_code: Diameter result code.
            user_data: iFC XML string from user profile.
            experimental: ``result_code`` came as an Experimental-Result-Code
                (e.g. 5007 DIAMETER_ERROR_IN_ASSIGNMENT_TYPE with the
                restoration information, TS 29.228 §6.1.2.1).
            scscf_restoration_info: The SCSCF-Restoration-Info groups, in the
                shape ``cx_sar`` documents.
            associated_registered_identities: Other registered private
                identities.
            supported_features: Feature-List of Feature-List-ID 1.
        """
        self._sar_responses[public_identity] = {
            "result_code": result_code,
            "experimental_result_code": result_code if experimental else None,
            "user_data": user_data,
            "scscf_restoration_info": list(scscf_restoration_info or []),
            "associated_registered_identities": list(associated_registered_identities or []),
            "supported_features": supported_features,
        }

    def set_lir_response(self, public_identity: str,
                         result_code: int = 2001,
                         server_name: Optional[str] = None,
                         server_capabilities: Optional[dict] = None) -> None:
        """Configure a mock LIA response for a specific user (test helper).

        Args:
            public_identity: User's public identity.
            result_code: Diameter result code.
            server_name: Serving S-CSCF URI.
            server_capabilities: Server-Capabilities as ``cx_lir``
                returns it: ``mandatory``, ``optional``, ``server_names``.
        """
        self._lir_responses[public_identity] = {
            "result_code": result_code,
            "server_name": server_name,
            "server_capabilities": server_capabilities,
        }

    def set_aar_response(self, session_id: str,
                         result_code: int = 2001) -> None:
        """Configure a mock AAA response for a specific Rx session (test helper).

        Args:
            session_id: Rx session ID.
            result_code: Diameter result code.
        """
        self._aar_responses[session_id] = {
            "result_code": result_code,
            "session_id": session_id,
        }

    # -- Rf: CDF integration (offline charging — TS 32.299) --

    async def rf_acr_start(
        self,
        *,
        calling_party: Optional[str] = None,
        called_party: Optional[str] = None,
        sip_method: Optional[str] = None,
        role_of_node: Optional[str] = None,
        node_functionality: Optional[str] = None,
        ims_charging_identifier: Optional[str] = None,
        user_session_id: Optional[str] = None,
        originating_ioi: Optional[str] = None,
        terminating_ioi: Optional[str] = None,
        application_server: Optional[str] = None,
        application_provided_called_party_address: Optional[str] = None,
        incoming_trunk_group_id: Optional[str] = None,
        outgoing_trunk_group_id: Optional[str] = None,
        visited_network_id: Optional[str] = None,
        access_network_information: Optional[str] = None,
        user_name: Optional[str] = None,
        subscription_id: Optional[Union[str, list[str]]] = None,
        subscription_id_type: Optional[Union[str, list[str]]] = None,
        cause_code: Optional[int] = None,
        service_context_id: Optional[str] = None,
        peer: Optional[str] = None,
    ) -> Optional[dict]:
        """Send Rf ACR-START to the CDF (TS 32.299 §6.2.2)."""
        return self._record_acr(
            "START",
            session_id=None,
            record_number=0,
            termination_cause=None,
            calling_party=calling_party,
            called_party=called_party,
            sip_method=sip_method,
            role_of_node=role_of_node,
            node_functionality=node_functionality,
            ims_charging_identifier=ims_charging_identifier,
            user_session_id=user_session_id,
            originating_ioi=originating_ioi,
            terminating_ioi=terminating_ioi,
            application_server=application_server,
            application_provided_called_party_address=application_provided_called_party_address,
            incoming_trunk_group_id=incoming_trunk_group_id,
            outgoing_trunk_group_id=outgoing_trunk_group_id,
            visited_network_id=visited_network_id,
            access_network_information=access_network_information,
            user_name=user_name,
            subscription_id=subscription_id,
            subscription_id_type=subscription_id_type,
            cause_code=cause_code,
            service_context_id=service_context_id,
            peer=peer,
        )

    async def rf_acr_interim(
        self,
        session_id: str,
        record_number: int,
        *,
        calling_party: Optional[str] = None,
        called_party: Optional[str] = None,
        sip_method: Optional[str] = None,
        role_of_node: Optional[str] = None,
        node_functionality: Optional[str] = None,
        ims_charging_identifier: Optional[str] = None,
        user_session_id: Optional[str] = None,
        originating_ioi: Optional[str] = None,
        terminating_ioi: Optional[str] = None,
        application_server: Optional[str] = None,
        application_provided_called_party_address: Optional[str] = None,
        incoming_trunk_group_id: Optional[str] = None,
        outgoing_trunk_group_id: Optional[str] = None,
        visited_network_id: Optional[str] = None,
        access_network_information: Optional[str] = None,
        user_name: Optional[str] = None,
        subscription_id: Optional[Union[str, list[str]]] = None,
        subscription_id_type: Optional[Union[str, list[str]]] = None,
        cause_code: Optional[int] = None,
        service_context_id: Optional[str] = None,
        peer: Optional[str] = None,
    ) -> Optional[dict]:
        """Send Rf ACR-INTERIM (mid-session accounting update)."""
        return self._record_acr(
            "INTERIM",
            session_id=session_id,
            record_number=record_number,
            termination_cause=None,
            calling_party=calling_party,
            called_party=called_party,
            sip_method=sip_method,
            role_of_node=role_of_node,
            node_functionality=node_functionality,
            ims_charging_identifier=ims_charging_identifier,
            user_session_id=user_session_id,
            originating_ioi=originating_ioi,
            terminating_ioi=terminating_ioi,
            application_server=application_server,
            application_provided_called_party_address=application_provided_called_party_address,
            incoming_trunk_group_id=incoming_trunk_group_id,
            outgoing_trunk_group_id=outgoing_trunk_group_id,
            visited_network_id=visited_network_id,
            access_network_information=access_network_information,
            user_name=user_name,
            subscription_id=subscription_id,
            subscription_id_type=subscription_id_type,
            cause_code=cause_code,
            service_context_id=service_context_id,
            peer=peer,
        )

    async def rf_acr_stop(
        self,
        session_id: str,
        record_number: int,
        *,
        termination_cause: int = 1,
        calling_party: Optional[str] = None,
        called_party: Optional[str] = None,
        sip_method: Optional[str] = None,
        role_of_node: Optional[str] = None,
        node_functionality: Optional[str] = None,
        ims_charging_identifier: Optional[str] = None,
        user_session_id: Optional[str] = None,
        originating_ioi: Optional[str] = None,
        terminating_ioi: Optional[str] = None,
        application_server: Optional[str] = None,
        application_provided_called_party_address: Optional[str] = None,
        incoming_trunk_group_id: Optional[str] = None,
        outgoing_trunk_group_id: Optional[str] = None,
        visited_network_id: Optional[str] = None,
        access_network_information: Optional[str] = None,
        user_name: Optional[str] = None,
        subscription_id: Optional[Union[str, list[str]]] = None,
        subscription_id_type: Optional[Union[str, list[str]]] = None,
        cause_code: Optional[int] = None,
        service_context_id: Optional[str] = None,
        peer: Optional[str] = None,
    ) -> Optional[dict]:
        """Send Rf ACR-STOP. ``termination_cause`` per RFC 6733 §8.15
        (1=LOGOUT, 4=ADMINISTRATIVE, 5=LINK_BROKEN, 8=SESSION_TIMEOUT)."""
        return self._record_acr(
            "STOP",
            session_id=session_id,
            record_number=record_number,
            termination_cause=termination_cause,
            calling_party=calling_party,
            called_party=called_party,
            sip_method=sip_method,
            role_of_node=role_of_node,
            node_functionality=node_functionality,
            ims_charging_identifier=ims_charging_identifier,
            user_session_id=user_session_id,
            originating_ioi=originating_ioi,
            terminating_ioi=terminating_ioi,
            application_server=application_server,
            application_provided_called_party_address=application_provided_called_party_address,
            incoming_trunk_group_id=incoming_trunk_group_id,
            outgoing_trunk_group_id=outgoing_trunk_group_id,
            visited_network_id=visited_network_id,
            access_network_information=access_network_information,
            user_name=user_name,
            subscription_id=subscription_id,
            subscription_id_type=subscription_id_type,
            cause_code=cause_code,
            service_context_id=service_context_id,
            peer=peer,
        )

    async def rf_acr_event(
        self,
        *,
        calling_party: Optional[str] = None,
        called_party: Optional[str] = None,
        sip_method: Optional[str] = None,
        role_of_node: Optional[str] = None,
        node_functionality: Optional[str] = None,
        ims_charging_identifier: Optional[str] = None,
        user_session_id: Optional[str] = None,
        originating_ioi: Optional[str] = None,
        terminating_ioi: Optional[str] = None,
        application_server: Optional[str] = None,
        application_provided_called_party_address: Optional[str] = None,
        incoming_trunk_group_id: Optional[str] = None,
        outgoing_trunk_group_id: Optional[str] = None,
        visited_network_id: Optional[str] = None,
        access_network_information: Optional[str] = None,
        user_name: Optional[str] = None,
        subscription_id: Optional[Union[str, list[str]]] = None,
        subscription_id_type: Optional[Union[str, list[str]]] = None,
        cause_code: Optional[int] = None,
        service_context_id: Optional[str] = None,
        peer: Optional[str] = None,
    ) -> Optional[dict]:
        """Send Rf ACR-EVENT (one-shot accounting — REGISTER/MESSAGE).

        ``access_network_information`` (also on ``rf_acr_start`` /
        ``rf_acr_interim`` / ``rf_acr_stop``) is the value of the request's
        ``P-Access-Network-Info`` header. It is sent inside IMS-Information as
        Access-Network-Information (TS 32.299, AVP 1263), one AVP per
        comma-separated access-net-spec::

            await diameter.rf_acr_event(
                sip_method="REGISTER",
                calling_party=str(request.from_uri),
                access_network_information=request.get_header("P-Access-Network-Info"),
            )

        The automatic session ACRs (``rf:`` config) fill it from the header
        themselves when ``rf.access_network_information: true``. It is off by
        default: the AVP carries the M bit, so a CDF that does not know it
        rejects the record.
        """
        return self._record_acr(
            "EVENT",
            session_id=None,
            record_number=0,
            termination_cause=None,
            calling_party=calling_party,
            called_party=called_party,
            sip_method=sip_method,
            role_of_node=role_of_node,
            node_functionality=node_functionality,
            ims_charging_identifier=ims_charging_identifier,
            user_session_id=user_session_id,
            originating_ioi=originating_ioi,
            terminating_ioi=terminating_ioi,
            application_server=application_server,
            application_provided_called_party_address=application_provided_called_party_address,
            incoming_trunk_group_id=incoming_trunk_group_id,
            outgoing_trunk_group_id=outgoing_trunk_group_id,
            visited_network_id=visited_network_id,
            access_network_information=access_network_information,
            user_name=user_name,
            subscription_id=subscription_id,
            subscription_id_type=subscription_id_type,
            cause_code=cause_code,
            service_context_id=service_context_id,
            peer=peer,
        )

    def _record_acr(self, record_type: str, **kwargs) -> Optional[dict]:
        """Capture an ACR for assertions and synthesize an ACA dict."""
        if record_type in ("START", "EVENT"):
            self._rf_session_counter += 1
            session_id = f"mock-cdf;rf;sess;{self._rf_session_counter}"
        else:
            session_id = kwargs.get("session_id") or "mock-cdf;rf;sess;1"
        captured = {"record_type": record_type, "session_id": session_id, **kwargs}
        self._rf_acrs.append(captured)
        return {
            "result_code": self._default_rf_result_code,
            "session_id": session_id,
            "record_number": kwargs.get("record_number") or 0,
            "interim_interval": self._default_rf_interim_interval,
        }

    # Rf test helpers

    def set_rf_result_code(self, code: int) -> None:
        """Override the Result-Code returned by every Rf ACA (default 2001)."""
        self._default_rf_result_code = code

    def set_rf_interim_interval(self, interval_secs: Optional[int]) -> None:
        """Configure the ``Acct-Interim-Interval`` returned in ACA-START."""
        self._default_rf_interim_interval = interval_secs

    def captured_acrs(self) -> list[dict]:
        """Return all ACRs the script has emitted via ``rf_acr_*``.

        Returns a fresh copy on each call.  Useful for asserting on
        accounting flows in tests.
        """
        return [dict(entry) for entry in self._rf_acrs]

    def clear_captured_acrs(self) -> None:
        """Reset the captured-ACR list between tests."""
        self._rf_acrs.clear()

    # -- Ro online charging (Credit-Control, RFC 8506 / TS 32.299) --

    async def ro_ccr_initial(
        self,
        subscription_id: str,
        *,
        subscription_id_type: Optional[str] = None,
        service_context_id: Optional[str] = None,
        requested_seconds: Optional[int] = None,
        rating_group: Optional[int] = None,
        service_identifier: Optional[int] = None,
        calling_party: Optional[str] = None,
        called_party: Optional[str] = None,
        sip_method: Optional[str] = None,
        role_of_node: Optional[str] = None,
        node_functionality: Optional[str] = None,
        ims_charging_identifier: Optional[str] = None,
        user_session_id: Optional[str] = None,
        originating_ioi: Optional[str] = None,
        terminating_ioi: Optional[str] = None,
        application_server: Optional[str] = None,
        application_provided_called_party_address: Optional[str] = None,
        incoming_trunk_group_id: Optional[str] = None,
        outgoing_trunk_group_id: Optional[str] = None,
        visited_network_id: Optional[str] = None,
        cause_code: Optional[int] = None,
        peer: Optional[str] = None,
    ) -> Optional[dict]:
        """Send a Ro CCR-INITIAL and return the CCA dict.

        Returns ``{result_code, session_id, request_number, granted_time,
        validity_time, final_unit_action}``. For SCUR, thread the returned
        ``session_id`` through :meth:`ro_ccr_update` / :meth:`ro_ccr_terminate`.

        Example:
            answer = await diameter.ro_ccr_initial(
                "+310000000001", requested_seconds=30, rating_group=100,
                calling_party="sip:alice@ims", called_party="sip:bob@ims")
            if answer["result_code"] != 2001:
                call.reject(402, "Payment Required")
        """
        return self._record_ccr(
            "INITIAL",
            request_number=0,
            subscription_id=subscription_id,
            subscription_id_type=subscription_id_type,
            service_context_id=service_context_id,
            requested_seconds=requested_seconds,
            rating_group=rating_group,
            service_identifier=service_identifier,
            calling_party=calling_party,
            called_party=called_party,
            sip_method=sip_method,
            role_of_node=role_of_node,
            node_functionality=node_functionality,
            ims_charging_identifier=ims_charging_identifier,
            user_session_id=user_session_id,
            originating_ioi=originating_ioi,
            terminating_ioi=terminating_ioi,
            application_server=application_server,
            application_provided_called_party_address=application_provided_called_party_address,
            incoming_trunk_group_id=incoming_trunk_group_id,
            outgoing_trunk_group_id=outgoing_trunk_group_id,
            visited_network_id=visited_network_id,
            cause_code=cause_code,
            peer=peer,
        )

    async def ro_ccr_update(
        self,
        subscription_id: str,
        session_id: str,
        request_number: int,
        *,
        subscription_id_type: Optional[str] = None,
        service_context_id: Optional[str] = None,
        used_seconds: Optional[int] = None,
        requested_seconds: Optional[int] = None,
        rating_group: Optional[int] = None,
        service_identifier: Optional[int] = None,
        peer: Optional[str] = None,
    ) -> Optional[dict]:
        """Send a Ro CCR-UPDATE reporting usage and requesting the next quota."""
        return self._record_ccr(
            "UPDATE",
            session_id=session_id,
            request_number=request_number,
            subscription_id=subscription_id,
            subscription_id_type=subscription_id_type,
            service_context_id=service_context_id,
            used_seconds=used_seconds,
            requested_seconds=requested_seconds,
            rating_group=rating_group,
            service_identifier=service_identifier,
            peer=peer,
        )

    async def ro_ccr_terminate(
        self,
        subscription_id: str,
        session_id: str,
        request_number: int,
        *,
        subscription_id_type: Optional[str] = None,
        service_context_id: Optional[str] = None,
        used_seconds: Optional[int] = None,
        rating_group: Optional[int] = None,
        service_identifier: Optional[int] = None,
        peer: Optional[str] = None,
    ) -> Optional[dict]:
        """Send a Ro CCR-TERMINATION closing the session with final usage."""
        return self._record_ccr(
            "TERMINATION",
            session_id=session_id,
            request_number=request_number,
            subscription_id=subscription_id,
            subscription_id_type=subscription_id_type,
            service_context_id=service_context_id,
            used_seconds=used_seconds,
            rating_group=rating_group,
            service_identifier=service_identifier,
            peer=peer,
        )

    async def ro_ccr_event(
        self,
        subscription_id: str,
        *,
        subscription_id_type: Optional[str] = None,
        service_context_id: Optional[str] = None,
        requested_action: Optional[int] = None,
        calling_party: Optional[str] = None,
        called_party: Optional[str] = None,
        node_functionality: Optional[str] = None,
        user_session_id: Optional[str] = None,
        originator_address: Optional[str] = None,
        recipient_address: Optional[str] = None,
        sm_message_type: Optional[int] = None,
        sm_service_type: Optional[int] = None,
        sms_node: Optional[int] = None,
        data_coding_scheme: Optional[int] = None,
        peer: Optional[str] = None,
    ) -> Optional[dict]:
        """Send a one-shot Ro CCR-EVENT (IEC — SMS/RCS DIRECT_DEBITING).

        Example:
            answer = await diameter.ro_ccr_event(
                "+310000000001", service_context_id="32274@3gpp.org",
                originator_address="+310000000001",
                recipient_address="+310000000002", sm_message_type=0)
            if answer["result_code"] != 2001:
                request.reply(402, "Payment Required")  # no balance
        """
        return self._record_ccr(
            "EVENT",
            request_number=0,
            subscription_id=subscription_id,
            subscription_id_type=subscription_id_type,
            service_context_id=service_context_id,
            requested_action=(
                requested_action if requested_action is not None else 0
            ),
            calling_party=calling_party,
            called_party=called_party,
            node_functionality=node_functionality,
            user_session_id=user_session_id,
            originator_address=originator_address,
            recipient_address=recipient_address,
            sm_message_type=sm_message_type,
            sm_service_type=sm_service_type,
            sms_node=sms_node,
            data_coding_scheme=data_coding_scheme,
            peer=peer,
        )

    def _record_ccr(self, request_type: str, **kwargs) -> dict:
        """Capture a CCR for assertions and synthesize a CCA dict."""
        if request_type in ("INITIAL", "EVENT"):
            self._ro_session_counter += 1
            session_id = f"mock-ocs;ro;sess;{self._ro_session_counter}"
        else:
            session_id = kwargs.get("session_id") or "mock-ocs;ro;sess;1"
        captured = {"request_type": request_type, "session_id": session_id, **kwargs}
        self._ro_ccrs.append(captured)
        success = self._default_ro_result_code == 2001
        return {
            "result_code": self._default_ro_result_code,
            "session_id": session_id,
            "request_number": kwargs.get("request_number") or 0,
            "granted_time": self._default_ro_granted_time if success else None,
            "validity_time": self._default_ro_validity_time if success else None,
            "final_unit_action": self._default_ro_final_unit_action if success else None,
        }

    # Ro test helpers

    def set_ro_result_code(self, code: int) -> None:
        """Override the Result-Code returned by every Ro CCA (default 2001)."""
        self._default_ro_result_code = code

    def set_ro_granted_time(self, seconds: Optional[int]) -> None:
        """Configure the granted CC-Time (seconds) returned in a successful CCA."""
        self._default_ro_granted_time = seconds

    def set_ro_final_unit_action(self, action: Optional[int]) -> None:
        """Configure the Final-Unit-Action (0=TERMINATE) returned in the CCA."""
        self._default_ro_final_unit_action = action

    # -- Ro sessions held by siphon (diameter.ro_session) --

    async def ro_session(
        self,
        subscription_id: str,
        *,
        subscription_id_type: Optional[str] = None,
        additional_subscription_ids: Optional[list] = None,
        key: Optional[str] = None,
        call_id: Optional[str] = None,
        metering: str = "local",
        charge_from: Optional[str] = None,
        on_event: Optional[Callable] = None,
        vcs_information: Optional[dict] = None,
        **ims: Any,
    ) -> "MockRoSession":
        """Open a Ro session held by siphon and return its ``RoSession``.

        Any number may be open at once; ``key`` files it for
        :meth:`ro_find`. The CCRs land in :meth:`captured_ccrs` with
        ``source="ro_session"``. Drive the OCS side with
        :meth:`trigger_ro_event`.

        Example:
            camel = await diameter.ro_session(
                "15550100004", subscription_id_type="e164",
                additional_subscription_ids=[("001010000000004", "imsi")],
                key="dialogue-1", metering="external",
                service_context_id="32276@3gpp.org",
                role_of_node="forwarding", node_functionality="proxy",
                vcs_information={"msc_address": "51551000f9"})
            grant = await camel.report(used_total=30)
            await camel.terminate(used_total=42,
                                  vcs_information={"isup_cause_value": 16})
        """
        if metering not in ("local", "external"):
            raise ValueError(f"diameter.ro_session: metering must be \"local\" or \"external\", not {metering!r}")
        if key is not None and key in self._ro_sessions_by_key:
            return MockRoSession(self, None, authorized=False, result_code=5012)
        answer = self._record_ccr(
            "INITIAL",
            request_number=0,
            source="ro_session",
            subscription_id=subscription_id,
            subscription_id_type=subscription_id_type,
            additional_subscription_ids=list(additional_subscription_ids or []),
            key=key,
            call_id=call_id,
            metering=metering,
            charge_from=charge_from,
            vcs_information=dict(vcs_information or {}),
            **ims,
        )
        if answer["result_code"] != 2001:
            return MockRoSession(self, None, authorized=False, result_code=answer["result_code"])
        session = MockRoSession(
            self, answer, authorized=True, result_code=2001,
            subscription_id=subscription_id, key=key, call_id=call_id,
            metering=metering, on_event=on_event,
            service_context_id=ims.get("service_context_id"),
            vcs_information=dict(vcs_information or {}),
        )
        if key is not None:
            self._ro_sessions_by_key[key] = session
        return session

    def ro_find(self, key: str) -> Optional["MockRoSession"]:
        """The open ``RoSession`` filed under ``key``, or None."""
        return self._ro_sessions_by_key.get(key)

    def trigger_ro_event(self, session: "MockRoSession", event: str,
                         result_code: Optional[int] = None) -> Any:
        """Act as the OCS: ``"aborted"`` (ASR, ends the session),
        ``"reauthorize"`` (RAR or Validity-Time on an external session) or
        ``"released"``. Calls the session's ``on_event(session, event)`` and
        returns what it returned (a coroutine for an ``async def``)."""
        if event in ("aborted", "released"):
            session._close()
        if session._on_event is None:
            return None
        return session._on_event(session, {
            "event": event, "reason": event, "result_code": result_code,
            "final_unit_action": None, "redirect_server_address": None,
        })

    def captured_ccrs(self) -> list[dict]:
        """Return all CCRs the script has emitted via ``ro_ccr_*`` (fresh copy)."""
        return [dict(entry) for entry in self._ro_ccrs]

    def clear_captured_ccrs(self) -> None:
        """Reset the captured-CCR list between tests."""
        self._ro_ccrs.clear()


    # -- Server-mode (accept inbound + dispatch to Python) --

    @staticmethod
    def on_inbound_cer(fn: Any) -> Any:
        """Register the server-mode CER identity callback.

        Called for an already-authenticated peer (both Rust auth gates have
        passed) with ``(peer_addr, peer_name, asserted_origin_host)``. Return
        ``(origin_host, origin_realm)`` to accept, or ``None`` to reject.

        Example::

            @diameter.on_inbound_cer
            def cer_received(peer_addr, peer_name, asserted_origin_host):
                identity = diameter.config["tenants"]["default"]["identity"]
                return identity["origin_host"], identity["origin_realm"]
        """
        return fn

    @staticmethod
    def on_request(arg: Any = None) -> Any:
        """Register the server-mode inbound-request dispatcher.

        Called for inbound requests (R-bit set). Return ``req.reject(code)``,
        ``await req.forward_to(peer, ...)``, ``req.answer(code)``, or ``None``
        (→ DIAMETER_UNABLE_TO_DELIVER, 3002).

        An optional command filter scopes the handler — bare
        ``@diameter.on_request`` (all), ``@diameter.on_request("ULR")``,
        ``"ULR|AIR"``, or app-qualified ``"S6a:ULR"``. The mock treats it as an
        identity decorator either way.

        The filter has the same *shape* as ``@proxy.on_request("INVITE")`` but
        **not** the same dispatch rule: exactly one Diameter handler runs per
        request — the most specific filter that matches — and a bare
        ``@diameter.on_request`` is the lowest-specificity fallback, reached
        only when nothing more specific matched. ``@proxy.on_request`` instead
        runs *every* handler whose filter matches, unfiltered ones included.

        Deliberate, not an inconsistency: a Diameter request needs exactly one
        answer, so one handler must own it. A SIP request can legitimately
        interest several handlers at once (metrics, lawful intercept,
        authentication, routing), so they compose — and
        ``request.stop_propagation()`` is how one of them claims the outcome.

        Example::

            @diameter.on_request("S6a:ULR")
            async def update_location(req):
                return req.answer(2001)
        """
        # Bare form: @diameter.on_request  (arg is the handler).
        if callable(arg):
            return arg
        # Filtered form: @diameter.on_request("S6a:ULR") → returns a decorator.
        def _decorator(fn: Any) -> Any:
            return fn
        return _decorator

    @staticmethod
    def on_reply(fn: Any) -> Any:
        """Register the server-mode answer-rewrite hook.

        Called with ``(req, answer)`` on the answer an ``on_request`` handler
        produced — relayed via ``forward_to`` or built by ``answer``/``reject``
        — just before it goes back upstream. A central place to rewrite answer
        AVPs for every reply (topology hiding, Origin-Host/Result-Code mapping).
        Mutate ``answer`` in place; the return value is ignored.
        """
        return fn

    @staticmethod
    def on_request_completed(fn: Any) -> Any:
        """Register the server-mode post-answer hook.

        Called after the answer is sent upstream with
        ``(req, answer, latency_us)`` — typically to emit an event.
        """
        return fn

    def peer_pool(self, target: Any, tenant: str = "default") -> "MockPeerPool":
        """Build a mock backend peer pool. ``target`` is a peer name or list of
        names; ``tenant`` is an optional scope label (defaults to "default" —
        single-domain servers leave it unset). Register backends with
        :meth:`add_peer(connected=True)`."""
        names = [target] if isinstance(target, str) else list(target)
        return MockPeerPool(self, tenant, names)

    def peer_for_host(self, host: str, tenant: Optional[str] = None) -> Optional[MockPeer]:
        """The directly connected peer whose Origin-Host is ``host``, for
        ``req.forward_to``, or ``None`` when no open connection has it.

        Covers every connection of a Diameter server, whichever side opened
        it (``servers``, ``connect_to``, ``clients``). A peer is known by the
        Origin-Host of its CER or CEA, compared without regard to case. A
        relay sends a request whose Destination-Host is a directly connected
        peer to that peer (RFC 6733 section 6.1.6)::

            peer = diameter.peer_for_host(req.dest_host, tenant=req.peer.tenant)
            if peer is not None:
                return await req.forward_to(peer)

        ``tenant`` defaults to ``"default"``. Register peers in tests with
        :meth:`add_peer_host`.
        """
        scope = tenant or "default"
        name = self._peer_hosts.get((scope, (host or "").lower()))
        if name is None or not self._peers.get(name, False):
            return None
        return MockPeer(name, scope, host=host)

    def set_overload(self, reduction_percentage: int,
                     validity_secs: Optional[float] = None) -> bool:
        """Report overload (RFC 7683): ask the nodes that send this one
        requests to abate ``reduction_percentage`` percent (0 to 100) of
        them, for ``validity_secs`` seconds or until set again. ``0`` ends
        the overload. Returns ``False`` when ``diameter.overload.reporting``
        is not configured; the mock reports it as configured, and records
        the last value in :attr:`overload_reduction` for a test to assert.
        """
        if not 0 <= reduction_percentage <= 100:
            raise ValueError("reduction_percentage is 0 to 100")
        self.overload_reduction = reduction_percentage
        self.overload_validity = validity_secs
        return True

    @staticmethod
    def ip_in_cidr(addr: str, cidr: str) -> bool:
        """Whether ``addr`` falls within ``cidr`` (mirrors the Rust helper)."""
        import ipaddress

        return ipaddress.ip_address(addr) in ipaddress.ip_network(cidr, strict=False)

    @staticmethod
    def fnmatch(value: str, pattern: str) -> bool:
        """Shell-style glob match (``*``/``?``)."""
        import fnmatch as _fnmatch

        return _fnmatch.fnmatchcase(value, pattern)

    @staticmethod
    def now_us() -> int:
        """Wall-clock microseconds since the Unix epoch."""
        import time

        return int(time.time() * 1_000_000)

    @property
    def config(self) -> dict:
        """Read-only view of the parsed ``diameter`` config (tenants/listen).

        Set it in tests with ``diameter.set_config({...})``."""
        return getattr(self, "_diameter_config", {})

    def set_config(self, config: dict) -> None:
        """Test helper: set the dict returned by :attr:`config`."""
        self._diameter_config = dict(config)

    @property
    def event_sink(self) -> "MockEventSink":
        """The generic event sink (``diameter.event_sink.emit(row)``)."""
        if not hasattr(self, "_event_sink"):
            self._event_sink = MockEventSink()
        return self._event_sink

    # -- S6a (TS 29.272) — MME ↔ HSS for LTE attach/auth --

    async def s6a_air(self, imsi: str, visited_plmn_id: bytes, num_vectors: int = 1,
                immediate_response_preferred: bool = True,
                resync_info: Optional[bytes] = None,
                peer: Optional[str] = None) -> Optional[dict]:
        """Mock Authentication-Information. Returns canned E-UTRAN vectors;
        configure with :meth:`set_air_response`."""
        if getattr(self, "_air_response", None) is not None:
            return dict(self._air_response)
        return {
            "result_code": 2001,
            "vectors": [
                {
                    "rand": b"\x11" * 16,
                    "xres": b"\x22" * 8,
                    "autn": b"\x33" * 16,
                    "kasme": b"\x44" * 32,
                }
                for _ in range(num_vectors)
            ],
        }

    def set_air_response(self, *, result_code: int = 2001,
                          vectors: Optional[list] = None) -> None:
        self._air_response = {"result_code": result_code, "vectors": vectors or []}

    async def s6a_ulr(self, imsi: str, visited_plmn_id: bytes, rat_type: int = 1004,
                ulr_flags: int = 0, peer: Optional[str] = None) -> Optional[dict]:
        """Mock Update-Location. Returns a 2001 with subscription data present."""
        return getattr(self, "_ulr_response", None) or {
            "result_code": 2001,
            "ula_flags": 0,
            "has_subscription_data": True,
        }

    def set_ulr_response(self, *, result_code: int = 2001,
                          ula_flags: Optional[int] = 0,
                          has_subscription_data: bool = True) -> None:
        self._ulr_response = {
            "result_code": result_code,
            "ula_flags": ula_flags,
            "has_subscription_data": has_subscription_data,
        }

    async def s6a_purge_ue(self, imsi: str, pur_flags: Optional[int] = None,
                     peer: Optional[str] = None) -> Optional[dict]:
        """Mock Purge-UE. Returns a 2001."""
        return {"result_code": 2001}

    # -- S6c (TS 29.336) --

    async def s6c_srr(self, msisdn: str, sc_address: str,
                sm_rp_mti: Optional[int] = None) -> Optional[dict]:
        """Mock Send-Routing-Info-for-SM. Configure responses via
        :meth:`set_srr_response`; default is a successful answer with
        an empty served-node (test scripts can detect the unset case)."""
        if not hasattr(self, "_srr_responses"):
            self._srr_responses = {}
        if msisdn in self._srr_responses:
            return dict(self._srr_responses[msisdn])
        return {
            "result_code": 2001,
            "experimental_result_code": None,
            "user_name": None,
            "sgsn_number": None,
            "mme_number_for_mt_sms": None,
            "mme_name": None,
            "mme_realm": None,
            "sgsn_name": None,
            "sgsn_realm": None,
            "msc_number": None,
        }

    def set_srr_response(self, msisdn: str, *, result_code: int = 2001,
                          user_name: Optional[str] = None,
                          sgsn_number: Optional[str] = None,
                          mme_number_for_mt_sms: Optional[str] = None,
                          mme_name: Optional[str] = None,
                          mme_realm: Optional[str] = None,
                          sgsn_name: Optional[str] = None,
                          sgsn_realm: Optional[str] = None,
                          msc_number: Optional[str] = None,
                          experimental_result_code: Optional[int] = None) -> None:
        """`mme_name` / `mme_realm` are the located node's Diameter identity from the
        grouped Serving-Node — for a UE doing SMS over NAS on 5G that is the SMSF
        (TS 29.338 §6.3.2.4), which is what an MT-Forward-Short-Message is addressed to."""
        if not hasattr(self, "_srr_responses"):
            self._srr_responses = {}
        self._srr_responses[msisdn] = {
            "result_code": result_code,
            "experimental_result_code": experimental_result_code,
            "user_name": user_name,
            "sgsn_number": sgsn_number,
            "mme_number_for_mt_sms": mme_number_for_mt_sms,
            "mme_name": mme_name,
            "mme_realm": mme_realm,
            "sgsn_name": sgsn_name,
            "sgsn_realm": sgsn_realm,
            "msc_number": msc_number,
        }

    async def s6c_rsr(self, user_name: str, sc_address: str,
                delivery_outcome: int, node: str = "mme",
                absent_user_diagnostic: Optional[int] = None) -> Optional[dict]:
        """Mock Report-SM-Delivery-Status. Records the call on
        ``self.rsrs`` for assertions and returns a 2001.

        Args:
            user_name: IMSI of the served subscriber.
            sc_address: Address of the service centre.
            delivery_outcome: ``0`` successful transfer, ``1`` absent user,
                ``2`` UE memory capacity exceeded. siphon sends it as the
                SM-Delivery-Cause of TS 29.338.
            node: The node the delivery was attempted through: ``"mme"``
                (default), ``"sgsn"``, ``"msc"`` or ``"ip_sm_gw"``, compared
                without case. The HSS keeps its message waiting flags per
                node, so name the one the message went to: ``"sgsn"`` when
                ``s6c_srr`` located no MME and the forward went to
                ``sgsn_name``. Selects the group inside SM-Delivery-Outcome.
            absent_user_diagnostic: Optional Absent-User-Diagnostic-SM, why
                the node found the user absent (TS 23.040 clause 3.3.2, e.g.
                ``1`` IMSI detached, ``6`` GPRS detached). Only with
                ``delivery_outcome=1``.

        Raises:
            ValueError: ``delivery_outcome`` is not 0, 1 or 2, ``node`` is
                not one of the four, or ``absent_user_diagnostic`` is given
                for a delivery that did not end in an absent user.

        Example::

            located = await diameter.s6c_srr(msisdn, sc_address)
            node = "mme" if located["mme_name"] else "sgsn"
            ...
            await diameter.s6c_rsr(located["user_name"], sc_address, 1,
                                   node=node, absent_user_diagnostic=6)
        """
        if delivery_outcome not in (0, 1, 2):
            raise ValueError(
                f"invalid delivery_outcome: {delivery_outcome} — expected 0 "
                "(successful transfer), 1 (absent user) or 2 (UE memory "
                "capacity exceeded)"
            )
        if not isinstance(node, str) or node.lower() not in ("mme", "sgsn", "msc", "ip_sm_gw"):
            raise ValueError(
                f'invalid node: "{node}" — expected "mme", "sgsn", "msc" or "ip_sm_gw"'
            )
        if absent_user_diagnostic is not None and delivery_outcome != 1:
            raise ValueError(
                "absent_user_diagnostic is only sent with delivery_outcome 1 "
                f"(absent user), not {delivery_outcome}"
            )
        if not hasattr(self, "rsrs"):
            self.rsrs = []
        self.rsrs.append({
            "user_name": user_name,
            "sc_address": sc_address,
            "delivery_outcome": delivery_outcome,
            "node": node.lower(),
            "absent_user_diagnostic": absent_user_diagnostic,
        })
        return {
            "result_code": 2001,
            "experimental_result_code": None,
            "user_name": user_name,
        }

    # -- SGd (TS 29.338) --

    async def sgd_tfr(self, user_name: str, sc_address: str, sm_rp_ui: bytes,
                smsmi_correlation_id: Optional[str] = None,
                sm_rp_mti: Optional[int] = None,
                destination_host: Optional[str] = None,
                destination_realm: Optional[str] = None) -> Optional[dict]:
        """Mock MT-Forward-Short-Message. Records the TPDU on ``self.tfrs``
        for assertions; returns 2001 unless overridden via
        :meth:`set_tfr_response`.

        ``destination_host`` is the node the preceding SRI-SM located (``mme_name``).
        Omitting it falls back to static peer config, which addresses the request at
        whatever the relay's catch-all route resolves to rather than at the serving node."""
        if not hasattr(self, "tfrs"):
            self.tfrs = []
        self.tfrs.append({
            "user_name": user_name,
            "sc_address": sc_address,
            "sm_rp_ui": bytes(sm_rp_ui),
            "smsmi_correlation_id": smsmi_correlation_id,
            "sm_rp_mti": sm_rp_mti,
            "destination_host": destination_host,
            "destination_realm": destination_realm,
        })
        if not hasattr(self, "_tfr_responses"):
            self._tfr_responses = {}
        if user_name in self._tfr_responses:
            return dict(self._tfr_responses[user_name])
        return {
            "result_code": 2001,
            "experimental_result_code": None,
            "absent_user_diagnostic": None,
        }

    def set_tfr_response(self, user_name: str, *, result_code: int = 2001,
                         absent_user_diagnostic: Optional[int] = None,
                         experimental_result_code: Optional[int] = None) -> None:
        if not hasattr(self, "_tfr_responses"):
            self._tfr_responses = {}
        self._tfr_responses[user_name] = {
            "result_code": result_code,
            "experimental_result_code": experimental_result_code,
            "absent_user_diagnostic": absent_user_diagnostic,
        }

    # -- Generic spec-name API (matches Rust `diameter.send_request` /
    # `@diameter.on_command`) --

    async def reauthorize(self, peer: str, session_id: str, destination_host: str,
                          destination_realm: str, application: str,
                          tenant: str = "default", timeout_ms: int = 5000,
                          **avps: Any) -> int:
        """Send a Re-Auth-Request for ``application`` on a serving peer.

        The mock records it on ``generic_requests`` as a ``RAR`` for
        ``application`` (configure the RAA through
        ``set_generic_response("RAR", application, ...)``), with
        ``auth_application_id`` resolved from the application name and any
        extra AVP kwargs alongside.
        """
        if not all((peer, session_id, destination_host, destination_realm, tenant)):
            raise ValueError("nonempty reauthorization identity required")
        application_id = _DIAMETER_APPLICATION_IDS.get(application.lower())
        if application_id is None:
            raise ValueError(f"unknown Diameter application name: {application}")
        fixed = set(avps) & _REAUTHORIZE_FIXED_AVPS
        if fixed:
            raise ValueError(f"{sorted(fixed)[0]} is set by the request itself "
                             "and cannot be passed as a kwarg")
        if not self._peers.get(peer, False):
            raise RuntimeError("serving Diameter peer unavailable")
        answer = await self.send_request("RAR", application, peer=peer,
            timeout_ms=timeout_ms, session_id=session_id,
            destination_host=destination_host,
            destination_realm=destination_realm,
            auth_application_id=application_id, re_auth_request_type=0, **avps)
        return answer["result_code"]

    async def swx_rtr(self, user_name: str, destination_realm: str,
                      destination_host: str, *, reason_code: int = 0,
                      session_id=None, peer=None, tenant="default", avps=None,
                      timeout_ms: int = 10_000):
        """Send SWx RTR; await a DiameterAnswer. Errors follow originate."""
        if not 0 <= reason_code <= 3:
            raise ValueError("reason_code must be 0 through 3")
        return await self._non3gpp_request(304, "swx", user_name,
            destination_realm, destination_host, session_id, peer, tenant,
            ("Deregistration-Reason", [("Reason-Code", reason_code)]), avps, timeout_ms)

    async def swx_ppr(self, user_name: str, user_data: list,
                      destination_realm: str, destination_host: str, *,
                      session_id=None, peer=None, tenant="default", avps=None,
                      timeout_ms: int = 10_000):
        """Send SWx PPR with grouped Non-3GPP-User-Data; await its answer."""
        if not isinstance(user_data, list):
            raise TypeError("user_data must be a list of AVP tuples")
        return await self._non3gpp_request(305, "swx", user_name,
            destination_realm, destination_host, session_id, peer, tenant,
            ("Non-3GPP-User-Data", user_data), avps, timeout_ms)

    async def s6b_aar(self, user_name: str, destination_realm: str, *,
                      auth_request_type: int = 2, destination_host=None,
                      session_id=None, peer=None, tenant="default", avps=None,
                      timeout_ms: int = 10_000):
        """Send S6b AAR; preserve session_id for reauthorization."""
        if auth_request_type not in (1, 2, 3):
            raise ValueError("auth_request_type must be 1, 2 or 3")
        return await self._non3gpp_request(265, "s6b", user_name,
            destination_realm, destination_host, session_id, peer, tenant,
            ("Auth-Request-Type", auth_request_type), avps, timeout_ms)

    async def s6b_str(self, session_id: str, user_name: str,
                      destination_realm: str, *, termination_cause: int = 1,
                      destination_host=None, peer=None, tenant="default", avps=None,
                      timeout_ms: int = 10_000):
        """Send S6b STR for the existing session; await its answer."""
        if not 1 <= termination_cause <= 8:
            raise ValueError("termination_cause must be 1 through 8")
        return await self._non3gpp_request(275, "s6b", user_name,
            destination_realm, destination_host, session_id, peer, tenant,
            ("Termination-Cause", termination_cause), avps, timeout_ms)

    async def _non3gpp_request(self, command, application, user_name,
                               realm, host, session, peer, tenant, required,
                               avps, timeout_ms):
        if not user_name or not realm or host == "" or session == "":
            raise ValueError("nonempty user, destination and session required")
        fixed = {"Session-Id", "Origin-Host", "Origin-Realm", "Destination-Host",
                 "Destination-Realm", "Auth-Application-Id", "Vendor-Specific-Application-Id",
                 "Auth-Session-State", "User-Name", "Auth-Request-Type", "Termination-Cause",
                 required[0], 263, 264, 296, 293, 283, 258, 260, 277, 1, 274, 295}
        if avps is not None and not isinstance(avps, list):
            raise TypeError("avps must be a list of AVP tuples")
        if any(item[0] in fixed for item in avps or []):
            raise ValueError("AVP is set by the request itself")
        app_id = _DIAMETER_APPLICATION_IDS[application]
        identity = ([("Vendor-Specific-Application-Id", [
                         ("Vendor-Id", 10415), ("Auth-Application-Id", app_id)]),
                     ("Auth-Session-State", 1)] if application == "swx"
                    else [("Auth-Application-Id", app_id)])
        return await self.originate(command, application,
            identity + [("User-Name", user_name), required] + list(avps or []),
            realm, host, peer, session, tenant,
            proxiable=command != 305, timeout_ms=timeout_ms)

    async def originate(self, command, application: str, avps: list,
                        destination_realm: str,
                        destination_host: Optional[str] = None,
                        peer: Optional[str] = None,
                        session_id: Optional[str] = None,
                        tenant: str = "default", proxiable: bool = True,
                        timeout_ms: int = 10_000) -> "MockDiameterAnswer":
        """Originate a request on a connection this node has.

        The mock records each call on ``originated`` (command, application,
        the ``avps`` tuples as given, the destination) and resolves to a
        2001 ``MockDiameterAnswer``, or to what ``set_originate_outcome``
        configured for ``(command, application)``: an answer, or an exception
        (``UnableToDeliver`` for a ``destination_host`` with no connection and
        no agent relaying for its realm, ``LookupError`` for no connection
        otherwise, ``TimeoutError``, ``ConnectionError``) to raise.

        In siphon the connection is the one that carried requests from
        ``destination_host``, else one of an agent that relayed requests from
        ``destination_realm`` (their Route-Record shows it). Another direct
        peer of the realm is never used for a named host. Without
        ``destination_host``, any connection that carried requests from the
        realm.
        """
        if not destination_realm or destination_host == "" or session_id == "":
            raise ValueError("nonempty destination and session required")
        if application.lower() not in _DIAMETER_APPLICATION_IDS and application.lower() != "s13":
            raise ValueError(f"unknown Diameter application name: {application}")
        if not isinstance(avps, list):
            raise TypeError("avps must be a list of (code_or_name, value) tuples")
        _check_originate_avps(avps)
        for item in avps:
            if item[0] in _ORIGINATE_ENVELOPE_AVPS and (len(item) < 3 or not item[2]):
                raise ValueError(f"AVP {item[0]} is set by the request itself and cannot be passed in avps")
        if not hasattr(self, "originated"):
            self.originated = []
        self.originated.append({
            "command": command, "application": application, "avps": list(avps),
            "destination_realm": destination_realm,
            "destination_host": destination_host, "peer": peer,
            "session_id": session_id, "tenant": tenant,
            "proxiable": proxiable, "timeout_ms": timeout_ms,
        })
        outcome = getattr(self, "_originate_outcomes", {}).get((command, application))
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome if outcome is not None else MockDiameterAnswer(result_code=2001)

    def set_originate_outcome(self, command, application: str, outcome) -> None:
        """What ``originate(command, application, ...)`` resolves to: a
        ``MockDiameterAnswer``, or an exception it raises."""
        if not hasattr(self, "_originate_outcomes"):
            self._originate_outcomes = {}
        self._originate_outcomes[(command, application)] = outcome

    async def send_request(self, command: str, application: str,
                     peer: Optional[str] = None,
                     timeout_ms: int = 10_000,
                     call_id: Optional[str] = None,
                     **avps: Any) -> Optional[dict]:
        """Generic Diameter request by spec name.

        ``call_id`` is the SIP Call-ID of the call the request is for. It is
        not sent: when that call is captured (``capture.pcap``), the request,
        its answer and anything else of its Session-Id are written into the
        call's pcap.

        Each keyword is an AVP by its ``snake_case`` name, with a value of the
        AVP's type: ``str``, ``int``, ``bytes``, Unix seconds for a Time AVP,
        and for a Grouped AVP a ``dict`` of its members by the same rules
        (``sip_auth_data_item={"sip_authorization": rand + auts}``). The mock
        records the values as given and does not check them against the
        dictionary.

        Records every call on ``self.generic_requests`` for assertions.
        Returns a default 2001-success answer unless overridden via
        :meth:`set_generic_response`.
        """
        if not hasattr(self, "generic_requests"):
            self.generic_requests = []
        self.generic_requests.append({
            "command": command,
            "application": application,
            "peer": peer,
            "timeout_ms": timeout_ms,
            "call_id": call_id,
            "avps": dict(avps),
        })
        if not hasattr(self, "_generic_responses"):
            self._generic_responses = {}
        key = (command, application)
        if key in self._generic_responses:
            return dict(self._generic_responses[key])
        return {"result_code": 2001}

    def set_generic_response(self, command: str, application: str,
                              **answer: Any) -> None:
        """Configure a mock answer for ``send_request(command, application, ...)``."""
        if not hasattr(self, "_generic_responses"):
            self._generic_responses = {}
        self._generic_responses[(command, application)] = answer


    def set_udr_response(self, public_identity: str,
                         result_code: int = 2001,
                         user_data: Optional[str] = None) -> None:
        """Configure a mock UDA response for a specific user (test helper)."""
        self._udr_responses[public_identity] = {
            "result_code": result_code,
            "user_data": user_data,
        }

    def set_pur_response(self, public_identity: str,
                         result_code: int = 2001) -> None:
        """Configure a mock PUA response for a specific user (test helper)."""
        self._pur_responses[public_identity] = {"result_code": result_code}

    def set_snr_response(self, public_identity: str,
                         result_code: int = 2001) -> None:
        """Configure a mock SNA response for a specific user (test helper)."""
        self._snr_responses[public_identity] = {"result_code": result_code}

    def clear(self) -> None:
        """Reset all mock peers and responses (test helper)."""
        self._peers.clear()
        self._uar_responses.clear()
        self._mar_responses.clear()
        self._zh_mar_responses.clear()
        self._zn_bir_responses.clear()
        self.zh_mar_requests.clear()
        self.zn_bir_requests.clear()
        self._sar_responses.clear()
        self._lir_responses.clear()
        self.sar_requests.clear()
        self.lir_requests.clear()
        self._aar_responses.clear()
        self.aar_requests.clear()
        self._udr_responses.clear()
        self._pur_responses.clear()
        self._snr_responses.clear()
        self._default_server_name = None
        self._default_rx_result_code = 2001
        self._default_sh_result_code = 2001
        self._default_rf_result_code = 2001
        self._default_rf_interim_interval = None
        self._rf_session_counter = 0
        self._rf_acrs.clear()
        self._default_ro_result_code = 2001
        self._default_ro_granted_time = 30
        self._default_ro_validity_time = None
        self._default_ro_final_unit_action = None
        self._ro_session_counter = 0
        self._ro_ccrs.clear()
        self._ro_sessions_by_key.clear()


# ---------------------------------------------------------------------------
# Presence namespace
# ---------------------------------------------------------------------------


def _is_terminated_subscription_state(subscription_state: str) -> bool:
    """Mirror of the production helper — recognizes RFC 6665 §4.1.3
    ``terminated`` and ``terminated;reason=...`` Subscription-State values.
    """
    trimmed = subscription_state.lstrip()
    if not trimmed.startswith("terminated"):
        return False
    rest = trimmed[len("terminated"):]
    return rest == "" or rest.startswith(";") or rest[:1].isspace()


# Final responses to a NOTIFY that end its subscription (RFC 6665 §4.2.2),
# plus 408, which counts as the transaction timeout (RFC 5057 §5.1, note 4).
_NOTIFY_FAILURES_ENDING_SUBSCRIPTION = frozenset(
    [404, 405, 408, 410, 416, 480, 481, 482, 483, 484, 485, 489, 501, 604]
)


def _notify_ends_subscription(status: Optional[int]) -> bool:
    """Mirror of the production rule: ``None`` is Timer F expiring."""
    return status is None or status in _NOTIFY_FAILURES_ENDING_SUBSCRIPTION


class MockPresence:
    """Mock ``presence`` namespace — SIP presence publish/subscribe for testing.

    Manages presence documents and subscriptions in-memory.

    Example::

        from siphon_sdk import mock_module
        mock_module.install()

        from siphon import presence

        etag = presence.publish("sip:alice@example.com", "<presence/>", expires=3600)
        doc = presence.lookup("sip:alice@example.com")
        assert doc == "<presence/>"

        sub_id = presence.subscribe("sip:bob@example.com", "sip:alice@example.com")
        watchers = presence.subscribers("sip:alice@example.com")
        assert len(watchers) == 1

    Test helper::

        from siphon_sdk.mock_module import get_presence
        p = get_presence()
        p.clear()

    Answer the next NOTIFYs as a subscriber would, to test what a script does
    once a subscription ends::

        p.set_notify_response(481)   # the subscriber lost the dialog
        p.set_notify_response(None)  # no answer: Timer F expires
    """

    def __init__(self) -> None:
        self._documents: dict[str, str] = {}  # entity -> pidf_xml
        self._subscriptions: dict[str, dict] = {}  # id -> {subscriber, resource, event}
        self._notifications: list[dict[str, Any]] = []  # sent NOTIFYs
        self._next_sub_id: int = 0
        self._notify_response: Optional[int] = 200

    def publish(self, entity: str, pidf_xml: str, expires: int = 3600) -> str:
        """Publish a presence document for a presentity.

        Args:
            entity: Presentity URI (e.g. ``"sip:alice@example.com"``).
            pidf_xml: PIDF XML body string.
            expires: Document expiry in seconds (default: 3600).

        Returns:
            An etag string assigned to the published document.

        Example::

            etag = presence.publish("sip:alice@example.com",
                                     "<presence><tuple><status><basic>open</basic></status></tuple></presence>")
        """
        self._documents[entity] = pidf_xml
        return f"etag-{hash(entity + pidf_xml) & 0xFFFFFFFF:08x}"

    def lookup(self, entity: str) -> Optional[str]:
        """Look up the current presence document for a URI.

        Args:
            entity: Presentity URI to look up.

        Returns:
            PIDF XML string, or ``None`` if not found.
        """
        return self._documents.get(entity)

    def subscribe(self, subscriber: str, resource: str,
                  event: str = "presence", expires: int = 3600) -> str:
        """Subscribe to presence for a resource.

        Creates a new subscription and returns its ID.

        Args:
            subscriber: Watcher URI (e.g. ``"sip:bob@example.com"``).
            resource: Presentity URI to watch.
            event: Event package name (default: ``"presence"``).
            expires: Subscription duration in seconds (default: 3600).

        Returns:
            Subscription ID string.
        """
        sub_id = f"sub-{self._next_sub_id}"
        self._next_sub_id += 1
        self._subscriptions[sub_id] = {
            "subscriber": subscriber,
            "resource": resource,
            "event": event,
        }
        return sub_id

    def subscribe_dialog(self, subscriber: str, resource: str,
                         event: str = "reg", expires: int = 3600,
                         call_id: str = "", from_tag: str = "",
                         to_tag: str = "", route_set: Optional[list] = None,
                         local_uri: Optional[str] = None,
                         remote_uri: Optional[str] = None,
                         local_cseq: int = 0,
                         version: int = 0) -> str:
        """Create a subscription with dialog state for in-dialog NOTIFY.

        Args:
            subscriber: Watcher **Contact** URI from the SUBSCRIBE — the
                dialog's remote target.  Used for the NOTIFY's Request-URI
                and to resolve where to send it; it is *not* what goes in
                ``To`` (see ``remote_uri``).
            resource: Presentity URI being watched.
            event: Event package name.
            expires: Subscription duration in seconds.
            call_id: Call-ID from the SUBSCRIBE dialog.
            from_tag: From-tag from the SUBSCRIBE.
            to_tag: To-tag from the SUBSCRIBE.
            route_set: Route headers from Record-Route.  Each entry is kept
                as one ``name-addr`` whatever form it is written in (a bare
                URI, a bracketed one, a full ``name-addr``); one that is not
                a SIP or SIPS URI raises ``ValueError``.
            local_uri: The SUBSCRIBE's **To URI** — the dialog's local URI,
                which RFC 3261 §12.2.1.1 requires in the ``From`` of every
                in-dialog NOTIFY.  Pass ``str(request.to_uri)``.
            remote_uri: The SUBSCRIBE's **From URI** — the dialog's remote
                URI, required in the ``To``.  Pass ``str(request.from_uri)``.
            local_cseq: The CSeq number of the dialog's last NOTIFY; the next
                carries one more. ``0`` for a new dialog; a dialog rebuilt
                from stored state (IMS restoration) starts high enough for the
                subscriber to accept it. Kept as ``local_cseq`` in the record.
            version: The version the next event-state document carries
                (RFC 3680 §5.2), handed out by :meth:`next_version`. ``0`` for
                a new subscription. IMS restoration stores no version, so a
                rebuilt dialog passes one above any it could have sent, as for
                ``local_cseq``: a subscriber that sees a version more than one
                higher takes it and SHOULD refresh for full state.

        Both URI arguments default to ``resource``, which is correct for any
        package where the subscriber watches an AoR directly (the reg event
        package).  Supply them for a watcher subscribed to somebody else's
        resource, where the remote URI is the watcher's own AoR.

        Returns:
            Subscription ID string.
        """
        route_set = route_name_addrs(route_set)
        sub_id = f"sub-{self._next_sub_id}"
        self._next_sub_id += 1
        self._subscriptions[sub_id] = {
            "subscriber": subscriber,
            "resource": resource,
            "event": event,
            "call_id": call_id,
            "from_tag": from_tag,
            "to_tag": to_tag,
            "route_set": route_set,
            "local_uri": _strip_nameaddr(local_uri) if local_uri else resource,
            "remote_uri": _strip_nameaddr(remote_uri) if remote_uri else resource,
            "local_cseq": local_cseq,
            "next_version": version,
        }
        return sub_id

    def unsubscribe(self, subscription_id: str) -> bool:
        """Unsubscribe by subscription ID.

        Args:
            subscription_id: The subscription ID returned by :meth:`subscribe`.

        Returns:
            ``True`` if the subscription was found and removed.
        """
        return self._subscriptions.pop(subscription_id, None) is not None

    def refresh(self, subscription_id: str, expires: int) -> bool:
        """Refresh a subscription's expiry (RFC 6665 §4.4.1 re-SUBSCRIBE).

        Resets the subscription timer to ``expires`` seconds, keeping the dialog.
        Pair with :meth:`find_by_dialog` to resolve the id from an in-dialog
        SUBSCRIBE before refreshing.

        Args:
            subscription_id: The subscription ID (from ``subscribe*`` or
                :meth:`find_by_dialog`).
            expires: New subscription duration in seconds.

        Returns:
            ``True`` if the subscription was found and refreshed.
        """
        sub = self._subscriptions.get(subscription_id)
        if sub is None:
            return False
        sub["expires"] = expires
        return True

    def find_by_dialog(self, call_id: str, from_tag: str) -> Optional[str]:
        """Resolve a subscription id from its dialog ``(Call-ID, From-tag)``.

        An in-dialog SUBSCRIBE (a refresh, or an un-SUBSCRIBE with ``Expires: 0``)
        carries the dialog's Call-ID and the subscriber's From-tag but not the
        original subscription id. This maps that pair back so a notifier
        (e.g. an S-CSCF handling reg-event) can :meth:`refresh` or
        :meth:`unsubscribe` the right dialog. Only subscriptions created with
        :meth:`subscribe_dialog` (which store dialog state) are findable.

        Args:
            call_id: Call-ID of the in-dialog SUBSCRIBE.
            from_tag: From-tag of the in-dialog SUBSCRIBE (subscriber's tag).

        Returns:
            The subscription ID string, or ``None`` if no dialog matches.
        """
        for sub_id, value in self._subscriptions.items():
            if value.get("call_id") == call_id and value.get("from_tag") == from_tag:
                return sub_id
        return None

    def next_version(self, subscription_id: str) -> Optional[int]:
        """The version for the next event-state document on a subscription.

        RFC 3680 §5.2: "Versions start at 0, and increment by one for each new
        document sent to a subscriber.  Versions are scoped within a
        subscription."  The store owns one count per subscription; each call
        returns it and advances it, so take a version only for a document
        that is sent.

        Args:
            subscription_id: The subscription ID.

        Returns:
            The version (0 for the first document), or ``None`` for an unknown
            subscription. A removed subscription's count goes with it.

        Example::

            body = registrar.reginfo_xml(aor, state="partial",
                                         version=presence.next_version(sub_id))
            await presence.notify(sub_id, body=body,
                                  content_type="application/reginfo+xml")
        """
        subscription = self._subscriptions.get(subscription_id)
        if subscription is None:
            return None
        version = subscription.get("next_version", 0)
        subscription["next_version"] = min(version + 1, 0xFFFFFFFF)
        return version

    def claim_notification(self, subscription_id: str, change_id: str) -> bool:
        """Claim the right to send one notification on a subscription.

        With several notifier nodes behind one name, a change can reach more
        than one of them (a Cx push, a registration event each node observes).
        Each calls this with the same ``change_id`` for each subscription it is
        about to NOTIFY; exactly one gets ``True`` and sends, the others skip.
        The claim is an atomic set-if-absent in the shared Redis, kept ten
        minutes. Use an id that names the change and is the same on every node
        (a registration's Call-ID and CSeq, a Cx transaction id), not one each
        node makes up.

        Always ``True`` without a shared store (no Redis registrar backend, or
        ``registrar.redis.read_through_ttl_ms: 0``), and ``True`` when the store
        cannot be reached (a NOTIFY sent twice is the lesser harm; logged).
        With a shared store this is one blocking Redis round trip: the
        interpreter is released for it, but an ``async def`` handler's event
        loop waits.

        Args:
            subscription_id: The subscription ID.
            change_id: Names the change being notified, the same on every node.

        Returns:
            ``True`` if this node won the claim and should send the NOTIFY. The
            mock is one node with no shared store, so always ``True``.
        """
        return True

    def subscribers(self, resource: str) -> list[dict]:
        """List subscribers (watchers) for a resource.

        Args:
            resource: Presentity URI to query.

        Returns:
            List of dicts with keys: ``id``, ``subscriber``, ``event``.
        """
        return [
            {"id": sub_id, **value}
            for sub_id, value in self._subscriptions.items()
            if value["resource"] == resource
        ]

    def subscription_count(self) -> int:
        """Get the total number of subscriptions."""
        return len(self._subscriptions)

    def document_count(self) -> int:
        """Get the total number of entities with published documents."""
        return len(self._documents)

    def notify(self, subscription_id: str, body: Optional[str] = None,
               content_type: Optional[str] = None,
               subscription_state: str = "active",
               wait_for_response: bool = False,
               timeout_ms: int = 2000) -> Optional[int]:
        """Send an in-dialog NOTIFY for a subscription.  Awaitable.

        In the mock, this records the notification for test assertions and
        answers it with the status set by :meth:`set_notify_response` (200
        unless set).

        When ``subscription_state`` indicates a terminated subscription
        (RFC 6665 §4.1.3 — bare ``"terminated"`` or
        ``"terminated;reason=..."``) the subscription is also removed from
        the store, mirroring the production auto-GC behavior.

        The NOTIFY's final response is always acted on, whether or not the
        script waits for it.  A subscriber that lost the dialog answers 481;
        that, any other of the responses RFC 6665 §4.2.2 names (404, 405, 410,
        416, 480-485, 489, 501, 604), a 408, or no final response before
        Timer F removes the subscription, in the background, so the next
        :meth:`subscribers` no longer lists it.  With ``listen.mtu`` set, a
        NOTIFY over ``mtu - 200`` bytes leaves over TCP when the watcher
        accepts a TCP connection, and over UDP when it does not (RFC 3261
        18.1.1).  It is counted in
        ``siphon_presence_subscriptions_removed_total{reason}``
        (``notify_rejected`` / ``notify_timeout``).  A refresh that arrives
        while the NOTIFY is out keeps the subscription: the subscriber still
        holds the dialog.  Any other failure (a 5xx, say) only failed the
        transaction and keeps it.

        Args:
            subscription_id: The subscription ID from ``subscribe_dialog()``.
            body: Optional body string (reginfo XML, PIDF XML, etc.).
            content_type: Content-Type of the body.
            subscription_state: Subscription-State header value (default ``"active"``).
            wait_for_response: ``False`` (the default) resolves as soon as the
                NOTIFY is handed to the transport, as it always has; the
                removal above happens without the script.  ``True`` resolves
                to the final status code instead.  Do not wait on the initial
                NOTIFY inside the SUBSCRIBE handler that accepts the
                subscription: that NOTIFY is held until the handler's 200 OK
                is out (RFC 6665 §4.1.2.3), so the wait only ends at
                ``timeout_ms``.
            timeout_ms: How long ``wait_for_response=True`` waits before
                resolving to ``None``.

        Returns:
            ``None``; with ``wait_for_response=True`` the final status
            (``int``), or ``None`` when none arrived within ``timeout_ms``.

        Example::

            status = await presence.notify(sub_id, body=xml,
                                           content_type="application/reginfo+xml",
                                           wait_for_response=True)
            if status == 481:
                log.info("watcher gone, subscription removed")
        """
        async def _run():
            self._notifications.append({
                "subscription_id": subscription_id,
                "body": body,
                "content_type": content_type,
                "subscription_state": subscription_state,
            })
            if _is_terminated_subscription_state(subscription_state):
                self._subscriptions.pop(subscription_id, None)
            status = self._notify_response
            if _notify_ends_subscription(status):
                self._subscriptions.pop(subscription_id, None)
            return status if wait_for_response else None

        return _run()

    def set_notify_response(self, status: Optional[int]) -> None:
        """Answer the NOTIFYs that follow with ``status`` (test helper).

        ``None`` models a subscriber that never answers: Timer F expires.
        """
        self._notify_response = status

    def terminate(self, subscription_id: str, reason: Optional[str] = None,
                  body: Optional[str] = None,
                  content_type: Optional[str] = None) -> bool:
        """Send a terminating NOTIFY and remove the subscription (RFC 6665 §4.4.1).

        Sends an in-dialog NOTIFY with
        ``Subscription-State: terminated;reason=<reason>``, then removes
        the subscription's dialog state from the store.  Idempotent: a
        second call with the same ``subscription_id`` returns ``False``.

        Args:
            subscription_id: The subscription ID from ``subscribe_dialog()``.
            reason: Termination reason per RFC 6665 §4.2.2 — one of
                ``"deactivated"``, ``"probation"``, ``"rejected"``,
                ``"timeout"``, ``"giveup"``, ``"noresource"``,
                ``"invariant"``.  Defaults to ``"noresource"``.
            body: Optional final body.
            content_type: Content-Type of the body.

        Returns:
            ``True`` if the subscription existed and the NOTIFY was
            recorded; ``False`` if the ``subscription_id`` was unknown.

        Example::

            sub_id = presence.subscribe_dialog(...)
            ...
            await presence.terminate(sub_id, reason="timeout")
        """
        async def _run():
            if subscription_id not in self._subscriptions:
                return False
            reason_str = reason or "noresource"
            await self.notify(
                subscription_id,
                body=body,
                content_type=content_type,
                subscription_state=f"terminated;reason={reason_str}",
            )
            return True

        return _run()

    @property
    def notifications(self) -> list:
        """List of NOTIFY messages sent (for test assertions)."""
        return self._notifications

    def parse_reginfo(self, xml: str) -> dict:
        """Parse an RFC 3680 ``application/reginfo+xml`` body for tests.

        Mirrors the Rust ``presence.parse_reginfo`` shape — returns a
        dict ``{"version": int, "state": "full"|"partial",
        "registrations": [...]}`` so tests asserting against script logic
        can use the same dict layout the production binary returns.
        """
        import xml.etree.ElementTree as ET

        try:
            root = ET.fromstring(xml)
        except ET.ParseError as error:
            raise ValueError(f"invalid reginfo: {error}") from error

        # Strip {namespace} from the tag for comparison.
        def local_name(tag: str) -> str:
            return tag.split("}")[-1] if "}" in tag else tag

        if local_name(root.tag) != "reginfo":
            raise ValueError("invalid reginfo: missing root <reginfo>")

        try:
            version = int(root.get("version", ""))
        except ValueError as error:
            raise ValueError(f"invalid reginfo version: {error}") from error
        state = root.get("state", "full")
        if state not in ("full", "partial"):
            raise ValueError(f"invalid reginfo state: {state!r}")

        registrations = []
        for reg in root:
            if local_name(reg.tag) != "registration":
                continue
            reg_state = reg.get("state", "active")
            contacts = []
            for contact in reg:
                if local_name(contact.tag) != "contact":
                    continue
                # URI may be on the <contact> directly, or inside <uri>.
                uri = contact.get("uri")
                if uri is None:
                    for child in contact:
                        if local_name(child.tag) == "uri":
                            uri = (child.text or "").strip()
                            break
                expires = contact.get("expires")
                q = contact.get("q")
                contacts.append({
                    "uri": uri or "",
                    "state": contact.get("state", "active"),
                    "event": contact.get("event", "registered"),
                    "expires": int(expires) if expires else None,
                    "q": float(q) if q else None,
                })
            registrations.append({
                "aor": reg.get("aor", ""),
                "id": reg.get("id", ""),
                "state": reg_state,
                "contacts": contacts,
            })

        return {
            "version": version,
            "state": state,
            "registrations": registrations,
        }

    def clear(self) -> None:
        """Reset all documents, subscriptions, and notifications (test helper)."""
        self._documents.clear()
        self._subscriptions.clear()
        self._notifications.clear()
        self._next_sub_id = 0
        self._notify_response = 200


class MockSrs:
    """Mock ``srs`` namespace — Session Recording Server hooks for testing.

    Pre-configure accept/reject behavior::

        from siphon_sdk.mock_module import get_srs
        srs = get_srs()
        srs.accept_all = False          # reject all recordings

    Register handlers as in production::

        from siphon import srs

        @srs.on_invite
        async def on_recording(metadata):
            return True

        @srs.on_session_end
        async def on_recording_end(session):
            pass

    Inspect events after test::

        srs = get_srs()
        assert len(srs.sessions) == 1
    """

    def __init__(self) -> None:
        self._accept_all: bool = True
        self._sessions: list[dict[str, Any]] = []
        self._invite_events: list[dict[str, Any]] = []

    @property
    def accept_all(self) -> bool:
        """Whether mock auto-accepts all recordings (default ``True``)."""
        return self._accept_all

    @accept_all.setter
    def accept_all(self, value: bool) -> None:
        self._accept_all = value

    @property
    def sessions(self) -> list[dict[str, Any]]:
        """List of completed recording sessions (for test assertions)."""
        return self._sessions

    @property
    def invite_events(self) -> list[dict[str, Any]]:
        """List of on_invite calls received (for test assertions)."""
        return self._invite_events

    def on_invite(self, fn: Any) -> Any:
        """Register handler for incoming SIPREC INVITE (recording request).

        The handler receives ``(metadata,)`` where metadata is a
        :class:`~siphon_sdk.srs.RecordingMetadata` object.

        Return ``True`` to accept the recording, ``False`` to reject (403).

        Example::

            @srs.on_invite
            async def on_recording(metadata):
                log.info(f"Recording: {metadata.session_id}")
                return True
        """
        _registry.register("srs.on_invite", None, fn, asyncio.iscoroutinefunction(fn))
        return fn

    def on_session_end(self, fn: Any) -> Any:
        """Register handler for recording session completion.

        The handler receives ``(session,)`` where session is a
        :class:`~siphon_sdk.srs.SrsSession` object.

        Example::

            @srs.on_session_end
            async def on_recording_end(session):
                log.info(f"Recording {session.session_id} done")
        """
        _registry.register("srs.on_session_end", None, fn, asyncio.iscoroutinefunction(fn))
        return fn

    def record_invite(self, session_id: str, participants: list[str] | None = None) -> None:
        """Test helper: simulate an inbound SIPREC INVITE event.

        Args:
            session_id: Recording session identifier.
            participants: List of participant AoRs.
        """
        self._invite_events.append({
            "session_id": session_id,
            "participants": participants or [],
        })

    def record_session_end(
        self,
        session_id: str,
        recording_call_id: str = "",
        duration_secs: int = 0,
        recording_dir: str | None = None,
    ) -> None:
        """Test helper: simulate a completed recording session.

        Args:
            session_id: Recording session identifier.
            recording_call_id: Call-ID of the SIPREC dialog.
            duration_secs: Recording duration in seconds.
            recording_dir: Path where recordings were written.
        """
        self._sessions.append({
            "session_id": session_id,
            "recording_call_id": recording_call_id,
            "duration_secs": duration_secs,
            "recording_dir": recording_dir,
        })

    def clear(self) -> None:
        """Reset all mock state (test helper)."""
        self._accept_all = True
        self._sessions.clear()
        self._invite_events.clear()


# ---------------------------------------------------------------------------
# Timer namespace — periodic callbacks (like OpenSIPS timer_route)
# ---------------------------------------------------------------------------

class MockTimer:
    """Mock ``timer`` namespace for periodic timer callbacks.

    Timer handlers run on a Tokio interval in the Rust runtime.
    They receive no SIP request/call context but can use all other
    namespaces (registrar, cache, gateway, log, etc.).

    Example::

        from siphon import timer

        @timer.every(seconds=30)
        async def health_check():
            for dest in gateway.list("carriers"):
                if not dest.healthy:
                    log.warn(f"Gateway {dest.uri} is down")

        @timer.every(seconds=300, name="stats_push", jitter=10)
        def push_stats():
            log.info("pushing stats")
    """

    def __init__(self) -> None:
        # Scheduled one-shot timers: key -> (delay_ms, handler)
        self._one_shots: dict[str, tuple[int, Callable]] = {}

    def every(self, seconds: int, name: str | None = None,
              jitter: int = 0) -> Callable:
        """Register a periodic timer callback.

        Args:
            seconds: Interval between invocations.
            name: Optional name for logging (defaults to function name).
            jitter: Random jitter in seconds added to each interval (default 0).

        Returns:
            Decorator that registers the function as a timer handler.

        Example::

            @timer.every(seconds=60)
            def cleanup():
                presence.expire_stale()
        """
        def decorator(fn: Callable) -> Callable:
            timer_name = name if name is not None else fn.__name__
            is_async = asyncio.iscoroutinefunction(fn)
            metadata = {"seconds": seconds, "name": timer_name, "jitter": jitter}
            _registry.register("timer.every", None, fn, is_async, metadata)
            return fn
        return decorator

    def set(self, key: str, delay_ms: int, handler: Callable) -> "MockTimerHandle":
        """Schedule a one-shot callback under ``key`` to fire after ``delay_ms``.

        Setting the same key twice cancels the previous timer and reschedules.

        In the mock, no tokio runtime fires the callback — tests call
        :meth:`fire` with the key to invoke the handler manually.
        """
        self._one_shots[key] = (delay_ms, handler)
        return MockTimerHandle(self, key)

    def cancel(self, key: str) -> bool:
        """Cancel the one-shot timer registered under ``key``.  Returns
        ``True`` if a timer was cancelled, ``False`` if no timer matched."""
        return self._one_shots.pop(key, None) is not None

    def fire(self, key: str) -> None:
        """Test helper: fire the one-shot timer registered under ``key``.

        Raises ``KeyError`` if no timer matches.  Pops the timer so a
        subsequent fire for the same key raises.
        """
        delay_ms, handler = self._one_shots.pop(key)
        _ = delay_ms  # delay is cosmetic in the mock
        handler(key)

    @property
    def scheduled(self) -> dict[str, int]:
        """Map of active one-shot timer keys → scheduled delay (ms)."""
        return {key: delay for key, (delay, _) in self._one_shots.items()}


class MockTimerHandle:
    """Mock of the ``TimerHandle`` returned by ``timer.set()``."""

    def __init__(self, timer: "MockTimer", key: str) -> None:
        self._timer = timer
        self._key = key

    @property
    def key(self) -> str:
        return self._key

    def cancel(self) -> bool:
        return self._timer.cancel(self._key)

    def __repr__(self) -> str:
        return f"MockTimerHandle(key={self._key!r})"


# ---------------------------------------------------------------------------
# Module installation
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# LCR namespace — B2BUA-only Least-Cost Routing (await lcr.route(call))
# ---------------------------------------------------------------------------

class MockLcrDecision:
    """Mock of the decision returned by ``await lcr.route(call)``.

    Mirrors the Rust ``LcrDecision``: ``.routes`` is a ``list[Route]`` and
    ``.reject`` is a ``{"code": int, "reason": str}`` dict or ``None``.
    """

    def __init__(self, routes=None, reject=None) -> None:
        self.routes = list(routes) if routes else []
        self.reject = reject

    def __repr__(self) -> str:
        return f"LcrDecision(routes={len(self.routes)}, reject={self.reject is not None})"


class MockLcr:
    """Mock ``lcr`` namespace — B2BUA-only Least-Cost Routing.

    Configure the canned decision the next ``await lcr.route(call)`` returns::

        lcr = mock_module.get_lcr()
        lcr.set_routes([Route(carrier_id="a", gateway_group="pool-a", rate=0.004)])
        # or: lcr.set_reject(503, "No Route")   # API-side block
        # or: lcr.set_unavailable()             # route() returns None

    Assert on what the script asked via ``lcr.queries``.
    """

    def __init__(self) -> None:
        self._routes: list = []
        self._reject: Optional[dict] = None
        self._unavailable = False
        self.queries: list = []

    def set_routes(self, routes) -> None:
        """Canned ordered carrier routes for subsequent ``route()`` calls."""
        self._routes = list(routes)
        self._reject = None
        self._unavailable = False

    def set_reject(self, code: int, reason: str) -> None:
        """Make ``route()`` return a decision carrying an API-side reject."""
        self._reject = {"code": int(code), "reason": reason}
        self._routes = []
        self._unavailable = False

    def set_unavailable(self) -> None:
        """Make ``route()`` return ``None`` (API unreachable, no fallback)."""
        self._unavailable = True

    def clear(self) -> None:
        self._routes = []
        self._reject = None
        self._unavailable = False
        self.queries = []

    async def route(
        self,
        call: Any,
        trunk_group: Optional[str] = None,
        attributes: Optional[dict] = None,
        dialed_number: Optional[str] = None,
    ):
        """Query the LCR API for ``call`` and return its decision.

        Returns the configured decision, or ``None`` after
        ``set_unavailable()`` (API unreachable, no fallback group). Each call
        is recorded in ``queries``.

        Args:
            call: The B2BUA call being routed.
            trunk_group: Ingress trunk tag, part of the API's cache key.
            attributes: Free-form ``str -> str`` hints forwarded to the API.
            dialed_number: The number the API rates (and part of the cache
                key). Defaults to the Request-URI user part. Pass the
                normalized ``+E.164`` here instead of rewriting the R-URI.

        Raises:
            ValueError: ``dialed_number`` is empty.

        Example::

            number = normalize_e164(call.ruri.user)
            decision = await lcr.route(call, dialed_number=number)
        """
        if dialed_number is not None:
            if not dialed_number.strip():
                raise ValueError("lcr.route(dialed_number=...) is empty")
            dialed = dialed_number
        else:
            try:
                dialed = call.ruri.user
            except AttributeError:
                dialed = None
        self.queries.append({
            "dialed_number": dialed,
            "trunk_group": trunk_group,
            "attributes": dict(attributes or {}),
        })
        if self._unavailable:
            return None
        return MockLcrDecision(self._routes, self._reject)


# Singleton instances
_proxy = MockProxy()
_b2bua = MockB2bua()
_registrar = MockRegistrar()
_auth = MockAuth()
_log = MockLog()
_cache = MockCache()
_rtpengine = MockRtpEngine()
_gateway = MockGateway()
_cdr = MockCdr()
_li = MockLi()
_registration = MockRegistration()
_diameter = MockDiameter()
_presence = MockPresence()
_srs = MockSrs()
_timer = MockTimer()
_lcr = MockLcr()


# ---------------------------------------------------------------------------
# Metrics namespace — custom Prometheus metrics
# ---------------------------------------------------------------------------

class _MockMetricChild:
    """Labeled child for mock counter/gauge/histogram.

    Tracks a single value for testing assertions.
    """

    def __init__(self) -> None:
        self.value: float = 0.0

    def inc(self, n: float = 1.0) -> None:
        """Increment (counter or gauge)."""
        self.value += n

    def dec(self, n: float = 1.0) -> None:
        """Decrement (gauge only)."""
        self.value -= n

    def set(self, v: float) -> None:
        """Set absolute value (gauge only)."""
        self.value = v

    def observe(self, v: float) -> None:
        """Observe a value (histogram only). Tracks sum for testing."""
        self.value += v


class MockCounter:
    """Mock Prometheus counter.

    Usage::

        from siphon import metrics

        c = metrics.counter("my_total", "My counter")
        c.inc()
        c.inc(5)

    With labels::

        c = metrics.counter("my_total", "My counter", labels=["method"])
        c.labels(method="INVITE").inc()
    """

    def __init__(self, name: str, help: str,
                 labels: "list[str] | None" = None) -> None:
        self.name = name
        self.help = help
        self.label_names: list[str] = labels or []
        self._value: float = 0.0
        self._children: dict[tuple, _MockMetricChild] = {}

    def inc(self, n: float = 1.0) -> None:
        """Increment the counter (no-label metrics only)."""
        self._value += n

    def labels(self, **kwargs: str) -> _MockMetricChild:
        """Return a labeled child counter."""
        key = tuple(kwargs.get(name, "") for name in self.label_names)
        if key not in self._children:
            self._children[key] = _MockMetricChild()
        return self._children[key]

    def clear(self) -> None:
        self._value = 0.0
        self._children.clear()


class MockGauge:
    """Mock Prometheus gauge.

    Usage::

        from siphon import metrics

        g = metrics.gauge("my_active", "Active things")
        g.inc()
        g.dec()
        g.set(42)
    """

    def __init__(self, name: str, help: str,
                 labels: "list[str] | None" = None) -> None:
        self.name = name
        self.help = help
        self.label_names: list[str] = labels or []
        self._value: float = 0.0
        self._children: dict[tuple, _MockMetricChild] = {}

    def inc(self, n: float = 1.0) -> None:
        """Increment the gauge (no-label metrics only)."""
        self._value += n

    def dec(self, n: float = 1.0) -> None:
        """Decrement the gauge (no-label metrics only)."""
        self._value -= n

    def set(self, v: float) -> None:
        """Set absolute value (no-label metrics only)."""
        self._value = v

    def labels(self, **kwargs: str) -> _MockMetricChild:
        """Return a labeled child gauge."""
        key = tuple(kwargs.get(name, "") for name in self.label_names)
        if key not in self._children:
            self._children[key] = _MockMetricChild()
        return self._children[key]

    def clear(self) -> None:
        self._value = 0.0
        self._children.clear()


class MockHistogram:
    """Mock Prometheus histogram.

    Usage::

        from siphon import metrics

        h = metrics.histogram("my_duration_seconds", "Duration",
                              buckets=[0.1, 0.5, 1.0])
        h.observe(0.3)
    """

    def __init__(self, name: str, help: str,
                 labels: "list[str] | None" = None,
                 buckets: "list[float] | None" = None) -> None:
        self.name = name
        self.help = help
        self.label_names: list[str] = labels or []
        self.buckets: list[float] = buckets or []
        self._observations: list[float] = []
        self._children: dict[tuple, _MockMetricChild] = {}

    def observe(self, v: float) -> None:
        """Observe a value (no-label metrics only)."""
        self._observations.append(v)

    def labels(self, **kwargs: str) -> _MockMetricChild:
        """Return a labeled child histogram."""
        key = tuple(kwargs.get(name, "") for name in self.label_names)
        if key not in self._children:
            self._children[key] = _MockMetricChild()
        return self._children[key]

    def clear(self) -> None:
        self._observations.clear()
        self._children.clear()


class MockMetrics:
    """Mock ``metrics`` namespace — custom Prometheus metrics from scripts.

    Usage::

        from siphon import metrics

        counter = metrics.counter("bgcf_calls_total", "Total calls",
                                  labels=["direction"])
        counter.labels(direction="outbound").inc()

        gauge = metrics.gauge("bgcf_calls_active", "Active calls")
        gauge.inc()

        hist = metrics.histogram("bgcf_setup_seconds", "Setup time",
                                 buckets=[0.1, 0.5, 1.0])
        hist.observe(0.3)

    Test helper::

        from siphon_sdk.mock_module import get_metrics
        m = get_metrics()
        c = m.counter("test_total", "Test")
        c.inc()
        assert c._value == 1.0
    """

    def __init__(self) -> None:
        self._registered: dict[str, Any] = {}

    def counter(self, name: str, help: str,
                labels: "list[str] | None" = None) -> MockCounter:
        """Create a new counter metric.

        Args:
            name: Metric name (e.g. ``"bgcf_calls_total"``).
            help: Description string.
            labels: Optional list of label names.

        Returns:
            A MockCounter handle.
        """
        if name in self._registered:
            raise ValueError(f"metric '{name}' is already registered")
        counter = MockCounter(name, help, labels)
        self._registered[name] = counter
        return counter

    def gauge(self, name: str, help: str,
              labels: "list[str] | None" = None) -> MockGauge:
        """Create a new gauge metric.

        Args:
            name: Metric name (e.g. ``"bgcf_calls_active"``).
            help: Description string.
            labels: Optional list of label names.

        Returns:
            A MockGauge handle.
        """
        if name in self._registered:
            raise ValueError(f"metric '{name}' is already registered")
        gauge = MockGauge(name, help, labels)
        self._registered[name] = gauge
        return gauge

    def histogram(self, name: str, help: str,
                  labels: "list[str] | None" = None,
                  buckets: "list[float] | None" = None) -> MockHistogram:
        """Create a new histogram metric.

        Args:
            name: Metric name (e.g. ``"bgcf_setup_seconds"``).
            help: Description string.
            labels: Optional list of label names.
            buckets: Optional list of bucket boundaries.

        Returns:
            A MockHistogram handle.
        """
        if name in self._registered:
            raise ValueError(f"metric '{name}' is already registered")
        histogram = MockHistogram(name, help, labels, buckets)
        self._registered[name] = histogram
        return histogram

    def clear(self) -> None:
        """Reset all registered metrics."""
        self._registered.clear()


_metrics = MockMetrics()


class BsfError(RuntimeError):
    """Raised by ``sbi.discover_pcf_binding()`` when the BSF is unhealthy
    (5xx / timeout / transport / malformed body).

    No binding for the UE IP is **not** a ``BsfError``: the BSF answers 204
    (TS 29.521), or 404 on some servers, and the lookup returns ``None`` (the
    4G UE case). Mirrors the Rust ``sbi.BsfError`` exception.
    """


class MockSbi:
    """Mock SBI namespace for testing scripts that use ``from siphon import sbi``.

    Provides mock N5/Npcf policy authorization methods plus Nbsf_Management
    discovery (``discover_pcf_binding``).

    Example::

        import asyncio
        from siphon_sdk import mock_module
        mock_module.install()

        from siphon import sbi
        # Awaitable, as in siphon, so a synchronous test drives it through
        # asyncio.run; an async test just awaits it.
        result = asyncio.run(sbi.create_session(sip_call_id="call-1", ue_ipv4="10.0.0.1"))
        assert result["authorized"] is True
    """

    #: The ``sbi.BsfError`` exception type, so scripts can ``except sbi.BsfError``.
    BsfError = BsfError

    def __init__(self) -> None:
        self._sessions: dict[str, dict] = {}
        self._next_session_id: int = 1
        self._authorized: bool = True
        #: discover_pcf_binding result: a binding dict (5G) or None (no binding, 4G).
        self._binding: Optional[dict] = None
        #: when True, discover_pcf_binding raises BsfError (BSF unhealthy).
        self._bsf_error: bool = False
        #: every ``discover_pcf_binding`` call, as a dict of its arguments.
        self.discoveries: list[dict] = []
        #: when True, delete_session fails (returns False, keeps the session).
        self._delete_failure: bool = False
        #: every ``pcscf_restoration`` call, as a dict of its arguments.
        self.pcscf_restorations: list[dict] = []
        self._pcscf_restoration_outcome: Union[str, type, BaseException] = "requested"
        #: stands in for ``sbi.notif_uri`` in siphon.yaml: the callback base a
        #: create sends when the script passes no ``notif_uri``.
        self._notif_uri: Optional[str] = None

    def set_notif_uri(self, notif_uri: Optional[str]) -> None:
        """Test helper: act as a node with ``sbi.notif_uri`` configured (or,
        with ``None``, without it)."""
        self._notif_uri = notif_uri

    @staticmethod
    def _session_id(session_ref: str) -> str:
        """Resolve a bare id or an absolute ``app_session_uri`` to the id."""
        if session_ref.startswith(("http://", "https://")):
            return session_ref.rstrip("/").rsplit("/", 1)[-1]
        return session_ref

    @staticmethod
    def _event_subscription(events: Optional[list], notif_uri: Optional[str],
                            creating: bool) -> Optional[dict]:
        """Validate ``events`` / ``notif_uri`` as siphon does and return the
        ``evSubsc`` member siphon sends, or ``None`` when it sends none."""
        if events is None:
            if notif_uri is not None and not creating:
                raise ValueError(
                    "notif_uri is only sent inside the event subscription; "
                    "pass events with it"
                )
            return None
        if isinstance(events, str) or not isinstance(events, (list, tuple)) \
                or not all(isinstance(event, str) for event in events):
            raise TypeError("events must be a list of event names (str)")
        if not events:
            raise ValueError("events must name at least one event")
        if creating and notif_uri is None:
            raise ValueError(
                "events requires notif_uri: the PCF posts events to "
                "{notif_uri}/notify"
            )
        subscription: dict = {
            "events": [
                {"event": event, "notifMethod": "EVENT_DETECTION"}
                for event in events
            ]
        }
        if notif_uri is not None:
            subscription["notifUri"] = notif_uri
        return subscription

    _RESERV_PRIORITIES = tuple(f"PRIO_{number}" for number in range(1, 17))

    @classmethod
    def _mission_critical(cls, mcptt_id: Any, mc_video_id: Any,
                          res_prio: Any) -> dict:
        """Validate the mission critical arguments as siphon does and return
        the ``mcpttId`` / ``mcVideoId`` / ``resPrio`` members siphon sends
        (only those it sends)."""
        members: dict = {}
        for name, member, value in (("mcptt_id", "mcpttId", mcptt_id),
                                    ("mc_video_id", "mcVideoId", mc_video_id)):
            value = MockDiameter._mission_critical_identifier(name, value)
            if value is not None:
                members[member] = value
        if isinstance(res_prio, str):
            if res_prio and res_prio not in cls._RESERV_PRIORITIES:
                raise ValueError(
                    'res_prio must be "PRIO_1" to "PRIO_16" or an int from 0 '
                    f"to 15, got {res_prio!r}"
                )
            if res_prio:
                members["resPrio"] = res_prio
        else:
            priority = MockDiameter._reservation_priority("res_prio", res_prio)
            if priority is not None:
                members["resPrio"] = f"PRIO_{priority + 1}"
        return members

    def create_session(self, af_app_id: str = "IMS Services",
                       sip_call_id: Optional[str] = None,
                       supi: Optional[str] = None,
                       ue_ipv4: Optional[str] = None,
                       ue_ipv6: Optional[str] = None,
                       dnn: Optional[str] = None,
                       notif_uri: Optional[str] = None,
                       media_components: Optional[list] = None,
                       pcf_uri: Optional[str] = None,
                       events: Optional[list[str]] = None,
                       mcptt_id: Optional[str] = None,
                       mc_video_id: Optional[str] = None,
                       res_prio: Union[int, str, None] = None,
                       ) -> Optional[dict]:
        """Create an N5 app session for QoS policy authorization.

        Args:
            af_app_id: AF-Application identifier (default ``"IMS Services"``).
            sip_call_id: SIP Call-ID of the call, for correlation in siphon's
                own log and its pcap. It is not sent to the PCF: TS 29.514
                has no such attribute. When the call is captured
                (``capture.pcap``), siphon writes this exchange, the
                session's update and delete, and the PCF's notifications for
                it into the call's pcap.
            supi: Subscription Permanent Identifier.
            ue_ipv4: UE IPv4 address.
            ue_ipv6: UE IPv6 address.
            dnn: Data Network Name.
            notif_uri: base URI of siphon's PCF callback listener,
                ``http://<sbi.notif_listen>/sbi/events``. Defaults to
                ``sbi.notif_uri`` from the configuration; one of the two must
                be set, since TS 29.514 requires it. Sent as ``notifUri``,
                where the PCF posts a termination (``/terminate``, to
                ``@sbi.on_terminate``), and with ``events`` also as the
                subscription's ``notifUri``, where it posts events
                (``/notify``, to ``@sbi.on_event``).
            media_components: list of media-component dicts (same shape as
                ``diameter.rx_aar``'s ``media_components``).
            pcf_uri: per-call N5 target — address this session at the given PCF
                base URL (e.g. a BSF-discovered ``pcf_uri``) instead of the
                configured ``npcf_url``. ``None`` ⇒ configured PCF.
            events: PCF events to subscribe to, by TS 29.514 ``AfEvent`` name
                (e.g. ``"FAILED_RESOURCES_ALLOCATION"``,
                ``"SUCCESSFUL_RESOURCES_ALLOCATION"``, ``"QOS_NOTIF"``). Each is
                sent with ``notifMethod`` ``"EVENT_DETECTION"``. Names are passed
                through unchecked, so events newer than siphon work. Requires
                ``notif_uri``. ``None`` (default) subscribes to nothing, and the
                PCF sends no events.
            mcptt_id: Marks the session as an MCPTT one (``mcpttId``,
                TS 29.514 §4.2.2.19), so the PCF can set the PCC rules of the
                prioritized service. The value is the
                namespace of the call's Resource-Priority header, ``"mcpttp"``
                or ``"mcpttq"`` (RFC 8101), optionally with the name of the
                service provider (§B.13.2). ``None`` or ``""`` sends none.
            mc_video_id: The same for an MCVideo session (``mcVideoId``,
                §4.2.2.20, §B.15.2).
            res_prio: Priority of the session (``resPrio``). Either an int
                from ``0`` (the lowest) to ``15`` (the highest), which is the
                priority value of the Resource-Priority header and the same
                int ``diameter.rx_aar`` takes as ``reservation_priority``; or
                the ``ReservPriority`` string itself, ``"PRIO_1"`` (the
                lowest) to ``"PRIO_16"`` (the highest). The int ``n`` is sent
                as ``"PRIO_<n+1>"`` (TS 29.514 §5.6.3.4, §B.13.2), so ``0`` is
                ``"PRIO_1"`` and ``15`` is ``"PRIO_16"``. ``None`` sends none,
                which the PCF reads as ``PRIO_1``.

        With ``mcptt_id`` or ``mc_video_id`` siphon also names the MCPTT or
        MCVideo feature in the request's ``suppFeat`` (TS 29.514 §5.8).

        Returns:
            Dict with ``app_session_id``, ``authorized`` and ``app_session_uri``
            (the absolute resource URI — persist it and hand it back to
            ``update_session`` / ``delete_session`` for replica-independent
            teardown), or ``None``.

        Raises:
            ValueError: neither ``notif_uri`` nor ``sbi.notif_uri`` is set
                (``notifUri`` is required on a create), ``events`` is empty,
                or ``res_prio`` is outside its range.
            TypeError: ``events`` is not a list of strings, ``res_prio`` is
                neither an int nor a str, or an identifier is not a str.

        Example::

            result = await sbi.create_session(
                sip_call_id=request.call_id,
                ue_ipv4=request.source_ip,
                notif_uri="http://192.0.2.10:8080/sbi/events",
                events=["FAILED_RESOURCES_ALLOCATION"],
            )

            # An MCPTT call: "Resource-Priority: mcpttp.5" goes out as
            # mcpttId "mcpttp" and resPrio "PRIO_6".
            result = await sbi.create_session(
                ue_ipv4=request.source_ip,
                notif_uri="http://192.0.2.10:8080/sbi/events",
                mcptt_id="mcpttp",
                res_prio=5,
            )
        """
        # Validated at the call, as siphon does: the request body is built
        # from the Python arguments before the future exists, so a bad
        # `events` raises here rather than on ``await``.
        notif_uri = notif_uri if notif_uri is not None else self._notif_uri
        if notif_uri is None:
            raise ValueError(
                "sbi.create_session: notif_uri is required: pass notif_uri= or "
                "set sbi.notif_uri (TS 29.514 requires notifUri on a create)"
            )
        subscription = self._event_subscription(events, notif_uri, creating=True)
        mission_critical = self._mission_critical(mcptt_id, mc_video_id, res_prio)
        session_id = f"mock-n5-{self._next_session_id}"
        self._next_session_id += 1
        self._sessions[session_id] = {
            "sip_call_id": sip_call_id,
            "ue_ipv4": ue_ipv4,
            "pcf_uri": pcf_uri,
            "ev_subsc": subscription,
            # The members as siphon sends them: mcpttId, mcVideoId, resPrio.
            "mission_critical": mission_critical,
        }
        base = (pcf_uri or "http://mock-pcf").rstrip("/")
        app_session_uri = (
            f"{base}/npcf-policyauthorization/v1/app-sessions/{session_id}"
        )

        async def _create() -> Optional[dict]:
            return {
                "app_session_id": session_id,
                "authorized": self._authorized,
                "app_session_uri": app_session_uri,
            }

        return _create()

    def set_pcscf_restoration_outcome(self, outcome: Union[str, type, BaseException]) -> None:
        """Test helper: what ``pcscf_restoration`` answers next and after:
        ``"requested"`` (the default), ``"no_session"``, or an exception (class
        or instance) to raise, as siphon raises ``RuntimeError`` for any other
        answer of the PCF."""
        self._pcscf_restoration_outcome = outcome

    async def pcscf_restoration(self, ue_ipv4: Optional[str] = None,
                                ue_ipv6: Optional[str] = None,
                                dnn: Optional[str] = None,
                                supi: Optional[str] = None,
                                ip_domain: Optional[str] = None,
                                pcf_uri: Optional[str] = None) -> str:
        """Ask the PCF to restore the PDU session of a UE this P-CSCF can no
        longer reach (TS 29.514 clause 4.2.2.27, P-CSCF restoration): the PCF
        has the SMF release it with "reactivation requested", and the UE
        re-establishes it and registers again.

        Exactly one of ``ue_ipv4`` / ``ue_ipv6`` (``ValueError`` otherwise).
        Returns ``"requested"`` (204) or ``"no_session"`` (500
        ``PDU_SESSION_NOT_AVAILABLE``); raises ``RuntimeError`` on any other
        answer or a transport failure.

        In the mock every call is recorded in ``pcscf_restorations`` as a dict
        of its arguments; ``set_pcscf_restoration_outcome`` sets the answer.
        """
        if (ue_ipv4 is None) == (ue_ipv6 is None):
            raise ValueError("sbi.pcscf_restoration: exactly one of ue_ipv4 and ue_ipv6 is required")
        self.pcscf_restorations.append({
            "ue_ipv4": ue_ipv4, "ue_ipv6": ue_ipv6, "dnn": dnn, "supi": supi,
            "ip_domain": ip_domain, "pcf_uri": pcf_uri,
        })
        outcome = self._pcscf_restoration_outcome
        if isinstance(outcome, BaseException) or (isinstance(outcome, type) and issubclass(outcome, BaseException)):
            raise outcome
        return outcome

    async def delete_session(self, session_id: str) -> bool:
        """Delete an N5 app session.

        ``True`` means the session no longer exists on the PCF: siphon deleted
        it (the PCF answered 2xx), or it was already gone (the PCF answered
        404). The second is the usual answer to the delete an
        ``@sbi.on_terminate`` handler makes with ``termination["resUri"]``. In
        both cases siphon stops tracking the session, so
        ``siphon_sbi_npcf_app_sessions_active`` comes back down.

        ``False`` means the delete failed (a transport error or any other
        non-2xx answer); siphon keeps tracking the session.

        In this mock an unknown session is treated as the PCF's 404 and
        returns ``True``; use ``set_delete_failure`` to exercise ``False``.

        Args:
            session_id: The app session id from ``create_session()`` **or** the
                absolute ``app_session_uri`` (replica-independent teardown).

        Returns:
            ``True`` when the session is gone (deleted or already removed),
            ``False`` when the delete failed.

        Example::

            @sbi.on_terminate
            async def handle_termination(termination):
                if not await sbi.delete_session(termination["resUri"]):
                    log.warn("app session delete failed; PCF still holds it")
        """
        if self._delete_failure:
            return False
        self._sessions.pop(self._session_id(session_id), None)
        return True

    def update_session(self, session_id: str,
                       media_components: Optional[list] = None,
                       events: Optional[list[str]] = None,
                       notif_uri: Optional[str] = None,
                       mcptt_id: Optional[str] = None,
                       mc_video_id: Optional[str] = None,
                       res_prio: Union[int, str, None] = None,
                       ) -> Optional[dict]:
        """Update an N5 app session (media renegotiation, event subscription).

        The modify is a JSON merge patch, so only what you pass is sent.

        Args:
            session_id: The app session id to update, or the absolute
                ``app_session_uri`` from ``create_session``.
            media_components: list of media-component dicts (same shape as
                ``create_session``).
            events: replace the subscribed PCF events with these (same names
                as ``create_session``). ``None`` (default) sends no subscription
                and leaves the one the PCF holds untouched. Removing the
                subscription is not possible from here.
            notif_uri: a new callback base for the subscription
                (``http://<sbi.notif_listen>/sbi/events``). Only sent with
                ``events``; ``None`` keeps the one the PCF holds.
            mcptt_id: ``mcpttId``, as in ``create_session``: the modification
                is the priority adjustment of an MCPTT session (TS 29.514
                §4.2.3.19). ``None`` or ``""`` leaves it out of the patch.
            mc_video_id: ``mcVideoId``, the same for an MCVideo session
                (§4.2.3.20).
            res_prio: the new ``resPrio``, an int from ``0`` to ``15`` or
                ``"PRIO_1"`` to ``"PRIO_16"`` as in ``create_session``. This is
                how a priority change, such as a call upgraded to an emergency
                one by a re-INVITE or UPDATE, reaches the PCF. ``None`` keeps
                the priority the PCF holds.

        Returns:
            Dict with ``app_session_id`` and ``authorized``, or ``None``.

        Raises:
            ValueError: ``events`` is empty, ``notif_uri`` is given without
                ``events``, or ``res_prio`` is outside its range.
            TypeError: ``events`` is not a list of strings, ``res_prio`` is
                neither an int nor a str, or an identifier is not a str.

        Example::

            # The call became an emergency one: raise its priority.
            await sbi.update_session(app_session_uri, mcptt_id="mcpttp", res_prio=15)
        """
        # Same as create_session: the update body, and so its validation,
        # is built before the future.
        subscription = self._event_subscription(events, notif_uri, creating=False)
        mission_critical = self._mission_critical(mcptt_id, mc_video_id, res_prio)
        resolved = self._session_id(session_id)

        async def _update() -> Optional[dict]:
            if resolved not in self._sessions:
                return None
            if subscription is not None:
                self._sessions[resolved]["ev_subsc"] = subscription
            # A merge patch: what is sent replaces, the rest stays.
            self._sessions[resolved].setdefault("mission_critical", {}).update(
                mission_critical)
            return {"app_session_id": resolved, "authorized": self._authorized}

        return _update()

    def discover_pcf_binding(self, ue_ipv4: Optional[str] = None,
                             ue_ipv6: Optional[str] = None,
                             sip_call_id: Optional[str] = None) -> Awaitable[Optional[dict]]:
        """Nbsf_Management discovery — look up the PCF binding for a UE IP.

        Returns a binding dict (5G; configure via ``set_binding``), ``None``
        when the BSF has no binding (it answers 204, or 404 on some servers;
        4G), or raises ``sbi.BsfError`` when configured unhealthy via
        ``set_bsf_error``.

        Exactly one of ``ue_ipv4`` / ``ue_ipv6`` must be supplied.

        Args:
            ue_ipv4: UE IPv4 address (the IPsec SA peer).
            ue_ipv6: UE IPv6 address. siphon sends it as the ``ipv6Prefix``
                query parameter with ``/128`` appended, as TS 29.521
                requires; a value that already carries a prefix length is
                sent as written.
            sip_call_id: SIP Call-ID of the call the lookup is for. Not sent
                to the BSF; when the call is captured (``capture.pcap``),
                siphon writes the exchange into its pcap. Recorded in
                ``sbi.discoveries``.

        Returns:
            The binding dict (incl. a ready-to-use ``pcf_uri``) or ``None``.

        Example:
            binding = await sbi.discover_pcf_binding(
                ue_ipv4="10.45.0.7", sip_call_id=request.call_id)
        """
        # The argument check raises at the call, as it does in siphon: the
        # arguments are read before the future is built. The BSF's own answer
        # is the awaited part, so an unhealthy BSF surfaces on ``await``.
        if (ue_ipv4 is None) == (ue_ipv6 is None):
            raise ValueError(
                "discover_pcf_binding: supply exactly one of ue_ipv4 / ue_ipv6"
            )
        self.discoveries.append(
            {"ue_ipv4": ue_ipv4, "ue_ipv6": ue_ipv6, "sip_call_id": sip_call_id})

        async def _discover() -> Optional[dict]:
            if self._bsf_error:
                raise BsfError("mock BSF unhealthy")
            return self._binding

        return _discover()

    @staticmethod
    def on_event(fn: Any) -> Any:
        """Register a handler for incoming PCF event notifications (N5).

        The handler receives the PCF's ``EventsNotification`` document
        (TS 29.514 §5.6.2.6) verbatim as a dict — every field is preserved,
        so the keys are the exact 3GPP wire names. Use ``evSubsUri`` to
        correlate the event with the app-session you created, and ``evNotifs``
        for the per-event list. Each entry's ``flows`` carries ``medCompN`` +
        ``fNums`` (not flow descriptions).

        siphon serves the callback on ``sbi.notif_listen`` at
        ``POST /sbi/events/notify``: advertise
        ``http://<notif_listen>/sbi/events`` as ``notif_uri`` and the PCF
        appends ``/notify``. The PCF only sends events you subscribed to with
        ``create_session(events=[...])`` or ``update_session(events=[...])``.

        Sync and async handlers both work. A handler that raises is logged and
        the PCF still gets ``204``: a retry would hit the same bug. When
        siphon's Python executor is saturated and the handler cannot run, the
        PCF gets ``503`` so it knows the notification was not taken.

        ``POST /sbi/events`` (no suffix) also reaches this hook, for a PCF that
        posts to the advertised URI as-is. It is deprecated and goes away in the
        next minor release.

        Args:
            fn: ``def handler(event: dict) -> None`` or the ``async def``
                equivalent. ``event`` is the ``EventsNotification`` dict.

        Returns:
            ``fn`` unchanged, so it stays callable from tests.

        Example::

            @sbi.on_event
            def handle_pcf_event(event):
                session_events_uri = event.get("evSubsUri")
                for notif in event.get("evNotifs", []):
                    if notif["event"] == "FAILED_RESOURCES_ALLOCATION":
                        log.warn(f"PCF could not allocate resources: {session_events_uri}")
        """
        return fn

    @staticmethod
    def on_terminate(fn: Any) -> Any:
        """Register a handler for PCF-initiated app-session termination (N5).

        The PCF sends this when the PDU session behind an app session is
        released (the N5 counterpart of a Diameter Rx ASR). The handler
        receives the PCF's ``TerminationInfo`` document (TS 29.514) verbatim as
        a dict:

        - ``termCause``: why, e.g. ``"PDU_SESSION_TERMINATION"`` or
          ``"ALL_SDF_DEACTIVATION"``.
        - ``resUri``: the app-session resource URI, the same value
          ``create_session`` returned as ``app_session_uri``. Use it to find the
          call the session belonged to.

        TS 29.514 has the AF acknowledge the termination and then delete the
        app session, so a handler normally releases its per-call state and
        calls ``sbi.delete_session(termination["resUri"])``. That also drops
        siphon's own tracking of the session.

        This is a separate hook from ``on_event`` on purpose: an event leaves
        the session in place, a termination means it is ending. siphon serves
        it on ``sbi.notif_listen`` at ``POST /sbi/events/terminate``; the PCF
        appends ``/terminate`` to the ``notif_uri`` given to
        ``create_session``, so the same ``http://<notif_listen>/sbi/events``
        base serves both callbacks. Answers follow ``on_event``: ``204`` once the
        handlers ran (a raising handler is logged), ``503`` when the executor
        could not run them.

        Args:
            fn: ``def handler(termination: dict) -> None`` or the ``async def``
                equivalent.

        Returns:
            ``fn`` unchanged, so it stays callable from tests.

        Example::

            @sbi.on_terminate
            async def handle_termination(termination):
                log.warn(f"PCF ended app session: {termination['termCause']}")
                await sbi.delete_session(termination["resUri"])
        """
        return fn

    def set_authorized(self, authorized: bool) -> None:
        """Configure whether ``create_session`` returns authorized (test helper).

        Args:
            authorized: Whether sessions should be authorized.
        """
        self._authorized = authorized

    def set_binding(self, binding: Optional[dict]) -> None:
        """Configure what ``discover_pcf_binding`` returns (test helper).

        Args:
            binding: a binding dict (5G case) or ``None`` (no binding: the
                4G case).
        """
        self._binding = binding

    def set_bsf_error(self, raise_error: bool) -> None:
        """Configure ``discover_pcf_binding`` to raise ``BsfError`` (test helper).

        Args:
            raise_error: when True, ``discover_pcf_binding`` raises ``BsfError``.
        """
        self._bsf_error = raise_error

    def set_delete_failure(self, fail: bool) -> None:
        """Make ``delete_session`` fail (test helper).

        Stands in for a PCF that answers the delete with an error other than
        404, or cannot be reached: ``delete_session`` returns ``False`` and the
        session stays tracked.

        Args:
            fail: when True, ``delete_session`` returns ``False``.
        """
        self._delete_failure = fail

    def clear(self) -> None:
        """Reset all mock sessions and failure switches (test helper)."""
        self._sessions.clear()
        self._next_session_id = 1
        self._delete_failure = False
        self._authorized = True
        self._binding = None
        self._bsf_error = False
        self.discoveries.clear()
        self._notif_uri = None


class MockIsc:
    """Mock ISC namespace — Initial Filter Criteria evaluation for testing.

    Store per-user iFC profiles and evaluate them against requests.

    Example::

        from siphon_sdk import mock_module
        mock_module.install()

        from siphon import isc

        # Store a profile (in mock, stores raw XML string)
        count = isc.store_profile("sip:alice@example.com", ifc_xml)

        # Evaluate — returns pre-configured matches
        matches = isc.evaluate("sip:alice@example.com", "INVITE",
                               "sip:bob@example.com", [], "originating")
    """

    def __init__(self) -> None:
        self._profiles: dict[str, str] = {}  # aor -> raw XML (stored for has_profile)
        self._eval_results: dict[str, list[dict]] = {}  # aor -> list of match dicts
        self._shared_ids: dict[str, list[int]] = {}  # aor -> SharedIFCSetIDs
        self.evaluations: list[dict] = []  # every evaluate() call, for assertions

    def store_profile(self, aor: str, ifc_xml: str) -> int:
        """Parse and store an iFC XML profile for an AoR.

        A service profile may name shared iFC sets (``<SharedIFCSetID>``,
        TS 29.228 Annex B.2 / Annex E) instead of, or next to, its own iFCs;
        each is resolved against ``isc.shared_ifc_sets`` in ``siphon.yaml``,
        and an id with no local set is logged at ``warn`` with the AoR.

        In the mock, the XML is stored as-is (no actual parsing) apart from
        its ``SharedIFCSetID``s, which ``shared_set_ids()`` returns. Use
        ``set_eval_results()`` to configure what ``evaluate()`` returns.

        Args:
            aor: Address of Record.
            ifc_xml: Raw iFC XML string.

        Returns:
            The number of iFC rules the profile applies: its own plus those
            of the shared sets it names that the S-CSCF has (always 1 in the
            mock).

        Raises:
            ValueError: If the XML cannot be parsed, or holds a
                ``<SessionCase>`` that is not 0 to 4 or a
                ``<SharedIFCSetID>`` that is not an integer of at least 0.
        """
        import re as _re
        for case in _re.findall(r"<SessionCase>\s*([^<]*?)\s*</SessionCase>", ifc_xml):
            if case not in ("0", "1", "2", "3", "4"):
                raise ValueError(f"iFC XML parse error: SessionCase {case!r} is not 0 to 4")
        ids: list[int] = []
        for value in _re.findall(r"<SharedIFCSetID>\s*([^<]*?)\s*</SharedIFCSetID>", ifc_xml):
            if not value.isdigit():
                raise ValueError(f"iFC XML parse error: SharedIFCSetID {value!r}")
            if int(value) not in ids:
                ids.append(int(value))
        self._profiles[aor] = ifc_xml
        self._shared_ids[aor] = ids
        return 1

    def shared_set_ids(self, aor: str) -> list[int]:
        """The SharedIFCSetIDs the stored profile of an AoR names, for logging.

        Returns:
            The ids in profile order; empty when it names none or no profile
            is stored.
        """
        return list(self._shared_ids.get(aor, []))

    def remove_profile(self, aor: str) -> bool:
        """Remove a stored profile.

        Args:
            aor: Address of Record.

        Returns:
            ``True`` if a profile was removed.
        """
        removed = aor in self._profiles
        self._profiles.pop(aor, None)
        self._eval_results.pop(aor, None)
        self._shared_ids.pop(aor, None)
        return removed

    def has_profile(self, aor: str) -> bool:
        """Check if a profile is stored for an AoR.

        Args:
            aor: Address of Record.

        Returns:
            ``True`` if a profile exists.
        """
        return aor in self._profiles

    _SESSION_CASES = {
        "originating", "orig", "terminating", "term",
        "originating_unregistered", "orig_unreg",
        "terminating_unregistered", "term_unreg",
        "originating_cdiv", "orig_cdiv",
    }

    def evaluate(
        self,
        aor: str,
        method: str,
        ruri: str,
        headers: "list[tuple[str, str]]",
        session_case: str = "originating",
        start_after_priority: Optional[int] = None,
        body: "Optional[str | bytes]" = None,
    ) -> list[dict]:
        """Evaluate iFCs for a request.

        The stored profile's own iFCs and those of the shared iFC sets it
        names are merged by priority.

        Args:
            aor: Address of Record.
            method: SIP method (e.g. ``"INVITE"``).
            ruri: Request-URI string.
            headers: List of (name, value) tuples.
            session_case: ``"originating"``, ``"terminating"``,
                ``"originating_unregistered"``, ``"terminating_unregistered"``
                or ``"originating_cdiv"`` (TS 29.228 Annex E value 4: the
                originating services after retargeting, TS 24.229 §5.4.3.3
                NOTE 4); short forms ``orig``, ``term``, ``orig_unreg``,
                ``term_unreg``, ``orig_cdiv``.
            start_after_priority: Only iFCs with a higher priority, to resume
                after the AS the request came back from.
            body: The request's SDP (``str`` or ``bytes``), for
                ``<SessionDescription>`` trigger points (TS 29.228 Annex F:
                ``Line`` matched against each field's type, ``Content``
                against its value). ``None`` for a request without SDP, which
                such a trigger point does not match. For a multipart body,
                pass the ``application/sdp`` part.

        Returns:
            List of dicts with keys: ``server_name``, ``default_handling``,
            ``service_info``, ``priority``, ``include_register_request``
            (bool) and ``include_register_response`` (bool).

            The two flags are the iFC's ``ApplicationServer/Extension``
            elements of TS 29.228 (empty elements: present means set). When
            true, the S-CSCF includes the user's REGISTER, and the 200 OK it
            answered with, in the third-party REGISTER to that AS
            (TS 24.229 §5.4.1.7).

            Example (S-CSCF)::

                for match in isc.evaluate(aor, "REGISTER", aor, []):
                    wants_request = match["include_register_request"]
                    wants_response = match["include_register_response"]
                    if wants_request or wants_response:
                        log.info(f"{match['server_name']} wants the REGISTER "
                                 f"(request={wants_request}, response={wants_response})")

        Raises:
            ValueError: ``session_case`` is not one of the above.

        In the mock, returns what ``set_eval_results`` configured (an empty
        list otherwise), without priorities at or below
        ``start_after_priority``; every call is recorded on ``evaluations``.
        """
        if session_case.lower() not in self._SESSION_CASES:
            raise ValueError(f"invalid session_case: {session_case!r}")
        if body is not None and not isinstance(body, (str, bytes)):
            raise TypeError("body must be str, bytes or None")
        self.evaluations.append({
            "aor": aor, "method": method, "ruri": ruri, "headers": list(headers),
            "session_case": session_case.lower(),
            "start_after_priority": start_after_priority, "body": body,
        })
        return [
            {"include_register_request": False, "include_register_response": False, **match}
            for match in self._eval_results.get(aor, [])
            if start_after_priority is None or match.get("priority", 0) > start_after_priority
        ]

    def profile_count(self) -> int:
        """Number of stored per-user iFC profiles."""
        return len(self._profiles)

    # -- Test helpers (not in the real Rust API) --

    def set_eval_results(self, aor: str, results: list[dict]) -> None:
        """Configure what ``evaluate()`` returns for a given AoR.

        Args:
            aor: Address of Record.
            results: List of dicts, each with keys ``server_name``,
                ``default_handling``, ``service_info``, ``priority`` and
                optionally ``include_register_request`` /
                ``include_register_response`` (both default ``False``).

        Example::

            isc.set_eval_results("sip:alice@example.com", [
                {"server_name": "sip:as1@example.com", "default_handling": 0,
                 "service_info": None, "priority": 0},
            ])
        """
        self._eval_results[aor] = results

    def clear(self) -> None:
        """Reset all stored profiles and evaluation results."""
        self._profiles.clear()
        self._eval_results.clear()
        self._shared_ids.clear()
        self.evaluations.clear()


_isc = MockIsc()
_sbi = MockSbi()


# ---------------------------------------------------------------------------
# IPsec namespace (3GPP TS 33.203 P-CSCF sec-agree primitives)
# ---------------------------------------------------------------------------


class MockSecurityOffer:
    """Mock :class:`SecurityOffer` — UE-side IPsec proposal."""

    def __init__(self, mechanism: str = "ipsec-3gpp", alg: str = "hmac-sha-1-96",
                 ealg: str = "null", spi_c: int = 1, spi_s: int = 2,
                 port_c: int = 3, port_s: int = 4, ue_addr: str = "10.0.0.1") -> None:
        self.mechanism = mechanism
        self.alg = alg
        self.ealg = ealg
        self.spi_c = spi_c
        self.spi_s = spi_s
        self.port_c = port_c
        self.port_s = port_s
        self.ue_addr = ue_addr

    def __repr__(self) -> str:
        return (f"SecurityOffer(mechanism={self.mechanism!r}, alg={self.alg!r}, "
                f"ealg={self.ealg!r}, spi_c={self.spi_c}, spi_s={self.spi_s}, "
                f"port_c={self.port_c}, port_s={self.port_s}, ue_addr={self.ue_addr!r})")


class MockTransform:
    """Mock :class:`Transform` enum — operator policy choice.

    ``hmac-sha-1-96`` and ``hmac-md5-96`` are the 3GPP TS 33.203 Annex H
    transforms.  ``hmac-sha-256-128`` is a siphon extension: the transform is
    RFC 4868, but its 256-bit key comes from siphon's own expansion, so it
    interoperates only siphon-to-siphon.
    """

    def __init__(self, name: str, alg: str, ealg: str = "null") -> None:
        self._name = name
        self.alg = alg
        self.ealg = ealg

    def compatible_with(self, offer: MockSecurityOffer) -> bool:
        offer_ealg = (offer.ealg or "").lower()
        want = self.ealg.lower()
        return (offer.alg.lower() == self.alg.lower()
                and (offer_ealg == want or (offer_ealg == "" and want == "null")))

    def __repr__(self) -> str:
        return f"Transform.{self._name}"

    def __eq__(self, other: object) -> bool:
        return isinstance(other, MockTransform) and self._name == other._name

    def __hash__(self) -> int:
        return hash(self._name)


class _TransformEnum:
    HmacSha1_96Null = MockTransform("HmacSha1_96Null", "hmac-sha-1-96", "null")
    HmacMd5_96Null = MockTransform("HmacMd5_96Null", "hmac-md5-96", "null")
    HmacSha256_128Null = MockTransform("HmacSha256_128Null", "hmac-sha-256-128", "null")
    HmacSha1_96AesCbc128 = MockTransform("HmacSha1_96AesCbc128", "hmac-sha-1-96", "aes-cbc")
    HmacMd5_96AesCbc128 = MockTransform("HmacMd5_96AesCbc128", "hmac-md5-96", "aes-cbc")
    HmacSha256_128AesCbc128 = MockTransform(
        "HmacSha256_128AesCbc128", "hmac-sha-256-128", "aes-cbc"
    )


class MockAuthVectorHandle:
    """Mock :class:`AuthVectorHandle` — opaque CK/IK container.

    The bytes are not exposed to Python in the real binding; the mock
    keeps them accessible via ``_ck``/``_ik`` for tests, but treats them
    as consumed after one ``allocate``.
    """

    def __init__(self, ck: bytes = b"\x01" * 16, ik: bytes = b"\x02" * 16) -> None:
        self._ck = ck
        self._ik = ik
        self._consumed = False

    def _take(self) -> tuple[bytes, bytes]:
        if self._consumed:
            raise ValueError("AuthVectorHandle already consumed")
        self._consumed = True
        return (self._ck, self._ik)

    def __repr__(self) -> str:
        return ("AuthVectorHandle(<consumed>)" if self._consumed
                else "AuthVectorHandle(<128-bit CK + 128-bit IK>)")


class MockSAHandle:
    """Mock :class:`SAHandle` — read-only view of an active SA returned by
    ``request.matched_sa``.  Tests can construct one directly and assign
    it to ``request._matched_sa``.

    ``impi`` is a test double for what the engine keeps on the SA but does not
    expose to scripts: the private identity (the ``Authorization`` username of
    the REGISTER whose challenge keyed the SA).  :meth:`MockAuth.stamp_integrity_protected`
    reads it the way the engine does; ``None`` never counts as a match.
    """

    def __init__(self, ue_addr: str = "10.0.0.1", pcscf_addr: str = "10.0.0.10",
                 ue_port_c: int = 50000, ue_port_s: int = 50001,
                 pcscf_port_c: int = 5064, pcscf_port_s: int = 5066,
                 spi_uc: int = 1000, spi_us: int = 1001,
                 spi_pc: int = 10000, spi_ps: int = 10001,
                 alg: str = "HMAC-SHA-1-96", ealg: str = "NULL",
                 protocol: str = "udp", impi: Optional[str] = None) -> None:
        self.impi = impi
        self.ue_addr = ue_addr
        self.pcscf_addr = pcscf_addr
        self.ue_port_c = ue_port_c
        self.ue_port_s = ue_port_s
        self.pcscf_port_c = pcscf_port_c
        self.pcscf_port_s = pcscf_port_s
        self.spi_uc = spi_uc
        self.spi_us = spi_us
        self.spi_pc = spi_pc
        self.spi_ps = spi_ps
        self.alg = alg
        self.ealg = ealg
        self.protocol = protocol

    def __repr__(self) -> str:
        return (f"SAHandle(ue={self.ue_addr}:{self.ue_port_c}, "
                f"pcscf={self.pcscf_addr}:{self.pcscf_port_c}, "
                f"spi_pc={self.spi_pc}, spi_ps={self.spi_ps}, "
                f"alg={self.alg!r}, ealg={self.ealg!r}, "
                f"protocol={self.protocol!r})")


class MockSecurityServerParams:
    """Mock :class:`SecurityServerParams`."""

    def __init__(self, mechanism: str, alg: str, ealg: str,
                 spi_c: int, spi_s: int, port_c: int, port_s: int,
                 protocol: str = "udp") -> None:
        self.mechanism = mechanism
        self.alg = alg
        self.ealg = ealg
        self.spi_c = spi_c
        self.spi_s = spi_s
        self.port_c = port_c
        self.port_s = port_s
        # Lower-case transport the SA pair is pinned to, "udp" or "tcp".
        # Informational: siphon's Security-Server carries no transport
        # `protocol=` parameter for any SA, since no sec-agree spec defines one
        # (RFC 3329 §2.2 and Appendix A, TS 33.203 Annex H) and one pair carries
        # UDP and TCP alike (TS 33.203 §6.3, §7.1).  Mirrors the value passed to
        # ipsec.allocate(...).
        self.protocol = protocol

    def __repr__(self) -> str:
        return (f"SecurityServerParams(mechanism={self.mechanism!r}, "
                f"alg={self.alg!r}, ealg={self.ealg!r}, "
                f"spi_c={self.spi_c}, spi_s={self.spi_s}, "
                f"port_c={self.port_c}, port_s={self.port_s}, "
                f"protocol={self.protocol!r})")


class MockPendingSA:
    """Mock :class:`PendingSA`."""

    _next_spi = 10000

    def __init__(self, transform: MockTransform, offer: MockSecurityOffer,
                 pcscf_port_c: int, pcscf_port_s: int,
                 expires_secs: Optional[int] = None,
                 protocol: str = "udp") -> None:
        cls = type(self)
        spi_pc = cls._next_spi
        cls._next_spi += 1
        spi_ps = cls._next_spi
        cls._next_spi += 1
        self._params = MockSecurityServerParams(
            mechanism="ipsec-3gpp",
            alg=transform.alg,
            ealg=transform.ealg,
            spi_c=spi_pc,
            spi_s=spi_ps,
            port_c=pcscf_port_c,
            port_s=pcscf_port_s,
            protocol=protocol,
        )
        self._offer = offer
        self.expires_secs = expires_secs
        self.protocol = protocol
        self.is_active = False
        self.is_cleaned = False

    def security_server_params(self) -> MockSecurityServerParams:
        return self._params

    def activate(self, *, hard_lifetime_secs: Optional[int] = None) -> None:
        """Mark the SA pair active.

        On a re-authentication siphon keeps sending over the UE's set in
        use until the 200 to the REGISTER that came over this pair leaves:
        that 200, and what follows, go over this pair (TS 24.229 clause
        5.2.2.2). The dispatcher does the switch, whether or not this is
        called.

        ``hard_lifetime_secs`` (optional) re-pins the kernel
        hard-lifetime on all four SAs of the pair via ``XFRM_MSG_UPDSA``,
        without rekeying or disturbing selectors / SPIs.  Use on the
        path that processes the 200 OK to the auth REGISTER to tighten
        the SA expiry from the placeholder value installed at
        allocation time (typically the UE's ``Expires:`` ask) to the
        actual grant from the registrar of record (3GPP TS 33.203 §7.4
        — IPsec SA lifetime tracks SIP registration lifetime).

        ``None`` (default) preserves the original metadata-only
        transition.

        When a newer challenge replaced this pair on the UE's protected
        client port, siphon does nothing in the kernel: the newer pair is
        not re-pinned or superseded through this one.

        In the mock, this only updates ``self.expires_secs`` so tests
        can assert the script wired the grant through correctly.
        """
        if self.is_cleaned:
            raise ValueError("PendingSA already cleaned up")
        self.is_active = True
        if hard_lifetime_secs is not None:
            self.expires_secs = hard_lifetime_secs

    async def cleanup(self) -> None:
        """Tear down this pair's four XFRM states and policies.

        Only this pair, named by its own SPIs: when a retransmitted
        REGISTER was challenged again, the newer pair that replaced this
        one on the UE's protected client port is left alone (3GPP TS
        33.203 clause 7.4).  Idempotent.  ``ipsec.stash`` runs it on a
        stashed entry that expires or is displaced.
        """
        self.is_cleaned = True
        self.is_active = False

    async def refresh(self, av_new: MockAuthVectorHandle) -> None:
        """Re-key the pair with a new authentication vector.

        Raises ``ValueError`` when the PendingSA was cleaned up, or when
        a newer challenge replaced its pair on the UE's protected client
        port (siphon only; the mock does not model replacement).
        """
        if self.is_cleaned:
            raise ValueError("PendingSA already cleaned up")
        av_new._take()  # consume the new AV

    def __repr__(self) -> str:
        state = ("Cleaned" if self.is_cleaned
                 else "Active" if self.is_active else "Pending")
        return f"PendingSA(state={state}, spi_pc={self._params.spi_c})"


class MockIpsec:
    """Mock :class:`Ipsec` namespace."""

    Transform = _TransformEnum

    @staticmethod
    def on_restored_binding_dropped(fn: Callable) -> Callable:
        """Register a handler for the bindings a restart dropped.

        siphon calls it once per binding that was restored from the backend but
        dropped at startup because its IPsec security associations did not
        survive the restart, as ``handler(aor, contact, owned_elsewhere)``:
        ``contact`` is the ``Contact`` as restored (``contact.received`` is the
        UE address it registered from) and ``owned_elsewhere`` is True when
        another instance accepted that REGISTER. Called once the script is
        loaded. A P-CSCF starts P-CSCF restoration for each
        (``sbi.pcscf_restoration``, TS 23.380 clause 5). Keep it short and hand
        the work to a task::

            @ipsec.on_restored_binding_dropped
            def dropped(aor, contact, owned_elsewhere):
                if not owned_elsewhere:
                    queue.put_nowait(contact.received)

        In the mock, fire it with ``drop_restored_binding``.
        """
        is_async = asyncio.iscoroutinefunction(fn)
        _registry.register("ipsec.on_restored_binding_dropped", None, fn, is_async)
        return fn

    def drop_restored_binding(self, aor: str, contact: Any, owned_elsewhere: bool = False) -> None:
        """Test helper: act as a restart that dropped ``contact`` of ``aor``,
        calling every ``@ipsec.on_restored_binding_dropped`` handler."""
        for _, fn, is_async, _meta in _registry.handlers.get("ipsec.on_restored_binding_dropped", []):
            if is_async:
                _run_async(fn(aor, contact, owned_elsewhere))
            else:
                fn(aor, contact, owned_elsewhere)

    def __init__(self) -> None:
        #: First configured protected client port (``ipsec.pcscf_port_c``).
        #: A pair's own is ``SecurityServerParams.port_c``.
        self.pcscf_port_c = 5064
        self._pcscf_ports_c: Optional[list[int]] = None
        self.pcscf_port_s = 5066
        # Per-family P-CSCF local address (dual-stack).  Both present by default
        # so a correctly-configured P-CSCF allocates for either family; set one
        # to ``None`` to model a single-stack P-CSCF and exercise the
        # family-mismatch error (see ``set_pcscf_families``).
        self.pcscf_addr_v4: Optional[str] = "10.0.0.10"
        self.pcscf_addr_v6: Optional[str] = "2001:db8::10"
        self._stash: dict[str, MockPendingSA] = {}
        self._allocate_should_fail: Optional[type[BaseException]] = None
        self._allocate_failure_message = "mock allocate failure"
        self._allocated: list[MockPendingSA] = []
        #: Every ``delete()`` call, as ``(ue_addr, ue_port_c, delay_secs)``.
        self.deleted: list[tuple[str, Optional[int], float]] = []

    @property
    def pcscf_ports_c(self) -> list[int]:
        """Every configured P-CSCF protected client port, in order.

        ``ipsec.pcscf_port_c`` in ``siphon.yaml`` takes one port or a list.
        Each new SA pair takes the first port no other live pair of the same
        UE holds, so an authenticated re-registration changes port_pc (3GPP
        TS 33.203 §7.4.0); another UE may hold the same port.  Advertise the
        pair's own as ``port-c``::

            p = pending.security_server_params()
            reply.set_header("Security-Server", f"...; port-c={p.port_c}; port-s={p.port_s}")

        In the mock, assign a list to model a pool; ``pcscf_port_c`` follows
        its first entry.
        """
        return list(self._pcscf_ports_c or [self.pcscf_port_c])

    @pcscf_ports_c.setter
    def pcscf_ports_c(self, ports: list[int]) -> None:
        if not ports:
            raise ValueError("ipsec.pcscf_port_c names no port")
        self._pcscf_ports_c = list(ports)
        self.pcscf_port_c = ports[0]

    def _pick_port_c(self, ue_addr: str) -> int:
        """The client port a new pair of ``ue_addr`` takes (mirrors the engine)."""
        ports = self.pcscf_ports_c
        held = [p for p in self._allocated
                if not p.is_cleaned and p._offer.ue_addr == ue_addr]
        for port in ports:
            if not any(p._params.port_c == port for p in held):
                return port
        for port in ports:
            if not any(p._params.port_c == port and p.is_active for p in held):
                return port
        return held[0]._params.port_c if held else ports[0]

    @property
    def stash_size(self) -> int:
        return len(self._stash)

    @property
    def active_count(self) -> int:
        return sum(1 for p in self._stash.values() if p.is_active)

    async def allocate(self, av: MockAuthVectorHandle, offer: MockSecurityOffer,
                       transform: MockTransform,
                       expires_secs: Optional[int] = None,
                       protocol: Optional[str] = None) -> MockPendingSA:
        if not transform.compatible_with(offer):
            raise ValueError(
                f"transform {transform!r} not compatible with offer alg={offer.alg!r}"
                f" ealg={offer.ealg!r}"
            )
        # Same validation as the Rust binding so scripts fail identically
        # in unit tests.
        #
        # ``protocol=None`` (default) installs an XFRM selector covering
        # both ESP-over-UDP and ESP-over-TCP under one SPI pair, as
        # 3GPP TS 33.203 requires: the SA pairs are "all shared by TCP and
        # UDP" (§6.3) and "The transport protocol selector shall allow UDP
        # and TCP." (§7.1).
        # The ``protocol`` on the resulting :class:`SecurityServerParams`
        # reports what the SA covers, so the multi-protocol default reports
        # ``"any"`` — the same vocabulary :attr:`SAHandle.protocol` uses.
        # It is informational either way: siphon's Security-Server carries no
        # transport ``protocol=`` parameter for any SA, since no sec-agree spec
        # defines one (RFC 3329 §2.2 and Appendix A, TS 33.203 Annex H) and
        # TS 33.203 §6.3 / §7.1 have the SAs carry UDP and TCP alike.
        #
        # Explicit ``"udp"``/``"tcp"``/``"any"`` pin the selector to
        # that one inner protocol (single-transport deployments, tests).
        if protocol is None:
            sa_protocol = "any"
            params_protocol = "any"
        else:
            proto_lower = protocol.lower()
            if proto_lower not in ("udp", "tcp", "any"):
                raise ValueError(
                    f"protocol must be 'udp', 'tcp', 'any', or None, got {protocol!r}"
                )
            sa_protocol = proto_lower
            params_protocol = proto_lower
        av._take()  # raises ValueError if already consumed
        # Family-matched P-CSCF address (mirrors the Rust binding, which
        # consumes ``av`` before this check): the SA's P-CSCF side must be the
        # same family as the UE, so a UE whose family has no configured P-CSCF
        # listener raises rather than installing a dead mixed-family selector
        # (both SA addresses are those of the initial REGISTER's IP header,
        # 3GPP TS 33.203 §7.1).
        ue_is_v6 = ":" in offer.ue_addr
        if (self.pcscf_addr_v6 if ue_is_v6 else self.pcscf_addr_v4) is None:
            family = "IPv6" if ue_is_v6 else "IPv4"
            raise ValueError(
                f"no {family} P-CSCF listener configured for {family} UE "
                f"{offer.ue_addr}; cannot build a same-family IPsec SA selector "
                f"(3GPP TS 33.203 §7.1)"
            )
        if self._allocate_should_fail is not None:
            raise self._allocate_should_fail(self._allocate_failure_message)
        pending = MockPendingSA(
            transform, offer, self._pick_port_c(offer.ue_addr), self.pcscf_port_s,
            expires_secs=expires_secs, protocol=params_protocol,
        )
        # Surface the *internal* SA selector mode for tests that want
        # to assert multi-protocol installation specifically.  Not on
        # the Rust binding (use SAHandle.protocol for that).
        pending.sa_protocol = sa_protocol  # type: ignore[attr-defined]
        self._allocated.append(pending)
        return pending

    async def delete(self, ue_addr: str, ue_port_c: Optional[int] = None, *,
                     delay_secs: float = 0.0) -> int:
        """Delete the security associations of the UE at ``ue_addr``.

        The pair whose UE client port is ``ue_port_c``, or every pair of the
        UE when it is ``None``, goes with the stream connections between the
        protected ports and the UE's.  Returns how many pairs were deleted,
        or with ``delay_secs`` how many were scheduled.

        siphon already does this itself (3GPP TS 33.203 clause 7.4.2a, TS
        24.229 clauses 5.2.5.1 and 5.2.5.2): once the server transaction of
        a 2xx to a de-REGISTER that removed the UE's last binding is over,
        and on the sweep after the registrar loses the last binding that
        was registered over a pair (a script removing it on a reg-event
        NOTIFY, or its expiry), 32 s on.  Call this for what siphon cannot
        see.  ``delay_secs`` keeps the pair that long first, so the NOTIFY
        of a network-initiated de-registration still reaches the UE.

        Example::

            await ipsec.delete(request.source_ip, request.source_port,
                               delay_secs=5)

        In the mock, matching pairs from ``allocate()`` are marked cleaned
        (immediately, whatever the delay) and the call is recorded in
        :attr:`deleted`.

        Raises:
            ValueError: ``ue_addr`` is not an IP literal, or ``delay_secs``
                is negative or not finite.
        """
        import ipaddress
        import math
        try:
            ipaddress.ip_address(ue_addr)
        except ValueError as error:
            raise ValueError(f"ue_addr {ue_addr!r} is not a valid IP: {error}") from None
        if not math.isfinite(delay_secs) or delay_secs < 0:
            raise ValueError(f"delay_secs {delay_secs} is not a duration")
        self.deleted.append((ue_addr, ue_port_c, float(delay_secs)))
        matched = [
            pending for pending in self._allocated
            if not pending.is_cleaned
            and pending._offer.ue_addr == ue_addr
            and (ue_port_c is None or pending._offer.port_c == ue_port_c)
        ]
        for pending in matched:
            pending.is_cleaned = True
            pending.is_active = False
        return len(matched)

    def stash(self, call_id: str, pending: MockPendingSA) -> None:
        self._stash[call_id] = pending

    def unstash(self, call_id: str) -> Optional[MockPendingSA]:
        return self._stash.pop(call_id, None)

    # -- Test helpers -------------------------------------------------------

    def set_allocate_failure(self, exc_type: Optional[type[BaseException]],
                             message: str = "mock allocate failure") -> None:
        """Configure the next ``allocate()`` call to raise ``exc_type``.

        Pass ``None`` to clear and let ``allocate`` succeed again.
        """
        self._allocate_should_fail = exc_type
        self._allocate_failure_message = message

    def set_pcscf_families(self, v4: bool = True, v6: bool = True) -> None:
        """Model which address families this P-CSCF has a listener for.

        Both default to available.  Set one to ``False`` to model a
        single-stack P-CSCF so ``allocate()`` raises for a UE of the missing
        family, exactly as the Rust binding does.
        """
        self.pcscf_addr_v4 = "10.0.0.10" if v4 else None
        self.pcscf_addr_v6 = "2001:db8::10" if v6 else None

    def clear(self) -> None:
        self._stash.clear()
        self._allocated.clear()
        self.deleted.clear()
        self._allocate_should_fail = None
        self.pcscf_addr_v4 = "10.0.0.10"
        self.pcscf_addr_v6 = "2001:db8::10"
        self.pcscf_port_c = 5064
        self._pcscf_ports_c = None
        MockPendingSA._next_spi = 10000


_ipsec = MockIpsec()


# ---------------------------------------------------------------------------
# STIR/SHAKEN namespace (RFC 8224/8225/8226, ATIS-1000074)
# ---------------------------------------------------------------------------

class MockStirResult:
    """Result of :meth:`MockStir.verify` — mirrors the Rust ``StirResult``.

    Attributes:
        verstat: ``"TN-Validation-Passed"`` | ``"TN-Validation-Failed"`` |
            ``"No-TN-Validation"`` (ATIS-1000074 §5.3.1).
        passed: ``True`` only when the SHAKEN PASSporT validated end to end.
        attestation: ``"A"`` / ``"B"`` / ``"C"`` from the SHAKEN PASSporT.
        origid: ``origid`` (UUID) from the SHAKEN PASSporT.
        orig_tn: originating TN from the SHAKEN PASSporT.
        reason: human-readable diagnostic / failure cause.
        passports: decoded PASSporT claim dicts.
    """

    def __init__(
        self,
        verstat: str = "No-TN-Validation",
        passed: bool = False,
        attestation: Optional[str] = None,
        origid: Optional[str] = None,
        orig_tn: Optional[str] = None,
        reason: str = "",
        passports: Optional[list[dict[str, Any]]] = None,
    ) -> None:
        self.verstat = verstat
        self.passed = passed
        self.attestation = attestation
        self.origid = origid
        self.orig_tn = orig_tn
        self.reason = reason
        self._passports = passports or []

    @property
    def passports(self) -> list[dict[str, Any]]:
        """Decoded claim sets of every PASSporT that parsed."""
        return list(self._passports)

    def __repr__(self) -> str:
        return (
            f"StirResult(verstat={self.verstat!r}, passed={self.passed}, "
            f"attestation={self.attestation!r}, reason={self.reason!r})"
        )


class MockStir:
    """Mock ``stir`` namespace — STIR/SHAKEN signing and verification.

    Scripts use::

        from siphon import stir

        @proxy.on_request("INVITE")
        def on_invite(request):
            origid = stir.sign(request, attestation="A")   # add Identity header
            request.relay()

        @proxy.on_request("INVITE")
        def verify_inbound(request):
            result = stir.verify(request)
            if result.verstat == "TN-Validation-Failed":
                request.reply(438, "Invalid Identity Header")
                return
            stir.apply_verstat(request, result)
            request.relay()

    Test helpers: set :attr:`signing_enabled` / :attr:`verification_enabled`
    to simulate config; call :meth:`set_verify_result` to pin the next
    :meth:`verify` outcome; inspect :attr:`signed` / :attr:`applied_verstats`.
    """

    def __init__(self) -> None:
        self.signing_enabled: bool = True
        self.verification_enabled: bool = True
        self._next_result: Optional[MockStirResult] = None
        self.signed: list[dict[str, Any]] = []
        self.applied_verstats: list[str] = []

    @staticmethod
    def _uri_user(uri: Any) -> Optional[str]:
        return getattr(uri, "user", None) if uri is not None else None

    def sign(
        self,
        request: Any,
        attestation: str = "A",
        origid: Optional[str] = None,
        orig_tn: Optional[str] = None,
        dest_tn: Optional[str] = None,
    ) -> str:
        """Build a SHAKEN ``Identity`` header and add it to ``request``.

        Args:
            request: The outbound SIP request.
            attestation: ``"A"`` / ``"B"`` / ``"C"`` (full / partial / gateway).
            origid: UUID origin identifier; a fresh v4 is generated if ``None``.
            orig_tn: Originating TN; defaults to the From user part.
            dest_tn: Destination TN; defaults to the To / R-URI user part.

        Returns:
            The ``origid`` used.

        Raises:
            RuntimeError: if signing is not configured.
            ValueError: if the orig/dest TN cannot be determined.
        """
        if not self.signing_enabled:
            raise RuntimeError("STIR signing is not configured")
        if attestation.upper() not in ("A", "B", "C"):
            raise ValueError(f"invalid attestation level {attestation!r}")
        orig = orig_tn or self._uri_user(getattr(request, "from_uri", None))
        dest = dest_tn or self._uri_user(getattr(request, "to_uri", None)) \
            or self._uri_user(getattr(request, "ruri", None))
        if not orig:
            raise ValueError("could not determine originating TN (pass orig_tn=)")
        if not dest:
            raise ValueError("could not determine destination TN (pass dest_tn=)")
        used_origid = origid or str(uuid.uuid4())
        # A structurally-valid-looking (but mock) Identity header value.
        header = (
            "eyJtb2NrIjoiaGVhZGVyIn0.eyJtb2NrIjoiY2xhaW1zIn0.bW9ja3NpZw"
            ";info=<https://mock.invalid/sti.pem>;alg=ES256;ppt=shaken"
        )
        request.set_header("Identity", header)
        self.signed.append(
            {
                "attestation": attestation.upper(),
                "origid": used_origid,
                "orig_tn": orig,
                "dest_tn": dest,
                "ppt": "shaken",
            }
        )
        return used_origid

    def sign_div(
        self,
        request: Any,
        orig_tn: Optional[str] = None,
        dest_tn: Optional[str] = None,
        div_tn: Optional[str] = None,
    ) -> None:
        """Build a diverted-call (``div``) ``Identity`` header (RFC 8946).

        Args:
            request: The outbound (retargeted) SIP request.
            orig_tn: Originating TN; defaults to the From user part.
            dest_tn: New destination TN; defaults to the To / R-URI user part.
            div_tn: Diverting TN; defaults to the History-Info / Diversion user.
        """
        if not self.signing_enabled:
            raise RuntimeError("STIR signing is not configured")
        orig = orig_tn or self._uri_user(getattr(request, "from_uri", None))
        dest = dest_tn or self._uri_user(getattr(request, "to_uri", None)) \
            or self._uri_user(getattr(request, "ruri", None))
        if not orig:
            raise ValueError("could not determine originating TN")
        if not dest:
            raise ValueError("could not determine destination TN")
        if not div_tn:
            raise ValueError("could not determine diverting TN (pass div_tn=)")
        request.set_header("Identity", (
            "eyJtb2NrIjoiZGl2In0.eyJtb2NrIjoiZGl2In0.bW9ja2Rpdg"
            ";info=<https://mock.invalid/sti.pem>;alg=ES256;ppt=div"
        ))
        self.signed.append(
            {"orig_tn": orig, "dest_tn": dest, "div_tn": div_tn, "ppt": "div"}
        )

    def verify(self, request: Any) -> MockStirResult:
        """Verify the ``Identity`` header(s) on ``request``.

        Returns a :class:`MockStirResult`. By default returns a passing result
        when an ``Identity`` header is present, else ``No-TN-Validation``;
        override with :meth:`set_verify_result`.

        Raises:
            RuntimeError: if verification is not configured.
        """
        if not self.verification_enabled:
            raise RuntimeError("STIR verification is not configured")
        if self._next_result is not None:
            return self._next_result
        if request.get_header("Identity"):
            orig = self._uri_user(getattr(request, "from_uri", None))
            return MockStirResult(
                verstat="TN-Validation-Passed",
                passed=True,
                attestation="A",
                orig_tn=orig,
                reason="ok",
            )
        return MockStirResult(
            verstat="No-TN-Validation",
            passed=False,
            reason="no Identity header present",
        )

    def apply_verstat(self, request: Any, result: MockStirResult) -> None:
        """Stamp the ``verstat`` parameter onto the asserted identity
        (P-Asserted-Identity if present, else From) per ATIS-1000074 §5.3.1."""
        self.applied_verstats.append(result.verstat)

    # -- Test helpers -------------------------------------------------------

    def set_verify_result(
        self,
        verstat: str = "TN-Validation-Passed",
        passed: bool = True,
        attestation: Optional[str] = None,
        origid: Optional[str] = None,
        orig_tn: Optional[str] = None,
        reason: str = "ok",
        passports: Optional[list[dict[str, Any]]] = None,
    ) -> None:
        """Pin the result returned by the next :meth:`verify` call(s)."""
        self._next_result = MockStirResult(
            verstat, passed, attestation, origid, orig_tn, reason, passports
        )

    def clear(self) -> None:
        self._next_result = None
        self.signed.clear()
        self.applied_verstats.clear()
        self.signing_enabled = True
        self.verification_enabled = True


_stir = MockStir()


# ---------------------------------------------------------------------------
# SDP namespace
# ---------------------------------------------------------------------------

from siphon_sdk.sdp import MockSdpNamespace

_sdp = MockSdpNamespace()


# ---------------------------------------------------------------------------
# numbers namespace — E.164 identity normalization
# ---------------------------------------------------------------------------

from siphon_sdk.numbers import MockNumbersNamespace

_numbers = MockNumbersNamespace()


# ---------------------------------------------------------------------------
# tasks namespace: several awaitables of one handler at the same time
# ---------------------------------------------------------------------------

from siphon_sdk.tasks import MockTasksNamespace

_tasks = MockTasksNamespace()


# ---------------------------------------------------------------------------
# config namespace: operator-supplied script configuration (script_config:)
# ---------------------------------------------------------------------------

class MockScriptConfig:
    """Mock ``config`` namespace: read access to the ``script_config:`` document.

    ``script_config:`` in ``siphon.yaml`` holds the tables a script walks
    (routes, rule lists, policy), either inline or as the path of a YAML file
    that siphon watches and reloads. The script reads it at the moment it needs
    a value, so a reload is seen by the next call::

        from siphon import b2bua, config

        @b2bua.on_invite
        def route(call):
            number = call.ruri.user
            gateway = config.require("routes.default")
            # Longest prefix first, one narrow lookup per length.
            for length in range(len(number), 0, -1):
                found = config.get("routes.by_prefix." + number[:length])
                if found is not None:
                    gateway = found
                    break
            call.dial(f"sip:{number}@{gateway}")

    Every call returns a new copy: changing what you were handed changes
    nothing for the next caller. The copy costs as much as the value is large,
    so on a per-message path ask for the narrowest key rather than the whole
    document, and key a table that grows (``by_prefix: {"+1555": ...}``)
    instead of walking a list of its rows.

    In a test, hand the mock the document the script should see::

        mock_module.get_script_config().set({
            "routes": {"default": "gateway-a.example.com", "by_prefix": {}},
        })
    """

    def __init__(self) -> None:
        self._document: dict = {}

    def set(self, document: dict) -> None:
        """Test helper: replace the document, as a reload of the file would.

        Args:
            document: The new top-level mapping, as plain data.

        Raises:
            TypeError: ``document`` is not a ``dict``.
        """
        if not isinstance(document, dict):
            raise TypeError("script_config: the top level must be a mapping")
        self._document = self._copy(document)

    def clear(self) -> None:
        """Test helper: back to an empty document."""
        self._document = {}

    def get(self, key: str, default: Any = None) -> Any:
        """Return the value at ``key``, or ``default`` when it is not set.

        Args:
            key: A dotted path into the document, e.g. ``"routes.default"``.
                Each segment is a mapping key or a zero-based sequence index;
                a mapping key written as an integer in YAML (``31: nl``) is
                matched by the segment ``31``. ``""`` is the whole document.
                A key that itself contains a dot cannot be named this way:
                fetch its parent and index that.
            default: Returned when the path does not resolve.

        Returns:
            Plain data (``dict``, ``list``, ``str``, ``int``, ``float``,
            ``bool`` or ``None``) as a new copy on every call. A key that is
            set to ``null`` returns ``None``, not ``default``.

        Example::

            gateway = config.get("routes.default.gateway", "carrier-a")
        """
        try:
            return self._copy(self._lookup(key))
        except LookupError:
            return default

    def require(self, key: str) -> Any:
        """Return the value at ``key``, or raise when it is not set.

        Args:
            key: A dotted path into the document, as for :meth:`get`.

        Returns:
            The value, as a new copy on every call.

        Raises:
            LookupError: The path does not resolve, or resolves to ``null``.
                The message names the key and the segment it stopped at.

        Example::

            prefixes = config.require("routes.prefixes")
        """
        value = self._lookup(key)
        if value is None:
            raise LookupError(f'script_config key "{key}" is set to null')
        return self._copy(value)

    def _lookup(self, key: str) -> Any:
        current: Any = self._document
        if key == "":
            return current
        consumed: list[str] = []
        for segment in key.split("."):
            parent = ".".join(consumed)
            found = False
            if isinstance(current, dict):
                if segment in current:
                    current, found = current[segment], True
                elif re.fullmatch(r"-?[0-9]+", segment) and int(segment) in current:
                    current, found = current[int(segment)], True
            elif isinstance(current, list):
                if segment.isascii() and segment.isdigit() and int(segment) < len(current):
                    current, found = current[int(segment)], True
            else:
                raise LookupError(
                    f'script_config key "{key}" is not set '
                    f'("{parent}" is {self._describe(current)}, not a mapping or a sequence)'
                )
            if not found:
                where = f'under "{parent}"' if parent else "at the top level"
                raise LookupError(
                    f'script_config key "{key}" is not set (no "{segment}" {where})'
                )
            consumed.append(segment)
        return current

    @staticmethod
    def _describe(value: Any) -> str:
        if value is None:
            return "null"
        if isinstance(value, bool):
            return "a boolean"
        if isinstance(value, (int, float)):
            return "a number"
        return "a string"

    @classmethod
    def _copy(cls, value: Any) -> Any:
        if isinstance(value, dict):
            return {key: cls._copy(child) for key, child in value.items()}
        if isinstance(value, (list, tuple)):
            return [cls._copy(child) for child in value]
        return value


_script_config = MockScriptConfig()


# ---------------------------------------------------------------------------
# QoS namespace — SDP → IPFilterRule helper
# ---------------------------------------------------------------------------

class MockQos:
    """Mock ``qos`` namespace — turns SDP offer/answer pairs into the
    ``media_components`` structure consumed by ``diameter.rx_aar`` and
    ``sbi.create_session``.

    The mock parses SDP just enough to produce the same
    ``media_components`` list siphon does: one entry per ``m=`` line with
    RTP + RTCP sub-components, ``a=rtcp-mux`` in offer and answer
    collapsing RTCP into the RTP one, and the Flow-Status of TS 29.213
    table 6.2.1 named on every entry.

    Example::

        from siphon import qos, diameter

        components = qos.media_flows_from_sdp(
            offer=request.body, answer=reply.body, direction="orig",
        )
        await diameter.rx_aar(framed_ip=request.source_ip, media_components=components)
    """

    def media_flows_from_sdp(self, *, offer: Any, answer: Any,
                             direction: str = "orig") -> list[dict]:
        """Translate an SDP offer/answer pair into a ``media_components`` list.

        Args:
            offer: the original (offer) SDP — ``str``, ``bytes``, or a
                Request/Reply/Call mock with a ``body`` attribute.
            answer: the answer SDP (typically post ``rtpengine.answer()``).
            direction: ``"orig"`` (UE is offerer — UE addr from ``offer``,
                remote from ``answer``) or ``"term"`` (UE is answerer —
                addresses flipped).

        Returns:
            list[dict]: one entry per ``m=`` line.  ``number`` is the ordinal
            of the ``m=`` line, so a line keeps its number when an earlier
            one is disabled.

        Every entry names ``flow_status``, derived per TS 29.213 table 6.2.1
        from the offer and the answer (NOTE 5: the answer's port and
        direction, but ``a=inactive`` in the offer wins; a media line
        without a direction attribute takes the session-level one):

        - ``"removed"``: port ``0`` in the offer or the answer.  The entry
          has no flows.
        - ``"enabled"``: TCP transport (``TCP``, ``TCP/MSRP``,
          ``UDP/DTLS/SCTP``), ``a=rtcp-mux`` in offer and answer, or
          ``a=sendrecv`` / no direction attribute.
        - ``"disabled"``: ``a=inactive``.
        - ``"enabled-up"`` / ``"enabled-down"``: ``a=sendonly`` /
          ``a=recvonly``, read from the side of the SDP that carries it
          (``sendonly`` in the UE's SDP is uplink, in the network's SDP
          downlink; ``recvonly`` the other way round).

        ``"enabled"`` is named, not left out: on an update an absent
        Flow-Status means "unchanged" (TS 29.214 §5.3.16).

        Each sub-component carries two descriptions, uplink first
        (TS 29.214 clause 5.3.8: ``in`` is the uplink flow, ``out`` the
        downlink flow; the UE is the source of ``in`` and the destination
        of ``out``)::

            permit in  <proto> from <UE> <port> to <remote> <port>
            permit out <proto> from <remote> <port> to <UE> <port>
        """
        if direction not in ("orig", "term", "originating", "terminating"):
            raise ValueError(
                f"direction must be 'orig' or 'term', got {direction!r}"
            )

        offer_sdp = _MiniSdp(_extract_sdp_text(offer))
        answer_sdp = _MiniSdp(_extract_sdp_text(answer))

        if len(offer_sdp.media) != len(answer_sdp.media):
            raise ValueError(
                f"offer/answer m= section count mismatch: "
                f"offer={len(offer_sdp.media)} answer={len(answer_sdp.media)}"
            )

        results: list[dict] = []
        for component_number, (offer_m, answer_m) in enumerate(
                zip(offer_sdp.media, answer_sdp.media), start=1):
            status = _table_flow_status(offer_sdp, offer_m, answer_sdp,
                                        answer_m, direction)
            if status == "removed":
                results.append({
                    "number": component_number,
                    "media_type": _media_type_alias(offer_m.media_type),
                    "flow_status": status,
                    "flows": [],
                })
                continue

            offer_ip = offer_m.connection_ip or offer_sdp.connection_ip
            answer_ip = answer_m.connection_ip or answer_sdp.connection_ip
            if offer_ip is None or answer_ip is None:
                raise ValueError(
                    f"m={offer_m.media_type} {offer_m.port} missing connection address"
                )

            if direction in ("orig", "originating"):
                ue_ip, ue_port = offer_ip, offer_m.port
                remote_ip, remote_port = answer_ip, answer_m.port
                ue_media, remote_media = offer_m, answer_m
            else:
                ue_ip, ue_port = answer_ip, answer_m.port
                remote_ip, remote_port = offer_ip, offer_m.port
                ue_media, remote_media = answer_m, offer_m

            proto = _ip_proto(offer_m.protocol)

            component: dict = {
                "number": component_number,
                "media_type": _media_type_alias(offer_m.media_type),
                "flow_status": status,
                "flows": [
                    {
                        "number": 1,
                        "descriptions": [
                            f"permit in {proto} from {ue_ip} {ue_port} to {remote_ip} {remote_port}",
                            f"permit out {proto} from {remote_ip} {remote_port} to {ue_ip} {ue_port}",
                        ],
                    },
                ],
            }

            mux_agreed = "rtcp-mux" in ue_media.flags and "rtcp-mux" in remote_media.flags
            if not mux_agreed:
                ue_rtcp = ue_media.rtcp_port or ue_port + 1
                remote_rtcp = remote_media.rtcp_port or remote_port + 1
                component["flows"].append({
                    "number": 2,
                    "usage": "rtcp",
                    "descriptions": [
                        f"permit in {proto} from {ue_ip} {ue_rtcp} to {remote_ip} {remote_rtcp}",
                        f"permit out {proto} from {remote_ip} {remote_rtcp} to {ue_ip} {ue_rtcp}",
                    ],
                })

            results.append(component)

        return results


def _extract_sdp_text(source) -> str:
    if isinstance(source, str):
        return source
    if isinstance(source, (bytes, bytearray)):
        return bytes(source).decode("utf-8", errors="replace")
    # Mock Request/Reply/Call: pull `body` attribute.
    body = getattr(source, "body", None)
    if body is None:
        raise ValueError("source has no SDP body")
    if isinstance(body, (bytes, bytearray)):
        return bytes(body).decode("utf-8", errors="replace")
    return str(body)


class _MiniSdpMedia:
    __slots__ = ("media_type", "port", "protocol", "connection_ip", "flags", "rtcp_port")

    def __init__(self, line: str) -> None:
        parts = line.split()
        # m=audio 50000 RTP/AVP 0 8 97
        self.media_type = parts[0][2:] if parts[0].startswith("m=") else parts[0]
        self.port = int(parts[1]) if len(parts) > 1 else 0
        self.protocol = parts[2] if len(parts) > 2 else "RTP/AVP"
        self.connection_ip: Optional[str] = None
        self.flags: set[str] = set()
        self.rtcp_port: Optional[int] = None


class _MiniSdp:
    """Just enough SDP parsing for the mock helper."""

    def __init__(self, text: str) -> None:
        self.connection_ip: Optional[str] = None
        self.flags: set[str] = set()
        self.media: list[_MiniSdpMedia] = []
        current: Optional[_MiniSdpMedia] = None
        for raw in text.splitlines():
            line = raw.rstrip("\r")
            if line.startswith("m="):
                current = _MiniSdpMedia(line)
                self.media.append(current)
            elif line.startswith("c=") and current is not None:
                current.connection_ip = _parse_c_line(line)
            elif line.startswith("c=") and current is None:
                self.connection_ip = _parse_c_line(line)
            elif line.startswith("a=") and current is None:
                self.flags.add(line[2:].split(":", 1)[0].strip())
            elif line.startswith("a=") and current is not None:
                attr = line[2:]
                if ":" in attr:
                    name, value = attr.split(":", 1)
                    name = name.strip()
                    value = value.strip()
                    if name == "rtcp":
                        token = value.split()[0] if value.split() else ""
                        try:
                            current.rtcp_port = int(token)
                        except ValueError:
                            pass
                    else:
                        current.flags.add(name)
                else:
                    current.flags.add(attr.strip())


def _parse_c_line(line: str) -> Optional[str]:
    # c=IN IP4 10.0.0.1 / c=IN IP6 ::1
    parts = line[2:].split()
    if len(parts) < 3:
        return None
    addr = parts[2].split("/")[0].strip()
    return addr or None


def _ip_proto(sdp_protocol: str) -> int:
    upper = sdp_protocol.upper()
    if upper.startswith("TCP") or "/TCP/" in upper:
        return 6
    if upper.startswith("SCTP") or "/SCTP/" in upper:
        return 132
    return 17


def _media_type_alias(sdp_media_type: str) -> str:
    mapping = {
        "audio": "audio",
        "video": "video",
        "application": "application",
        "text": "text",
        "message": "message",
        "image": "data",
    }
    return mapping.get(sdp_media_type.lower(), "other")


_DIRECTIONS = ("sendrecv", "sendonly", "recvonly", "inactive")


def _media_direction(sdp: _MiniSdp, media: _MiniSdpMedia) -> Optional[str]:
    """The media line's direction attribute, else the session-level one."""
    for flags in (media.flags, sdp.flags):
        for name in _DIRECTIONS:
            if name in flags:
                return name
    return None


def _is_table_tcp_transport(protocol: str) -> bool:
    upper = protocol.upper()
    return upper == "TCP" or upper.startswith("TCP/") or upper == "UDP/DTLS/SCTP"


def _table_flow_status(offer_sdp: _MiniSdp, offer: _MiniSdpMedia,
                       answer_sdp: _MiniSdp, answer: _MiniSdpMedia,
                       direction: str) -> str:
    """Flow-Status per TS 29.213 table 6.2.1, as siphon derives it."""
    if offer.port == 0 or answer.port == 0:
        return "removed"
    if _is_table_tcp_transport(offer.protocol) or _is_table_tcp_transport(answer.protocol):
        return "enabled"
    if "rtcp-mux" in offer.flags and "rtcp-mux" in answer.flags:
        return "enabled"
    if _media_direction(offer_sdp, offer) == "inactive":
        return "disabled"
    answer_is_uplink_sdp = direction in ("term", "terminating")
    attribute = _media_direction(answer_sdp, answer)
    if attribute == "recvonly":
        return "enabled-down" if answer_is_uplink_sdp else "enabled-up"
    if attribute == "sendonly":
        return "enabled-up" if answer_is_uplink_sdp else "enabled-down"
    if attribute == "inactive":
        return "disabled"
    return "enabled"


_qos = MockQos()


# The ``smpp`` namespace is injected at runtime by the siphon-smpp extension
# (a ``siphon-bin --features smpp`` build), not by siphon-sip itself. The mock
# is provided here so SMPP scripts can be tested/authored alongside the SIP
# ones with a single ``pip install siphon-sip``.
_smpp = MockSmpp()

# The ``http`` namespace is injected at runtime by the siphon-http extension
# (a ``siphon-bin`` build with the ``http`` feature). Mocked here so HTTP
# scripts can be tested/authored with a single ``pip install siphon-sip``.
_http = MockHttp()


def install() -> ModuleType:
    """Install the mock ``siphon`` module into ``sys.modules``.

    After calling this, ``from siphon import proxy, registrar, ...`` will
    resolve to the mock objects.  Call this before loading user scripts.

    Returns:
        The mock ``siphon`` module.
    """
    mod = ModuleType("siphon")
    mod.__doc__ = (
        "SIPhon mock module — provides the same API as the Rust-injected "
        "siphon module for testing and LLM script authoring."
    )
    mod.proxy = _proxy  # type: ignore[attr-defined]
    mod.b2bua = _b2bua  # type: ignore[attr-defined]
    mod.registrar = _registrar  # type: ignore[attr-defined]
    mod.auth = _auth  # type: ignore[attr-defined]
    mod.log = _log  # type: ignore[attr-defined]
    mod.cache = _cache  # type: ignore[attr-defined]
    mod.rtpengine = _rtpengine  # type: ignore[attr-defined]
    mod.gateway = _gateway  # type: ignore[attr-defined]
    mod.cdr = _cdr  # type: ignore[attr-defined]
    mod.li = _li  # type: ignore[attr-defined]
    mod.registration = _registration  # type: ignore[attr-defined]
    mod.diameter = _diameter  # type: ignore[attr-defined]
    mod.presence = _presence  # type: ignore[attr-defined]
    mod.srs = _srs  # type: ignore[attr-defined]
    mod.timer = _timer  # type: ignore[attr-defined]
    mod.metrics = _metrics  # type: ignore[attr-defined]
    mod.isc = _isc  # type: ignore[attr-defined]
    mod.sbi = _sbi  # type: ignore[attr-defined]
    mod.ipsec = _ipsec  # type: ignore[attr-defined]
    mod.stir = _stir  # type: ignore[attr-defined]
    mod.sdp = _sdp  # type: ignore[attr-defined]
    mod.numbers = _numbers  # type: ignore[attr-defined]
    mod.tasks = _tasks  # type: ignore[attr-defined]
    mod.qos = _qos  # type: ignore[attr-defined]
    mod.config = _script_config  # type: ignore[attr-defined]
    # LCR namespace (B2BUA-only) + the Route / LcrDecision types (mirrors the
    # Rust module.add_class::<Route>() / <LcrDecision>() top-level registration).
    mod.lcr = _lcr  # type: ignore[attr-defined]
    mod.Route = Route  # type: ignore[attr-defined]
    mod.LcrDecision = MockLcrDecision  # type: ignore[attr-defined]
    # smpp namespace — provided by the siphon-smpp extension at runtime;
    # mocked here so `from siphon import smpp` works under pytest.
    mod.smpp = _smpp  # type: ignore[attr-defined]
    # http namespace — provided by the siphon-http extension at runtime.
    mod.http = _http  # type: ignore[attr-defined]

    # IPsec types — exposed at top level so scripts can do
    # `from siphon import Transform, SecurityOffer, …` (matching the
    # Rust binding's `module.add_class::<…>()` registration).
    mod.Transform = _TransformEnum  # type: ignore[attr-defined]
    mod.SecurityOffer = MockSecurityOffer  # type: ignore[attr-defined]
    mod.AuthVectorHandle = MockAuthVectorHandle  # type: ignore[attr-defined]
    mod.PendingSA = MockPendingSA  # type: ignore[attr-defined]
    mod.SecurityServerParams = MockSecurityServerParams  # type: ignore[attr-defined]
    mod.SAHandle = MockSAHandle  # type: ignore[attr-defined]
    # Path-token MT routing (RFC 3327 §5 / TS 24.229 §5.2.7.2).
    from siphon_sdk.types import Flow as _Flow
    mod.Flow = _Flow  # type: ignore[attr-defined]
    # The REGISTER exchange an `@registrar.on_change(..., exchange)` handler gets.
    from siphon_sdk.types import RegisterExchange as _RegisterExchange
    mod.RegisterExchange = _RegisterExchange  # type: ignore[attr-defined]

    # Also install the _siphon_registry mock
    registry_mod = ModuleType("_siphon_registry")
    registry_mod.register = _registry.register  # type: ignore[attr-defined]

    sys.modules["siphon"] = mod
    sys.modules["_siphon_registry"] = registry_mod
    return mod


def reset() -> None:
    """Reset all mock state (registrar, auth, cache, log, handlers, etc.).

    Call between tests to ensure isolation.
    """
    _registry.clear()
    _registrar.clear()
    # Subscriptions a script made outlive the request that made them, so a
    # test that does not start from none sees the previous test's.
    _proxy.subscribe_state.clear()
    _log.clear()
    _cache.clear()
    _rtpengine.clear()
    _gateway.clear()
    _cdr.clear()
    _li.clear()
    _registration.clear()
    _diameter.clear()
    _presence.clear()
    _srs.clear()
    _metrics.clear()
    _isc.clear()
    _ipsec.clear()
    _stir.clear()
    _numbers.clear()
    _tasks.clear()
    _script_config.clear()
    _smpp.clear()
    _http.clear()
    _lcr.clear()
    _auth._allow = False
    _auth._credentials.clear()
    _proxy._utils._rate_limit_allow = True
    _proxy._utils._sanity_check_pass = True
    _proxy._utils._enum_results.clear()
    _proxy._utils._memory_pct = 25
    _b2bua.clear()


def get_registry() -> _HandlerRegistry:
    """Access the handler registry (test helper)."""
    return _registry


def _request_uri_filter(metadata: Optional[dict[str, Any]]) -> Optional[str]:
    return (metadata or {}).get("request_uri")


def b2bua_invite_handlers(request_uri: str) -> list[tuple[Callable, bool]]:
    """The ``@b2bua.on_invite`` handlers an INVITE for ``request_uri`` runs:
    every unfiltered one and every filtered one whose pattern matches (test
    helper, mirrors the runtime)."""
    selected = []
    for _method, fn, is_async, metadata in _registry.handlers.get("b2bua.on_invite", []):
        pattern = _request_uri_filter(metadata)
        if pattern is None or re.search(pattern, request_uri):
            selected.append((fn, is_async))
    return selected


def b2bua_claims_invite(request_uri: str, in_dialog: bool = False) -> bool:
    """Whether the script's B2BUA takes an INVITE that matches no B2BUA call
    (test helper, mirrors the runtime; ``control.inbound`` is not modelled).

    No ``@b2bua.*`` handler: no. Otherwise yes, unless every ``on_invite``
    handler carries a ``request_uri`` filter: then only an initial INVITE
    (``in_dialog`` false) whose Request-URI a filter matches.
    """
    if not any(event.startswith("b2bua.") and handlers
               for event, handlers in _registry.handlers.items()):
        return False
    patterns = []
    for _method, _fn, _is_async, metadata in _registry.handlers.get("b2bua.on_invite", []):
        pattern = _request_uri_filter(metadata)
        if pattern is None:
            return True
        patterns.append(pattern)
    if not patterns:
        return True
    if in_dialog:
        return False
    return any(re.search(pattern, request_uri) for pattern in patterns)


def get_numbers() -> MockNumbersNamespace:
    """Access the mock numbers namespace singleton (test helper).

    Configure the home numbering plan and named policies before running a
    script under test::

        mock_module.get_numbers().configure(country_code="31")
        mock_module.get_numbers().register_policy("teams-outbound@2026", default="e164")
    """
    return _numbers


def get_script_config() -> MockScriptConfig:
    """Access the mock config namespace singleton (test helper).

    Give the script under test the ``script_config:`` document it should see::

        mock_module.get_script_config().set({"routes": {"default": "gateway-a.example.com"}})
    """
    return _script_config


def get_smpp() -> MockSmpp:
    """Access the mock smpp namespace singleton (test helper)."""
    return _smpp


def get_lcr() -> MockLcr:
    """Access the mock lcr namespace singleton (test helper).

    Configure the decision a script's ``await lcr.route(call)`` returns::

        mock_module.get_lcr().set_routes([Route(carrier_id="a", gateway_group="pool-a")])
    """
    return _lcr


def get_http() -> MockHttp:
    """Access the mock http namespace singleton (test helper)."""
    return _http


def get_proxy() -> MockProxy:
    """Access the mock proxy singleton."""
    return _proxy


def get_b2bua() -> MockB2bua:
    """Access the mock b2bua singleton (test helper) — inspect ``.terminates``."""
    return _b2bua


def get_registrar() -> MockRegistrar:
    """Access the mock registrar singleton."""
    return _registrar


def get_auth() -> MockAuth:
    """Access the mock auth singleton."""
    return _auth


def get_log() -> MockLog:
    """Access the mock log singleton."""
    return _log


def get_cache() -> MockCache:
    """Access the mock cache singleton."""
    return _cache


def get_rtpengine() -> MockRtpEngine:
    """Access the mock rtpengine singleton."""
    return _rtpengine


def get_gateway() -> MockGateway:
    """Access the mock gateway singleton."""
    return _gateway


def get_cdr() -> MockCdr:
    """Access the mock CDR singleton."""
    return _cdr


def get_li() -> MockLi:
    """Access the mock LI singleton."""
    return _li


def get_registration() -> MockRegistration:
    """Access the mock registration singleton."""
    return _registration


def get_diameter() -> MockDiameter:
    """Access the mock Diameter singleton."""
    return _diameter


def get_presence() -> MockPresence:
    """Access the mock presence singleton."""
    return _presence


def get_srs() -> MockSrs:
    """Access the mock SRS singleton."""
    return _srs


def get_timer() -> MockTimer:
    """Access the mock timer singleton."""
    return _timer


def get_metrics() -> MockMetrics:
    """Access the mock metrics singleton."""
    return _metrics


def get_isc() -> MockIsc:
    """Access the mock ISC singleton."""
    return _isc


def get_ipsec() -> MockIpsec:
    """Access the mock IPsec singleton."""
    return _ipsec


def get_stir() -> MockStir:
    """Access the mock STIR/SHAKEN singleton."""
    return _stir
