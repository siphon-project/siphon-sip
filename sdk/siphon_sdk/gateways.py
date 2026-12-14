"""
Gateway provisioning contract — the JSON siphon reads from a
``gateway.backend: http`` source.

This is the **single typed source** for the wire contract (contract version
``"1"``). It mirrors the Rust serde structs in ``src/gateway/source.rs`` and is
what the reference server in ``examples/provisioning_api_server.py``
implements::

    from siphon_sdk.gateways import GatewayListResponse, GatewayRow

    def gateways() -> GatewayListResponse:
        return GatewayListResponse(gateways=[
            GatewayRow(group="carriers", uri="sip:gw1.carrier.example:5060",
                       weight=3, username="trunk1", password="…"),
        ])

One row is one destination; rows are gathered into groups by :attr:`GatewayRow.group`,
which is the name ``gateway.select()`` takes. siphon ``GET``s the endpoint every
``refresh_secs`` and reconciles.

**Health survives a refresh.** A destination whose definition has not changed is
carried over as-is, keeping whatever the health prober has learned about it. A
carrier that is down stays down across a poll rather than being marked healthy
again every 30 seconds. Change anything a call would notice — the URI, address,
transport, weight, priority, attributes or credentials — and it becomes a new
destination, which starts healthy, because it is a different peer or a different
way of reaching one.

**Probe policy is per group.** The ``probe_*`` fields turn health probing off
for a group or change its period, threshold and ``From``. Omitted, a group is
probed every 30 s as before. A change replaces the group's prober but keeps
what it learned, which lives on the destinations.

**Linking to an outbound registration.** :attr:`GatewayRow.registers` names an
AoR from the registrant source. A destination with no credentials of its own
then answers challenges with that registration's, so one trunk's secret is
defined once. :attr:`GatewayRow.require_registration` additionally keeps the
destination out of selection while that registration is down — opt-in, because
silently withholding a destination is worse than trying it.

Zero-dependency dataclasses (matching the rest of ``siphon_sdk``). ``to_dict()``
omits ``None`` / empty fields to match the Rust ``skip_serializing_if``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

CONTRACT_VERSION = "1"
"""Contract version siphon expects in :attr:`GatewayListResponse.version`."""


@dataclass
class GatewayRow:
    """One gateway destination."""

    group: str
    """Group this destination belongs to — the name ``gateway.select()`` takes."""

    uri: str
    """SIP URI to route to, e.g. ``"sip:gw1.carrier.example:5060"``. A
    ``;transport=`` parameter here sets the transport when :attr:`transport` is
    omitted."""

    address: Optional[str] = None
    """Socket address to send to. Resolved from the URI host when omitted; a
    hostname is re-resolved on each health-probe cycle."""

    proxy: Optional[str] = None
    """Outbound proxy, a SIP URI ``sip:host[:port][;transport=udp|tcp|tls]``
    (``sips:`` is TLS). Requests to the destination (a call's INVITE, the
    health probe) are sent to it instead of the host of :attr:`uri`, which stays
    the Request-URI and is never resolved, so it may be a domain with no DNS
    record. Wins over :attr:`address`. ``None`` or ``""``: none."""

    transport: Optional[str] = None
    """``"udp"``, ``"tcp"`` or ``"tls"``. Falls back to the URI parameter, then
    UDP."""

    weight: int = 1
    """Weight for weighted round-robin."""

    priority: int = 1
    """Priority tier; lower is tried first, so a higher tier is a failover
    pool."""

    algorithm: Optional[str] = None
    """Load balancing for the whole group: ``"weighted"`` (default),
    ``"round_robin"`` or ``"hash"``. Taken from the first row of each group."""

    attrs: Dict[str, str] = field(default_factory=dict)
    """Free-form attributes, matched by ``gateway.select(attrs=…)``."""

    source_networks: List[str] = field(default_factory=list)
    """Source CIDRs whose senders also count as members of this group for
    ``request.from_gateway()`` / ``call.from_gateway()``. Group-wide."""

    probe: Optional[bool] = None
    """Health-probe the group with SIP ``OPTIONS``. ``None`` (omitted) means
    probed, as a ``gateway.groups`` entry is by default. Set ``False`` for a
    carrier that does not answer ``OPTIONS``: probed anyway, it fails its probe
    and is taken out of service by being provisioned. Switching probing off
    puts a destination the prober had marked down back in service.

    Group-wide, like every ``probe_*`` field: each is taken from the first row
    of the group that carries it."""

    probe_interval_secs: Optional[int] = None
    """Seconds between probes. Default 30; ``0`` gets the row refused."""

    probe_failure_threshold: Optional[int] = None
    """Consecutive failed probes before a destination is marked down.
    Default 3."""

    probe_from_user: Optional[str] = None
    """User part of the probe's ``From``. Default ``"siphon"``."""

    probe_from_domain: Optional[str] = None
    """Host part of the probe's ``From``. Default the local address. For a
    carrier that rejects an ``OPTIONS`` from a domain it does not recognise,
    which otherwise looks exactly like a carrier that is down."""

    probe_listener: Optional[str] = None
    """The listener the group's probes leave from and advertise in ``Via``,
    ``From`` and ``Contact``, as ``"<ip>:<port>"`` exactly as it is bound under
    ``listen:`` (``"0.0.0.0:5068"`` for a wildcard listener). Group-wide, like
    ``gateway.groups[].probe_listener``. For a peer that checks the probe names
    a host its certificate carries, when the first listener's identity is not
    that host. A listener of every destination's transport must be bound
    there, or siphon refuses the group for that refresh and keeps it as it was.

    Example::

        GatewayRow(group="trunk", uri="sip:trunk.example.com:5061;transport=tls",
                   probe_listener="0.0.0.0:5068")
    """

    listener: Optional[str] = None
    """The listener every call toward the group leaves from, as ``"<ip>:<port>"``
    exactly as it is bound under ``listen:``. Group-wide, like
    ``gateway.groups[].listener``. Applies to B2BUA calls and to requests the
    proxy relays to the group. The dialog keeps it, so the ``ACK``, ``BYE``,
    re-``INVITE`` and other in-dialog requests carry the same ``Via`` (and, for
    the B2BUA, ``Contact``) identity as the ``INVITE``, even when they go to the
    far end's ``Contact`` over a new connection. Probes use it too unless
    :attr:`probe_listener` names another. A listener of every destination's
    transport must be bound there, or siphon refuses the group for that refresh
    and keeps it as it was.

    Example::

        GatewayRow(group="trunk", uri="sip:trunk.example.com:5061;transport=tls",
                   listener="0.0.0.0:5068")
    """

    inbound_max_concurrent_calls: Optional[int] = None
    """Ceiling on the calls up at once **from** this group's sources: the
    addresses its destinations resolve to plus :attr:`source_networks`. Absent
    or ``0`` is unlimited.

    Enforced in B2BUA mode on the inbound INVITE, before ``@b2bua.on_invite``
    runs, so a refused call reaches no handler. The count is per siphon
    instance, and calls *to* the group are not counted.

    Group-wide, like every ``inbound_*`` field: each is taken from the first
    row of the group that carries it. Changing one applies to the calls already
    up; it does not restart the count."""

    inbound_max_calls_per_second: Optional[int] = None
    """Ceiling on new calls per second from this group's sources, with a burst
    of one second's worth. Absent or ``0`` is unlimited. Counts INVITEs, so a
    call that is challenged for digest credentials spends two."""

    inbound_reject_code: Optional[int] = None
    """Status a call past either ceiling is answered with. Default ``503``;
    anything outside 400-699 gets the row refused. ``486`` or ``480`` suits a
    carrier that reads a 503 as "this server is down"."""

    inbound_retry_after_secs: Optional[int] = None
    """``Retry-After`` on that answer, in seconds. Default ``1``; ``0`` omits
    the header."""

    username: Optional[str] = None
    """Digest username this destination challenges with."""

    password: Optional[str] = None
    """Plaintext password. Supply this or :attr:`ha1`, never both."""

    ha1: Optional[str] = None
    """Pre-computed ``H(username:realm:password)`` hex string."""

    ha1_algorithm: str = "md5"
    """Which hash :attr:`ha1` was computed with: ``"md5"`` (default),
    ``"sha-256"`` or ``"sha-512-256"``."""

    registers: Optional[str] = None
    """AoR of an outbound registration this destination belongs to. With no
    credentials of its own, it answers challenges with that registration's."""

    require_registration: bool = False
    """Keep this destination out of selection while :attr:`registers` is not
    registered. Needs :attr:`registers`."""

    verify_server: Optional[bool] = None
    """Verify this destination's server certificate on outbound TLS: the chain
    against ``tls.server_ca`` and the host of :attr:`uri` as a SIP domain
    (RFC 5922 §7). ``None`` (omitted) leaves it to ``tls.verify_server``."""

    enabled: bool = True
    """``False`` drops the destination without removing the row."""

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "group": self.group,
            "uri": self.uri,
            "weight": self.weight,
            "priority": self.priority,
            "ha1_algorithm": self.ha1_algorithm,
            "require_registration": self.require_registration,
            "enabled": self.enabled,
        }
        for name in (
            "address",
            "proxy",
            "transport",
            "algorithm",
            "username",
            "password",
            "ha1",
            "registers",
            "verify_server",
            "probe",
            "probe_interval_secs",
            "probe_failure_threshold",
            "probe_from_user",
            "probe_from_domain",
            "probe_listener",
            "listener",
            "inbound_max_concurrent_calls",
            "inbound_max_calls_per_second",
            "inbound_reject_code",
            "inbound_retry_after_secs",
        ):
            value = getattr(self, name)
            if value is not None:
                out[name] = value
        if self.attrs:
            out["attrs"] = dict(self.attrs)
        if self.source_networks:
            out["source_networks"] = list(self.source_networks)
        return out

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "GatewayRow":
        return cls(
            group=data["group"],
            uri=data["uri"],
            address=data.get("address"),
            proxy=data.get("proxy"),
            transport=data.get("transport"),
            weight=data.get("weight", 1),
            priority=data.get("priority", 1),
            algorithm=data.get("algorithm"),
            attrs=dict(data.get("attrs", {})),
            source_networks=list(data.get("source_networks", [])),
            username=data.get("username"),
            password=data.get("password"),
            ha1=data.get("ha1"),
            ha1_algorithm=data.get("ha1_algorithm", "md5"),
            registers=data.get("registers"),
            require_registration=data.get("require_registration", False),
            verify_server=data.get("verify_server"),
            enabled=data.get("enabled", True),
            probe=data.get("probe"),
            probe_interval_secs=data.get("probe_interval_secs"),
            probe_failure_threshold=data.get("probe_failure_threshold"),
            probe_from_user=data.get("probe_from_user"),
            probe_from_domain=data.get("probe_from_domain"),
            probe_listener=data.get("probe_listener"),
            listener=data.get("listener"),
            inbound_max_concurrent_calls=data.get("inbound_max_concurrent_calls"),
            inbound_max_calls_per_second=data.get("inbound_max_calls_per_second"),
            inbound_reject_code=data.get("inbound_reject_code"),
            inbound_retry_after_secs=data.get("inbound_retry_after_secs"),
        )


@dataclass
class GatewayListResponse:
    """What a ``gateway.backend: http`` endpoint answers ``GET {url}`` with.

    The list is the complete desired state, not a delta: a group whose rows are
    all gone is removed. An endpoint that cannot answer should fail the request
    rather than return an empty list — siphon keeps its current groups when a
    source is unreadable, precisely so an outage does not leave the node with
    nowhere to route, and an empty ``200`` is indistinguishable from "delete
    everything".
    """

    gateways: List[GatewayRow] = field(default_factory=list)
    """Every destination that should exist right now."""

    version: str = CONTRACT_VERSION
    """Contract version. siphon logs a mismatch and carries on."""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "version": self.version,
            "gateways": [row.to_dict() for row in self.gateways],
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "GatewayListResponse":
        return cls(
            gateways=[GatewayRow.from_dict(row) for row in data.get("gateways", [])],
            version=data.get("version", CONTRACT_VERSION),
        )


__all__ = ["CONTRACT_VERSION", "GatewayRow", "GatewayListResponse"]
