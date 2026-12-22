# Registrar

The `registrar` namespace is the location service: it saves contact bindings,
looks them up, and handles the IMS implicit registration set, service routes,
and pending/confirm flows. The `registration` namespace is the opposite
direction — outbound REGISTER to upstream carriers and SBCs.

```python
from siphon import registrar

@proxy.on_request("REGISTER")
async def register(request):
    if await auth.verify_digest(request, "example.com"):
        registrar.save(request)   # saves contacts and sends 200 OK
    else:
        await auth.require_www_digest(request, "example.com")
```

When the registrar refuses a binding, `registrar.save()` answers the REGISTER
itself, returns `False` and stores nothing. None of the REGISTER's Contacts are
kept, and with `force=True` the existing bindings stay.

| Refusal | Answer |
|---|---|
| `Expires` below `registrar.min_expires` | `423 Interval Too Brief` with `Min-Expires` (RFC 3261 §10.3 step 7) |
| A new binding past `registrar.max_contacts` | `503 Service Unavailable` with `Retry-After`: seconds until the soonest held binding expires, 1 to `max_expires` |
| An AoR that is not a safe storage key | `404 Not Found` (RFC 3261 §10.3 step 3) |
| A Contact entry that cannot be parsed | `400 Bad Request` (RFC 3261 §10.3 step 6, §21.4.1). A quoted parameter value may hold commas, as several ICSIs in one `+g.3gpp.icsi-ref` do (RFC 3840 §9); that is one entry |
| `Contact: *` beside another Contact entry (on the same line or another), or with an `Expires` that is absent or not zero | `400 Bad Request` (RFC 3261 §10.3 step 6); only `Contact: *` alone with `Expires: 0` removes every binding |
| A Contact URI naming a `pn-provider` that `registrar.push.providers` does not list (only with `registrar.push` set) | `555 Push Notification Service Not Supported` with `Feature-Caps` naming the listed providers (RFC 8599 §5.2) |

Each refusal is logged at warn and counted in
`siphon_registrar_refusals_total{reason}` (`interval_too_brief`,
`too_many_contacts`, `invalid_aor`, `invalid_wildcard`, `bad_contact`,
`push_not_supported`). `registrar.save_proxy()` never answers a
request, so it still raises `ValueError` for the same conditions, and `registrar.save_pending()`
raises `ValueError` for an unparsable Contact.

`registrar.save_proxy()` caches what the registrar of record granted, read from
its 2xx (RFC 3261 §10.3 step 8): each contact gets the `expires` parameter on
the reply's Contact for that binding (matched by URI), else the reply's
`Expires` header. A contact the reply gives `expires=0` is removed, so the 2xx
to a de-REGISTER that carries only `Contact: <...>;expires=0` clears the
binding. It raises `ValueError`, caching nothing, only when a contact has
neither.

## Push notification bindings (RFC 8599)

A mobile app that its OS suspends closes its TCP/TLS connection, and can then
only be reached through a push notification. It says so in its REGISTER, with
the RFC 8599 parameters on its Contact URI:

```
Contact: <sip:1001@192.0.2.20;transport=tcp;pn-provider=apns;pn-prid=00fc13adff78512;pn-param=ABCD1234.com.example.voip>
```

With `registrar.push` set, a binding whose `pn-provider` is listed is a **push
binding**:

```yaml
registrar:
  push:
    providers: [apns, fcm]
    max_expires: 604800      # default: seven days
```

- It is granted up to `push.max_expires` instead of `registrar.max_expires`, and
  the 200 OK carries `Feature-Caps: *;+sip.pns="apns";+sip.pns="fcm"` (RFC 8599
  §5.3.1).
- Except over IPsec: a REGISTER that arrived over a security association
  (sec-agree, TS 33.203) is capped at `registrar.max_expires` like any other
  contact, because the SA's hard lifetime follows the grant and would otherwise
  run for days. At an S-CSCF the SA is the P-CSCF's, so a REGISTER whose
  `Authorization` carries `integrity-protected="yes"` (TS 24.229 §5.4.1.2.2,
  the P-CSCF's mark for one received over its SA) is capped the same way. Only
  `"yes"` counts: `"no"`, `tls-yes`, `tls-pending`, `ip-assoc-yes`,
  `ip-assoc-pending` and `auth-done` keep the push lifetime. It is still a push binding (Feature-Caps, asleep on close). An
  IMS UE's binding already outlives a closed flow through its SA, and woken by
  a push it registers again with fresh SAs.
- When its connection closes it is kept **asleep**: no flow, so nothing is sent
  to it. This happens with `registrar.liveness` on or off; with liveness off
  every other binding on a closed connection is left as before. A restart keeps
  it asleep too (the connection belonged to the earlier process).
- Dial and transfer `{aor}` targets, `originate {aor}`, `registrar.lookup()`,
  `lookup_contact()`, `lookup_by_token()` and the NAT keepalive all skip an
  asleep binding. An AoR with nothing but asleep bindings has no contact to
  ring.
- The app, woken by a push, registers again on a new connection, which repoints
  the binding (`refreshed`, flow connected).

siphon does not send the push. A controller sees a `RegistrationChanged` with
event `asleep` and each contact's `flow` (`connected` / `none`) and `push`
(`{provider, prid, param}`); a script uses
`registrar.lookup(aor, include_asleep=True)`, `Contact.asleep` and
`Contact.push`. A Contact naming an unlisted provider is refused 555 (above).
Without `registrar.push`, pn-* parameters are opaque and nothing changes.

`registrar.save_proxy()` keeps a push binding asleep the same way, but grants
and answers nothing: it caches what the registrar of record's 2xx granted (and
re-pins the SA to that), and the 2xx and any 555 come from that registrar.

## `registrar` namespace

::: siphon_sdk.mock_module.MockRegistrar

## `registration` namespace

Outbound REGISTER client for carrier / trunk registration.

::: siphon_sdk.mock_module.MockRegistration

### One process, many IMS UEs

An outbound registration can register from an address of its own instead of
the process's. That is what lets one process act as many IMS UEs, each from
its own address. The walkthrough is the
[IMS multi-UE cookbook](../cookbook/ims-multi-ue.md).

```python
registration.add(
    "sip:001010000000001@ims.mnc01.mcc001.3gppnetwork.org",
    "sip:pcscf.ims.mnc01.mcc001.3gppnetwork.org:5060",
    user="001010000000001@ims.mnc01.mcc001.3gppnetwork.org",
    auth="aka", k=k, opc=opc,
    ipsec=True, ue_port_c=6100, ue_port_s=6101,
    imei="01234567-000001-0", ims_features=["mmtel", "smsip"],
    local_addr="203.0.113.11",      # IP only
    require_local_addr=True,        # never fall back to the process's address
    refresh_window=(0.4, 0.6),      # overrides registrant.refresh_window
)
```

| Argument / method | Meaning |
|---|---|
| `add(..., local_addr=None)` | The IP this entry registers from: Via and Contact host, the UDP source of every REGISTER (initial, 401 retry, de-REGISTER), and with `ipsec=True` the UE side of its SAs, the protected REGISTER leaving from `local_addr:ue_port_c`. siphon opens the sockets itself (IP_FREEBIND), so the address need not exist yet and no `listen.udp` entry is needed. UDP or TCP: over TCP siphon listens on `local_addr:ue_port_s` (the plain port without IPsec) for the P-CSCF's connection and connects from `local_addr:ue_port_c` (the plain port for the unprotected initial REGISTER). |
| `add(..., require_local_addr=False)` | `True`: never register from the process's address. Without `local_addr` the entry waits as `awaiting_address`. |
| `add(..., refresh_window=None)` | `(low, high)` fractions of the granted Expires, drawn per refresh; `0 < low <= high < 1`. `None`: `registrant.refresh_window`. |
| `set_local_addr(aor, ip_or_None) -> bool` | Move the entry. Restating the current address is a no-op, so it can run on a timer. A real move deletes the old SA pair and starts a fresh registration from the new address at once, keeping the Call-ID. `None` puts an entry that has had an address (or has `require_local_addr`) in `awaiting_address`; any other entry falls back to the process's address. `False` when there is no such AoR. |
| `find_by_local("ip" \| "ip:port") -> str \| None` | The AoR registering from that address, for MT routing: pass `call.flow.local_addr` or `request.flow.local_addr`. With a port, the entry owning that port (plain, protected client or protected server); without, the first entry on the address. A linear scan, meant for once per call. |
| `counts() -> dict` | Registrations per state, every state present (zero when empty). |
| `list()` | Each dict also carries `local_addr` (str or `None`), `failure_count` and `last_failure_status` (int or `None` once an attempt succeeded). |
| `flow(aor, ue_ip=None)` | `ue_ip` defaults to the entry's `local_addr`; it is required (`ValueError`) for an entry on the process's address. |

`add` and `set_local_addr` raise `ValueError` when another entry already
registers from the same `(local_addr, ue_port_c)`, for a `local_addr` on a
`tls` entry, and for a malformed window.

States are `unregistered`, `registering`, `challenging`, `registered`,
`failed` and `awaiting_address`. `@registration.on_change` gets
`awaiting_address` as an `event_type` when an entry loses its address, and
`stood_down` when a source's trunk stops registering because its `hold_secs`
ran out with the source unreadable (no REGISTER is sent).

Limits:

- **UDP or TCP, not TLS.** Over TCP the UE's own connection to the P-CSCF
  leaves from its protected client port (TS 24.229 5.1.1.2.2) and the P-CSCF's
  connection arrives on a per-UE listener on its protected server port
  (5.2.2.2), answered on that connection. Moving, removing and shutdown close
  both. The UE side has no TLS identity, so `tls` is refused.
- **A move does not de-register the old binding.** The old address is usually
  gone, so nothing could carry the de-REGISTER. A registrar that keys on
  `+sip.instance` (RFC 5626, built from `imei`) replaces the binding with the
  new one; any other lets it lapse at its Expires.
- **Five sockets per IPsec UE** (plain, three protected client ports, protected
  server), so the descriptor limit has to cover five per UE plus the base set.
- **The Contact port is the plain UDP port**, the first `listen.udp` port, as
  for a single UE.
- **Identity overlay:** an MT request that arrives on a per-UE socket is
  answered with that socket's own address in Contact and Via, not
  `advertised_address`, and the per-UE addresses count as this node when Route
  entries are consumed.

### Protected re-registration (IMS UE)

A registered IPsec entry re-registers and de-registers over the SA set it
holds (TS 24.229 5.1.1.4, 5.1.1.6): from its protected client port to the
P-CSCF's protected server port, with the Authorization of its last
authentication, the Security-Server of that 401 in Security-Verify, and new SA
parameters in Security-Client. The Via and the Contact name the protected
server port (TS 24.229 5.1.1.4.2 b, c), as does the authenticated REGISTER
after any 401: that is the binding the S-CSCF keeps, so MT requests come over
the set to the protected server port. Only the unprotected initial REGISTER
names the plain port.

- **Not challenged:** the 200 extends the set's lifetime to the grant plus 30 s,
  never shortening it (TS 24.229 5.1.1.4.2). No new SA.
- **Challenged:** the new set is installed beside the old one on another
  protected client port (TS 33.203 7.4.0: the client port changes, the server
  port stays) and the authenticated REGISTER rides it. Until its 200 the new
  set lives 240 s, the reg-await-auth timer (TS 24.229 5.1.1.5.1); at the 200
  it takes over, for the grant plus 30 s or what the old set had left if that
  is longer. The old one stays for the P-CSCF until the answer to the next
  REGISTER arrives over the new one, then goes (TS 33.203 7.4.1a). A P-CSCF
  that keeps its protected client port (siphon's own does) gives both sets
  one selector toward the UE's server port; the UE's policies there accept
  either set's SA, so a request the P-CSCF still sends over the old set during
  the overlap is received. Policies are re-pinned with the states, so no
  policy ends under a live set.
- **Invalid challenge:** an SQN out of range (AUTS) or a bad MAC is answered
  over the established set, or unprotected without one, with a new
  Security-Client and no temporary set (TS 24.229 5.1.1.5.3). A third
  consecutive invalid challenge ends the attempt (5.1.1.5.12).
- **Failed or unanswered (Timer F):** the new set, if any, goes and the next
  REGISTER is an unprotected one (TS 24.229 5.1.1.4.1). Its authentication
  deletes the set kept from before. A set the kernel no longer holds also sends
  the next REGISTER unprotected.
- **`remove()`:** the protected de-REGISTER goes out and the SAs are deleted
  when it is answered, or after Timer F.
- **Shutdown:** every entry is removed as `remove()` does, and the sets are
  deleted before the process exits: as each de-REGISTER is answered, and
  4 s after they were sent for the rest, deletions bounded to 5 s more (TS
  33.203 7.4.1a). Nothing is left to the hard lifetime.
- **A protected port that will not bind:** a rotation port no set holds moves
  to another free port; the established set's own client port takes that set
  out of use, so the next REGISTER goes unprotected. Each is logged and
  counted in `siphon_ipsec_ue_port_bind_failures_total`. Only an unbindable
  plain or server port, or no client port left, holds the entry back.
- **SPIs:** an offer never reuses an SPI of a set the UE holds, of a pair the
  IPsec manager owns, or of a kernel state present when the loop started, one
  a previous process left included (TS 33.203 7.1).

The UE rotates through three protected client ports: `ue_port_c` and the two
above the higher of `ue_port_c` and `ue_port_s` (6100/6101 uses 6100, 6102 and
6103). Three, because it holds at most two sets at rest and a P-CSCF refuses an
offered client port one of its sets still uses (TS 33.203 7.1). siphon opens
them itself, on the entry's address or the process's. A protected port of 0,
5060 or 5061, or two entries on one address sharing any protected port, is
refused.

Not covered: the registrant does not subscribe to the reg event package, so a
network-initiated de-registration (TS 24.229 5.1.1.7) is learned from the next
refresh's answer, which starts an initial registration, rather than from a
NOTIFY.
