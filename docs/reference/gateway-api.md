# Gateway provisioning contract (v1)

The JSON a `gateway.backend: http` source answers with, so a controller that
owns its carriers as data can hand siphon the list instead of having them
written into `siphon.yaml` by hand.

The models are typed in [`siphon_sdk.gateways`](https://pypi.org/project/siphon-sip/)
and mirrored by the Rust structs in `src/gateway/source.rs`. A runnable
reference server — serving this and the
[registrant contract](registrant-api.md) off one table — is
`examples/provisioning_api_server.py`.

```python
from siphon_sdk.gateways import GatewayListResponse, GatewayRow
```

## Configuration

```yaml
gateway:
  backend: http                 # static (default) | database | http
  http:
    url: "http://127.0.0.1:8080/gateways"
    refresh_secs: 30
    timeout_ms: 2000
    auth_header: "Bearer ${PROVISIONING_TOKEN}"
```

### OAuth 2.0 client credentials

In place of a fixed `auth_header`, siphon can fetch a bearer token from an
OAuth 2.0 token endpoint (RFC 6749 §4.4) and send it as
`Authorization: Bearer` (RFC 6750):

```yaml
gateway:
  backend: http
  http:
    url: "https://controller.example.com/v1/sip-gateways"
    oauth2:
      token_url: "https://auth.example.com/oauth2/token"
      client_id: "${PROVISIONING_CLIENT_ID}"
      client_secret_file: /etc/siphon/secrets/provisioning-client-secret
      client_auth: basic          # basic (default, client_secret_basic) | post (client_secret_post)
      scope: "provisioning.read"  # optional
      params:                     # optional extra form fields
        resource: "urn:example"   # RFC 8707 resource indicator, or an `audience`
```

- The token request is `POST token_url` with
  `grant_type=client_credentials`, `scope` and `params`, form-encoded. `basic`
  sends `Authorization: Basic` with the client id and secret each form-encoded
  first (RFC 6749 §2.3.1); `post` sends them as `client_id` and
  `client_secret` in the body.
- The answer must be an RFC 6749 §5.1 token response with
  `token_type: Bearer`. The token is reused until a tenth of its `expires_in`
  (at most 60 s) before it runs out; one without `expires_in` is kept until the
  source answers `401`.
- A `401` from the source drops the token, fetches a new one and retries that
  request once. A second `401` fails the read.
- A token that cannot be fetched fails the read like any unreadable source:
  the current set is kept, with the same backoff and
  `siphon_gateway_source_failures_total`. Token failures are also counted in
  `siphon_http_source_token_failures_total{source, reason}`, `reason` being
  `connect`, `status`, `body` or `token_type`.
- The gateway and registrant sources share one token, and one request in
  flight, when their `oauth2` blocks name the same credentials.
- `auth_header` and `oauth2` cannot both be set. `token_url` must be HTTPS
  (plain HTTP only to a loopback host). The secret file is read at start-up
  (a trailing newline is ignored, a change needs a restart) and refused when
  it is empty or readable by every user. Neither the secret nor a token is
  logged.

The SQL form reads the same fields as columns:

```yaml
gateway:
  backend: database
  database:
    url: "postgresql://siphon@db.internal/siphon"
    query: 'SELECT "group", uri, address, transport, weight, priority,
             username, password, registers, enabled, probe FROM gateways
             WHERE node = $1'
    refresh_secs: 30
```

`group` (or `group_name`, since `group` is a reserved word) and `uri` are
required; every other column is optional. `probe` and `require_registration`
are `boolean` columns, the `probe_*` counts integers. When the statement references `$1`,
siphon binds `server.instance_id` to it.

## Response (source → siphon)

`GET {url}` returns the **complete desired state**, not a delta. One row is one
destination; rows are gathered into groups by `group`.

```json
{
  "version": "1",
  "gateways": [
    {
      "group": "carriers",
      "uri": "sip:gw1.carrier.example:5060",
      "weight": 3,
      "priority": 1,
      "attrs": {"region": "eu-west"},
      "registers": "sip:trunk1@carrier.example",
      "require_registration": true,
      "enabled": true
    }
  ]
}
```

| Field | Type | Default | Meaning |
| ----- | ---- | ------- | ------- |
| `group` | string | — | The name `gateway.select()` takes |
| `uri` | string | — | SIP URI to route to |
| `address` | string | from the URI host | Socket address; a hostname is re-resolved each probe cycle |
| `proxy` | string | — | Outbound proxy, a SIP URI `sip:host[:port][;transport=udp\|tcp\|tls]` (`sips:` is TLS). Requests to the destination (a call's INVITE, the health probe) go to it, resolved per RFC 3263, instead of the host of `uri`, which stays the Request-URI and is never resolved. Wins over `address`, which is then ignored. Empty or null: none; a bad URI rejects the row. See [Outbound proxy](#outbound-proxy) |
| `transport` | string | URI param, then `udp` | `udp`, `tcp` or `tls`, case-insensitive; anything else rejects the row, in the URI `;transport=` parameter too |
| `weight` | int | `1` | Weighted round-robin weight |
| `priority` | int | `1` | Lower is tried first; a higher tier is a failover pool |
| `algorithm` | string | `"weighted"` | Group-wide: `weighted`, `round_robin`, `hash` |
| `attrs` | object | `{}` | Matched by `gateway.select(attrs=…)` |
| `source_networks` | array | `[]` | Group-wide source CIDRs for `from_gateway()` |
| `probe` | bool | `true` | Group-wide: health-probe with `OPTIONS` ([probe policy](#probe-policy)) |
| `probe_interval_secs` | int | `30` | Group-wide: seconds between probes; `0` is refused |
| `probe_failure_threshold` | int | `3` | Group-wide: failed probes before a destination is marked down |
| `probe_from_user` | string | `"siphon"` | Group-wide: user part of the probe's `From` |
| `probe_from_domain` | string | local address | Group-wide: host part of the probe's `From` |
| `probe_listener` | string | `listener`, else first listener | Group-wide: `<ip>:<port>` of the listener the probes leave from and advertise ([probe policy](#probe-policy)) |
| `listener` | string | default egress | Group-wide: `<ip>:<port>` of the listener every call toward the group leaves from, for the whole dialog ([call listener](#call-listener)) |
| `inbound_max_concurrent_calls` | int | unlimited | Group-wide: calls up at once from this group's sources ([inbound limit](#inbound-limit)) |
| `inbound_max_calls_per_second` | int | unlimited | Group-wide: new calls per second from this group's sources |
| `inbound_reject_code` | int | `503` | Group-wide: status a call past either ceiling gets; outside 400-699 is refused |
| `inbound_retry_after_secs` | int | `1` | Group-wide: `Retry-After` on that answer; `0` omits it |
| `username` | string | — | Digest username this destination challenges with |
| `password` | string | — | Plaintext password. Supply this **or** `ha1` |
| `ha1` | string | — | `H(username:realm:password)` hex |
| `ha1_algorithm` | string | `"md5"` | Hash `ha1` was computed with |
| `registers` | string | — | AoR of the outbound registration this destination belongs to |
| `require_registration` | bool | `false` | Withhold from selection while `registers` is down |
| `verify_server` | bool | `tls.verify_server` | Verify this destination's TLS server certificate (chain against `tls.server_ca`, the `uri` host as a SIP domain, RFC 5922 §7) |
| `enabled` | bool | `true` | `false` drops the destination without removing the row |

## Call listener

`listener` is the row form of `gateway.groups[].listener`. Every call toward
the group leaves from that listener and names its identity (its `advertise`
when it has one) in `Via`: a B2BUA call (`call.dial`, a control-plane dial or
an originate, which also name it in `Contact`) and a request the proxy relays
to one of the group's destinations. The dialog keeps it: the `ACK`, `PRACK`,
`BYE`, re-`INVITE`, `UPDATE`, `INFO`, `REFER`, `NOTIFY` and the rest leave from
the same listener, also when they go to the far end's `Contact` over a
connection of their own. A connection the listener already holds to the
destination, the probe's included, is reused. A `send_socket=` still wins. Probes use it too unless
`probe_listener` names another. Give the address as it is bound under
`listen:`. The same check as `probe_listener` applies: a listener of every
destination's transport must be bound there, or the group is refused for that
refresh and a live one kept as it was.

## Probe policy

A source group is probed with `OPTIONS` every 30 s unless its rows say
otherwise, which is also what a `gateway.groups` entry does. The `probe_*`
fields are the row form of that entry's `probe:` block, and are group-wide:
each is taken from the first row of the group that carries it, so they can sit
on one row or on all of them.

Turn probing off for a carrier that does not answer `OPTIONS`. Probed anyway,
it fails its probe, its destinations are marked down and selection skips them:
the carrier is taken out of service by being provisioned. Moving a
hand-written group with `probe.enabled: false` to a source means carrying that
`false` across as `"probe": false`.

Set `probe_from_user` / `probe_from_domain` for a carrier that rejects an
`OPTIONS` whose `From` it does not recognise. A probe rejected that way looks
exactly like a carrier that is down.

Set `probe_listener` when the peer checks that the probe names a host its
certificate carries, and the node's first listener of that transport advertises
something else (a phones' TLS hop on a bare IP, say). The probes then leave
from that listener and put its identity, its `advertise` when it has one, in
`Via`, `From` and `Contact`, exactly as `gateway.groups[].probe_listener` does.
Give the address as it is bound under `listen:`, `"0.0.0.0:5068"` for a
wildcard listener. A listener of every destination's transport must be bound
there. If none is, siphon refuses the group for that refresh with an error
naming the group, the address and the transport: a live group is kept as it
was, never switched to another identity, and a new one is not added.

- **A new destination is unknown until a probe answers.** A destination a poll
  adds to a probed group is `"unknown"` (see
  [health states](gateway.md#health-states)): routed to only when nothing in
  the group is up, and taken down by its first failed probe. The group's prober
  restarts with the change and probes at once, so a destination that answers is
  up within one probe round trip.
- **A change keeps what the prober learned.** Changing any `probe_*` field
  replaces the group, because a prober's period and `From` are fixed when it
  starts, but its destinations carry over with their health, failure count and
  `Retry-After` cooldown. A poll that changes none of them leaves the group and
  its prober alone.
- **Switching probing off puts the prober's verdicts back in service.** A
  destination the prober had marked down is marked up again, because with no
  prober nothing ever would. This is the migration case above: the carrier went
  down for not answering `OPTIONS`, not for being down.
- **An unprobed group has no prober to re-resolve it.** A hostname
  destination's send address is resolved once, when the destination is built,
  exactly as for a `gateway.groups` entry with `probe.enabled: false`. Its
  membership for `from_gateway()` is re-resolved on the kernel allow set's floor
  tick when [that set](../kernel-firewall.md#gateway-allow-set) is on.

## Outbound proxy

For a carrier whose `uri` domain has no DNS record, `proxy` names the host
requests go to. It is also a `gateway.groups[].destinations[]` key and a
`proxy` key of `gateway.add_group()` destinations.

- A call's INVITE (proxy relay, B2BUA `dial`, LCR) and the health-probe
  `OPTIONS` are sent to the proxy; the Request-URI stays `uri`, which is never
  resolved. `;transport=` in the proxy URI wins over the destination's
  transport; `sips:` is TLS, whose name presented and verified is the proxy's.
- **Several edge hosts.** One carrier domain behind two SBCs is two
  destinations with the same `uri` and different `proxy`. A call to that `uri`
  gets every one as a candidate, healthy first, then lower `priority` first,
  and fails over down the list. To send to exactly the destination
  `gateway.select()` picked, pin it: `call.dial(gw.uri, next_hop=gw.next_hop)`.
  `next_hop` is the proxy as a URI with its transport
  (`sip:192.0.2.10:5060;transport=tcp`), `None` without a proxy.
- **Resolution.** The proxy host is resolved with A/AAAA at the port given
  (default 5060, 5061 over TLS), with no SRV lookup. Give an explicit port.
- **Precedence:** with both `address` and `proxy`, the proxy wins and `address`
  is ignored (logged at warn). Membership for `from_gateway()` follows the
  proxy's addresses, since that is who sends.
- Applies to requests that start a dialog. In-dialog requests follow the
  route set and Contact the peer gave, as RFC 3261 says.
- A `database` source adds the column `proxy`; it is not in the default query,
  so add it to yours.

## Inbound limit

The `inbound_*` fields are the row form of a `gateway.groups` entry's
`inbound_limit:` block. They cap the calls arriving **from** the group, in
B2BUA mode: from the addresses its destinations resolve to plus
`source_networks`, which is the membership `from_gateway()` answers from.
Like the `probe_*` fields they are group-wide, each taken from the first row of
the group that carries it.

```json
{"group": "carrier-a", "uri": "sip:gw1.carrier.example:5060",
 "inbound_max_concurrent_calls": 300, "inbound_max_calls_per_second": 30,
 "inbound_reject_code": 486}
```

A group whose rows set neither ceiling has no limit. A call past one is
answered before `@b2bua.on_invite` runs, so no handler sees it; see
[Limiting inbound calls](call.md#limiting-inbound-calls-b2buainbound_limit)
for what is refused, what is exempt and what records it.

- **A change keeps the count.** Changing an `inbound_*` field replaces the
  group, but the calls already up from it stay counted against the new limit.
  Lowering a ceiling below what is up ends no call; it refuses new ones until
  enough have ended.
- **Removing the fields removes the limit**, and removing the group forgets its
  count. Calls still up at that moment finish normally.
- **A bad `inbound_reject_code` refuses the row**, like a zero probe interval,
  and counts in the reconcile's `rejected`.
- **The count is per siphon instance.** N nodes reading the same source each
  allow the full figure.

With `security.trust_gateways` on, a provisioned carrier is exempt from the
rate limiter, so this is the only throttle on it.

## Naming the group a leg goes through

A row's `group` is also the name a dial uses to send a leg through it. A
controller `dial` target, `originate`, `accept_refer` or `replace_peer`, and a
script's `call.dial()`, `b2bua.originate()`, `call.accept_refer()` or
`b2bua.replace_peer()`, can name a `gateway_group` instead of a `next_hop`.
siphon picks a healthy member of the group (lowest `priority` tier first, as an
LCR route does) and sends the INVITE there, while the dialled URI stays the
Request-URI. The leg answers a 401/407 with that group's credentials alone.

That is what keeps two groups apart when their rows point at one carrier host
with different accounts: the leg says which trunk it is for. A group that is not
loaded is refused `not_found`, one whose members are all down `unavailable`;
the leg never falls back to the URI's host. See the
[control plane `dial`](control-plane.md#dial--ring-while-the-caller-waits).

## Exempting provisioned carriers from abuse controls

A provisioned carrier is admitted by `from_gateway()` and the kernel allow set,
but it is not in `security.trusted_cidrs`, so `rate_limit`, `scanner_block`,
`failed_auth_ban`, the connection ceilings and APIBAN treat it like any other
source. Set `security.trust_gateways: true` to trust every source a gateway
group admits (destination addresses plus `source_networks`, whichever created
the group). The reconcile that provisions a carrier makes it trusted and lifts
any auto-ban or APIBAN entry on its address, kernel set included; the reconcile
that removes it puts it back under every policy, counted from zero. See
[Trusting gateways](../kernel-firewall.md#trusting-gateways).

```json
{"group": "carriers", "uri": "sip:gw1.carrier.example:5060", "probe": false}
```

```json
{"group": "carriers", "uri": "sip:gw1.carrier.example:5060",
 "probe_interval_secs": 15, "probe_from_domain": "sbc.example.com"}
```

## Linking a destination to its registration

`registers` names an AoR from the [registrant source](registrant-api.md). It
does two things:

- **The credential is defined once.** A destination with no `username` of its
  own answers a `401`/`407` with that registration's credential, so rotating a
  trunk password is one edit rather than two that drift apart.
- **`require_registration: true` gates selection.** While that registration is
  not registered, the destination is skipped by `gateway.select()`. This is
  opt-in because silently withholding a destination is worse than trying it: a
  gateway that authenticates per call does not need its registration up. Turn it
  on for a carrier that only accepts calls from a registered peer, where dialling
  it unregistered just earns a `403`.

A `require_registration` with no `registers` to gate on is refused as a row.

## Typed contract models

`siphon_sdk.gateways` is the single typed source for the shapes above —
zero-dependency dataclasses. Build your endpoint against them:

```python
from fastapi import FastAPI
from siphon_sdk.gateways import GatewayListResponse, GatewayRow

app = FastAPI()

@app.get("/gateways")
def gateways() -> dict:
    return GatewayListResponse(gateways=[
        GatewayRow(group="carriers", uri="sip:gw1.carrier.example:5060",
                   weight=3, registers="sip:trunk1@carrier.example"),
    ]).to_dict()
```

### `GatewayListResponse`

| Field | Type | Default | Meaning |
| ----- | ---- | ------- | ------- |
| `gateways` | `list[GatewayRow]` | `[]` | The complete desired state |
| `version` | `str` | `"1"` | Contract version; a mismatch is logged, not fatal |

### `GatewayRow`

`group` and `uri` are required positionally; everything else is
keyword-with-default and maps one-to-one onto the JSON fields above.

## Behavior notes

- **Health survives a refresh.** A destination whose definition has not changed
  is carried over as the same object, keeping what the health prober has learned
  about it. Rebuilding the group every poll would mark every dead carrier
  healthy again on a 30-second cycle and route calls straight back into it.
- **An unchanged group is not touched at all.** Replacing a group restarts its
  health prober, so a poll that finds nothing different leaves it alone. What is
  compared is the destinations a poll produces, not the rows it read: a row that
  cannot be built on this poll and could not on the last one either (a host that
  does not resolve) is no change.
- **A changed definition is a new destination.** Change the URI, address,
  transport, weight, priority, attributes or credentials and it is rebuilt,
  starting unknown in a probed group (unprobed otherwise), because it is a
  different peer or a different way of reaching one.
- **An unreadable source changes nothing.** A failed read keeps the current
  groups, so a database being briefly down does not leave the node with nowhere
  to route. An endpoint that cannot answer should fail the request rather than
  return an empty list.
- **The source owns only what it created.** Groups from `gateway.groups` and
  ones a script created with `gateway.add_group()` are never replaced or removed
  by a reconcile, and a group name one of them already holds is skipped with a
  warning.
- **A malformed row is skipped, not fatal.** One bad gateway must not take the
  rest of the estate with it; it is counted and logged with its group and URI,
  and a script reads it, with the reason, from `gateway.rejected()` until a poll
  builds it.
- **Push, when polling is too slow.** `POST /admin/gateways/refresh` applies a
  change the moment the controller saves a row.
- **If your carriers authenticate by source address, turn on the kernel allow
  set.** Provisioning a carrier here makes it dialable; it does not make the
  kernel accept its answers. With `security.firewall.gateway_set` (the default
  when `security.firewall` is set at all) siphon publishes every address these
  groups resolve to into an nftables set you reference from your own ruleset, on
  the same reconcile that made the carrier dialable. See
  [kernel-firewall.md](../kernel-firewall.md#gateway-allow-set). Without it, a
  newly provisioned carrier works outbound and is silently dead inbound.
