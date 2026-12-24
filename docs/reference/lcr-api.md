# Least-Cost Routing (LCR)

An external HTTP JSON API owns the cost/order decision (siphon is not a rating
engine); siphon caches it and executes the ordered route set as sequential
failover, cheapest first, a fresh B-leg dialog per carrier. LCR is B2BUA-only —
see the [cookbook](../cookbook/least-cost-routing.md) for why.

The script side is two calls:

```python
from siphon import b2bua, lcr

@b2bua.on_invite
async def on_invite(call):
    decision = await lcr.route(call, trunk_group="cust-trunks")
    if decision is None:                       # API down and no fallback group
        call.reject(503, "Service Unavailable")
        return
    if decision.reject:                        # API-side block
        call.reject(decision.reject["code"], decision.reject["reason"])
        return
    call.route(decision.routes)                # sequential failover
```

The rest of this page is the wire contract between siphon and that API,
followed by the [`lcr` namespace](#lcr-namespace) and the
[typed models](#typed-contract-models) the SDK ships. `call.route()`,
`call.active_route` and `call.route_attempts` are on the [Call](call.md) page.

## The JSON contract (v1)

siphon `POST`s an `LcrRequest` to `lcr.api_url` and expects an `LcrResponse`.
Typed models operators build against ship in the `siphon-sip` SDK:

```python
from siphon_sdk.lcr import LcrRequest, LcrResponse, Route, LcrReject
```

A runnable reference server (FastAPI) is
[`examples/lcr_api_server.py`](https://github.com/siphon-project/siphon-sip/blob/main/examples/lcr_api_server.py).

## Request (siphon → API)

`POST {api_url}` with `Content-Type: application/json` and, as
`Authorization`, either the configured `auth_header` or a bearer token from
`lcr.oauth2`.

### OAuth 2.0 client credentials

An API behind an OAuth 2.0 authorization server takes an `oauth2` block in
place of `auth_header` (setting both is a config error). siphon fetches an
access token with the client credentials grant (RFC 6749 §4.4), caches it until
shortly before `expires_in`, and sends it as `Authorization: Bearer` (RFC 6750):

```yaml
lcr:
  api_url: "https://lcr.example.com/v1/route"
  timeout_ms: 1000
  oauth2:
    token_url: "https://auth.example.com/oauth2/token"
    client_id: "${LCR_CLIENT_ID}"
    client_secret_file: /etc/siphon/secrets/lcr-client-secret
    client_auth: basic                  # basic (default) | post
    scope: "lcr.route"                  # optional
    params: {resource: "urn:example"}   # extra form fields (RFC 8707 resource, audience)
```

The block, its checks (`token_url` HTTPS or loopback HTTP, the secret file
non-empty and not world-readable, read at start-up) and the token request are
the same as for [`gateway.http`](gateway-api.md). When `gateway.http`,
`registrant.http` and `lcr` name identical credentials they share one token.

- **One deadline.** `timeout_ms` covers the whole query: the token request when
  one is due, the `POST`, and the retry after a `401`. A call never waits longer
  than `timeout_ms` for a decision.
- **`401`.** The API refusing the token makes siphon drop it, fetch a new one
  and send the query once more. A second `401` is a failed query.
- **No token.** A token request that fails (unreachable, non-2xx, not a
  `Bearer` token) fails the query like a timeout: `lcr.fallback_gateway_group`
  when set, else `None`. It is counted in
  `siphon_http_source_token_failures_total{source="lcr", reason}`.

```json
{
  "version": "1",
  "call_id": "abc123@10.0.0.1",
  "from": "sip:+13105550100@sbc.example.com",
  "to": "sip:+12025550123@sbc.example.com",
  "dialed_number": "+12025550123",
  "source": {
    "ip": "192.0.2.50",
    "trunk_group": "cust-trunks",
    "transport": "udp"
  },
  "attributes": { "customer_id": "cust-42" }
}
```

| Field | Type | Notes |
|---|---|---|
| `version` | string | Contract version, currently `"1"`. |
| `call_id` | string | A-leg Call-ID (for API-side correlation). |
| `from` / `to` | string | A-leg From / To URIs. |
| `dialed_number` | string | The number to rate — normalized by the script (canonical `+E.164` recommended). |
| `source.ip` | string | A-leg source IP. |
| `source.trunk_group` | string? | Ingress trunk, if the script set it. Part of the cache key. Omitted when unset. |
| `source.transport` | string | `udp` \| `tcp` \| `tls` \| `ws` \| `wss`. |
| `attributes` | object | Free-form script hints. Omitted when empty. |

## Response (API → siphon)

```json
{
  "routes": [
    { "carrier_id": "carrier-a", "gateway_group": "carrier-a",
      "rate": 0.0042, "currency": "USD", "billing_increment": 60, "timeout_secs": 12 },
    { "carrier_id": "carrier-b", "next_hop": "sip:203.0.113.21:5060", "rate": 0.0051 }
  ],
  "cache_ttl_secs": 300,
  "reject": null
}
```

Ordered `routes` (cheapest / most-preferred first). Each route needs at least
one of `gateway_group` / `next_hop` / `ruri`.

| Route field | Type | Notes |
|---|---|---|
| `carrier_id` | string | Opaque id, carried into CDR/charging. Never routed on. |
| `gateway_group` | string? | A `gateway:` pool — siphon dials a healthy member, skips the route if the pool is down. Preferred (health-probed). |
| `next_hop` | string? | Explicit next-hop URI (when no group, or to pin the wire destination). |
| `ruri` | string? | Full Request-URI override (carrier IMPU shape / number format). |
| `destination` | string? | Retarget this carrier at a different destination number (RFC 3261 §16.5). Overrides the answer-level `destination`. Bare number or a URI (userpart only). |
| `tech_prefix` | string? | Dial/tech-prefix prepended to the R-URI userpart for this carrier (e.g. `"1010288"`), after `number_policy` has shaped the number. |
| `number_policy` | string? | Named `number_policies:` preset for this carrier's B-leg: shapes the dialled number in the R-URI and the From/To/PAI identity alike. Absent = `b2bua.default_number_policy`, as for `call.dial()`. A name that is not configured shapes nothing and is logged at warn. |
| `caller_id` | string? | Calling number this carrier is presented (the CLI). Tag-preserving; also applied to PAI/PPI, and a PAI is asserted when the leg has none (`b2bua.assert_identity`). |
| `caller_id_presentation` | string? | `allowed` (default) or `restricted` — CLIR per RFC 3323 / TS 24.607. |
| `rate` | number? | Per-minute rate (CDR/charging). |
| `currency` | string? | ISO 4217. |
| `billing_increment` | int? | Seconds (60 = per-minute, 1 = per-second). |
| `min_duration` | int? | Minimum billable seconds. |
| `timeout_secs` | int? | Per-attempt ring timeout (else the call-level default). Bounds the wait for the carrier to show progress, not for its answer. See [ring timeout and progress](#behavior-notes). |
| `headers` | object? | Headers to inject on this carrier's B-leg INVITE (applied after the header policy). Dialog headers are refused — see below. |
| `cdr_fields` | object? | Fields siphon auto-stamps onto the CDR when this carrier wins (no per-field script). |
| `reroute_causes` | int[]? | SIP codes from this carrier that fail over to the next (overrides per-gateway + global). |
| `reroute_after_progress` | bool? | `true` fails this carrier over at `timeout_secs` even after it has sent a 101-199, for a carrier that plays its own ringback before it has reached anyone. Default `false`. Omitted when `false`. |
| `record` | bool? | `true` asks for the call to be recorded when this carrier carries it. siphon starts nothing itself: the script reads `call.active_route.record` in `@b2bua.on_answer` and starts the recording (`rtpengine.start_recording`). Set it on every route of an answer to record the call whichever carrier wins. Default `false`. Omitted when `false`. |

Top-level:

| Field | Type | Notes |
|---|---|---|
| `routes` | array | Ordered carriers. Empty + `reject: null` = no route (script answers 4xx/5xx). |
| `cache_ttl_secs` | int? | How long siphon may cache this decision. `0`/absent = do not cache. |
| `reject` | object? | `{ "code": int, "reason": string }` — siphon rejects the call with this instead of routing (API-side block). |
| `destination` | string? | Retarget the call at a different destination number before routing (RFC 3261 §16.5). Applies to every route that does not set its own. |

## Behavior notes

- **Caching** — keyed by `{trunk_group}:{dialed_number}` in `lcr.cache`, for
  `cache_ttl_secs` (or `lcr.cache_ttl_secs`). Redis-backed caches are shared
  fleet-wide.
- **Fallback** — on transport error / timeout / 5xx, siphon uses
  `lcr.fallback_gateway_group` if set (a synthesized single-route decision),
  else the script sees `None`.
- **Reroute** — a carrier failure fails over to the next carrier only when its
  code is a reroute cause (per-route `reroute_causes` > per-gateway
  `gateway.groups[].reroute_causes` > global `lcr.reroute_causes`, default
  `[408, 500, 502, 503, 504]`). A definitive response (486, 603) is forwarded to
  the caller. When the sequence moves on and none of the carriers left can be
  dialled (no healthy gateway group member, next-hop or `ruri`, or an INVITE
  that could not be sent), each is recorded as its own `503` attempt with
  `dialed: false`, and the call fails `503` whatever the carrier before them
  sent, a ring-out after progress included.
- **Ring timeout and progress**: `timeout_secs` bounds how long siphon waits
  for a carrier to show progress, not how long it waits for the answer.
  Progress is any provisional from 101 to 199 from the carrier in flight. A
  `100 Trying` is hop by hop and does not count. It is the line RFC 3261 §16.7
  step 2 draws for a proxy's Timer C.

  A carrier that has shown nothing by `timeout_secs` is CANCELled and the next
  one is dialled. When there is no next one to dial, or the route does not
  reroute on `408`, the call fails with `503 Service Unavailable` instead: no
  carrier reached the callee. A carrier that has sent a `180` or `183` is ringing the
  callee, so it keeps the call: its deadline moves to the later of its own
  `timeout_secs` and the sequence's ring bound (`call.route(timeout=…)`, 30 s by
  default), both counted from when that carrier was dialled. If that passes too,
  siphon CANCELs the carrier and fails the call with `408` without trying the
  rest, and `@b2bua.on_failure` runs as for any other failure. A final failure
  after progress (a `503`, say) still fails over as usual.

  Every ring timeout is a failed attempt, whether the sequence goes on or ends
  on it: it is recorded once as `408` on `call.route_attempts` (and the CDR's
  `lcr_attempts`), and `@b2bua.on_route_failure` fires once for it, before
  `@b2bua.on_failure` when the call fails there. That `408` is the carrier's
  outcome; the caller and `@b2bua.on_failure` get `503` or `408` as above.

  Some carriers answer `183` with ringback they generate themselves before they
  have reached anyone. Give such a carrier `reroute_after_progress: true` and it
  fails over at `timeout_secs` whatever it has sent:

  ```json
  { "carrier_id": "carrier-x", "gateway_group": "carrier-x",
    "timeout_secs": 6, "reroute_after_progress": true }
  ```
- **`headers` cannot forge a dialog header** — siphon owns the B-leg dialog, so
  `Via`, `Call-ID`, `CSeq`, `Max-Forwards`, `Content-Length`, `From`, `To`,
  `Contact`, `Record-Route` and `Route` are refused from a route's `headers` and
  logged at warn naming the carrier and the header. This is the same set no
  header policy may touch. Overwriting one would not fail visibly — a `From`
  from a route replaces the header *including its dialog tag*, the INVITE still
  goes out, and the breakage surfaces later as ACKs and BYEs that no longer
  match. Use `number_policy` to reshape the From/To identity per carrier.
  `Proxy-Authorization` is **not** refused, so a per-carrier trunk credential
  still works.
- **Retargeting: `destination` vs `ruri`** — both change what the carrier is
  asked to reach, but at different layers.

  `destination` replaces the dialled **number** before the ordinary dial path
  runs, so `tech_prefix`, `number_policy` and gateway-group member selection all
  still apply on top. Given as a bare number (`"+12025550123"`) or a full URI, of
  which only the userpart is taken — the host stays siphon's to decide, from the
  group or the next-hop, so a retarget can never send the call somewhere the
  operator did not configure.

  `ruri` replaces the **whole Request-URI**, host included. That means composing
  each carrier's URI by hand, which bypasses group member selection and health
  checking. Reach for it only when the host genuinely has to differ per route.

  Both can be set: `ruri` owns the host, `destination` owns the number. A
  `destination` alone does **not** make a route routable — it says who to reach,
  never how, so the route still needs a `gateway_group` or a `next_hop`.

  ```json
  {
    "destination": "+12025550199",
    "routes": [
      { "carrier_id": "a", "gateway_group": "carriers", "tech_prefix": "1010288" },
      { "carrier_id": "b", "gateway_group": "carriers", "destination": "+12025550188" }
    ]
  }
  ```

  With no number policy in play, carrier `a` is dialled as
  `1010288+12025550199` through a healthy member of `carriers`; carrier `b`
  overrides the number with its own. Under a `plain` policy carrier `a` would be
  dialled as `101028812025550199`: the policy shapes the retargeted number
  first, and the prefix goes in front of the result.

  The `To` userpart follows the retarget, so the number the call was originally
  dialled on never reaches the carrier. The **tech prefix is not** applied to
  `To`: it is a carrier routing artifact that belongs to the R-URI, not to the
  called-party identity. `number_policy` still owns `To`'s format on top.
- **Presented CLI and CLIR** — `caller_id` substitutes the calling number this
  carrier sees, on `From` and on `P-Asserted-Identity` / `P-Preferred-Identity`.
  It goes through the tag-preserving identity path, which is why
  it is a field rather than something for `headers`: a `From` written without
  its dialog tag breaks every subsequent in-dialog request, and only surfaces
  later, on the ACK. `number_policy` reshapes the *format* of whatever number is
  present; `caller_id` substitutes a different one, which a policy cannot do.

  `caller_id_presentation: "restricted"` withholds the identity (RFC 3323 §4.1,
  3GPP TS 24.607):

  - `From` becomes `"Anonymous" <sip:anonymous@anonymous.invalid>`, tag intact
  - `Privacy: id` is asserted (RFC 3325 §7), appended to any existing value
  - `P-Asserted-Identity` carries the real identity to the trusted next hop —
    that is how the network stays able to identify the caller for regulatory and
    emergency purposes. It is *asserted* from the `From` when the leg has none,
    which is the usual case on a B-leg: the header policy strips `P-*` at the
    trust boundary, so `Privacy: id` would otherwise be a privacy request with
    nothing behind it
  - `P-Preferred-Identity` is removed: it is the UA's *request* for what to
    assert, and forwarding it past a privacy boundary re-leaks the number

  The two always move together. Asserting `Privacy: id` while leaving the real
  number in `From` leaks it to every carrier that renders `From` rather than
  PAI, which defeats CLIR while looking like it works.

  Ordering is fixed, and each step needs the one before it: `caller_id` is
  substituted first, the identity is **asserted** second (so the PAI carries the
  presented number, not the caller's own), `number_policy` reshapes formats
  third (so the PAI and the `From` agree), and anonymisation runs last (so a
  restricted route naming no `caller_id` still asserts the real identity, and no
  policy tries to reformat `anonymous` as a number). The assertion is
  `b2bua.assert_identity`, on by default; turn it off for a next hop genuinely
  outside the trust domain. An unrecognised `caller_id_presentation` is logged
  and treated as `restricted`, because a withheld call going out with the real
  number is the failure that matters.

  The script-level twins are `call.set_caller_id(number)` and
  `call.restrict_caller_id()`, for deployments not using the LCR API.

- **Forward-compatibility** — unknown response fields are ignored; new optional
  fields can be added without a version bump. Bump `version` only on a breaking
  change.

## `lcr` namespace

The B2BUA-only routing namespace. `await lcr.route(call, …)` queries the API
(through the decision cache, falling back to `lcr.fallback_gateway_group`), and
returns an [`LcrDecision`](#lcrdecision), or `None` when the API is unreachable
and no fallback is configured.

```python
from siphon import lcr
```

::: siphon_sdk.mock_module.MockLcr

## `LcrDecision`

What `await lcr.route(call)` returns: the ordered carrier routes, or an
API-side reject to answer the call with. `reject` and a non-empty `routes` are
mutually exclusive; both empty means the API had no route and the script
decides the response itself.

::: siphon_sdk.mock_module.MockLcrDecision

## Typed contract models

`siphon_sdk.lcr` is the typed source for the wire contract above — the same
shapes the Rust serde structs use, for operators implementing the API in
Python. `to_dict()` omits `None` / empty fields to match the Rust
`skip_serializing_if`, and aliases `from_uri` / `to_uri` onto the JSON `from` /
`to` keys (Python reserved words).

```python
from siphon_sdk.lcr import LcrRequest, LcrSource, LcrResponse, Route, LcrReject
```

### `LcrRequest`

::: siphon_sdk.lcr.LcrRequest
    options:
      heading_level: 4

### `LcrSource`

::: siphon_sdk.lcr.LcrSource
    options:
      heading_level: 4

### `LcrResponse`

::: siphon_sdk.lcr.LcrResponse
    options:
      heading_level: 4

### `Route`

::: siphon_sdk.lcr.Route
    options:
      heading_level: 4

### `LcrReject`

::: siphon_sdk.lcr.LcrReject
    options:
      heading_level: 4
