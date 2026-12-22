# Monitoring & observability

You can see what SIPhon is doing four ways: Prometheus metrics (built-in + your own),
the admin API, Call Detail Records, and full SIP tracing to Homer. None of them block
the call path.

## Prometheus metrics

Enable the endpoint:

```yaml
metrics:
  prometheus:
    listen: "0.0.0.0:9090"
    path: "/metrics"
```

SIPhon exports built-in gauges/counters; the ones worth alerting on:

| Signal | Alert when | Why |
|---|---|---|
| `siphon_memory_allocated_bytes` | `rate(...[30m]) > 0` at flat call rate | A real memory leak |
| `siphon_pyexec_jobs_shed_total` | sustained `rate() > 0` | Handler pool saturated → SIP retransmits |
| `siphon_pyexec_pool_size` vs `_pool_max` | pinned equal + all busy for minutes | Pool fully grown and saturated |
| `siphon_proxy_dialog_sessions` | grows under flat completed-call load | Dialog state not draining |
| `siphon_rtpengine_instances_up` | drops below your engine count | An RTPEngine is unhealthy |
| `siphon_registrar_backend_up` | `== 0` | The registrar's Redis or Postgres has not been reached since start-up (present only with `registrar.backend: redis` or `postgres`). The node runs on memory alone and retries every second; once it answers the stored bindings are merged in and what was accepted meanwhile is written through. A restart in this state loses every binding. The node stays ready unless `registrar.redis.required_for_readiness` (or `registrar.postgres.`) is `true`, so alert on this |
| `siphon_cache_backend_up{cache}` | `== 0` | That cache's Redis is unreachable: every `cache.fetch` on it returns `None`. The node stays ready unless the cache is marked `required_for_readiness: true`, so alert on this. `siphon_cache_errors_total{cache,op}` counts the calls that failed |
| `siphon_diameter_peer_up{peer}` | `== 0` | That named peer is down. The bare `siphon_diameter_peers_connected` count cannot say which one |
| `siphon_diameter_answers_total{result_code!~"2.*"}` | `rate() > 0` | A peer is reachable and refusing. `siphon_diameter_request_errors_total` counts transport failures only, so this reads zero there |
| `siphon_ro_denials_total` | `rate() > 0` | Calls being refused credit by the OCS |
| `siphon_ro_credit_teardowns_total{reason="no_teardown_hook"}` | `increase() > 0` | Credit ran out with nothing wired to enforce it — the call is still up, and unpaid |
| `siphon_diameter_inbound_answers_total{result_code="3002"}` | `rate() > 0` | Server role only: siphon is rejecting inbound requests because no `@diameter.on_request` handler matched — a script gap, not a peer problem |
| `siphon_diameter_inbound_answers_total{result_code="5012"}` | `rate() > 0` | Server role only: an `@diameter.on_request` handler raised or returned the wrong type. Distinct from 3002 on purpose — on Ro a 3002 reads as a credit denial and tears the call down |
| `siphon_gateway_source_last_success_timestamp_seconds` | `time() - <gauge> > 3 * refresh_secs`, or `== 0` | The carriers are stale: siphon kept the last set it read and the controller has been unreadable since. `0` = never read, so a node that booted into a controller outage has no carriers from the source |
| `siphon_gateway_source_failures_total` | sustained `rate() > 0` | Reads are failing now; the timestamp above says for how long |
| `siphon_b2bua_inbound_calls_refused_total{reason}` | sustained `rate() > 0` | Inbound calls are being turned away at `b2bua.inbound_limit`. `reason="concurrent"` is the instance full, `reason="rate"` is a burst arriving faster than `max_calls_per_second` |
| `siphon_b2bua_calls_active` / `siphon_b2bua_max_concurrent_calls` | ratio above your headroom, e.g. `> 0.8` | Capacity is running out before calls are refused. The limit gauge reads `0` when no ceiling is set, so guard the division |
| `siphon_gateway_inbound_calls_refused_total{group,reason}` | sustained `rate() > 0` | A carrier is being turned away at its group's `inbound_limit`. Either it is sending more than was agreed, or the limit is set below what was |
| `siphon_gateway_inbound_calls_active{group}` / `siphon_gateway_inbound_max_concurrent_calls{group}` | ratio above your headroom | A carrier is close to its ceiling. Only groups with an `inbound_limit` have these series, and they are refreshed every 30 s |
| `siphon_pcap_spool_dropped_total` | `increase() > 0` | Captured SIP messages were not written: the spool's writer queue was full (a slow disk) or closed. Calls are unaffected, the pcap has holes. `siphon_pcap_spool_uncaptured_calls_total` counts calls that were to be captured and were not (the writer's queue was past three quarters full, or the finisher pool's backlog or the packets held in memory were at their bound; also logged, at most every ten seconds). `siphon_pcap_spool_write_errors_total` counts files that failed to open, write or finish (disk full, permissions); `siphon_pcap_spool_open_calls` is the captures open now (one per leg of a B2BUA call) and should fall back with the call count |
| `siphon_pcap_spool_media_total{outcome}` | `increase(...{outcome=~"missing\|merge_failed\|engine_error\|engine_refused"}[1h]) > 0` | What became of the media half of a captured call: `merged`, `left_separate` (`merge: false` or the engine's file is not readable here), `missing` (no report within `media_wait_secs`, SIP published alone), `merge_failed` (unusable media file, SIP published alone), `unmatched` (a late or stray engine file), `engine_error` (the engine's file has gaps), `engine_refused` (the engine took no media capture for the call, so it carried on SIP only), `discarded` (a media capture the script declined after an offer carried it: counted once at the decline, and the engine's file deleted if one is reported). |
| `siphon_registrant_source_last_success_timestamp_seconds` / `_failures_total` | same pair | Outbound trunk registrations, tracked separately — a node can route over stale carriers with current registrations, or the reverse |
| `siphon_event_consumer_lagged_total{consumer}` | `increase() > 0` | A registration consumer fell more than its queue behind and lost events. `registrar` (`@registrar.on_change` + `RegistrationChanged`) and `registrant` (`@registration.on_change`) recover by re-reporting every AoR as a snapshot; `rf_register` cannot, so those registration changes went uncharged. Usually a slow `on_change` handler under a registration storm |

See [Handler execution model](../handler-execution-model.md) for the pool internals.

### Your own metrics

The `metrics` namespace adds counters, gauges, and histograms that appear on the same
`/metrics` endpoint:

```python
from siphon import metrics

calls = metrics.counter("calls_total", "Calls processed", labels=["direction", "result"])
active = metrics.gauge("calls_active", "Active calls", labels=["direction"])
setup  = metrics.histogram("call_setup_seconds", "INVITE→200 latency",
                           buckets=[0.1, 0.25, 0.5, 1, 2.5, 5])

calls.labels(direction="outbound", result="ok").inc()
active.labels(direction="outbound").inc()      # ... .dec() when it ends
setup.observe(0.342)
```

## Admin API — health, readiness, registrations

A separate HTTP port for probes and runtime inspection:

```yaml
admin:
  listen: "0.0.0.0:9091"
```

| Endpoint | Use |
|---|---|
| `GET /admin/health` | liveness — `200` while the process is alive (survives drain) |
| `GET /admin/ready` | readiness — `200`, or **`503` while draining** (SIGTERM) or while the Redis of a `cache:` entry marked `required_for_readiness: true` is unreachable (no cache is marked by default), or until the registrar backend has answered when `registrar.redis.required_for_readiness: true` (off by default) |
| `GET /admin/stats` | uptime + active registration count |
| `GET /admin/registrations[/{aor}]` | inspect bindings |
| `DELETE /admin/registrations/{aor}` | force-unregister; `?contact=<uri>` removes only the binding at that Contact |
| `DELETE /admin/registrations?auth_username=<u>[&realm=<r>]` | remove every binding that digest credential registered, under any AoR, and announce each AoR's change as a de-REGISTER would (reg-event, `RegistrationChanged`, `@registrar.on_change`). For revoking one device of several registering an AoR. `400` naming the parameter for a missing or unknown one, `404` when nothing matched |
| `GET /admin/bans` / `DELETE /admin/bans/{ip}` | list / lift auto-bans (`404` on both when `security.failed_auth_ban` is off, so an empty list always means "watching, nothing banned") |
| `GET /admin/rate-limit/bans` | list the sources `security.rate_limit` has banned, each with `expires_remaining` seconds (`404` when `rate_limit` is off) |
| `GET /admin/logs` | retained log lines (WARN+, plus down to `admin.log_tail.retain_level`); filters `level`, `contains`, `call_id`, paging `limit` + `before=<seq>` |
| `GET /admin/gateways` | per-group dispatcher status (destinations, health, weight, priority, missed health-checks) |
| `POST /admin/gateways/{group}/{destination}/{up\|down}` | mark a gateway destination up/down (drain / restore a carrier) |
| `POST /admin/registrants/refresh` | re-read a `registrant.backend: database` / `http` source and reconcile now |
| `POST /admin/gateways/refresh` | re-read a `gateway.backend: database` / `http` source and reconcile now |
| `POST /admin/auth/cache/invalidate` | drop cached digest credentials: `{"realm","username"}` one user, `{"realm"}` one realm, `{}` all; `204`, or `404` when `cache_ttl_secs` is 0 |
| `POST /admin/config/reload` | re-read the `--config` file and apply what can change at runtime (see below) |
| `GET /admin/calls` | active B2BUA calls (Call-ID, state, caller, callee, B-legs) |
| `GET /admin/metrics.json` | curated JSON snapshot of the live gauges + counters |

Point Kubernetes liveness at `/admin/health` and readiness at `/admin/ready` so a
draining pod leaves rotation cleanly — see [Deployment & operations](../deployment.md).

### Reloading the config file

`POST /admin/config/reload` reads the file siphon was started with
(`--config`) again, validates it exactly as startup does, and applies the
fields that can change without a restart. Listeners, dialogs and transactions
are left alone. It is not tied to `SIGHUP`, which reloads the script only.

Applied at runtime today:

- `server.server_header` and `server.user_agent_header`. The next response
  siphon builds carries the new `Server`, and the next request it originates
  (UAC probes, outbound REGISTERs, B2BUA legs) the new `User-Agent`. Removing
  the key puts the product default back.
- `security.trusted_cidrs`, one list shared by the rate limiter, scanner
  block, auto-ban, connection ceilings, APIBAN and the kernel gateway allow
  set. A newly trusted source has its bans lifted (kernel elements included);
  one taken off is counted from zero.
- `security.rate_limit`, `security.scanner_block` and
  `security.failed_auth_ban`. New thresholds apply from the next request or
  signal, bans in force keep their expiry, and removing a section turns the
  control off and lifts its bans. A control absent at start-up is switched on
  by the reload that adds it.
- `security.apiban` parameters (`api_key`, `interval_secs`, `ban_ttl_secs`)
  when APIBAN was configured at start-up. The running poller is woken and
  uses them at once: a new interval does not wait out the old one, a new key
  fetches the feed from the start, and a new lifetime applies to entries
  ingested from then on. Adding or removing the whole `apiban` block is
  reported as `security.apiban` needing a restart, since the transport ACL
  only holds a blocklist when it was configured at start-up. The key never
  appears in the report, an error or a log line.

Every other change is reported as needing a restart
and keeps being reported on each reload until the process restarts with it.
`advertised_address` is one of these on purpose: moving it under live calls
would change the address dialogs already in progress were set up on.

The comparison is between the YAML documents (after `${VAR}` expansion), so
comments, whitespace and key order are never changes. `server` and `security`
are compared key by key, every other top-level key as a whole.

```bash
curl -s -X POST -H "Authorization: Bearer $ADMIN_TOKEN" \
  http://127.0.0.1:9091/admin/config/reload
```

```json
{
  "sections": {
    "advertised_address": { "status": "restart_required", "applied": [], "restart_required": ["advertised_address"] },
    "listen": { "status": "unchanged", "applied": [], "restart_required": [] },
    "server": { "status": "applied", "applied": ["server.server_header"], "restart_required": [] }
  },
  "applied": ["server.server_header"],
  "restart_required": ["advertised_address"],
  "warnings": []
}
```

Every top-level key of the old or the new file appears under `sections`
(keys siphon does not read included, so a misspelt section shows up), each
with the same three fields. `status` is `unchanged`, `applied` (everything
that changed in it took effect) or `restart_required` (at least one change in
it waits for a restart; the ones that could be applied still were, and are
listed under `applied`). The top-level `applied` and `restart_required` lists
gather the dotted paths across sections. `warnings` lists what was skipped
rather than refused: today, a `trusted_cidrs` entry that is neither a CIDR nor
an address (the valid entries still apply). It only covers fields this reload
applied.

| Status | When |
|---|---|
| `200` | the file validated; the report above |
| `422` | the file could not be read, does not parse, or fails validation: `{"error": "...", "detail": "nothing was changed"}`. Nothing was applied, and the next reload still compares against what the node is running |
| `501` | the node was started from a config string, so there is no file |
| `401` | a token is configured and was not presented |

Reloads run one at a time. A reload either applies every runtime change in
the file or none of them.

### Bearer-token auth

The admin API can force-unregister bindings and lift bans, so gate it once it is
reachable by anything but localhost:

```yaml
admin:
  listen: "127.0.0.1:9091"
  auth:
    token: "${ADMIN_TOKEN}"     # keep the literal out of YAML
    protect_reads: false         # true = also require it on GET + /metrics
```

With a token set, the `DELETE` routes require `Authorization: Bearer <token>`
(constant-time compared). Reads stay open unless `protect_reads` is true. Unset
leaves the API open, exactly as before.

### Web dashboard (experimental)

A single-page operator dashboard is baked into the binary and served
same-origin on the admin listener. **It's experimental** — expect changes. The
release Docker image compiles it in; you just enable it in config:

```yaml
admin:
  listen: "127.0.0.1:9091"
  ui:
    enabled: true
```

A plain `cargo build` leaves the `ui` feature off, so any project embedding
siphon as a library carries none of it; a binary built without `--features ui`
logs a warning and serves nothing when `enabled` is set. Serving the dashboard
logs an EXPERIMENTAL warning.

The views are Overview, Calls, Registrations, Gateways, Signalling, Media,
Control, Security and System, reading `/admin/metrics.json`,
`/admin/registrations`, `/admin/calls`, `/admin/gateways` and `/admin/bans`.
Force-unregister, lift-ban and gateway mark-up/down go through the same bearer
token — click **Unlock** and paste the `admin.auth.token`. Bind the listener
internally and put it behind your own ingress auth for anything beyond a trusted
network.

The dashboard is deliberately **not** a Grafana replacement. Rates and history
belong in Prometheus; what the dashboard shows is the live, listable state
Prometheus cannot hold — which calls are up, which AoR is bound where, which
gateway is down, which control app owns which channel. You cannot put a Call-ID
in a Prometheus label.

A subsystem this node has not configured shows as **"not configured"** rather
than a zero, and its nav entry is greyed. That distinction matters: a permanent
zero reads exactly like an idle subsystem, which is how a set of never-written
metrics went unnoticed on this dashboard for a long time.

### Reading the traffic counters

`siphon_requests_total{method,direction}` and
`siphon_responses_total{class,direction}` count **wire events**, not
transactions. Retransmit detection happens well downstream of the point they are
taken, so a UDP INVITE retransmitted by Timer A counts once per datagram, and a
non-2xx INVITE response retransmitted until ACK counts once per send. That is
the right meaning for a receive/send counter, but it means `requests_total` is
not a call count and not a transaction count — use `siphon_dialogs_active` (or
its `siphon_proxy_dialog_sessions` / `siphon_b2bua_calls_active` halves) for
concurrency, and CDRs for completed calls.

A method siphon does not recognise is counted under `OTHER` rather than by its
own name. The method is read straight off the request line, so labelling by it
would let any peer mint unbounded Prometheus series through the scrape endpoint.

`siphon_connections_active{transport}` has **no UDP series**. UDP is
connectionless, so there is no connection to count; a zero there would read as
"no UDP traffic", which is a different and wrong statement.

`siphon_non_sip_datagrams_dropped_total{reason}` is **not** an abuse counter and
feeds nothing into `failed_auth_ban`. It counts payloads siphon refused to hand
the SIP parser because they cannot be a SIP message: `whitespace` (RFC 3261
§7.5 / RFC 5626 §4.4.1, any transport), `all_nul` (a vendor NAT keepalive no RFC
defines, sent at a registered contact every few seconds for the life of the
binding), and `too_short` (a UDP datagram under the 14-byte grammar floor for a
SIP start line). A steady `all_nul` rate proportional to your registration count
is normal. What is worth an alert is a **step change** — a peer changed
behaviour — or a `too_short` rate with no keepalive behind it, which is worth one
`RUST_LOG=siphon::dispatcher=trace` session to see the bytes. Anything the parser
does reject still warns, but only once per source per minute, with the next line
carrying the count that went unlogged.

## Call Detail Records

```yaml
cdr:
  enabled: true
  auto_emit: true            # write one CDR per call automatically
  include_register: false    # with auto_emit, also emit a CDR per REGISTER
  backend: http              # file | http | syslog
  http:
    url: "https://collector.example.com/v1/cdr"
    auth_header: "Bearer tok123"
```

CDRs are written asynchronously (a bounded channel, never blocks a call) with the
call's timing, parties, transport, disconnect initiator, and response code.

With `auto_emit: true` siphon writes one CDR per call on its own — proxy or B2BUA,
no script needed — filling in `timestamp_start`/`answer`/`end`, `duration_secs`,
`response_code`, and `disconnect_initiator` (`caller` / `callee` / `timeout` /
`error`). Answered calls, B-leg failures, answer timeouts and caller CANCELs all
produce a record. It defaults off, so it never surprises a manual-only setup.

You can also write records from a script — either instead of, or on top of,
`auto_emit` (use it to attach `billing_id` / trunk / account fields). `cdr.write()`
takes the proxy `request` or, from a B2BUA handler, the `call`:

```python
from siphon import cdr

@proxy.on_request("INVITE")
def route(request):
    cdr.write(request, extra={"billing_id": "B-12345", "account": "ACC-789"})

@b2bua.on_answer
def answered(call, reply):
    cdr.write(call, extra={"billing_id": "B-12345"})
```

With `auto_emit` on, that does **not** write a second record: siphon is already
tracking one for the call, and `extra` is merged into it, so the fields land on
the same row as `duration_secs`, `response_code` and `disconnect_initiator` when
the call ends. Call it as often as you like — later fields merge on top, last
write wins per key. A record of its own is written only when there is nothing to
merge into: `auto_emit` off, or a request the auto-emit hooks do not track (a
MESSAGE, an out-of-dialog request).

So attach fields as soon as you know them (`@proxy.on_request("INVITE")`,
`@b2bua.on_answer`) rather than trying to assemble a record at teardown — the
teardown half is siphon's job.

A call the proxy never forwards (the script answered a 403, or dropped it)
normally produces no CDR at all. Calling `cdr.write()` on it is how you ask for
one anyway — a blocked-call record, emitted with the code the script answered.

Watch `siphon_cdr_sessions` (the live per-call tracking count): it returns to 0
between calls, and a steady climb under flat load means a call teardown isn't
being seen.

## Full SIP tracing → Homer

Stream every SIP message to a [Homer](https://github.com/sipcapture/homer) /
heplify-server collector over HEP — invaluable for debugging call flows:

```yaml
tracing:
  hep:
    endpoint: "127.0.0.1:9060"
    version: 3
    transport: udp           # udp | tcp | tls
    agent_id: "siphon-sbc"   # per-role name so nodes appear separately in Homer
```

### Diameter and SBI next to the SIP

An IMS node's Diameter (Rx, Ro, Rf, Cx, ...) and 5G SBI (Npcf, Nbsf, Nchf)
can go to the same collector, so a failed call's trace shows the AAR the
PCRF refused next to the 503:

```yaml
tracing:
  hep:
    endpoint: "127.0.0.1:9060"
    diameter: true   # every Diameter message, HEP type 0x38
    sbi: true        # every SBI request and response, HEP type 0x68
```

Both are off by default. Each message is one HEP packet with a JSON
document as its payload, on the connection's real addresses (TCP, or SCTP
for an SCTP Diameter association).

**Diameter (0x38)** has the shape heplify sends for type 0x38, so a collector
or dashboard built for heplify's Diameter reads siphon's as it is:
`command`, `command_name`, `command-flags`, `type`, `app-ID`, `app-name`,
`hop-by-hop-ID`, `end-to-end-ID` and `avps` (`code`, `name`, `vendor_id`,
`vendor`, `data`; a grouped AVP's `data` is `{"avps": [...]}`). Each AVP's
`data` follows its dictionary type (text, number, IP address, base64 for
octets). siphon adds a `corr` object with the Session-Id, the SIP Call-ID
when the session is bound to a call, and the IMSI, MSISDN, Public-Identity
and UE address the message names. Key material and expected responses (XRES,
CK, IK, KASME, SRES, Kc, NAF keys, EAP MSK) are zeroed.

**SBI (0x68)** has no shape in the HEP registry, so siphon defines it: one
document per request and per response,

```json
{"version": 1, "kind": "response", "method": "POST",
 "uri": "http://pcf.example.org/npcf-policyauthorization/v1/app-sessions",
 "status": 201,
 "headers": {"location": "http://pcf.example.org/npcf-policyauthorization/v1/app-sessions/1"},
 "corr": {"sip_call_id": "a84b4c76e66710@example.org", "app_session_id": "1",
          "ue_ip": "192.0.2.1", "supi": "imsi-001010000000001", "dnn": "ims"}}
```

with the body as JSON (`body`), or as text, or `body_base64` when it is not
UTF-8. `authorization` and `proxy-authorization` values are `[redacted]`.
The PCF's notifications are sent with siphon's answer to them.

**Correlation.** The correlation ID (HEP chunk 0x0011, Homer's `session_id`)
is the SIP Call-ID of the call a session is run for when siphon knows it, so
a search for the call's Call-ID finds the Diameter and SBI rows too. siphon
knows it from `call_id=` on a script's `diameter.rx_aar`, `diameter.send_request`
and friends, from the User-Session-Id of an Ro or Rf request
(`call.ro_authorize()`, automatic Rf), and from `sbi.create_session(sip_call_id=...)`
for the app session's later exchanges and notifications. Without one, a
Diameter message is keyed by its Session-Id (or `unknown`, for CER, DWR and
the like), as heplify keys it, and an SBI exchange by its app session id.
The tie ends with the answer that closes the session (STA, the CCA to a
termination request, the ACA to a stop or event record, the app session's
delete), or 24 hours after it was made.

**heplify on the same host.** heplify sniffing port 3868 also sends each
Diameter message, keyed by Session-Id. Run one or the other for Diameter,
or Homer shows every message twice.

A packet longer than the 65535 octets a HEP3 length can state (a very large
SBI body) is not sent; drops are logged with counts at most once per
`error_log_interval`.

## Putting it together

A solid baseline: scrape `/metrics` with Prometheus + alert on the table above; probe
`/admin/health` + `/admin/ready` from your orchestrator; ship CDRs to your billing
collector; and point HEP at Homer for call-flow forensics. For the production alert
set and capacity guidance, see [Deployment & operations](../deployment.md#metrics-and-alerting).

## See also

- Real example: [`examples/timer_example.py`](https://github.com/siphon-project/siphon-sip/blob/main/examples/timer_example.py) (periodic health pushes), [`siphon.yaml`](https://github.com/siphon-project/siphon-sip/blob/main/siphon.yaml).
- [Deployment & operations](../deployment.md) — the ops runbook.
