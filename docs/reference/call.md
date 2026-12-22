# Call

The `Call` object drives a back-to-back user agent (B2BUA). Unlike the proxy
`Request`, a `Call` owns both legs — it can dial, fork, bridge, rewrite either
leg's URIs, and anchor media. It is passed to the `@b2bua.*` handlers.

```python
from siphon import b2bua

@b2bua.on_invite
async def bridge(call):
    call.dial(call.ruri)
```

::: siphon_sdk.call.Call

## Placing a call: `b2bua.originate`

Every handler above is driven by a call that arrived. `b2bua.originate()` creates
one from nothing — click-to-dial, callbacks, outbound notification — so it works
from a timer or an event callback, where no `Call` object exists at all.

It returns as soon as the INVITE is on the wire, with the new leg's SIP Call-ID;
it does **not** wait for the callee. Ringing and answer come back through
handlers (`@b2bua.on_originate_progress`, `@b2bua.on_answer`,
`@b2bua.on_failure`, `@b2bua.on_bye`), and
the returned Call-ID is the handle for `b2bua.terminate()` / `b2bua.refer()`.

```python
from siphon import b2bua, timer

@timer.every(seconds=60)
def reminders():
    for number in due_numbers():
        b2bua.originate(
            to=f"sip:{number}@carrier.example",
            from_uri="sip:+14035550100@siphon.example",
            from_display="Reminders",
            media=True,          # siphon anchors the leg on the media backend
            timeout=30,          # CANCELled if nobody answers in 30 s
        )
```

Exactly one media plan is required — an INVITE with no offer and no way to answer
the callee's would connect a call with no audio: `sdp=` (your own offer, any
backend), `body=` + `content_type=` (the same slot with the type spelled out,
for an offer travelling inside a `multipart/*` body per RFC 5621 §3), or
`media=True` (siphon anchors it; `siphon-rtp` backend). Whichever spelling, the
body has to carry an SDP offer — a body that carries none raises rather than
placing a call the callee can only answer by offering into silence. The full
argument set and its failure modes are below; the out-of-process twin is the
control plane's [`originate` verb](control-plane.md#placing-a-call-originate).

### Ringing on a leg the script placed: `@b2bua.on_originate_progress`

`@b2bua.on_provisional` and `@b2bua.on_early_media` run for a callee's
provisional responses that siphon relays to a caller. A leg placed with
`b2bua.originate()` has no caller behind it, so its provisionals have a handler
of their own:

```python
@b2bua.on_originate_progress
def ringing(call_id, code, reason, reply):
    # call_id is what b2bua.originate() returned
    if code == 180:
        held = held_caller_for(call_id)       # the script's own bookkeeping
        if held is not None:
            held.progress(180, "Ringing")     # tell the caller it is ringing
```

It runs for every 101-199 the called party sends on that leg, once per
response and in the order they arrive, before `@b2bua.on_answer`: a `180`, a
`183` with or without SDP. A `100 Trying` runs nothing (hop by hop, RFC 3261
§16.7). `reply` is the response, to read (`reply.get_header()`, `reply.body`);
nothing relays it, so changing it has no effect. The typical use is a server
that holds a caller's INVITE while it rings the called party on a leg of its
own, and answers the caller with `call.progress(180, ...)` when that party
rings.

A provisional sent reliably (`Require: 100rel`, RFC 3262) is acknowledged by
siphon with a PRACK before the handler runs, and its retransmissions are
discarded and run nothing. siphon does not ask for reliable provisionals on a
leg it places; pass `headers={"Supported": "100rel"}` to `originate()` to allow
them. When the INVITE carried no offer (`media=True`) and the reliable
provisional carries one, the PRACK carries siphon's answer from the media engine
(RFC 3262 §5) and the 2xx is then ACKed without a second one.

A leg the control plane placed runs no handler: its progress is reported as
`ChannelStateChange` events, as before.

A placed call runs the RFC 4028 session timer of the `session_timer:` block, or
the one `session_timer={"expires": 1800, "min_se": 90, "refresher": "b2bua"}`
sets on it (keys left out default as in `call.session_timer()`). The INVITE asks
for it, the callee's 2xx says who refreshes, and siphon refreshes the dialog or
releases the call just before a session the callee let run out expires.

An application server that places a call on a user's or a service identity's
behalf hands it to its S-CSCF with `route=["<sip:orig@scscf.example.com;lr>"]`:
the entries go out as the INVITE's Route headers (and on its CANCEL and the ACK
of a failure), so the S-CSCF reads the session case from its own Route entry
(TS 24.229 §5.7.3). `next_hop` only says where the packet goes; with no
`next_hop` the INVITE goes to the topmost Route entry.

::: siphon_sdk.mock_module.MockB2bua.originate

## Joining two calls: `b2bua.bridge`

`b2bua.originate` gives a script a second call; `b2bua.bridge` connects it to the
first. Both legs are named by SIP Call-ID, so it works from a timer or an event
callback where no `Call` object exists.

The leg named first is the **anchor**: it keeps its media session, and the other
joins it. The call resolves once the media has been re-pointed and the first
re-INVITE is on the wire — a bridge is two RFC 3261 §14 re-INVITEs across two
dialogs, and the far ends' verdict arrives on the control rail as
`ChannelBridged` / `BridgeFailed`.

```python
from siphon import b2bua

@b2bua.on_answer
async def connect_the_supervisor(call):
    supervisor = b2bua.originate(
        to="sip:+15550142@example.com",
        media=True,                 # siphon anchors the leg
    )
    # ... wait for it to answer (a @b2bua.on_answer for that leg) ...
    await b2bua.bridge(call.call_id, supervisor, on_peer_hangup="hold")
```

`unbridge` parts them without ending either call: both legs stay answered, owned
and held (`a=sendonly`, RFC 3264 §8.4), so either can be bridged again or hung
up. Every refusal raises `ValueError` prefixed with a stable cause token rather
than returning a hollow success. The out-of-process twin is the control plane's
[`bridge` verb](control-plane.md#joining-two-legs-bridge).

::: siphon_sdk.mock_module.MockB2bua.bridge

::: siphon_sdk.mock_module.MockB2bua.unbridge

## Swapping a party mid-call: `b2bua.replace_peer`

`bridge` joins two calls the script owns. `replace_peer` does something
different: it takes one answered call and swaps out one of its two parties for
somebody new, without either party's endpoint asking for it.

This is the transfer siphon already runs when it terminates an inbound REFER
(`call.accept_refer(mode="terminate")`), reachable when *siphon* is the one
deciding. It dials the target as a new leg on the same call, re-anchors the
surviving party's media onto it, and once the target answers promotes it into
the surviving pair and BYEs the leg it replaced. An IVR that has worked out
where the caller should go, a supervisor take-over, a controller handing a call
from an AI to a human.

The obvious hand-rolled version — hang up one leg, then re-INVITE the other with
new SDP — is worse in two ways that only show up in production. The caller hears
dead air for the whole ring, because the leg is gone before the target has even
been dialled. And the call's own state is left behind: no `@b2bua.on_bye`, no
CDR, no charging stop, no media release, and a later `terminate` re-BYEs a
dialog that is already dead. `replace_peer` keeps the replaced leg up until the
target answers and releases it through the real teardown.

```python
from siphon import b2bua, rtpengine

@rtpengine.on_dtmf
def zero_for_an_operator(call_id, from_tag, digit, duration_ms, volume):
    if digit == "0":
        # The caller stays connected to the IVR while the operator's phone
        # rings; if nobody picks up in 45s the call is left exactly as it was.
        b2bua.replace_peer(call_id, "sip:operator@pbx.example", timeout=45)
```

Every refusal raises `ValueError` prefixed with a stable cause token — a caller
that cannot tell a refused replacement from a started one will tear down a call
that is still up. The out-of-process twin is the control plane's
[`replace_peer` verb](control-plane.md#swapping-a-party-replace_peer).

::: siphon_sdk.mock_module.MockB2bua.replace_peer

## Taking over a dialog an INVITE names: `call.take_over`

`replace_peer` is siphon deciding to swap a party out. The mirror is a new
INVITE asking to take one of siphon's dialogs over. With `Replaces` (RFC 3891)
siphon does that itself, behind `b2bua.accept_replaces`. Other headers name a
dialog for the same purpose, and there the script decides: an SCC AS anchoring
a call gets a new INVITE from the access transfer function on SRVCC, carrying
`Target-Dialog` (RFC 4538) and `Require: tdialog`, naming the SCC AS's dialog
with the UE (TS 24.237 §12.3.5).

`call.take_over(call_id, local_tag, remote_tag, reinvite=True, headers=None)` in
`@b2bua.on_invite` runs the same takeover as `Replaces`. Once the handler
returns, siphon answers the new INVITE `200` with the SDP the surviving party
last gave, BYEs the named dialog's party (closing its leg exactly as a
`Replaces` takeover does), keeps the surviving party's dialog, and
relays between the two from then on. `headers=` go on that `200`, checked as
`answer(headers=…)` checks them; TS 24.237 §6A.4.3A has the SCC AS put the remote
party's `P-Asserted-Identity`, `Feature-Caps`, `Accept` and `Recv-Info` there.

```python
from siphon import b2bua

@b2bua.on_invite
def on_invite(call):
    target = call.get_header("Target-Dialog")
    if target and "tdialog" in (call.get_header("Require") or "") and from_atcf(call):
        dialog_call_id, _, rest = target.partition(";")
        params = dict(p.strip().split("=", 1) for p in rest.split(";") if "=" in p)
        # Target-Dialog names the dialog as its recipient sees it
        # (RFC 4538 §3): local-tag is siphon's tag, remote-tag the far party's.
        call.take_over(dialog_call_id.strip(),
                       local_tag=params["local-tag"],
                       remote_tag=params["remote-tag"],
                       reinvite=False,
                       headers={"P-Asserted-Identity": remote_identity(call)})
        return
    call.dial(call.ruri)
```

The dialog is named as siphon holds it: its Call-ID, siphon's own tag on it,
and the far party's tag on it. Either leg of a call can be named.

- **The script authorises it.** It works whether or not `b2bua.accept_replaces`
  is set, because calling it is the decision that switch stands in for. Knowing
  a dialog's identifiers is no authority to end it (RFC 3891 §5, RFC 4538 §4),
  so check the request first: where it came from, `Require: tdialog`, and your
  own correlation of the session.
- **Same timing as `Replaces`.** It runs after the handler returns, in place of
  any routing. It is an action like `dial()`, so the last action of the handler
  wins: a later `reject()` or `dial()` replaces it. It cannot be combined with
  `answer()`, whose `2xx` is already on the wire (`ValueError` either way
  round). It supersedes a takeover a `Replaces` on the same INVITE asked for.
- **`reinvite`.** `True` re-INVITEs the surviving party with the new INVITE's
  offer, exactly as a `Replaces` takeover does (TS 24.237 §12.3.5 C a).
  `False` leaves it alone, for a new leg whose media is the old one's because an
  access gateway kept the ports (§12.3.5 C b); the new party is then answered
  with the survivor's SDP as it stands, direction included. `False` raises
  `ValueError` on a call siphon anchors on a media engine: the takeover moves
  the surviving party onto a new engine session, which only a re-INVITE can
  tell it. A script that anchors the INVITE after calling `take_over` gets the
  takeover refused `500` instead.
- **Refusals** go on the wire once the handler returns: `481` when no dialog of
  this node matches, `480` when the named dialog is still early (only confirmed
  dialogs are taken over; TS 24.237 §12.3.2.3 answers an access transfer it
  cannot associate with an established dialog `480`), `488` when the INVITE
  carries no offer, `420` for a required
  extension siphon does not honour. `tdialog` is honoured on this path.

## Logging the outbound leg: `b2bua.log_dial`

A B2BUA call says nothing at `log.level: info` about where it dialled. The
obvious workaround is a `log.info()` next to the `call.dial()`, and it has a real
flaw: `call.dial()` does not dial. It records an action that the framework
executes once the handler returns, so the line is written before the dial exists
and still claims it when the destination fails to resolve. It also logs the
string the script passed, which is not necessarily what goes on the wire — the
header policy, the number policy, and LCR's tech-prefix / retarget / CLIR steps
all still get a turn.

Turn the framework's own line on instead:

```yaml
b2bua:
  log_dial: true      # default false
```

```
B2BUA: dialling B-leg  call_id=… b_leg_call_id=… ruri=sip:…@carrier.example
                       next_hop=Some("sip:198.51.100.7:5060")
                       destination=198.51.100.7:5060 transport=udp source=…
```

It is emitted from the send itself, so the R-URI is the one on the wire and
`b_leg_call_id` is the Call-ID the far end will quote back at you. It covers
every outbound INVITE — `call.dial()`, each `call.fork()` branch, each
`call.route()` carrier attempt, and a REFER-terminate re-dial — so there is no
per-call-site flag to forget on one of three dial paths.

It is off by default because it is one line per call on the busiest path siphon
has, which is an operator's decision rather than an upgrade's. (The
[LCR failover lines](../cookbook/least-cost-routing.md) log at `info`
unconditionally — they fire only when a carrier fails, not on every call.)

## Bounding a call: `timeout` and `max_duration`

A call has two clocks, and they measure different things.

`timeout=` bounds the **ring**. If nothing answers in that many seconds siphon
CANCELs the outstanding legs and fires `@b2bua.on_failure` with `408`. Unless
the handler routes the call somewhere else or rejects it with a response of its
own, the caller gets that `408`. On a `call.fork()` where another branch already
failed with something that outranks a timeout (a `486`, say), the caller gets
that failure instead (RFC 3261 §16.7, §16.8). It stops mattering the moment a
`2xx` lands.

On `call.route()` each carrier has its own timer, and it bounds the wait for
that carrier to show progress (a 101-199) rather than for its answer. A carrier
that has rung keeps the call up to `timeout=`, then the call fails with `408`
instead of going to the next carrier. A sequence that ends on the ring timeout
of a carrier that never sent a 101-199 fails with `503` instead, and
`@b2bua.on_failure` gets `503`: no carrier reached the callee. So does a
sequence that moves on and finds none of the carriers left can be dialled,
whatever the carrier before them did. See
[ring timeout and progress](../cookbook/least-cost-routing.md#ring-timeout-and-progress).

`max_duration=` bounds the **talk**. The clock starts at the answer, so a call
that rang for 25 seconds still gets its full talk time. When it expires siphon
BYEs both legs.

```python
@b2bua.on_invite
def route(call):
    # 30s to answer, then at most an hour connected.
    call.dial(call.ruri, timeout=30, max_duration=3600)
```

Before this existed, an answered call was bounded by nothing but a peer BYE, a
script `terminate()`, or an RFC 4028 session timer where one is configured *and*
the far end honours it. A carrier leg that goes silent with its dialog still up
holds a call actor, a media anchor, a charging session and an RTP port pair for
as long as the process lives.

The operator backstop is the same cap applied to every call that does not ask
for its own:

```yaml
b2bua:
  max_call_duration_secs: 14400    # 4h; unset means uncapped
```

A call overrides it with `max_duration=<seconds>` and opts out of it entirely
with `max_duration=0`. The kwarg is on `call.dial()`, `call.fork()` and
`call.route()`; on a fork or an LCR sequence it is per *call*, not per branch or
per carrier — `timeout` bounds each attempt's ring, but whichever one answers
hands over a single answered call. A call that never dials at all — a UAS-mode
`call.answer()`, a `call.handover()` — reaches the same knob through
`call.set_max_duration(seconds)`.

On expiry siphon runs the ordinary teardown: a BYE to each leg carrying
`Reason: Q.850;cause=102;text="Maximum call duration exceeded"` (RFC 3326), a
CDR with `disconnect_initiator="timeout"`, Rf/Ro `ACR-STOP`, media released,
`StasisEnd` on the control rail. **No Python handler fires** — `@b2bua.on_bye`
reports which *peer* hung up, and here neither did, which is also how a
session-timer expiry and `call.terminate()` behave. The CDR is the record; its
`sip_reason` is what distinguishes a duration cut from a session-timer one.

One more timer ends an answered call the same way. siphon retransmits every 2xx
it sends the caller, relayed or its own `call.answer()`, until the caller's ACK
arrives. If none has arrived after 64×T1 (32 s), RFC 3261 §13.3.1.4 has the
session ended, and siphon sends both legs a BYE with
`Reason: Q.850;cause=102;text="No ACK received"`, through the same teardown and
with the same CDR `disconnect_initiator="timeout"`. An ACK that siphon processes
before the teardown runs keeps the call up.

A call that ends while its 2xx is still waiting for that ACK (the callee hangs
up right after answering, or any of the teardowns above) sends the callee its BYE
at once, but not the caller: RFC 3261 §15 sends no BYE on a dialog before its 2xx
is ACKed. The caller keeps receiving the 2xx, and its BYE goes out right after
its ACK, or at 64×T1 if the ACK never comes. The CDR, charging and media are
closed when the call ends, not when that BYE goes out.

::: siphon_sdk.call.Call.set_max_duration

## Capturing a call to a pcap spool: `capture.pcap`

`capture.pcap` writes a libpcap file per leg of a call into a spool directory
(one file for a proxied call, one per leg for a B2BUA call), with a JSON sidecar
beside each, for a collector or an engineer with Wireshark:

```yaml
capture:
  pcap:
    directory: /var/spool/siphon/pcap
    layout: "%Y-%m-%d/%H"        # UTC day/hour folders
    default: off                 # off | sip | sip_and_media
    media_payload: { audio: header_only, dtmf: full, text: full }   # siphon-rtp only
    merge: true                  # fold the engine's media file into the SIP file
    media_wait_secs: 30          # wait for the engine's report before publishing SIP only
    open_call_max_secs: 14400
    retention:
      max_age_hours: 168
      max_total_size_mb: 51200
      sweep_interval_secs: 300
    file_mode: "0600"            # octal strings; owner-only by default, whatever the umask
    directory_mode: "0700"
    queue_messages: 65536
    include: [diameter, sbi]     # signalling besides SIP; [] keeps both out of the file
```

A proxied call is one file: every SIP message of its one dialog, in order, in
`<directory>/<layout>/<name>.pcap`, where `<name>` is the Call-ID made safe for
a file name (characters outside `A-Za-z0-9._-` become `_` and a short hash is
added). A B2BUA call is **one file per leg**, each named after that leg's own
Call-ID: the A-leg's file holds the caller's dialog with siphon, each B-leg's
file its own dialog with the callee. A fork's or a failover's extra B-legs get a
file each, and so does a leg a transfer, a `replace_peer` or an `adopt_peer`
brings into the call. A leg that ends before the call (a failed attempt, a
fork's loser, a party a replace sent away) finishes its file then; the rest
finish when the call is removed. A file is written as `<name>.part` and renamed
once its leg has ended and the file is on disk, so a collector that takes only
`.pcap` files never reads a half-written one. A `.part` left by a process that
died is cut to its last whole packet and finished at the next start. A capture
is held in memory and its file is created when the capture ends, or sooner for
a call that goes on past ten seconds (or 64 KiB of packets), so a short call
that a crash catches has no `.part` to salvage.

Beside each `<name>.pcap` goes `<name>.json`, written after the pcap is in place
(`.json.part`, fsync, rename, the same file mode), so a collector that finds a
sidecar finds the pcap it describes:

```json
{
  "call_id": "a-leg-call-id@192.0.2.10",
  "leg": "b",
  "sip_call_id": "b-leg-call-id@192.0.2.1",
  "file": "b-leg-call-id_192.0.2.1-1f2e3d4c.pcap",
  "legs": [
    {"leg": "a", "sip_call_id": "a-leg-call-id@192.0.2.10", "file": "a-leg-call-id_192.0.2.10-5a6b7c8d.pcap"},
    {"leg": "b", "sip_call_id": "b-leg-call-id@192.0.2.1", "file": "b-leg-call-id_192.0.2.1-1f2e3d4c.pcap"}
  ],
  "started": "2026-12-19T10:15:00.123Z",
  "ended": "2026-12-19T10:15:42.456Z",
  "media": "merged",
  "engine_node": "node-one",
  "media_packets": 4200,
  "packets": 18,
  "dropped": 0
}
```

`call_id` is the call's key, the A-leg's Call-ID, the same in every sidecar of
the call. `leg` is `a`, `b`, `b2`, `b3` ... in the order the legs were created
(`proxy` for a proxied call's one file). `legs` lists every leg known when this
leg's file closed; **the A-leg's sidecar is the authoritative list**, since it
closes last. `legs` lists every file the call was captured into; if a file
could not be written (a full disk, a permission error) its leg is still listed,
the write error is counted in `siphon_pcap_spool_write_errors_total` and logged,
so a reader must check that the file exists. A leg siphon had no room to capture
(`siphon_pcap_spool_uncaptured_calls_total`) is not listed. `packets` and `dropped` are this file's SIP messages written and
lost to a full queue, `diameter_messages` the Diameter messages written, `sbi_messages` the SBI requests and responses. `media` says what became of the leg's media: `merged`
(folded into the pcap; `engine_node` and `media_packets` say from where),
`sip_only` (no media was asked for), `left_separate` (the engine's file is
beside the pcap, at `media_file` when its path is known: it was not readable
from this host, was not a usable pcap, or `merge: false`), `engine_refused`
(the engine took no capture of the call) or `missing` (the engine's report did
not arrive within `media_wait_secs`). Retention removes a sidecar with its pcap.

`default` decides the calls whose script says nothing; the script overrides it
in either direction, in `@b2bua.on_invite` (or `request.capture()` in
`@proxy.on_request` for a proxied call):

```python
@b2bua.on_invite
def route(call):
    call.capture()            # capture this call, whatever the default
    # call.capture(False)     # leave it out, even with default: sip
    call.dial("sip:bob@example.com")
```

With `default: sip` the capture opens just before the script runs, so what
siphon sends first (the `100 Trying`) is in the file. An INVITE siphon refuses
on its own, before any script (a banned or rate-limited source, an inbound or
gateway-group limit, drain, age shedding), opens nothing and leaves no file; a
script that says `capture(False)`, or drops the INVITE, takes the capture away
again with no file left behind. With `default: off` it opens when the script asks, with
the held INVITE written first. `call.capture_start()` and `call.capture_stop()`
start and stop a call that is already up; what came before the start is not in
the file. `capture()` with no `capture.pcap` block raises `RuntimeError`.

### Diameter in the call's file

With `diameter` in `include` (the default), the Diameter sessions siphon runs for
a captured call are written into the same file, in time order with its SIP and
media: the Rx session of a P-CSCF, the Ro credit control, the Rf accounting.
A session belongs to a call once it is bound to the call's SIP Call-ID, and
from then on every message of its Session-Id that crosses one of siphon's
Diameter connections is written, in either direction: the request, its answer,
the peer's RAR or ASR, the STR.

What binds a session:

- `diameter.rx_aar(..., call_id=call.call_id)` and
  `diameter.send_request(..., call_id=...)`: the script says which call.
- Ro and Rf requests that name the call in IMS-Information's
  `User-Session-Id`: `call.ro_authorize()`, the automatic Rf accounting, and
  `diameter.ro_ccr_*` / `diameter.rf_acr_*` given `user_session_id=`.

A B2BUA call binds to the leg it names: with the A-leg's Call-ID, the
sessions are in the A-leg's file. A session is bound for as long as the
capture is open (the call's two seconds of linger included); a message after
that goes nowhere. A capture stopped with `call.capture_stop()` takes no new
session.

The messages are framed as their connection is: TCP on the connection's real
addresses and ports, or SCTP (one DATA chunk per message, payload protocol 46,
a valid CRC32c) for an SCTP peer, so Wireshark's Diameter dissector reads
them either way. Key material is zeroed, at its length, before anything is
written: SIP-Authorization (the XRES of an AKA vector), Confidentiality-Key
and Integrity-Key in Cx, SWx and Zh; XRES, KASME, SRES and Kc in S6a; the NAF
keys of Zn; EAP-Master-Session-Key. The CER/CEA and watchdog exchanges belong
to no call and are not written.

### SBI in the call's file

With `sbi` in `include` (the default), the 5G SBI exchanges siphon runs for a
captured call are written into its file too, each request with its response:

- `sbi.create_session(..., sip_call_id=call.call_id)`: the Npcf app-session
  create. The app session the PCF returns is then bound to the call, so its
  `sbi.update_session` and `sbi.delete_session`, and the PCF's
  `/notify` and `/terminate` callbacks for it (found by the app-session id in
  `evSubsUri` or `resUri`), land in the same file with siphon's answer.
- `sbi.discover_pcf_binding(..., sip_call_id=...)`: the Nbsf lookup.

P-CSCF restoration is per UE, not per call, and is not captured. As with
Diameter, a binding lives as long as the capture.

siphon holds the request it built and the response it read, not the
connection's bytes, so the exchange is reconstructed on a TCP flow in the HTTP
version the connection used:

- The content is what was exchanged: method, path, status, the header fields
  siphon set or received, and the body byte for byte. `authorization` and
  `proxy-authorization` values are written as `[redacted]`.
- HTTP/2: the client preface and an empty SETTINGS once per flow, then each
  exchange on the flow's next odd stream id, HPACK literals only (no Huffman,
  no dynamic table). The stream ids and that encoding are siphon's, not the
  wire's.
- HTTP/1.1: request line, `host`, the fields, `content-length`, the body.
- The PCF's side is its real address (callbacks: both sides are the
  connection's). For siphon's own requests the local side is the address the
  host routes to the PCF from, with a port derived from the PCF's address:
  one flow per PCF, not the connection's real ephemeral port.
- Two exchanges that overlap on one flow are stamped so the flow never runs
  backwards in time; the later one can then show a few milliseconds late.

Wireshark finds HTTP/2 by the client preface at the start of each flow, on any
port. HTTP/1.1 on a port Wireshark does not know as HTTP needs "Decode As ...
HTTP".

### Capturing the media too

With `media.backend: siphon-rtp`, `call.capture(media=True)`,
`request.capture(media=True)`, `call.capture_start(media=True)` or
`default: sip_and_media` also capture the call's RTP, RTCP, DTMF and text. The
media engine writes them into a file of its own, and when it reports the file
closed the two are merged by timestamp into the call's `<name>.pcap` (the SIP
message first when timestamps are equal), then the engine's file is removed.
`payload` overrides what is kept, per kind, over `media_payload`:

```python
call.capture(media=True, payload={"audio": "full"})   # keep the audio payload too
```

`header_only` keeps the RTP header and drops the payload (the default for
audio), `full` keeps everything. The engine refuses `audio: full` above its own
`pcap_audio_max`, which fails the call's setup with the engine's reason.
`media` left out follows `default`: `call.capture()` on a `sip_and_media` node captures the media too, and `media=False` forces SIP only (a `payload` with `media=False` is refused). `media=True` on any other media backend raises `RuntimeError`, and so does
`sip_and_media` or a `media_payload`, `merge` or `media_wait_secs` key at load.

A call is never failed for its capture. An engine that does not list `pcap_capture` (it has no `pcap_spool_dir`), or `pcap_capture_audio_full` when `audio: full` is asked, is sent the offer without the request, and one that refuses it anyway is sent the offer again without it. The call is then captured SIP only, its file is published at once, one warning per engine node is logged and `engine_refused` is counted. When a script declines a capture after an offer already carried it, siphon tells the engine to stop and counts it `discarded` at once (the engine may never report a capture withdrawn before it began) and deletes the engine's file if one is reported and this host can read it; otherwise that file is left for the engine's retention (`unmatched`).

The media is captured per leg too, so each leg's SIP file is merged with the
engine's file of the same leg: the offer's capture names the A-leg's file, the
answer's the B-leg's, and a mid-call `call.capture_start(media=True)` starts one
capture for each of the call's two parties (a proxied call has one capture for
the whole call). The same request, per leg, ends with `call.capture_stop()`.

A leg's SIP file is held, finished on disk, until the engine's file for that leg
arrives (or `media_wait_secs` passes, then it is published alone, `missing` in
its sidecar). If the engine's path cannot be read from this host, or
`merge: false`, both files are left and that is logged once per engine node (with
`merge: false` the SIP file is published when the engine reports, so its sidecar
can name the engine's file); a media file that is not a usable pcap is left
in place and the SIP file published alone. Every outcome is counted in
`siphon_pcap_spool_media_total{outcome}`. `call.capture_start(media=True)`
mid-call needs an engine that lists `pcap_capture`; a call captured with media
is taken off the XDP fast path, which is why `sip_and_media` as the default
logs a warning.

What the file is, and is not:

- The messages are **re-framed**, not the packets as they were: Ethernet,
  IPv4 or IPv6, and UDP or TCP, with the real addresses and ports and
  consistent TCP sequence numbers (Wireshark reassembles a SIP message that
  spans segments). Link-layer addresses and sequence numbers are invented.
- **TLS, WS and WSS are plaintext SIP** in a synthetic TCP stream: siphon holds
  the decrypted message, not the ciphertext, and the TLS and WebSocket framing
  is not reconstructed. Wireshark reads the TLS and WSS ports as SIP; for a
  WS listener on another port use *Decode As... SIP*. SIP over SCTP and the
  in-process app lane are written as UDP (Diameter over SCTP is real SCTP,
  above).
- **SRTP media is plaintext** RTP and RTCP: siphon-rtp writes it from the
  decrypted side, without the authentication tag (so the lengths are the
  plaintext's). The SDP in the same file still says `RTP/SAVP`, because the SIP
  is written as it was sent, and Wireshark sets that stream up as SRTP from it
  and shows the last 10 payload bytes as an auth tag (a short packet such as an
  RFC 4733 digit reads as malformed). Turn off *Preferences > Protocols > SDP >
  Establish Media Conversation* (`-o sdp.establish_conversation:FALSE`) and
  *Decode As... RTP* on the media port.
- A proxied call is followed until its BYE is answered or its INVITE fails; a
  B2BUA call until the call is removed (each leg until it leaves the call),
  plus two seconds so the far leg's answer to the BYE is in it.
- A call siphon places itself (`b2bua.originate`, the control plane's
  `originate`) has no script to ask, so `default` decides, from the INVITE it
  sends. A leg a call dials later (a `dial`, a transfer's new leg, a leg moved
  on by `adopt_peer`) is captured in a file of its own when the call has a
  capture. A call is
  closed at `open_call_max_secs` if it never ends: the orphan guard.
- A proxied call that comes back through siphon (a spiral) is one file, closed
  when the last of its dialogs is gone.
- Not captured: the SIPREC recording dialog (it belongs to the recording
  server, not a call), and anything with no capture block configured.
- It is a debugging and QA record, not lawful intercept.

`retention` removes finished `.pcap` files older than `max_age_hours`, then the
oldest while the spool is over `max_total_size_mb` (`0` disables a bound); it
never touches a live `.part`: one nothing has written to for longer than
`open_call_max_secs` plus `media_wait_secs` and ten minutes belongs to no capture,
and is finished (kept as a `.pcap`, cut to its last whole packet) or, for a
`.merge.part` or an empty one, removed. Files are created `0600` and the
directories siphon makes `0700` (`file_mode`, `directory_mode`; a capture holds
subscriber signalling), exactly, whatever the umask. A write failure (a full
disk) finishes the file with what reached the disk. The writer is a thread of its own behind a queue of
`queue_messages`: a full queue drops the message and counts it in
`siphon_pcap_spool_dropped_total`, and SIP is never held up by the disk. With
no call captured the cost is one atomic load per message.

::: siphon_sdk.call.Call.capture

::: siphon_sdk.call.Call.capture_start

::: siphon_sdk.call.Call.capture_stop

## Limiting inbound calls: `b2bua.inbound_limit`

A B2BUA instance accepts every call it is sent unless told otherwise.
`b2bua.inbound_limit` puts a ceiling on that, so there is a number to plan
capacity against:

```yaml
b2bua:
  inbound_limit:
    max_concurrent_calls: 20000   # calls held at once
    max_calls_per_second: 500     # new calls, with a burst of one second's worth
    reject_code: 503              # default
    retry_after_secs: 1           # default; 0 omits Retry-After
```

Both ceilings are unset by default, and `0` means unlimited.

The check runs on the inbound initial INVITE **before `@b2bua.on_invite`**. A
call past either ceiling is answered by siphon: `503 Service Unavailable` with
`Retry-After` (RFC 3261 §21.5.4), or whatever `reject_code` names. **No handler
fires for a refused call.** There is no `Call`, so nothing for a script to log
or re-route. Two things record it:

- a CDR with `disconnect_initiator="local"`, the refusal's status in
  `response_code`, and `refusal_scope` / `refusal_reason` (`concurrent` or
  `rate`) flattened in beside the fixed fields;
- `siphon_b2bua_inbound_calls_refused_total{reason}`.

Only inbound calls are refused. These still take a slot, so
`max_concurrent_calls` stays the number of calls the instance is carrying, but
are never turned away:

- a call siphon places itself (`b2bua.originate`, the control plane);
- an emergency call, whose request URI is `urn:service:sos` or a sub-service
  of it (RFC 5031). An emergency number dialled as a `sip:` URI is not
  recognised;
- an INVITE taking over a dialog with `Replaces` (RFC 3891).

What to size the ceilings by:

- **`max_calls_per_second` counts INVITEs.** A call the script challenges with
  `auth.require_proxy_digest()` arrives twice, the challenged INVITE and the
  retry carrying credentials, so it spends two.
- **The ceilings are per instance.** N nodes behind a load balancer accept N
  times what is configured.
- **A 503 moves traffic.** Many peers read it as "this server is down" and send
  everything elsewhere, for `Retry-After` seconds if the header is there. That is
  what an overloaded instance wants. `reject_code: 486` or `480` is gentler.
- **The source address is not checked.** Any caller can claim the emergency
  exemption by addressing `urn:service:sos`.

The limits are published as gauges (`0` = unlimited), so utilisation is one
division: `siphon_b2bua_calls_active / siphon_b2bua_max_concurrent_calls`.

### Limiting one carrier: `gateway.groups[].inbound_limit`

The same block on a gateway group caps the calls arriving **from** that group:

```yaml
gateway:
  groups:
    - name: "carrier-a"
      source_networks: ["203.0.113.0/24"]
      inbound_limit:
        max_concurrent_calls: 300
        max_calls_per_second: 30
        reject_code: 486
      destinations:
        - uri: "sip:gw1.carrier.example:5060"
```

A caller belongs to a group when its source address is one the group admits:
an address its destinations resolve to, or one inside `source_networks`. That
is the membership `call.from_gateway()` answers from. Calls siphon sends *to*
the group are not counted.

Everything above holds for a group's limit too, with these differences:

- **The group is judged first.** A carrier over its own limit is answered with
  its group's `reject_code` and `retry_after_secs`, and takes nothing from the
  instance. A carrier inside its own limit is still held to
  `b2bua.inbound_limit`, and that refusal is the instance's.
- **A source two limited groups admit is counted against both**, and refused by
  whichever is full.
- **The CDR names the group**: `refusal_scope` is `gateway` and `gateway_group`
  is the group's name. The counter is
  `siphon_gateway_inbound_calls_refused_total{group,reason}`, and
  `siphon_gateway_inbound_calls_active{group}` over
  `siphon_gateway_inbound_max_concurrent_calls{group}` is the carrier's
  utilisation. `GET /admin/gateways` reports the same under `inbound_limit`.
- **On UDP the source address can be forged**, so a third party can spend a
  carrier's budget by sending from its address. Over TCP and TLS it cannot.
- **A changed limit applies to the calls already up.** The count belongs to the
  group's name, so reloading a provisioned group does not restart it.

Groups a script adds with `gateway.add_group()` cannot carry a limit. A group
provisioned through `gateway.backend` can: see
[the provisioning contract](gateway-api.md#inbound-limit).

A retransmission of a refused INVITE is answered with the same response and is
not counted again (RFC 3261 §17.2.1). A new attempt, which carries a new Via
branch, is admitted or refused on its own.

Test a script against a limit with
`SipTestHarness.set_inbound_limit()`:

::: siphon_sdk.testing.SipTestHarness.set_inbound_limit

## Headers on siphon's own responses: `headers=`

`call.progress()`, `call.answer()` and `call.reject()` send the caller a
response siphon builds itself, with no B-leg response behind it for a header
policy to shape. Each takes `headers=`, a `{name: value}` mapping put on that
response last, replacing anything siphon put there first (`Server`, say). The
typical use is an announcement or early-media server telling the caller's
network to pass the media its 183 opens (RFC 5009 §8):

```python
from siphon import b2bua, rtpengine

@b2bua.on_invite
async def announce(call):
    sdp = await rtpengine.answer_local(call, profile="announcement")
    call.progress(183, "Session Progress", body=sdp,
                  content_type="application/sdp",
                  headers={"P-Early-Media": "sendrecv"})
    await rtpengine.play_media(call, file="/prompts/closed.wav")
    call.reject(480, "Temporarily Unavailable",
                headers={"Reason": "SIP;cause=480", "Retry-After": "3600"})
```

A header siphon owns on the response raises `ValueError` naming it, and nothing
is sent:

| Headers | Why they are siphon's |
|---|---|
| Via, From, To, Call-ID, CSeq | copied from the INVITE, To with the dialog's tag (RFC 3261 §8.2.6.2) |
| Contact, Record-Route, Route, Max-Forwards | the caller's remote target and route set (§12.1.1) |
| Content-Length, Content-Type | the body framing; pass `content_type=` |
| RSeq, RAck, Require, Supported | `100rel`: a provisional to a caller that asked for it goes out reliably on siphon's `RSeq` (RFC 3262 §3) |
| Session-Expires, Min-SE | the session timer siphon negotiates on the 2xx (RFC 4028 §9) |

Compact forms (`k`, `m`, `l`, ...) count as their long names, and a value with
a line break or NUL is refused too. The control plane's `answer`, `ring`,
`progress` and `reject` verbs take the same `headers` object with the same
rules ([control plane](control-plane.md)).

The session timer of a call siphon answers itself is asked for with
`call.session_timer()`, not with those headers. Called before `call.answer()`
in the same handler, with nothing dialled and nothing handed over, it is
negotiated against the caller's INVITE (RFC 4028 §9) and runs on the caller's
dialog, the only one the call has. After
`call.session_timer(expires=1800, min_se=90, refresher="uac")` a caller that
lists `timer` in `Supported` and asks for no interval of its own gets
`Session-Expires: 1800;refresher=uac` and `Require: timer` on the 200, and is
released with a BYE 32 s before a session it did not refresh runs out (§10);
with `refresher="uas"` or `"b2bua"` siphon refreshes that caller itself.

What the caller asked for comes first, as §9 has it. A `Session-Expires`
shorter than `expires` is the interval, and a refresher the caller named
stands. A caller that does not support the extension cannot refresh: siphon
refreshes it when it asked for an interval, or when `refresher` is `"uas"` or
`"b2bua"`, and its dialog runs no session timer at all when it asked for none
and `refresher` is `"uac"`.

## The Contact of siphon's own answer: `contact=`

The Contact stays siphon's to build, but a script that answers the call itself
can name the URI in it: `call.answer()` and `call.progress()` take `contact=`,
a SIP or SIPS URI, and `contact_params=`, its header parameters. It becomes the
dialog's local target, so the 2xx, an 18x, and every later request and
response siphon sends the caller in that dialog carry it (RFC 3261 §12.1.1),
and the caller's in-dialog requests are addressed to it. The URI must route
back to siphon through the dialog's route set.

The use it is made for is a conference focus. It answers an INVITE to its
factory URI with the URI of the conference it created as its Contact, with the
`isfocus` feature parameter (RFC 4579 §5.1); the caller learns the conference
URI there (§5.2), and refers the other parties to it:

```python
call.answer(200, "OK", body=sdp, content_type="application/sdp",
            contact=f"sip:{room}@conf.example.com", contact_params="isfocus")
```

A URI siphon would not put in a Contact (not SIP or SIPS, in angle brackets,
with anything after it) or a parameter that is not a `generic-param` (RFC 3261
§25.1) raises `ValueError`, and nothing is sent.

## Hold, resume and other re-offers: `@b2bua.on_reoffer`

A re-INVITE or an UPDATE (RFC 3311) from either party of a bridged call
renegotiates the session siphon relays between them, through the media engine
when the call is anchored. `@b2bua.on_reoffer` sees it before it is relayed,
and `@b2bua.on_reoffer_answered` once the offerer has its final response.
Both are called with `(call, offer)`.

It also sees an offer from the caller of a call the script answered itself
with SDP the media engine holds no session for, a conference seat
(`rtpengine.conference_join`) for one. There is no other party to relay to:
`offer.answer()` answers it from the seat's answer with the direction the
offer leaves (a hold, RFC 3264 §8.4), `offer.answer(sdp=…)` with the script's
own, and `offer.reject()` refuses it. A handler that leaves it alone gets what
siphon does without one: a refresh answered from the session in force, a
change refused `488`.

And it sees an offer from the caller of a call the media engine answered
itself (`answer_local`, an anchored `call.progress()`). A handler that leaves
it alone, or calls `offer.answer()` without an `sdp`, gets the engine's answer
as without the hook; `offer.answer(sdp=…)` and `offer.reject()` decide it
instead, and the engine is then not asked.

The offer may arrive as one part of a `multipart/*` body beside a part of the
service's own (RFC 5621 §3). `offer.sdp` is the SDP part, `offer.request.body`
and `offer.request.content_type` the whole body, and what siphon keeps as the
party's description, and hands the media engine, is the SDP part alone.

```python
from siphon import b2bua, rtpengine

@b2bua.on_reoffer
def hold(call, offer):
    # The caller holds the callee: answer the hold here, keep the callee on
    # the media engine, and leave the callee's dialog as it is.
    if offer.kind == "hold" and offer.side == "a":
        offer.answer()

@b2bua.on_reoffer_answered
async def held(call, offer):
    if offer.kind == "hold" and offer.side == "a" and offer.status_code == 200:
        await rtpengine.play_media(call, file="/srv/moh.wav",
                                   repeat="inf", wait=False)
    elif offer.kind == "resume" and offer.status_code == 200:
        await rtpengine.stop_media(call)
```

What the offer says:

| Attribute | |
|---|---|
| `offer.method` | `"INVITE"` or `"UPDATE"` |
| `offer.side` | `"a"` (caller) or `"b"` (callee), as `call.refer_side` |
| `offer.sdp` | the offer as sent; `None` for an offerless re-INVITE (the 2xx carries the other party's offer, RFC 3261 §14.1) |
| `offer.request` | the request, for its headers; a header or body set on it is on the relayed request |
| `offer.direction` | `sendrecv` / `sendonly` / `recvonly` / `inactive` over the streams not rejected; a `0.0.0.0` connection address receives nothing (RFC 3264 §8.4) |
| `offer.previous_direction` | the same for the description that party last gave on its dialog |
| `offer.kind` | `"hold"` (stops receiving, TS 24.610 §4.5.2), `"resume"`, `"refresh"` (same streams, addresses and directions, as an RFC 4028 refresh is, even one that repeats `sendonly` on a held call), `"change"` |
| `offer.early` | an UPDATE between early dialogs (RFC 3311 §5.1) |

What the handler can do with it:

- **Nothing**: the offer is relayed as without the hook.
- **`offer.reject(code, reason)`** (300-699): siphon answers the offerer and
  relays nothing; the session stays as it was (RFC 3261 §14.2).
- **`offer.reject(code, reason, body=…, content_type=…, headers={…})`**: the
  refusal says why. The body goes on it as given (an MCPTT controlling
  function's `application/vnd.3gpp.mcptt-info+xml`, TS 24.379 §6.3.3.1.14),
  and the headers, such as `Warning` (RFC 3261 §20.43) or `Retry-After`, in
  the mapping's order. The owned headers raise `ValueError` as on
  `offer.answer(headers=…)` below, as do `body` without `content_type` or the
  reverse and an empty `body`; a name or value that is not a `str` raises
  `TypeError`. Nothing is decided when it raises.
- **`offer.answer(sdp=None)`**: siphon answers the offerer itself and relays
  nothing. Without `sdp` the answer is the session in force toward the
  offerer (what siphon last sent it, the media engine's ports on an anchored
  call) with the formats both list and the direction the offer leaves, so a
  `sendonly` hold is answered `recvonly` (RFC 3264 §6.1). The media engine is
  not told: a two-party session cannot be answered by the engine for one side
  alone, and keeping it as it is keeps the other party's media on the engine,
  where `rtpengine.play_media` reaches it. An offerless re-INVITE gets that
  session as siphon's offer. Streams that are keyed, use ICE or are grouped
  (DTLS-SRTP, SDES, BUNDLE) took the media engine to agree, and are answered
  this way only for an offer that asks for none of it again: the same streams,
  addresses, keys, ICE credentials and grouping the party had, with any
  direction. An ICE restart, a re-key or a moved stream is refused `488`. An
  answer that says what the session in force says is sent as that session
  was, at the same `o=` version; anything else, and an `sdp` of the script's,
  goes under siphon's `o=` at the next one (RFC 3264 §8).
- **`offer.answer(body=…, content_type=…)`**: a body sent with the answer, for
  a service that carries a document of its own beside the session description.
  A single part of any type goes out as the second part of a `multipart/mixed`
  body after the SDP, under a boundary siphon draws (RFC 2046 §5.1.1). A
  `multipart/*` body without an `application/sdp` part gets the SDP part
  first, under its own boundary, which is the way to give a part headers of
  its own. A `multipart/*` body with an SDP part, or an `application/sdp`
  body, is the answer itself, as `sdp=` is, and the two together raise
  `ValueError`. A 200 that carries no SDP (an UPDATE without an offer) carries
  the body as given.
- **`offer.answer(headers={…})`**: headers added to the 200, in the mapping's
  order. The headers siphon owns on a response it sends raise `ValueError`,
  the same list as `call.answer()`: `Via`, `From`, `To`, `Call-ID`, `CSeq`,
  `Max-Forwards`, `Contact`, `Record-Route`, `Route`, `Content-Length`,
  `Content-Type`, `RSeq`, `RAck`, `Require`, `Supported`, `Session-Expires`
  and `Min-SE`. A name or value that is not a `str` raises `TypeError`.
  Nothing is decided when `offer.answer()` raises.
- **`offer.answer(supported=[…])`**: option tags added to the `Supported`
  siphon writes on the 200 (RFC 3261 §20.37), after its own (`timer` when it
  negotiated a session timer) and each once: an extension the service behind
  the script implements, such as `tdialog` (RFC 4538) and `norefersub`
  (RFC 4488), which an MCPTT controlling function advertises on its 200 to a
  re-INVITE (TS 24.379 §10.1.1.4.7). `Require` stays siphon's. `100rel` and
  `timer` are siphon's to negotiate and raise `ValueError`, as does a tag that
  is not a token; a value that is not a list of `str` raises `TypeError`.

```python
@b2bua.on_reoffer
def upgrade(call, offer):
    # A participant raises the priority of its call: the request carries the
    # service's part and Resource-Priority (RFC 4412), the media is unchanged.
    if offer.kind == "refresh" and offer.request.get_header("Resource-Priority"):
        offer.answer(body=service_info_xml,
                     content_type="application/vnd.example.info+xml",
                     headers={"Resource-Priority": "example.0"})
```

Every request is answered. A handler that raises, or an async one that runs
past `script.handler_timeout_secs`, decides nothing and the offer is relayed.
A crossing offer is answered `491 Request Pending` (RFC 3261 §14.1) before the
script would see it. Not shown: a leg of a controller bridge
(`b2bua.bridge()`, a control-plane `dial` that bridges), whose offers siphon
relays between the two calls itself. Shown, with nobody to relay to: a
conference seat and a call the engine answered itself (both above), a leg the
script placed with `b2bua.originate()` and has not bridged, and a call merged
into a room with `b2bua.adopt_replaced`, whose far party's offer is answered
from the session in force when the handler leaves it.

**Several handlers.** Every registered `@b2bua.on_reoffer` handler runs, in
registration order, on the same `offer` object. Each `offer.answer()` or
`offer.reject()` replaces the decision before it, so the last handler to
decide wins. A handler that raises stops the ones after it, and the offer is
relayed as it arrived: an earlier handler's decision is dropped with it. A
script with several handlers should have each return early for calls that are
not its own, a conference handler for the merged or seated calls it tracks,
the ordinary hold handler for the rest:

```python
@b2bua.on_reoffer
def conference_seats(call, offer):
    if call.call_id not in CONFERENCE_CALLS:
        return
    offer.answer()

@b2bua.on_reoffer
def hold(call, offer):
    if call.call_id in CONFERENCE_CALLS:
        return
    if offer.kind == "hold" and offer.side == "a":
        offer.answer()
```

`@b2bua.on_reoffer_answered` adds `offer.status_code`, `offer.answer_sdp` (as
the offerer was sent it), `offer.answer_direction` and
`offer.answered_locally`, which is true when siphon answered: the script's
`reject()` or `answer()`, or a media engine that would not take the offer.
It is a notification; a raise there changes nothing.

In the SDK, `SipTestHarness.send_reoffer()` and `send_reoffer_answered()`
drive both handlers:

::: siphon_sdk.reoffer.Reoffer

## Re-offering a party: `b2bua.reoffer()`

`await b2bua.reoffer(call_id, sdp=None, leg="caller", timeout_ms=32000,
body=None, content_type=None, headers=None)` sends one party of a call a
re-INVITE in its own dialog, from any context: the caller's (on a call siphon
answered itself, its only dialog) or with `leg="callee"` the answered
callee's. It is how a script tells a party something it did not ask about:
RFC 7866's `a=record` when a recording ends by itself, or a change that is not
in the media at all, such as the priority of a call.

- **The offer** is `sdp` under siphon's `o=`, or with none the session in
  force toward that party (the media engine's description on a call it
  anchors) exactly as it was sent, its `o=` line included. Either goes out at
  the dialog's next `o=` version (RFC 3264 §8). The other party is told
  nothing.
- **`body` with `content_type`** is sent with the offer (RFC 5621 §3), by the
  rules of `offer.answer()`: a single part goes out as the second part of a
  `multipart/mixed` body after the SDP, a `multipart/*` body without an SDP
  part gets the SDP part first under its own boundary, and one with an SDP
  part (or an `application/sdp` body) is the offer itself.
- **`headers`** are added to the re-INVITE in the mapping's order. The headers
  siphon writes on it raise `ValueError`: `Via`, `From`, `To`, `Call-ID`,
  `CSeq`, `Max-Forwards`, `Contact`, `Route`, `Record-Route`,
  `Content-Length`, `Content-Type`, `Require`, `Supported`, `Session-Expires`,
  `Min-SE`, `RAck`, `RSeq` and `User-Agent`.
- **The answer.** A 2xx is ACKed and makes the offer the session in force.
  With no `sdp`, on a call the media engine answered itself (it is the far
  side of the party's session), an answer that changes the party's media (an
  address, a port, a direction, a key) is given to the engine as the party's
  new description. In every other case the engine is told nothing: an offer
  with the script's own `sdp` is not the engine's session, a session that
  relays to a second party is not answered for one side, and a conference seat
  takes no new description (an answer that moves a seat's media is logged and
  the seat keeps the media it had).
- **Glare** (RFC 3261 §14.1). A `491`, from the party or because an INVITE
  toward it was already in progress, is waited out and the re-INVITE sent
  again as a new request: after a random 0 to 2 seconds on a dialog whose
  Call-ID the party generated, 2.1 to 4 seconds on one siphon generated, up to
  three times within `timeout_ms`. While siphon's re-INVITE is in progress on
  a call with no second party, a re-INVITE or an UPDATE with an offer from
  that party is answered `491` (§14.2, RFC 3311 §5.2) without the script.

It resolves to the final status code, `491` when the glare outlasted the
retries or the time left, or `None` when no final response came within
`timeout_ms`. `b2bua.session_sdp(call_id, leg="caller")` reads the session in
force, for a script that re-offers it with one attribute changed.

```python
# Raise the priority of a call toward every other participant: the media is
# unchanged, the service's part and Resource-Priority (RFC 4412) say what is.
for participant in others:
    status = await b2bua.reoffer(
        participant, body=service_info_xml,
        content_type="application/vnd.example.info+xml",
        headers={"Resource-Priority": "example.0"})
```

## INFO: `@b2bua.on_info` and `b2bua.send_info`

An in-dialog INFO (RFC 6086) is how two parties speak an application package
inside a call: a request, an event, a state. `@b2bua.on_info` is the script's
side of it, `b2bua.send_info()` the way to start one.

### Receiving: `@b2bua.on_info`

Called with `(call, request)`, or `(call, request, leg)`, for an INFO from
either party of a bridged call, or from the caller of a call the script
answered itself. Every registered handler runs, in order.

- **`call`** is the call. `call.state` is its own: `"calling"`, `"ringing"` or
  `"answered"` (an INFO can arrive on an early dialog, and a script may refuse
  it). Call actions (`dial()`, `reject()`) have no effect here and are logged.
- **`request`** is the INFO: `request.body`, `request.content_type`,
  `request.get_header("Info-Package")`.
- **`leg`** is optional, and passed only to a handler that declares it (a `leg`
  parameter or `**kwargs`); `(call, request)` handlers are called as before.
  It is `"caller"` for an INFO from the A-leg party and `"callee"` from the
  B-leg party, the names `b2bua.send_info(leg=)` takes. It comes from the
  dialog, so it holds under `call.keep_call_id()`, where both legs share one
  Call-ID and comparing the INFO's Call-ID with `call.call_id` tells nothing.

**Answering.** `request.reply(code, reason)` answers it with a final status
(200-699), `request.set_reply_header(name, value)` adds a header to the answer
and `request.set_reply_body(body, content_type)` a body. For an Info Package,
RFC 6086 §4.3.2 forbids putting the package's own data in an INFO response (it
travels in INFO requests, see `send_info` below), so a body is for a legacy
INFO usage or data that is not the package's. An INFO the handler answers is **not** relayed.

**What it does not answer.** On a call with a far leg the INFO is relayed to
the other party, as it is with no handler. On a call siphon answered itself
there is no one to relay to, so siphon answers a bare `200 OK`. A handler that
raises leaves it the same way, and a `request.relay()` or other action is
ignored with a warning: only `reply()` answers an INFO.

**Retransmissions.** One gets the answer the first got, and the handler does
not run again (RFC 3261 §17.2.2).

**DTMF.** An INFO carrying `application/dtmf-relay` or `application/dtmf` is
surfaced to `@rtpengine.on_dtmf` and to a controller whichever way the INFO
goes, so a handler that leaves it (and sees it relayed) changes nothing.

**Async handlers.** An `async def` handler works the same way. Answer, then
start follow-up work with `asyncio.create_task(...)` and return.
`request.reply()` records the decision; siphon sends the response after the
handler's coroutine completes, and the task runs on the async driver
independently, so it can run first. The state INFO a task sends and the
response to the INFO that started it are separate transactions, and RFC 6086
defines no order between them (section 4.4): the response first is usual, not
guaranteed.

A handler that names `asyncio.create_task`, `ensure_future`,
`get_running_loop` or `get_event_loop` (directly, through an alias, or through
the `asyncio` module) is run on the async driver, which has the event loop
they need. The limit: siphon reads the names the handler's own code uses, so a
handler with no `await` that calls a plain helper which reaches for the loop
is not seen and fails with `no running event loop`. Add an `await` to the
handler (any one, even `await asyncio.sleep(0)`).

```python
import asyncio
from siphon import b2bua

@b2bua.on_info
async def on_info(call, request, leg):
    if request.get_header("Info-Package") != "example-package":
        return                                  # DTMF and the rest: relayed
    if call.state != "answered":
        request.reply(403, "Forbidden")
        return
    request.reply(200, "OK")
    asyncio.create_task(push_state(call, leg))
```

The [Info-Package cookbook](../cookbook/info-packages.md) builds a whole
package on it.

In the SDK, `SipTestHarness.send_info()` delivers an INFO to the handlers
(`leg=`, `headers=`, `body=`, `content_type=`, `bridged=`) and returns an
`InfoResult` with the answer, or `relayed` when none answered.

### Sending: `b2bua.send_info`

```python
status = await b2bua.send_info(call_id, body=None, content_type=None,
                               headers=None, timeout_ms=5000, leg="caller",
                               with_body=False)
```

Sends an INFO in the caller's dialog of the call whose SIP Call-ID is
`call_id` (`call.call_id`), or with `leg="callee"` in the answered callee's. On
a call siphon answered itself the caller's is its only dialog.

- **`body`** is `str` or `bytes`, of `content_type`.
- **`headers`** is a dict of extra headers (`Info-Package`,
  `Content-Disposition`, ...). The ones that place a request in its dialog
  (Call-ID, CSeq, From, To, Via, Route, Content-Length, ...) are siphon's and
  refused.
- **CSeq** is the dialog's next one on siphon's side, so a BYE siphon sends
  later follows it in order (RFC 3261 §12.2.1.1). The request goes to the
  remote target through the route set, and on UDP is retransmitted until
  answered.
- **The response** is awaited for `timeout_ms`. It resolves to the final status
  code, or with `with_body=True` to `(status, body bytes, content_type)`, or to
  `None` when none arrived in time (a late response is then absorbed).
- **Errors** are `ValueError` carrying a token: `not_found` (no such call),
  `bad_request` (a header may not be set), `invalid_state` (the leg has no
  dialog yet, such as a callee that has not answered).

`b2bua.send_info()` sends; it does not check what the party said it would
accept. RFC 6086 §4.2.1 forbids an INFO for a package the other party has not
advertised in `Recv-Info`, so the script reads that first.

## An announcement, then the callee

A caller that hears a prompt in early media and is then put through to the
callee already holds an answer: the engine's, in siphon's own 183. A caller
takes the first SDP it receives as the answer (RFC 3261 §13.2.1) and an answer
changes only through a new offer (RFC 3264 §8), so the callee is connected
behind the answer the caller has rather than through a new one:

```python
from siphon import b2bua, rtpengine

@b2bua.on_invite
async def announce_then_connect(call):
    call.progress(183, "Session Progress", anchor=True, profile="announcement",
                  headers={"P-Early-Media": "sendrecv"})
    await rtpengine.play_media(call, file="/prompts/pre-call.wav")
    call.dial(call.ruri)
```

`call.progress(anchor=True)` runs `rtpengine.answer_local` and sends the
engine's answer, like the control plane's anchored `progress`; `profile=` and
`ws_uri=` pick the media plan. `rtpengine.answer_local` followed by
`call.progress(183, body=sdp)` with that same SDP is the same thing.

What the dial does differently:

- The callee is offered a far leg the engine binds behind the caller's answer
  (siphon-rtp `offer_far`), never the caller's own offer. It leads with the
  codec the caller was answered with, so a callee that takes it is a plain
  relay; another codec it offered is transcoded.
- The callee's first SDP (early media or the 2xx) is that leg's answer, and
  the prompt stops. The caller is sent its own answer again, byte for byte
  with the same `o=`, in the 2xx and in a relayed 18x, or no SDP in an 18x
  once it holds the answer reliably (RFC 6337 §3.1.1, RFC 3262 §5).
- A callee that refuses or does not answer gives its far leg back before
  `@b2bua.on_failure` runs, so the handler finds the caller on the engine
  again: it can play another prompt, `dial()` someone else, `reject()`, or
  `answer()` (the 2xx repeats the held answer). A sequential `route()` offers
  each carrier the far leg, afresh when an earlier carrier's SDP took it.
- A callee that answers a codec the engine's offer did not list is released
  (ACK and BYE) and the call fails `488`.

Two dials are refused with `ValueError`: a parallel `fork()`, since the engine
connects one callee behind the answer at a time, and a `dial()` or `route()`
after an early answer that is not the engine's (SDP a script took from
elsewhere), since nothing can re-point that media. The engine side needs
siphon-rtp 0.15.0 or later (`offer_far`), and a plain RTP caller (not SRTP or ICE).

## `MediaHandle`

Returned by `call.media` — controls RTP anchoring for the call.

::: siphon_sdk.types.MediaHandle

## `ByeInitiator`

Identifies which side ended an answered call (surfaced on `@b2bua.on_bye`).

::: siphon_sdk.types.ByeInitiator


## Conference roster

Siphon keeps who is seated in each conference room (RFC 4575 needs it for its
NOTIFY bodies) and a script reads it; nothing of it is the script's, so it is
the same after a reload.

`call.conference` is `(conference_id, owner_call_id)` for a call seated in a
room, else `None`. `owner_call_id` is the SIP Call-ID of the conference dialog
that adopted the call with `b2bua.adopt_replaced`, `None` for a call seated with
`rtpengine.conference_join` / `conference_answer`. It reads in `@b2bua.on_bye`
and every other handler for as long as the seat is.

`b2bua.conference_roster(conference_id)` returns a list of dicts in the order
the seats were taken:

| Key | Value |
|---|---|
| `call_id` | the SIP Call-ID of the dialog with the seated party |
| `from_tag` | the seat's From-tag |
| `party_uri` | the seated party's own URI, or `None` |
| `role` | `talker`, `listener`, `muted`, `whisper` or `monitor` |
| `dtmf` | `"events"` or `"forward"`: whether the room sends the seat's RFC 4733 digits on to the other seats |
| `joined_at` | unix seconds, a float |
| `kind` | `"joined"` (`conference_join` / `conference_answer`) or `"adopted"` (`adopt_replaced`) |
| `owner_call_id` | the conference dialog that adopted the call; `None` for a joined seat |

An unknown room is an empty list.

`@b2bua.on_conference_change` is called as
`fn(conference_id, owner_call_id, change, call_id, roster)`, sync or `async`,
once for each seat that comes in (`change == "joined"`) and once for each that
goes out (`"left"`): a delete, `conference_leave`, the adopted call's BYE, a
credit or duration teardown, a silent seat (`media_timeout`), or the conference
dialog ending the calls it adopted. `call_id` is the seat that changed and
`roster` the room after the change. It runs off the SIP message path from
siphon's state; a raise is logged and counted, and the next change is still
delivered.

`b2bua.adopt_replaced(call, conference_id, role="talker", on_owner_leave="end",
on_last_leave="keep")`: `on_last_leave="end_owner"` BYEs the conference dialog
(`Reason: Q.850;cause=16`) once the last call adopted under it has left and no
seat but its own remains in the room; any other value raises `ValueError`.

`rtpengine.conference_join(..., dtmf=None)`, `rtpengine.conference_offer(..., dtmf=None)`
and `b2bua.adopt_replaced(..., dtmf=None)` take `"events"` (default) or
`"forward"`; `rtpengine.conference_route(..., dtmf=None)` switches it live and
`None` keeps the seat's setting. Any other value raises `ValueError`. An engine
that does not list `conference_dtmf` refuses `"forward"` and an explicit route
`dtmf` (`RuntimeError`, `501` for a merge) with nothing sent. `conference_route`
on a seat the room does not hold is an error (`RuntimeError`).
