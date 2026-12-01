# Media & RTP profiles

SIPhon anchors and transforms media through a pluggable media engine —
[RTPEngine](https://github.com/sipwise/rtpengine) over its NG control protocol by
default, or the native **siphon-rtp** engine ([choosing and managing an
engine](../media-engines.md)). A **profile** is a named bundle of engine flags —
SRTP↔RTP interworking, WebRTC, ICE handling, transcoding direction — that you
select per call with one argument.

This page is the **scripting recipe** — the `offer` / `answer` / `delete`
lifecycle and the profile catalogue. It is identical for both backends. For
*which* engine to run and *how to operate each one*, see
[Media engines: rtpengine vs siphon-rtp](../media-engines.md).

## Config

```yaml
# siphon.yaml
media:
  rtpengine:
    address: "127.0.0.1:22222"     # NG control protocol (UDP)
    timeout_ms: 1000
  sdp_name: "SIPhon"               # masks the endpoint identity in o=/s=
  health_check_interval_secs: 5    # exported as siphon_rtpengine_instances_up
```

Multiple engines load-balance with weighted round-robin:

```yaml
media:
  rtpengine:
    instances:
      - { address: "10.0.0.1:22222", weight: 2 }
      - { address: "10.0.0.2:22222", weight: 1 }
```

## Choosing a media engine

SIPhon drives one of three media engines, chosen with `media.backend`:

| `media.backend` | Engine | Control transport |
|---|---|---|
| `rtpengine` *(default)* | [RTPEngine](https://github.com/sipwise/rtpengine) | NG protocol, bencode over UDP |
| `siphon-rtp` | the in-house **siphon-rtp** engine | native JSON over a persistent TCP connection |
| `rtpproxy` | classic [rtpproxy](https://github.com/sippy/rtpproxy) relay | text protocol over UDP |

Everything else on this page — the `offer` / `answer` / `delete` lifecycle, the
profiles, and the `rtpengine` scripting namespace — is **identical** for all
backends; only the transport underneath changes.

!!! note "siphon-rtp is soak-tested from 1.0.0"
    The siphon-rtp backend is no longer experimental. Its known limits are
    listed in [Media engines](../media-engines.md).
    siphon as a SIPREC recording client (`lawful_intercept.siprec`) is not
    supported on siphon-rtp yet. The engine forks both directions of a call
    to one subscriber on a single m-line, told apart by SSRC, where an
    RFC 7866 session carries a stream per direction. siphon as the recording
    server (`srs`) runs on siphon-rtp only. For an N-party call, seat the
    parties in one of its mixing rooms instead (see
    [A conference focus with mixing](conference-focus.md)).

See [Media engines: rtpengine vs siphon-rtp](../media-engines.md) for the full
comparison, the `media.siphon_rtp` config, and how to run and operate each engine.

### Sharing one media engine between several nodes

A call that crosses several media-anchoring nodes (an edge proxy, a breakout
gateway, a media server) carries one `Call-ID` through all of them, so on one
engine they would collide. Give each node its own `media.siphon_rtp.scope` and
point them all at the same siphon-rtp engine, which must be **0.14.0 or later**:

```yaml
# edge node
media:
  backend: siphon-rtp
  siphon_rtp:
    address: "192.0.2.10:8080"
    scope: "edge"
```

```yaml
# breakout node, same engine
media:
  backend: siphon-rtp
  siphon_rtp:
    address: "192.0.2.10:8080"
    scope: "breakout"
```

Each node then holds its own call for the shared `Call-ID`, with its own ports
and offer/answer state, and receives only its own calls' events; the script does
not change. Both instances of a redundant pair use the same scope. What stays
per engine is everything the engine owns: its capacity (sessions, transcoding)
is shared by all the nodes on it, and every call is anchored on that engine's
interfaces and relay addresses, so nodes that need media on different networks
still need engines that reach them. A scope keeps cooperating nodes apart; it
does not protect one from another (see
[Media engines](../media-engines.md#several-nodes-on-one-engine-scope)).

One node anchoring **both legs of one call** (an edge proxy between two of its
own users) is the other case: there is one node scope, so the script names a
scope per leg with `rtpengine.offer(request, scope="orig")` / `scope="term"`,
passes the same scope to that leg's `answer`, and a plain
`rtpengine.delete(request)` on the BYE ends both. Works on every backend; see
[Two legs of one call on one node](../media-engines.md#two-legs-of-one-call-on-one-node).

### Classic rtpproxy (keep your existing relay)

Migrating an OpenSIPS / Kamailio / Sippy deployment? Point siphon at your existing
`rtpproxy` instead of standing up a new media engine — the script is unchanged, only
the config differs:

```yaml
media:
  backend: rtpproxy
  rtpproxy:
    address: "127.0.0.1:22222"     # rtpproxy -s udp:<addr>
    timeout_ms: 1000
    retries: 2                     # UDP retransmits (same cookie); rtpproxy de-dupes

# or several, for HA / weighted load-balancing (per-call-id affinity)
media:
  backend: rtpproxy
  rtpproxy:
    instances:
      - { address: "10.0.0.1:22222", weight: 2 }
      - { address: "10.0.0.2:22222", weight: 1 }
```

siphon speaks rtpproxy's classic `U`/`L`/`D` protocol on the wire. Because rtpproxy
only hands back a relay port (it does **not** rewrite SDP itself), siphon rewrites the
`c=`/`m=` lines for you — per media stream, including held media (`m=… 0`). Profiles
still apply, but only the flags rtpproxy understands: a profile's
`direction: ["internal","external"]` becomes bridge mode (`ie`/`ei`) and an
`asymmetric` flag maps through; IPv6 is detected per stream. SRTP/DTLS/ICE flags are
ignored — rtpproxy is a plain RTP relay (use `rtpengine` or `siphon-rtp` for SRTP↔RTP,
WebRTC, or transcoding). A profile's
[`address_family`](#ipv4-and-ipv6-interworking) is unsupported here too — rtpproxy's
`6` modifier reports the family of the address the command carries, it cannot select
one for the relay — and siphon warns at boot naming any profile that sets it. It has
the same weighted round-robin + per-call-id affinity and per-instance `V` health
probes as the other backends.

!!! note "rtpproxy is anchor-only"
    The extra `rtpengine` verbs — announcements / tones (`play_media`, `play_dtmf`),
    gating (`silence_media` / `block_media`), DTMF events, and SIPREC/MPTY
    subscriptions — are not available on the rtpproxy backend and raise a clear
    error. They need `rtpengine` or `siphon-rtp`.

## The offer / answer / delete lifecycle

Anchor the offer when the INVITE arrives, the answer when the 2xx comes back, and
release on teardown. RTPEngine rewrites the SDP so media flows through it.

On a **proxy**:

```python
from siphon import proxy, registrar, rtpengine

@proxy.on_request
async def route(request):
    if request.in_dialog:
        if request.method == "BYE":
            await rtpengine.delete(request)
        elif request.method == "INVITE" and request.body:
            await rtpengine.offer(request, profile="srtp_to_rtp")  # re-INVITE
        request.loose_route() and request.relay()
        return

    contacts = registrar.lookup(request.ruri)
    if request.method == "INVITE" and request.body:
        await rtpengine.offer(request, profile="srtp_to_rtp")
    request.record_route()
    request.fork([c.uri for c in contacts])

@proxy.on_reply
async def reply_route(request, reply):
    if 200 <= reply.status_code < 300 and reply.has_body("application/sdp"):
        await rtpengine.answer(reply, profile="srtp_to_rtp")
    reply.relay()

@proxy.on_cancel
async def cancel_route(request):
    await rtpengine.delete(request)   # release media for an abandoned call
```

On a **B2BUA** it's the same three calls in `@b2bua.on_invite` / `on_answer` /
`on_bye` (+ `on_failure` / `on_cancel`); pass `call=` to `answer()` so it reuses the
A-leg Call-ID that matched the offer (see [the SBC recipe](sbc.md)).

### When the far side is not SIP

Sometimes the other side of a call is not a SIP agent: a media server your script
reaches over its own API, which terminates RTP itself and hands back an answer SDP.
There is no reply to pass to `answer()`, so pass the SDP. The coroutine resolves to
the rewritten SDP, which you send in your own 2xx:

```python
@b2bua.on_invite
async def on_invite(call):
    await rtpengine.offer(call, profile="rtp_passthrough")   # rewrites call.body
    far_sdp = await my_media_server.connect(call.body)       # your transport, not SIP
    sdp = await rtpengine.answer(call, sdp=far_sdp)
    call.answer(200, "OK", body=sdp, content_type="application/sdp")
```

`call` names the offer being answered. From a handler that only has the
identifiers, pass `(call_id, from_tag)` instead; a bare `call_id` is refused because
it names no from-tag. `to_tag=` names the answering party to the engine. Leave it
out and siphon reuses the tag an earlier answer on the call recorded, so a later
re-offer and re-answer reach the same party. The offer's profile still decides the
media work, transcoding included when the two sides share no codec. No source
address is carried for the far side (siphon never heard from it), so a profile's
`received_from` does not gate its media.

### When a party's new SDP arrives in another dialog

On an access transfer (an SRVCC handover, TS 24.237) one party of a call siphon
already anchors comes back in a new INVITE, with a Call-ID of its own, and its
leg has to be re-pointed at the SDP of that INVITE. Pass the SDP to `offer()` and
name the party by the anchored call's Call-ID and that party's tag:

```python
# old_call_id / far_tag: the anchored call, and the tag of the party moving.
sdp = await rtpengine.offer((old_call_id, far_tag), sdp=new_invite.body)
# ... send `sdp` to the party that stays, get its answer back ...
answer = await rtpengine.answer((old_call_id, far_tag), sdp=their_sdp, to_tag=near_tag)
```

On a call siphon has anchored this goes to the engine as a re-offer, so every
port the call holds stays put, addressed by the engine's own call-id even after a
transfer re-anchored the call. Either party may re-offer: the tag of the party
that made the first offer, or the tag its answer recorded for the other one, and
the profile half that shapes it follows the same rule as a re-INVITE's. The
answer comes back with the two tags the other way round. On a call siphon has not
anchored, a raw offer is the call's first offer. No message body is read or
written, the coroutine resolves to the rewritten SDP, and no source address is
carried, so `received_from` does not gate that party's media.

!!! warning "Always release"
    `offer` without a matching `delete` leaks an RTPEngine session until its
    inactivity timeout. Handle every teardown path — `on_bye`, `on_failure`,
    `on_cancel` (proxy: `@proxy.on_cancel`) — or media lingers.

!!! note "A failed `answer` in `@b2bua.on_answer` fails the call"
    If `rtpengine.answer()` raises there, siphon does not connect the call: the
    answered B-leg is ACKed and BYEd, `on_failure` fires with `500`, and no
    answer-time charging is reported. Unless the failure handler routes the call
    somewhere else, the caller gets that `500`. That is deliberate — the
    B-leg has answered but the A-leg has not yet, so this is the last point at
    which a call with no media path can still be stopped rather than billed.
    Catch the exception yourself only if you can actually recover; swallowing it
    to keep the call up gives you a connected call that carries no audio in
    either direction. `call.terminate()` from the same handler does the same
    thing explicitly.

### An announcement before the callee rings

Answer the caller in early media on the engine, play the prompt, then dial:

```python
@b2bua.on_invite
async def announce_then_connect(call):
    call.progress(183, "Session Progress", anchor=True, profile="announcement",
                  headers={"P-Early-Media": "sendrecv"})
    await rtpengine.play_media(call, file="/prompts/pre-call.wav")
    call.dial(call.ruri)
```

The callee is offered a far leg the engine binds behind the caller's answer,
and the caller keeps that answer for the whole call: its 2xx repeats it byte for
byte. A busy callee gives the far leg back, so `@b2bua.on_failure` can play
another prompt or dial again. See
[An announcement, then the callee](../reference/call.md#an-announcement-then-the-callee)
for what is refused and why. Needs the native siphon-rtp engine, 0.15.0 or later.

## Built-in profiles

| Profile | Interworking |
|---|---|
| `rtp_passthrough` | Plain RTP both sides — anchoring only (the default) |
| `srtp_to_rtp` | SRTP UE ↔ RTP core (VoLTE/secure access ↔ trunk) |
| `rtp_to_srtp` | The reverse pairing — RTP access ↔ SRTP core |
| `ws_to_rtp` | WebSocket UE (RTP/AVPF + ICE) ↔ RTP core |
| `wss_to_rtp` | Secure WebSocket (DTLS-SRTP/AVPF + ICE) ↔ RTP core |
| `srs_recording` | Recording sink — plain RTP, media handover + port latching |
| `siprec_src` | SIPREC SRC subscription leg toward the recorder |
| `voice_ai` | Plain RTP toward the caller, audio bridged to a WebSocket AI backend |

`ws_to_rtp` / `wss_to_rtp` are what make a **WebRTC** gateway work — terminate the
browser's DTLS-SRTP + ICE on one side, plain RTP toward your core on the other.

## Custom profiles

Define your own under `media.profiles` — any RTPEngine flag, per direction:

```yaml
media:
  profiles:
    srtp_to_srtp:
      offer:
        transport_protocol: "RTP/SAVP"
        ice: "remove"
        replace: ["origin"]
        direction: ["external", "internal"]
      answer:
        transport_protocol: "RTP/SAVP"
        ice: "remove"
        replace: ["origin"]
        direction: ["internal", "external"]
```

```python
await rtpengine.offer(request, profile="srtp_to_srtp")
```

### One profile for a browser and a desk phone: `webrtc: auto`

A half marked `webrtc: auto` is written for the ordinary peer and becomes
WebRTC only where the party it faces is a browser. Toward a WebRTC party the
half takes `transport_protocol: UDP/TLS/RTP/SAVPF`, `ice: force`, DTLS (an
explicit `dtls: passive` or `active` is kept, `off` is dropped) and
`rtcp_mux: [require]` in place of whatever it set for those; everything else it
says (`replace`, `flags`, `direction`, codecs) is kept.

```yaml
media:
  profiles:
    extension:
      offer:                    # toward each forked contact
        webrtc: auto
        transport_protocol: "RTP/AVP"
        ice: "remove"
        replace: ["origin"]
      answer:                   # toward the caller
        webrtc: auto
        transport_protocol: "RTP/AVP"
        ice: "remove"
        replace: ["origin"]
```

Which party decides each half:

| Half | Faces | Turns WebRTC when |
|---|---|---|
| `offer` | each forked contact | the contact's REGISTER arrived over `ws`/`wss` (RFC 7118), or its Contact URI says `transport=ws`/`wss` (any case), as a browser behind a relaying edge proxy with Path does |
| `answer` | the offerer (the caller) | its first live audio section (port not 0) is `UDP/TLS/RTP/SAVPF` with `a=ice-ufrag` and `a=fingerprint`, its own or from the session level (RFC 8839, RFC 8122) |

A control-plane `dial` to an `{aor}` decides the `offer` half per contact (and
`originate {aor}` and `dial {on_answer: "bridge"}`, which anchor each contact as
a call of its own, turn every auto half WebRTC for a `ws`/`wss` contact), so one
ring reaches a browser and a desk phone with a single profile: each is offered
SDP of its own kind from its own engine allocation, the branch that answers
settles the call, and the other allocation is released (see
[`dial`](../reference/control-plane.md#dial--ring-while-the-caller-waits)). A
script's `rtpengine.offer()` anchors once, before any fork, so there only the
`answer` half is decided (from the caller's offer) and the `offer` half applies
as written; a later `rtpengine.answer(reply, profile="extension")` follows what
the offer anchored. `webrtc` takes `auto` only, and `rtpproxy` fails the config
load because the WebRTC set needs `rtcp-mux`.

`#` is reserved in a profile name: the resolved forms are `base#webrtc-offer`,
`-answer` and `-both`. A config that names a profile with one fails to load, and
a control verb's `profile` (`dial`, `originate`, `bridge`, recording) or a
script's `rtpengine` `profile=` cannot select a resolved form directly (a script
gets a `ValueError`). Name the base profile; siphon picks the form.

### IPv4 and IPv6 interworking

`address_family` pins the family the engine allocates its **own** relay endpoints
in for that side of the call. Leave it unset (the default) and the engine follows
the offered SDP, which gives you a single-family relay — fine until one side is
v6-only. Set it per direction to bridge, e.g. a v6 VoLTE access leg reaching a v4
core:

```yaml
media:
  profiles:
    v6_access_to_v4_core:
      offer:                     # toward the core: hand it a v4 endpoint
        replace: ["origin"]
        address_family: "IP4"
      answer:                    # back toward the v6 UE
        replace: ["origin"]
        address_family: "IP6"
```

The value is the SDP `addrtype` spelling, `IP4` or `IP6` (`ipv4` / `ipv6` are
accepted and normalised; anything else fails the config load, because a media
engine ignores an unknown family silently and you would get a relay in the wrong
family with no error). The engine needs an interface configured in the target
family — rtpengine's `interface=` must list both, otherwise it has nothing to
allocate from.

Works on **rtpengine** (sent as the dedicated `address family` NG key) and
**siphon-rtp** (the `address_family` control field). The classic **rtpproxy**
backend has no equivalent and logs a warning at boot if a profile sets it.

### Bridge a leg's audio to a WebSocket server

`ws_uri` hands a leg's audio to an external WebSocket media server instead of a
far SIP leg: the engine dials the URI and relays the leg's RTP to it as L16
(decode → uplink, downlink → encode). The WS server *is* that leg's far side, so
this is the shape a call answered by a speech backend takes — pair it with
[`rtpengine.answer_local`](#the-offer--answer--delete-lifecycle), which
synthesises the 2xx answer with the engine as the far side.

```yaml
media:
  backend: siphon-rtp          # required — see the capability table below
  siphon_rtp:
    address: "127.0.0.1:9000"
  profiles:
    voice_ai:                  # overrides the built-in of the same name
      offer: &voice_ai_flags
        transport_protocol: "RTP/AVP"
        ice: "remove"
        dtls: "off"
        replace: ["origin"]
        ws_uri: "wss://ai.example.com/stream/{call_id}"
        ws_vad: true           # emit speech_started / speech_stopped edges
        ws_barge_in: true      # cut playout locally on the caller's speech
        ws_vad_engine: neural  # "is this speech", not "is this loud"
        ws_vad_min_speech_ms: 100  # leading run before the speech-start edge
        ws_vad_threshold: 2000000
        ws_vad_hangover_ms: 300
        noise_suppression: true
        echo_cancellation: true
        echo_delay_search_ms: 400
        received_from: true    # gate on the real post-NAT source
      answer: *voice_ai_flags
```

The URI supports `{call_id}`, `{from_tag}`, `{from_user}` and `{to_user}`,
expanded per call. An unrecognised placeholder fails rather than passing through
as a literal, so a typo cannot reach the engine as part of the URI path. Each value arrives percent-encoded (every character outside
`A-Z a-z 0-9 - . _ ~` as `%XX`), so a Call-ID carrying `+`, `/`, `&` or `%`
cannot change the URI; read it back with the usual URI or query decoding
(`parse_qs`, your framework's query params) and you get the exact Call-ID.

When the endpoint depends on something only the script knows — a session token,
a tenant lookup — pass it per call instead. It wins over the profile's own value,
and is recorded on the media session so a later `answer` reuses the same bridge
without repeating it:

```python
@b2bua.on_invite
async def on_invite(call):
    sdp = await rtpengine.answer_local(
        call,
        profile="voice_ai",
        ws_uri=f"wss://ai.example.com/stream?token={await mint_token(call.call_id)}",
    )
    if sdp is not None:
        call.answer(200, "OK", body=sdp, content_type="application/sdp")
```

The built-in `voice_ai` profile sets the DSP and VAD flags (including
`ws_vad_engine: neural`, `ws_vad_min_speech_ms: 100` and `received_from`) but
deliberately leaves `ws_uri` unset — there is no sensible default endpoint, so
supply it in YAML or per call as above. An entry of the same name under
`media.profiles` **replaces** the built-in rather than merging with it, so
restate every flag the override still wants.

`ws_uri`, the `ws_*` knobs, `noise_suppression` and the `echo_*` knobs are
**`siphon-rtp` only**. siphon refuses to start if a `media.profiles` entry sets
one on another backend, and a script naming such a profile gets a `ValueError`
naming the field — see [media engines](../media-engines.md) for the full
capability table.

### Gate media ingress to the signalling source

`received_from: true` carries the real post-NAT source IP siphon saw the request
arrive from, and the engine gates that leg's ingress to it. For a NATed UA whose
`c=` line advertises an unroutable private address, that is a **tighter**
RTPBleed source gate than the signalled address could give. Only the IP is
carried — media and signalling ports differ, so the port is never gated.

```yaml
media:
  profiles:
    nated_access:
      offer:
        replace: ["origin"]
        received_from: true
      answer:
        replace: ["origin"]
        received_from: true
```

Each party is pinned to its **own** signalling source, by its own half of the
profile: the `offer` half is the caller's and the `answer` half the callee's,
whichever of them sends the SDP. `rtpengine.offer(request)` carries the
request's source, `rtpengine.answer(reply)` the source the reply arrived from
(never the caller's, with or without `call=`), and a re-INVITE or UPDATE from
the callee is pinned by the `answer` half although it travels as an offer. The
same holds on a delayed offer, where the callee offers in its 2xx and the caller
answers in its ACK. Set it on one half only when just one side is behind NAT.

The rest of a half works the other way round, and it helps to keep the two
apart. `received_from` is about the party whose SDP a command **carries**.
Everything that shapes SDP (`transport_protocol`, `direction`, ICE, DTLS, codec
handling) is about the party the rewritten SDP is **sent to**: the `offer` half
is what the callee is sent and the `answer` half what the caller is sent. That
too holds for the life of the call. When the callee re-offers (a hold, say),
its offer is relayed to the caller under the `answer` half and the caller's
answer goes back to the callee under the `offer` half, so with `srtp_to_rtp`
the SRTP side is offered SRTP and the plain side plain RTP whoever sends the
re-INVITE. A script keeps passing the same `profile=` to `rtpengine.offer()` and
`rtpengine.answer()` on every request and reply, as in the examples above.

Off by default, because it is wrong for a deployment whose media legitimately
arrives from a different address than its signalling (a separate media gateway,
or a carrier that splits the two). Honoured by **rtpengine** (the `received from`
NG key) and **siphon-rtp**; **rtpproxy** has no equivalent and fails the config
load.

`rtcp_mux` takes the same RFC 5761 directives rtpengine does — `offer`,
`require`, `demux`, `accept`, `reject`, `remove` — to override the mux decision
the engine would derive from the offered SDP. Empty (the default) mirrors the
offer. An unknown token fails the config load rather than being silently dropped
by the engine.

## Shape the SDP yourself

For codec filtering, hold, or attribute tweaks without RTPEngine, use the `sdp`
namespace:

```python
from siphon import sdp

s = sdp.parse(request)
for m in s.media:
    if m.media_type == "audio":
        s.filter_codecs(["PCMU", "PCMA"])   # keep only G.711
        # m.port = 0                          # ... or put audio on hold
s.apply(request)
```

## More media control

The `rtpengine` namespace also drives announcements and tones (`play_media`,
`play_dtmf`), gating (`silence_media` / `block_media`), DTMF events (`@rtpengine.on_dtmf`),
and conference/MPTY subscriptions — useful for IVR, MMTel announcements, and recording.
On siphon-rtp, `conference_join` seats a call in one of the engine's mixing rooms; see
[A conference focus with mixing](conference-focus.md).

### React to a dead media path

The media engine reaps a call whose media stops flowing (no packets past its
inactivity window). Handle `@rtpengine.on_media_timeout` to release the per-call
state that no BYE will now clear — Rx/N5 QoS sessions, offline charging, dialog
or session-store entries. It is the media-path analogue of the abandoned-call
teardown `@proxy.on_cancel` / `@b2bua.on_cancel` cover.

```python
from siphon import rtpengine, log

@rtpengine.on_media_timeout
async def media_gone(call_id, from_tag):
    log.warn(f"media timeout on {call_id} — releasing call state")
    # The release calls are awaitable, so the handler is `async def`:
    # e.g. await diameter.rx_str(session_id) / await sbi.delete_session(...)
    # / cdr.write(...)
```

Filter to a specific call with `@rtpengine.on_media_timeout(call_id=..., from_tag=...)`,
the same shape as `@rtpengine.on_dtmf`.

!!! note "siphon-rtp only, for now"
    This event is delivered by the native **siphon-rtp** backend, which pushes it
    over its control connection. The rtpengine backend's event log carries only
    DTMF, so `@rtpengine.on_media_timeout` does not fire under rtpengine yet —
    see [Media engines](../media-engines.md).

### Record a relayed call

On siphon-rtp, `rtpengine.start_recording` records a relayed call as well as a
call the engine answered itself. With `channels="stereo"` and
`direction="both"` each party is on its own channel. `format="ogg_opus"` writes
Opus in Ogg, about a seventh of the size of a WAV, which is the one to pick for a
file that leaves the node; it needs siphon-rtp 0.15.0 or later, and siphon
refuses it on an older engine rather than send a frame the engine cannot parse.

Start it once the call is answered, and pick the file up in
`@rtpengine.on_recording_finished` rather than waiting in the handler that
started it, so a long call does not hold a handler open:

```python
from siphon import b2bua, rtpengine, log

@b2bua.on_answer
async def answered(call, reply):
    await rtpengine.answer(reply, call=call)
    await rtpengine.start_recording(call, format="ogg_opus", channels="stereo",
                                    direction="both",
                                    path=f"/var/spool/recordings/{call.call_id}.opus")

@rtpengine.on_recording_finished
async def recording_closed(call_id, from_tag, recording_id, path, reason, duration_ms):
    if path is None or duration_ms == 0:
        log.warn(f"{call_id}: recording {recording_id} left no audio ({reason})")
        return
    log.info(f"{call_id}: {path} closed after {duration_ms} ms ({reason})")
```

`call_id` is the SIP Call-ID of the party the recording was on, the key the
call's CDR carries. The file is written by the engine, so a script reading it
needs the same directory mounted where the engine writes it.

## See also

- Real examples: [`examples/proxy_rtpengine.py`](https://github.com/siphon-project/siphon-sip/blob/main/examples/proxy_rtpengine.py), [`examples/b2bua_rtpengine.py`](https://github.com/siphon-project/siphon-sip/blob/main/examples/b2bua_rtpengine.py).
- [SBC (B2BUA)](sbc.md) — media anchoring in a topology-hiding SBC.
