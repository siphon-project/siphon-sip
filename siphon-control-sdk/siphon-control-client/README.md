# siphon-control-client

Async Rust client for the [SIPhon](https://github.com/siphon-project/siphon-sip)
external control plane (`siphon-control.v1`) — an ARI/ESL-class rail for driving
handed-over calls out of process. Hides the wire: no manual JSON, no request-id
bookkeeping, no hand-rolled `rpc()`.

## Layering

- [`ControlClient`] / [`ControlServer`] are the **protocol-agnostic core**:
  transport, `hello`, request-id correlation, reconnect + `resync`, and a generic
  event stream. Their headline primitive is
  `ControlClient::command(module, verb, target, args)`, which works for any
  adapter (`sip`, and future `smpp`/`ss7`) with zero changes.
- [`sip`] is a **typed facade**: [`sip::Call`]'s verbs (`answer`/`hangup`/
  `refer`/…) are thin wrappers over `command("sip", …)`, and the
  `StasisStart`→`Call` dispatch lives there.

## Two connection modes

- **Inbound-persistent** (`SipClient`): the app connects to siphon and keeps one
  long-lived socket (does `hello`).
- **Per-call-connect** (`SipServer`): siphon dials the app per handed-over call
  (the app is a WS server; no `hello`).

```rust
use siphon_control_client::{ClientConfig, sip::SipClient};

# async fn demo() -> Result<(), siphon_control_client::ControlError> {
let client = SipClient::connect(
    ClientConfig::new("ws://siphon:9090/control/ws", "ivr-app", "s3cr3t"),
)
.await?;

client
    .on_call(|call| async move {
        call.answer().await?;
        call.transfer("sip:agent@pbx").await
    })
    .await?;
# Ok(())
# }
```

## `sip::Call` verbs

Every verb the server's `sip` adapter describes has a typed method:

- **Answering:** `answer`, `answer_with`, `answer_anchored` (answer and anchor
  the media on the engine in one act), `ring`, `progress`, `reject`, `hangup`,
  `drop` / `drop_and_ban`.
- **Dialling:** `dial(targets, DialOptions)` rings B-legs while the app keeps the
  channel; a `DialTarget` is a URI or a registered AoR. With
  `DialOnAnswer::bridge()` it rings phones for an answered, anchored caller.
  `cancel_dial(reason)` gives the ringing dial up and leaves the caller as the
  dial found it: the phones are CANCELled and the dial ends in `DialFailed`
  with code 487. `route` hands the call back to siphon with a routing decision.
  A URI target of either (`DialTarget::uri_routed`, `RouteTarget { route, .. }`) can
  carry its own route set, topmost first, which is how an IMS application
  server sends a session back through the S-CSCF with the Route it was given.
  Any target (`DialTarget::contact_host(..)` on either form,
  `RouteTarget { contact_host, .. }`) and `OriginateOptions::contact_host(..)`
  name the host siphon presents in its own Contact on that leg, in place of the
  address it advertises, for a peer that identifies the tenant or account by
  that host. Only the host changes.
  `DialTarget::verify_server(bool)` and `RouteTarget { verify_server, .. }` verify
  (or not) the server certificate when that leg opens a new outbound TLS
  connection, over the gateway it routes to and the server's `tls.verify_server`.
  `DialTarget::profile(..)` (either form) is the media profile for that branch
  alone, over `DialOptions::profile`; a target without one inherits the dial's.
  One ring can then reach a phone behind NAT that needs a latching relay and a
  trunk that asks for SDES-SRTP. A connecting dial that names no profile anchors
  every branch or none, so either every target names one or none does.
  `DialOptions::offer(DialOffer::Early)` (or `DialTarget::offer(..)`, which
  wins) sends each phone of a `DialOnAnswer::Bridge` dial an SDP offer in its
  INVITE, allocated on the media engine from the caller's media, for peers that
  refuse a delayed-offer INVITE; `DialOffer::Delayed` is the server's default.
  The server refuses `offer` on a connecting dial.
  The caller's side of the same: `ResponseOptions::contact_host` with
  `answer_with_options` / `progress_with_options` (anchored too),
  `ring_with_contact_host`, `DialOptions::caller_contact_host` and
  `route_with_caller_contact_host`, the host of siphon's Contact toward the
  caller, fixed once an 18x or 2xx went out.
  `contact_user` works the same way for the user part of that Contact, which
  is otherwise userless (`<sip:trunk-7@sbc.example.net:5061;transport=tls>`):
  `DialTarget::contact_user(..)`, `RouteTarget { contact_user, .. }`,
  `OriginateOptions::contact_user(..)`, `ResponseOptions::contact_user`,
  `DialOptions::caller_contact_user`, and `ring_with_caller_contact` /
  `route_with_caller_contact`, which take a `CallerContact { host, user }`.
  `DialTarget::uri_through(uri, "trunk-b")` sends a target through a configured
  gateway group instead of a `next_hop`: a member of it is the next hop, `uri`
  stays the Request-URI, and the leg answers challenges with that group's
  credentials alone. `DialOptions::gateway_group(..)` is the default for every
  `uri` target naming neither, and `OriginateOptions::gateway_group(..)` and
  `TransferDial { gateway_group, .. }` do the same for an originate and a
  transfer's new leg. An unknown group is `not_found`, one with no member up
  `unavailable`.
  `DialTarget::uri(..).credentials(Credentials::new(user, password).realm(..))`
  gives a leg digest credentials of its own: it answers its challenges, and
  its dialog's, with them ahead of its group's. `DialOptions::credentials(..)`,
  `OriginateOptions::credentials(..)` and `TransferDial { credentials, .. }`
  take them too. With a realm a challenge naming another goes unanswered and the
  leg ends `unauthorized`. `Credentials`' `Debug` prints the password as `***`.
  `DialTarget::reroute_after_progress(false)` ends a sequential dial on that
  target once it has rung (a 101-199): its ring timeout, busy or other failure
  is the dial's and no later target is rung, for a hunt across several routes
  to one destination. Left unset it stays off the wire (server default `true`).
  A target that never rang, and a 503 with Retry-After, still move the hunt on;
  a 6xx ends a sequential dial either way.
- **Transfers:** `refer` / `transfer` / `refer_replaces` send a REFER.
  `accept_refer` and `reject_refer` decide a pending inbound one.
  `accept_refer_dialling(target, mode, profile, &TransferDial)` names who the
  transfer dials and what that leg presents: a `TransferTarget` is
  `TransferTarget::uri(..)`, `TransferTarget::uri_routed(..)` (a URI whose
  new leg's INVITE carries a route set, topmost first, as `DialTarget::uri_routed`
  does for a dial) or `TransferTarget::aor(..)`, a registered
  address-of-record dialled over the flow its phone registered on with every
  registered contact rung, and `TransferDial` carries `next_hop`, `from`,
  `from_display`, `p_asserted_identity`, `privacy` and `headers`, and
  `number_policy` or `format` for how the numbers in that identity are written.
  `accept_refer_controller(timeout)` has the server answer `202` and dial
  nothing, leaving the transfer to the app, which then reports with
  `complete_refer(code, reason)`.
- **Breaking (next minor):** `TransferTarget` gained the `UriRouted` variant and is
  now `#[non_exhaustive]`; an exhaustive `match` on it needs a wildcard arm.
- **Replacing a party:** `replace_peer` swaps one leg of an answered call for a
  freshly dialled target with no REFER involved, and `replace_peer_dialling`
  takes the same `TransferTarget` and `TransferDial`.
- **Finishing an attended transfer:** `adopt_peer(&HostedDialog)` moves the party
  on the other end of the consultation call a REFER's `Replaces` named (the
  `replaces.local` of `TransferRequested`, whose `peer` already says who that is)
  onto this call, in the referrer's place; `PeerReplaced` with `origin` `"adopt"`
  (`PeerReplacedPayload::from`) says it landed.
- **Bridging:** `bridge`, `unbridge`.
- **Media:** `play(PlaySource, PlayOptions)`, `play_file`, `stop`, `dtmf`,
  `hold`, `unhold`. A `PlaySource` is a `file`, a `db_id`, a `blob`, a `tone`
  (preset or cadence) or a `url` (HTTP or HTTPS). `PlayOptions::repeat` is a
  total play count, or `PlayRepeat::Forever` (`"inf"` on the wire) to play
  until stopped, and `PlayOptions::gain_decibels` plays louder or quieter.
- **Streaming and recording:** `stream_start` / `stream_start_with` /
  `stream_stop` / `stream_stop_with`, and `StreamOptions::stream_id` /
  `stream_stop_tee` for several tees on one call (up to 4, each named;
  needs an engine that lists `ws_tee_streams`), `record_start` / `record_stop`,
  `record_add_source` / `record_remove_source` (another channel summed into a
  running recording; `RecordingSourceRemoved` when it comes off).
  `StreamOptions::bridge().metadata(StreamMetadata::try_from(json!({...}))?)`
  hands the bot a takeover connects a JSON object in its start frame;
  `StreamMetadata` refuses anything but an object of at most
  `MAX_STREAM_METADATA_BYTES` (4096) as compact JSON, and its `Debug` prints
  only the size.
- **Headers and variables:** `set_header`, `get_header`, `remove_header`,
  `set_var`, `get_var`. `command(verb, args)` is the generic escape hatch.

`SipClient::originate` and `SipClient::originate_aor` place a call.

## Errors

A rejected command maps to `ControlError::Command` carrying the stable
`ControlErrorCode`. `unsupported_verb` (`ControlError::is_unsupported_verb`) is
what a verb answers when the configured media backend cannot carry it out: the
stream and record verbs are siphon-rtp-only, and so is `PlayRepeat::Forever`.

## License

MIT
