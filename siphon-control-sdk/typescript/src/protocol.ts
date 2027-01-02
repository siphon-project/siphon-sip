/**
 * Wire protocol for the SIPhon external control plane (`siphon-control.v1`).
 *
 * This module is the TypeScript mirror of the Rust `siphon-control-proto` crate
 * and the server's inline `src/control/protocol.rs`. The frame shapes here are
 * **byte-identical** to what the server emits and parses:
 *
 * - **command** (client → siphon): `{id, type:"command", module?, verb, target, args}`
 * - **reply** (siphon → client, `id` echoed): `{id, type:"reply", status, result|error}`
 * - **event** (siphon → client, un-id'd, pushed): `{type:"event", event, channel?, app?, call_id?, sip_call_id?, payload?}`
 *
 * `module` routes a command to the registered adapter (`sip`|`smpp`|`ss7`);
 * substrate verbs (`hello`, `resync`, `describe`, `set_var`, `get_var`) omit it.
 */

/** The WebSocket subprotocol token this rail speaks. */
export const SUBPROTOCOL = "siphon-control.v1";

/** The protocol version this build implements. */
export const PROTOCOL_VERSION = 1;

/** Adapter routing key for the built-in SIP adapter. */
export const MODULE_SIP = "sip";
/** Adapter routing key for an SMPP adapter (registered by a host binary). */
export const MODULE_SMPP = "smpp";
/** Adapter routing key for an SS7 adapter (registered by a host binary). */
export const MODULE_SS7 = "ss7";

/** The mandatory first-frame handshake verb. */
export const HELLO = "hello";
/** Substrate verb: re-enumerate the channels this connection owns. */
export const RESYNC = "resync";
/** Substrate verb: fetch the registered adapters' schema. */
export const DESCRIBE = "describe";
/** Substrate verb: set a per-channel variable. */
export const SET_VAR = "set_var";
/** Substrate verb: read a per-channel variable. */
export const GET_VAR = "get_var";
/**
 * Substrate verb: every registered AoR and the `seq` the set is current to
 * (the app must subscribe to `registration`).
 */
export const REGISTRATIONS = "registrations";
/**
 * Substrate verb: every outbound registration and its `seq` (the app must
 * subscribe to `outbound_registration`).
 */
export const OUTBOUND_REGISTRATIONS = "outbound_registrations";

/** The `type` discriminator on every frame. */
export type FrameType = "command" | "reply" | "event";

/** The status of a reply. */
export type ReplyStatus = "ok" | "error";

import type { ControlErrorCode } from "./errors";

/** The error body of a failed reply. */
export interface ReplyError {
  code: ControlErrorCode;
  message: string;
  /**
   * Machine-readable fields beside the prose (the engine refusal `token`, the
   * `argument` it is about, the bound it broke). Absent from a refusal with
   * nothing to add.
   */
  details?: Record<string, unknown>;
}

/** A reply frame (siphon → client, `id` echoed). */
export interface ReplyFrame {
  id: string;
  type: "reply";
  status: ReplyStatus;
  /** Present on success. */
  result?: unknown;
  /** Present on failure. */
  error?: ReplyError;
}

/**
 * A pushed event frame (siphon → client, un-id'd).
 *
 * Carries the stable id triple `{channel, call_id, sip_call_id}` so a controller
 * joins CDR + HEP with no mapping table: `sip_call_id` is byte-identical to the
 * CDR `call_id` and the HEP correlation chunk.
 */
export interface EventFrame {
  type: "event";
  /** Event name (e.g. `"StasisStart"`, `"StasisEnd"`). */
  event: string;
  /** The channel this event concerns (leg-scoped id), when applicable. */
  channel?: string;
  /** The application the channel was handed to. */
  app?: string;
  /** The internal call UUID (`CallActor.id`) — the grouping key across legs. */
  call_id?: string;
  /** The per-leg SIP Call-ID — the CDR / HEP join key. */
  sip_call_id?: string;
  /** Event-specific payload. */
  payload?: unknown;
}

/** Arguments of the `hello` handshake command. */
export interface HelloArgs {
  app: string;
  protocol?: number;
}

/** The `result` of a successful `hello` reply. */
export interface HelloResult {
  app: string;
  protocol: number;
  subprotocol: string;
  /**
   * The boot epoch of the siphon-sip process that answered: new at every start.
   * Absent from a server that predates it, `null` without a registrar.
   */
  instance_epoch?: string | null;
}

/** One channel in a `resync` reply — the id triple plus its state + vars. */
export interface ChannelSnapshot {
  channel: string;
  call_id: string;
  sip_call_id: string;
  state: string;
  vars: Record<string, string>;
  /** The fax in progress on the channel, when one is armed or running. */
  fax?: FaxStatus | null;
}

/** The `result` of a successful `resync` reply. */
export interface ResyncResult {
  channels: ChannelSnapshot[];
}

/**
 * Serialize a command frame to the exact JSON bytes the server parses.
 *
 * Field order follows the server's struct declaration order — `id`, `type`,
 * `module` (omitted when absent), `verb`, `target`, `args` — so the bytes are
 * identical to the Rust `CommandFrame` serialization. `target`/`args` are always
 * emitted (defaulting to JSON `null`); `module` is dropped when null/undefined.
 */
export function encodeCommand(
  id: string,
  module: string | null | undefined,
  verb: string,
  target: unknown,
  args: unknown,
): string {
  const frame: Record<string, unknown> = { id, type: "command" };
  if (module != null) {
    frame.module = module;
  }
  frame.verb = verb;
  frame.target = target ?? null;
  frame.args = args ?? null;
  return JSON.stringify(frame);
}

/** Parse an inbound text frame into a {@link ReplyFrame} or {@link EventFrame}. */
export function parseInboundFrame(text: string): ReplyFrame | EventFrame | null {
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    return null;
  }
  if (typeof value !== "object" || value === null) {
    return null;
  }
  const frameType = (value as { type?: unknown }).type;
  if (frameType === "reply") {
    return value as ReplyFrame;
  }
  if (frameType === "event") {
    return value as EventFrame;
  }
  return null;
}

// ---------------------------------------------------------------------------
// SIP adapter (`module = "sip"`) verb + event helper names.
// ---------------------------------------------------------------------------

/**
 * The verbs the built-in SIP adapter accepts (`module = "sip"`).
 *
 * These are the exact wire tokens. The media verbs
 * (`play`/`stop`/`dtmf`/`hold`/`unhold`/`stream_start`/`stream_stop`) dispatch
 * against the configured media backend; the WebSocket-tee pair is
 * siphon-rtp-only, so a non-siphon-rtp backend answers them `unsupported_verb`.
 */
export const SipVerb = {
  Answer: "answer",
  /**
   * `180 Ringing` — alerting only, no early media (RFC 3261 §13.2.1). A body is
   * refused: SDP on an 18x is early media (RFC 3960 §3.1), which is
   * {@link SipVerb.Progress}'s job.
   */
  Ring: "ring",
  Progress: "progress",
  Reject: "reject",
  Hangup: "hangup",
  /**
   * Abandon an **unanswered** call with nothing on the wire: no final response,
   * no CANCEL, and the call released so the stack stops tracking it.
   *
   * The third way out of a parked call, and the only silent one. `reject` and an
   * unanswered `hangup` both answer, and on a publicly reachable SIP port that
   * answer is the prize: a `404` to an INVITE for a number nobody claims
   * confirms the number to an enumeration sweep, where silence leaves it unable
   * to tell a missing extension from a filtered one. Refused
   * (`invalid_state`) on an answered call, whose dialog is owed a BYE
   * (RFC 3261 §15) — that is {@link SipVerb.Hangup}'s job.
   */
  Drop: "drop",
  Refer: "refer",
  Route: "route",
  /**
   * Ring targets as B-legs while the caller stays unanswered and the app keeps
   * the channel. Channel-addressed, unlike `originate`, which creates one.
   */
  Dial: "dial",
  /**
   * Give up on the dial ringing for this channel's caller and leave the caller
   * alone: the phones are CANCELled and the dial ends in `DialFailed` with code
   * 487. Refused (`invalid_state`) when nothing is ringing, and once a phone
   * has answered and is being bridged.
   */
  CancelDial: "cancel_dial",
  SetHeader: "set_header",
  GetHeader: "get_header",
  RemoveHeader: "remove_header",
  AcceptRefer: "accept_refer",
  RejectRefer: "reject_refer",
  CompleteRefer: "complete_refer",
  Bridge: "bridge",
  Unbridge: "unbridge",
  ReplacePeer: "replace_peer",
  AdoptPeer: "adopt_peer",
  Play: "play",
  Stop: "stop",
  Dtmf: "dtmf",
  Hold: "hold",
  Unhold: "unhold",
  StreamStart: "stream_start",
  StreamStop: "stream_stop",
  /** Record the call's decoded audio to a wav file (siphon-rtp backend only). */
  RecordStart: "record_start",
  /** Stop one recording by id, or every recording on the call. */
  RecordStop: "record_stop",
  /**
   * Sum another channel of this app into a recording running on this one
   * (siphon-rtp 1.4.0+). The recording never ends because of the source;
   * `RecordingSourceRemoved` says when it comes off.
   */
  RecordAddSource: "record_add_source",
  /** Take a source `record_add_source` added off its recording, which goes on. */
  RecordRemoveSource: "record_remove_source",
  /**
   * Arm the media engine as the fax receiver of the call (siphon-rtp
   * 1.16.0+, node feature `fax_t38`). `FaxCompleted` fires once the file is
   * closed; `FaxFailed` otherwise.
   */
  FaxReceive: "fax_receive",
  /** Arm the media engine as the fax sender of the call. */
  FaxSend: "fax_send",
  /** Stop the fax armed on the call; `FaxFailed` reason `stopped` follows. */
  FaxStop: "fax_stop",
  /**
   * Accept a recording session (a channel whose `StasisStart` has
   * `kind: "siprec"`): siphon answers the recording client 200 and records each
   * stream. {@link SipVerb.Reject} refuses one; neither within the handoff
   * deadline refuses it `503`.
   */
  Accept: "accept",
} as const;

/** A value of {@link SipVerb}. */
export type SipVerbToken = (typeof SipVerb)[keyof typeof SipVerb];

/** The well-known SIP-adapter event names (the ARI *Stasis* model). */
export type SipEventKind =
  | "StasisStart"
  | "StasisEnd"
  | "ChannelStateChange"
  | "ChannelHangupRequest"
  | "ChannelDtmfReceived"
  | "PlayStarted"
  | "TransferRequested"
  | "TransferTimedOut"
  | "TransferProgress"
  | "TransferCompleted"
  | "TransferFailed"
  | "ChannelBridged"
  | "BridgeFailed"
  | "ChannelUnbridged"
  | "PeerReplaced"
  | "ReplaceFailed"
  | "PlayFinished"
  | "RecordingSourceRemoved"
  | "FaxDetected"
  | "FaxTransportChanged"
  | "FaxPage"
  | "FaxCompleted"
  | "FaxFailed"
  | "WsTeeStarted"
  | "WsTeeEnded"
  | "WsBridgeStarted"
  | "WsBridgeEnded"
  | "WsSplitStarted"
  | "WsSplitEnded"
  | "MediaSummary"
  | "MediaStarted"
  | "DialBranch"
  | "DialBranchFailed"
  | "DialAnswered"
  | "DialFailed"
  | "DialogStateChanged"
  | "RegistrationChanged"
  | "RegistrantChanged"
  | (string & {});

/** Parse a wire event name; unknown names pass through verbatim (forward-compatible). */
export function sipEventKind(name: string): SipEventKind {
  return name as SipEventKind;
}

/**
 * The `payload` of a `ChannelDtmfReceived` event — an in-band DTMF digit the
 * media engine detected on a controlled call's leg. Cast a
 * {@link import("./sip").CallEvent}'s `payload` to this when
 * `kind === "ChannelDtmfReceived"`.
 */
export interface ChannelDtmfPayload {
  /** The single detected digit (`0`–`9`, `*`, `#`, `A`–`D`). */
  digit: string;
  /** The tone duration in milliseconds. */
  duration_ms: number;
  /** The tone volume in dBm0 (negative). */
  volume: number;
  /** The From-tag of the leg the digit came from. */
  from_tag: string;
}

/**
 * The `payload` of a `PlayStarted` event — a `play` the media backend accepted
 * and started. Cast a {@link import("./sip").CallEvent}'s `payload` to this when
 * `kind === "PlayStarted"`.
 *
 * `play_id` is the engine's handle on that one playback — what a targeted `stop`
 * ends and what a gain change addresses — and is the same value the `play`
 * command reply carried, which is how the event correlates with the command.
 * The media contract answers `play` accept-on-start, so this event is the
 * playback beginning, not a claim that audio has reached the wire: a fetched
 * source (`source: "url"`) accepts before its body has arrived, which is why
 * `duration_ms` can be absent.
 */
export interface PlayStartedPayload {
  /** Which source it started from: `file`, `blob`, `db_id`, `tone` or `url`. */
  source: string;
  /** The engine's handle on this playback, when it assigned one. */
  play_id?: number | null;
  /** The playback's length in ms, when the engine knew it at accept time. */
  duration_ms?: number | null;
  /**
   * Who started it, when siphon did rather than a `play`: `"ringback"` for the
   * ringback of a `dial {on_answer: "bridge"}`. Absent for the app's own.
   */
  origin?: string;
}

/** The RFC 3891 `Replaces` triple embedded in a {@link TransferRequestedPayload}. */
export interface TransferReplaces {
  call_id: string;
  from_tag: string;
  to_tag: string;
  early_only: boolean;
  /**
   * The dialog named, when the server hosts it — which is what lets an
   * application act on a `Replaces` at all, since it addresses calls by channel
   * and never sees a Call-ID or a tag. Absent or `null` for a dialog hosted
   * elsewhere, and from a server that predates it.
   */
  local?: HostedDialog | null;
}

/** A dialog the server hosts, as a `Replaces` named it. */
export interface HostedDialog {
  /** The call the dialog belongs to. */
  call_actor_id: string;
  /** The channel controlling that call, when an application owns it. */
  channel?: string | null;
  /** Which leg of the call the dialog is. */
  leg: "a" | "b";
  /**
   * The channel that call is bridged with — the party that stays when the
   * named one is replaced. `null` when it is not a bridge.
   */
  bridged_with?: string | null;
  /**
   * The party that stays when the named dialog is replaced, on any hosted
   * dialog and not only a bridged one: the other leg of the call, or the bridge
   * peer's caller. `null` for a dialog nobody is connected to (a fork loser);
   * absent from a server that predates it.
   */
  peer?: HostedPeer | null;
  /** On a `StasisStart` only: the `early-only` flag the INVITE's `Replaces` carried. */
  early_only?: boolean;
}

/**
 * The party on the other end of a {@link HostedDialog}: a leg of the hosted
 * call, or of the call it is bridged with. `adoptPeer` moves it onto another
 * call.
 */
export interface HostedPeer {
  /** Which leg of its call the party is. */
  leg: "a" | "b";
  /** The SIP `Call-ID` of its dialog. */
  sip_call_id: string;
  /** Its leg id, the one a `dial` branch (`DialBranch.leg_id`) names it by. */
  leg_id: string;
  /**
   * The channel controlling it. `null` for a leg a connecting `dial` rang. Equal
   * to {@link HostedDialog.bridged_with} when the call is bridged.
   */
  channel?: string | null;
}

/**
 * The `payload` of a `TransferRequested` event — an inbound REFER on a
 * controlled call, handed to the app to accept / reject. Cast a
 * {@link import("./sip").CallEvent}'s `payload` to this when
 * `kind === "TransferRequested"`.
 */
export interface TransferRequestedPayload {
  /** The Refer-To URI (the transfer target). */
  refer_to: string;
  /** The embedded `Replaces` triple for an attended transfer, if present. */
  replaces?: TransferReplaces | null;
  /** The From-tag of the referring party, if known. */
  from_tag?: string | null;
  /**
   * Which party of the channel's call sent the REFER: `"a"` for the party the
   * call came from, `"b"` for the party it was connected to. Absent from a
   * server that predates it.
   */
  referrer_leg?: "a" | "b" | null;
  /**
   * The SIP Call-ID of the dialog the REFER arrived on. For a `"b"` referrer
   * this is the `leg_sip_call_id` its `DialBranch` named, not the channel's.
   */
  referrer_sip_call_id?: string | null;
}

/**
 * The `payload` of a `TransferTimedOut` event — a transfer accepted with
 * `acceptRefer({ mode: "controller" })` passed its deadline with no
 * `completeRefer`. siphon ended the referrer's subscription for the app, with
 * a sipfrag NOTIFY of its own (RFC 3515 §2.4.5); a `completeRefer` now is
 * refused. Cast a {@link import("./sip").CallEvent}'s `payload` to this when
 * `kind === "TransferTimedOut"`.
 */
export interface TransferTimedOutPayload {
  /** Why the transfer ended: `"timeout"`. */
  reason: string;
  /**
   * The sipfrag status siphon reported to the referrer (`503`), or `null` when
   * the referrer's leg had already left the call and nothing could be sent.
   */
  code?: number | null;
  /** Which party of the channel's call had referred, as on {@link TransferRequestedPayload}. */
  referrer_leg?: "a" | "b" | null;
}

/**
 * Where a verdict on an *outbound* REFER came from — the `stage` of a
 * {@link TransferOutcomePayload}. Unknown tokens pass through verbatim
 * (forward-compatible).
 */
export type TransferStage =
  /** `2xx` to the REFER: accepted for processing only (RFC 3515 §2.4.4). */
  | "accepted"
  /** `401`/`407` answered with credentials; `attempt` says which try. */
  | "challenged"
  /** A non-terminating `message/sipfrag` NOTIFY reported progress. */
  | "notify"
  /** A terminating sipfrag NOTIFY reported a `2xx`: the transfer completed. */
  | "transferred"
  /** A terminating sipfrag NOTIFY reported `3xx`+: the target failed. */
  | "refused"
  /** The referee refused the REFER itself: the transfer never started. */
  | "rejected"
  /** Challenged with no way to answer (no credentials / retry cap). */
  | "unauthorized"
  /** The subscription ended with no usable status — never read as success. */
  | "no_outcome"
  /** The call ended with the transfer still outstanding. */
  | "call_ended"
  | (string & {});

/**
 * The `payload` shared by the `TransferProgress`, `TransferCompleted` and
 * `TransferFailed` events — one verdict on a transfer this app asked for with
 * the `refer` verb.
 *
 * The `refer` command resolves as soon as siphon has sent the REFER; RFC 3515
 * §2.4.4 puts the real outcome on the implicit subscription that follows. Expect
 * zero or more `TransferProgress`, then exactly one `TransferCompleted` /
 * `TransferFailed`. Cast a {@link import("./sip").CallEvent}'s `payload` to this
 * when `kind` is one of those three.
 */
export interface TransferOutcomePayload {
  /** Where this verdict came from. */
  stage: TransferStage;
  /** The Refer-To URI the REFER carried, when known. */
  refer_to?: string | null;
  /**
   * The SIP status this verdict rests on: the REFER's own response status for
   * `accepted` / `challenged` / `rejected` / `unauthorized`, the sipfrag status
   * for the NOTIFY-driven stages.
   */
  code?: number | null;
  /** That status's reason phrase, when the peer supplied one. */
  reason?: string | null;
  /**
   * Which REFER attempt this verdict is about, 1-based. `null` once the REFER
   * transaction is over (the NOTIFY-driven stages).
   */
  attempt?: number | null;
}

/**
 * Whether an event name ends a transfer this app asked for. Exactly one such
 * event arrives per `refer`, so this is the signal to stop waiting.
 */
export function isTransferFinal(name: string): boolean {
  return name === "TransferCompleted" || name === "TransferFailed";
}

/**
 * The transfer verdict carried by an event, or `null` if it is not one.
 *
 * Takes an event as {@link import("./sip").CallEvent} shapes it and narrows its
 * `payload` to {@link TransferOutcomePayload} for `TransferProgress` /
 * `TransferCompleted` / `TransferFailed`. Anything else — including
 * `TransferRequested`, which is an *inbound* REFER somebody else asked for
 * rather than a verdict on one of ours — gives `null`.
 */
export function transferOutcome(event: {
  kind: string;
  payload: unknown;
}): TransferOutcomePayload | null {
  if (
    event.kind !== "TransferProgress" &&
    event.kind !== "TransferCompleted" &&
    event.kind !== "TransferFailed"
  ) {
    return null;
  }
  return (event.payload ?? null) as TransferOutcomePayload | null;
}

/**
 * What happens to the surviving leg when its bridge partner hangs up — the
 * `onPeerHangup` option of {@link import("./sip").Call.bridge}.
 *
 * `"hangup"` (the default) tears the survivor down too: a bridged pair behaves
 * like one call. `"hold"` keeps it up, held (RFC 3264 §8.4) and still owned, so
 * the app can bridge it to somebody else — the supervisor / attended-hand-off
 * case. A closed set: the server refuses anything else with
 * `code === "bad_request"` rather than guessing at a teardown policy.
 */
export type PeerHangupPolicy = "hangup" | "hold";

/**
 * Which side of a bridge a leg is — the `role` of a
 * {@link ChannelBridgedPayload}. The `anchor` is the channel the `bridge` was
 * addressed to and keeps its media session; the `peer` is the one named by
 * `with`, whose own media session was deleted when it joined. Unknown tokens
 * pass through verbatim (forward-compatible).
 */
export type BridgeRole = "anchor" | "peer" | (string & {});

/**
 * Which of a bridge's two re-INVITEs was refused — the `stage` of a
 * {@link BridgeFailedPayload}. `offering_peer` means the `with` leg refused the
 * anchor's media and the anchor was never touched; `offering_anchor` means the
 * peer answered but the anchor refused what it was re-offered. Unknown tokens
 * pass through verbatim (forward-compatible).
 */
export type BridgeStage = "offering_peer" | "offering_anchor" | (string & {});

/**
 * The `payload` of a `ChannelBridged` event — the bridge formed and the two
 * parties can hear each other.
 *
 * A bridge is two RFC 3261 §14 re-INVITEs across two dialogs, so the `bridge`
 * command reply reports only the local action (the media re-pointed, the first
 * re-INVITE on the wire) and this event is the outcome. It is pushed on **both**
 * bridged channels, each copy naming the other leg. Cast a
 * {@link import("./sip").CallEvent}'s `payload` to this when
 * `kind === "ChannelBridged"`.
 */
export interface ChannelBridgedPayload {
  /** The internal `CallActor` id of the leg on the other side. */
  peer_call_id: string;
  /** That leg's SIP `Call-ID` — the CDR / HEP join key for the other party. */
  peer_sip_call_id: string;
  /** Which side *this* channel is. */
  role: BridgeRole;
  /** Whether the bridged pair lives on the media engine (the anchor's session). */
  anchored: boolean;
}

/**
 * The `payload` of a `BridgeFailed` event — one of the bridge's two re-INVITEs
 * was refused and both legs were left exactly as they were. Never a teardown:
 * the app still owns both calls and can retry, bridge elsewhere, or hang up.
 */
export interface BridgeFailedPayload {
  /** Which re-INVITE was refused. */
  stage: BridgeStage;
  /** The SIP status the refusing leg answered with (`488`, `491`, `500`, …). */
  code?: number | null;
  /** The SIP `Call-ID` of the other leg in the attempt. */
  peer_sip_call_id?: string | null;
}

/**
 * The `payload` of a `ChannelUnbridged` event — the bridge was broken. Both legs
 * stay answered, owned and held (RFC 3264 §8.4 `a=sendonly`); neither is hung
 * up, because that would be indistinguishable from two hangups. Pushed on both
 * channels.
 */
export interface ChannelUnbridgedPayload {
  /** The internal `CallActor` id of the leg that was on the other side. */
  peer_call_id: string;
  /** That leg's SIP `Call-ID`. */
  peer_sip_call_id: string;
  /** The reason the `unbridge` carried (default `"unbridged"`). */
  reason: string;
}

/**
 * The `payload` of a `DialBranch` event — a B-leg a `dial` just created, its
 * INVITE about to go out. Every fork branch, and each attempt of a sequential
 * hunt when the hunt places it.
 *
 * Each branch is its own SIP dialog, on a Call-ID the server generated, so this
 * is what ties it to the channel. The pair follows
 * {@link ChannelBridgedPayload}'s `peer_call_id` / `peer_sip_call_id`; the
 * frame's own `sip_call_id` stays the caller's.
 */
export interface DialBranchPayload {
  /** The server's id for the B-leg, stable across a 401/407 or 422 retry of it. */
  leg_id: string;
  /** The SIP `Call-ID` the branch's INVITE carries — the CDR / HEP join key for this leg. */
  leg_sip_call_id: string;
  /** The target the branch was dialled at. */
  target: string;
  /**
   * The registered AoR the branch was dialled for, when the target was one of
   * the contacts an `{aor}` target resolved to. Absent for a raw URI, and from a
   * server that predates it. Answers "which phone rang / picked up".
   */
  aor?: string;
}

/**
 * How a `dial` branch ended without answering: `rejected` (the far end's final
 * non-2xx), `unauthorized` (a final `401`/`407` its leg had no credentials
 * for, or whose credentials were refused), `timeout` (`408`, it rang out), `cancelled` (`487`, the server
 * CANCELled it: another branch answered, a 6xx ended the fork, or the caller
 * hung up; on a bridge dial also a phone released once another was bridged),
 * `unsent` (`503`, the INVITE never reached the transport) or `bridge_failed`
 * (a bridge dial's phone answered and its bridge to the caller failed). Unknown
 * tokens pass through verbatim (forward-compatible).
 */
export type DialBranchCause =
  | "rejected"
  | "unauthorized"
  | "timeout"
  | "cancelled"
  | "unsent"
  | "bridge_failed"
  | (string & {});

/**
 * A `dial` branch and how it ended — the `payload` of a `DialBranchFailed`
 * event, and each entry of {@link DialFailedPayload.branches}.
 */
export interface DialBranchOutcome extends DialBranchPayload {
  /** The status it ended on. */
  code: number;
  /** The reason phrase that goes with `code`. */
  reason: string;
  /** Why it ended. */
  cause: DialBranchCause;
}

/** The `payload` of a `DialAnswered` event — the branch that answered the `dial`. */
export interface DialAnsweredPayload extends DialBranchPayload {
  /** The 2xx it answered with. */
  code: number;
  /**
   * On a `dial {on_answer: "bridge"}`, the channel siphon minted for the
   * bridged phone, registered to this app and connection with the caller's
   * `on_lost` policy; the phone's own events follow on it. `null` when that
   * channel has no live owner; absent on a connecting dial.
   */
  channel?: string | null;
}

/**
 * The `payload` of a `DialFailed` event — nobody answered the `dial`, and the
 * caller is still ringing and still owned.
 */
export interface DialFailedPayload {
  /** The status the dial ended on. */
  code: number;
  /** The reason phrase that goes with `code`. */
  reason: string;
  /** Whether it ended at the ring timeout. */
  timed_out: boolean;
  /**
   * How a `dial {on_answer: "bridge"}` ended: `rejected`, `unauthorized`,
   * `ring timeout`, `unsent`, `bridge_failed`, or `caller_hangup` when the caller went away
   * while the phones rang. Absent on a connecting dial.
   */
  cause?: string;
  /** Every branch the dial rang, each with its outcome. Absent from a server that predates branch reporting. */
  branches?: DialBranchOutcome[];
}

/**
 * The `payload` of a `PeerReplaced` event — a leg replacement completed.
 *
 * The target answered, was promoted into the surviving pair, and the leg it
 * replaced was released. The `replace_peer` reply reported only that the INVITE
 * had left the box; this is when the call actually changed shape.
 */
export interface PeerReplacedPayload {
  /** The SIP `Call-ID` of the leg that took the replaced party's place. */
  target_sip_call_id: string;
  /**
   * Whether the replaced leg was actually BYE'd. `false` when it had already
   * hung up while the target was still ringing — the replacement completed
   * regardless, there was simply nothing left to release.
   */
  replaced_leg_released: boolean;
  /**
   * `"refer"` when a remote party asked for this (an inbound REFER siphon
   * terminated), `"siphon"` when a script or a controller decided, and
   * `"adopt"` when `adoptPeer` moved a party over from another call
   * (`replaced_leg_released` is `false` then: the referrer's dialog is parked
   * until it BYEs it itself).
   */
  origin: string;
  /** For `origin` `"adopt"`: the call the party came from, and its channel. */
  from?: { call_actor_id: string; channel?: string | null } | null;
  /**
   * The WebSocket streams (`"bridge"`, `"tee"`, `"split"`, as `stream_start`
   * names their modes) attached to the engine call siphon released with the
   * replaced leg and asked the engine to delete. An end event follows for each
   * one that had not already ended; none needs a `stream_stop`. Empty or absent
   * when none was (absent from an older siphon).
   */
  streams_ended?: string[];
}

/**
 * The `payload` of a `ReplaceFailed` event — a leg replacement did not happen.
 *
 * Branch on `call_kept`: normally the original call is intact and still has
 * both its parties, so another target can be tried on the same channel. It is
 * `false` only when the leg being replaced had already hung up, which leaves
 * the survivor with nobody and the call released.
 */
export interface ReplaceFailedPayload {
  /**
   * The SIP status the target refused with, or `408` when it never answered at
   * all and the replacement timed out.
   */
  status: number;
  /** Whether the original call survives. */
  call_kept: boolean;
  /** `"refer"`, `"siphon"` or `"adopt"`, as on {@link PeerReplacedPayload}. */
  origin: string;
}

/**
 * The `payload` of a `PlayFinished` event — a playback ended.
 *
 * `completed` is the field to branch on: a stop, a supersede and an error all
 * end a playback without the prompt having been heard in full, and the accept's
 * estimated duration says nothing about which happened.
 */
export interface PlayFinishedPayload {
  from_tag: string;
  to_tag?: string | null;
  /** Correlates with the `play` accept and the `PlayStarted` event. */
  play_id: number;
  /** `completed`, `stopped`, `superseded` or `error`. */
  reason: string;
  /** Whether the prompt drained naturally — the only reason it was heard in full. */
  completed: boolean;
  played_ms?: number | null;
}

/**
 * The `payload` of a `RecordingSourceRemoved` event: a source came off a
 * recording that goes on.
 */
export interface RecordingSourceRemovedPayload {
  /** The recording the source was summed into. */
  recording_id: string;
  /** The channel `record_add_source` named as the source. */
  source_channel?: string | null;
  /**
   * `requested` (`record_remove_source`), `source_ended` (the source's call
   * ended), `source_released` (its media moved where the recording cannot
   * follow: a bridge, a takeover, a conference seat), or `unknown`.
   */
  reason: string;
}

/**
 * The `payload` of a `WsTeeStarted` event — a WebSocket audio **tee** began
 * streaming a copy of the channel's audio. Additive: the call relays on
 * regardless, so a tee never affects the parties.
 *
 * `streamId` correlates this event with the `start` frame on the socket, and
 * the wire shape is stated so a consumer decodes the binary frames without
 * guessing.
 */
export interface WsTeeStartedPayload {
  from_tag: string;
  /** The tee's name: the `streamId` it was started with, or `tee-<call_id>` for the default tee. */
  stream_id: string;
  ws_uri: string;
  /** `both`, `caller` or `callee`. */
  direction: string;
  /** 1 = mono/mixed, 2 = caller/callee interleaved. */
  channels: number;
  /** Wire sample rate in Hz (L16, little-endian). */
  sample_rate: number;
}

/**
 * The `payload` of a `WsTeeEnded` event. Exactly one arrives per
 * `WsTeeStarted`, including when the *server* ends it, so a consumer learns
 * the stream died rather than silently losing the audio.
 *
 * `frames_dropped > 0` means the consumer could not keep up; the call itself
 * was never affected.
 */
export interface WsTeeEndedPayload {
  from_tag: string;
  /** The tee's name, as in its `WsTeeStarted`. */
  stream_id: string;
  /** `detached`, `server_closed`, `server_stopped`, `call_ended` or `transport_error`. */
  reason: string;
  /** `detached` and `call_ended` are the orderly ends; anything else stopped the audio mid-call. */
  unexpected: boolean;
  frames_sent?: number | null;
  frames_dropped?: number | null;
}

/**
 * The `payload` of a `MediaSummary` event: the media engine's summary of a
 * media session it ended on this channel. On an ordinary hang-up it arrives
 * **after** `StasisEnd`, within 30 s, under the channel id the call had; it is
 * the only event that can follow `StasisEnd`, so accept it for a channel that
 * already ended. A bridged pair's session carries both legs: its summary goes
 * to both channels, once each.
 */
export interface MediaSummaryPayload {
  /** `delete` or `media_timeout`. */
  reason: string;
  duration_ms: number;
  /** One entry per party, matched on `tag`. */
  legs: MediaLegSummary[];
}

/**
 * One party's figures in a {@link MediaSummaryPayload}. A quality field the
 * engine did not measure is absent, which is not the same as perfect.
 */
export interface MediaLegSummary {
  tag: string;
  codec?: string;
  packets_in: number;
  bytes_in: number;
  packets_out: number;
  bytes_out: number;
  /** Dropped on the engine's side of the leg, not network loss. */
  packets_dropped: number;
  ssrc?: number;
  packets_lost?: number;
  loss_percent?: number;
  jitter_ms?: number;
  rtt_ms?: number;
  mos_average?: number;
  mos_min?: number;
  mos_max?: number;
  /** `full` or `loss+jitter`. */
  mos_basis?: string;
  text?: Record<string, number>;
  local_address?: string;
  remote_address?: string;
  egress_ssrc?: number;
  payload_type?: number;
  /**
   * When this party's first packet reached the engine, as Unix milliseconds.
   * Absent for a leg that never carried media.
   */
  media_started_at_unix_ms?: number;
}

/**
 * The `payload` of a `MediaStarted` event: the first packet on one of the
 * channel's media legs reached the media engine. Once per leg, not again on a
 * re-latch or re-INVITE; on a bridged pair each leg's report goes to that
 * leg's channel only.
 */
export interface MediaStartedPayload {
  /**
   * `near` (facing the offerer, `from_tag`) or `far` (facing the answerer,
   * `to_tag`). The engine leg, not a party.
   */
  leg: "near" | "far";
  from_tag: string;
  to_tag?: string;
  /** Where the first packet came from (`ip:port`), when latched. */
  source?: string;
  /** The address the SDP signalled for this leg (`ip:port`). */
  signalled?: string;
  /** `source` differs from `signalled`: a NAT. Absent unless both are known. */
  nat_rewritten?: boolean;
}

/**
 * The `payload` of a `WsBridgeStarted` event — a WebSocket **takeover** bridge
 * began. Unlike a tee this *replaced* the call's audio path: the WebSocket
 * server is now the leg's far side and A-to-B is unwired.
 */
export interface WsBridgeStartedPayload {
  from_tag: string;
  stream_id: string;
  ws_uri: string;
  /** Wire sample rate in Hz (L16, little-endian). */
  sample_rate: number;
  /**
   * The party a takeover took: `"offerer"` (the from-tag leg) or
   * `"answerer"`. Absent for a bot that joined, and from a server that
   * predates the field (which took the offerer).
   */
  party?: BridgeParty;
  /** How a bot that joined is heard: `"join"` or `"whisper"`. Absent for a takeover. */
  mode?: "join" | "whisper";
  /** The party that hears a whisper. */
  whisper_to?: BridgeParty;
}

/**
 * A party of a two-party call as the media engine names it: the offerer is
 * the party whose engine tag is the call's `from_tag`, the answerer the
 * to-tag leg.
 */
export type BridgeParty = "offerer" | "answerer";

/**
 * The `payload` of a `WsBridgeEnded` event. Exactly one per
 * `WsBridgeStarted`; a re-point arrives as an ended (reason `detached`)
 * followed by a fresh started.
 *
 * `unexpected` matters more here than on a tee: a takeover *is* the call's
 * media path, so anything but `detached` or `call_ended` leaves both parties
 * up and hearing nothing. A bot that joined leaves the call relaying however
 * it ends, so its end is never unexpected.
 */
export interface WsBridgeEndedPayload {
  from_tag: string;
  stream_id: string;
  /**
   * `detached`, `server_closed`, `server_stopped`, `call_ended`,
   * `transport_error` or `restored` (a standby took the call over without the
   * bot that had joined it).
   */
  reason: string;
  unexpected: boolean;
  /** As on {@link WsBridgeStartedPayload.party}. */
  party?: BridgeParty;
  /** As on {@link WsBridgeStartedPayload.mode}. */
  mode?: "join" | "whisper";
  /** As on {@link WsBridgeStartedPayload.whisper_to}. */
  whisper_to?: BridgeParty;
}

/**
 * One channel of a split's duplex stereo stream and the SIP party on it.
 * Channel 0 is the **offerer** (the party whose engine tag is the call's
 * `from_tag`), channel 1 the **answerer**. The engine only knows those two
 * roles, and which dialog siphon made the offerer is not visible to a
 * controller, so the event says which channel is whose.
 */
export interface WsSplitChannel {
  /** `0` or `1`. */
  channel: number;
  /** `offerer` or `answerer`. */
  party: string;
  /**
   * The SIP Call-ID of that party's dialog: the id of its channel on this rail
   * when it has one (a leg a `dial` placed has none). Named for a bridged pair
   * and for a dialled call once a branch answered, also after a transfer,
   * `replace_peer` or `adopt_peer`. `null` only when siphon holds no second
   * dialog for the call.
   */
  sip_call_id: string | null;
}

/**
 * The `payload` of a `WsSplitStarted` event: both legs of the call now stream
 * to one duplex stereo WebSocket and the parties are isolated from each other.
 */
export interface WsSplitStartedPayload {
  from_tag: string;
  stream_id: string;
  ws_uri: string;
  /** The negotiated L16 wire rate in Hz. */
  sample_rate: number;
  /** Which SIP party is on which channel, in channel order. */
  channels: WsSplitChannel[];
}

/**
 * The `payload` of a `WsSplitEnded` event. Exactly one per `WsSplitStarted`.
 *
 * `isolated` is the field to branch on: after every end but `detached` and
 * `call_deleted` the parties are **still isolated and silent**, because the
 * engine lifts a split's isolation on a `streamStop({ mode: "split" })` the app
 * sent and on nothing else. Detach for direct audio, or detach and start again
 * for a new server.
 */
export interface WsSplitEndedPayload {
  from_tag: string;
  stream_id: string;
  /**
   * The engine's reason, verbatim: `detached`, `ws_closed`, `ws_stopped`,
   * `ws_error`, `call_deleted`, `renegotiated` or `restored`. An end with any
   * other reason is not delivered (siphon-rtp 0.29's protocol cannot decode it).
   */
  reason: string;
  isolated: boolean;
}

/**
 * Whether an event name ends a bridge this app asked for. Exactly one such event
 * arrives per `bridge`, so this is the signal to stop waiting. `ChannelUnbridged`
 * is not one of them — it ends a bridge that already formed.
 */
export function isBridgeFinal(name: string): boolean {
  return name === "ChannelBridged" || name === "BridgeFailed";
}

/**
 * An RFC 4235 dialog state — the `state` of a {@link DialogStateChangedPayload}:
 * `trying` (INVITE sent or received, nothing answered), `proceeding` (an
 * untagged provisional), `early` (a tagged provisional: ringing), `confirmed`
 * (a 2xx: in a call) or `terminated`. Unknown tokens pass through verbatim.
 */
export type DialogState =
  | "trying"
  | "proceeding"
  | "early"
  | "confirmed"
  | "terminated"
  | (string & {});

/**
 * Which end of the dialog the AoR is: `initiator` (the phone placed the call)
 * or `recipient` (the phone is being called).
 */
export type DialogDirection = "initiator" | "recipient" | (string & {});

/** The party a dialog is with, as dialog-info renders `<remote><identity>`. */
export interface DialogIdentity {
  /** The other party's URI, as presented on the phone's leg. */
  uri: string;
  /** Its display name, or `null` when the header carried none. */
  display_name: string | null;
}

/**
 * The `payload` of a `DialogStateChanged` event — application-level, behind
 * `control.apps[].events: [dialog]`, so its frame has no channel. One dialog of
 * a registered AoR moved to a new RFC 4235 state, as the server observed it on
 * the wire; everything is from the AoR's point of view. Each dialog reports its
 * states in order and `terminated` exactly once.
 */
export interface DialogStateChangedPayload {
  /** The registered AoR (its canonical key) the dialog belongs to. */
  aor: string;
  state: DialogState;
  direction: DialogDirection;
  /**
   * The server's id for the phone's leg — stable and unique, usable as the
   * dialog-info `id`. For a `dial` branch it is the `leg_id` of its `DialBranch`.
   */
  leg_id: string;
  /** The SIP Call-ID of the phone's own dialog. */
  call_id: string;
  /** The phone's tag, or `null` until known. */
  local_tag: string | null;
  /** The other end's tag, or `null` until known. */
  remote_tag: string | null;
  remote_identity: DialogIdentity;
}

/**
 * One binding of a registered AoR, as `RegistrationChanged` and the
 * `registrations` reply report it. Fields past `q` are absent from a server
 * older than the one that added them.
 */
export interface RegistrationContact {
  /** The Contact URI. */
  uri: string;
  /** Seconds left on the binding. */
  expires: number;
  /** Its q-value. */
  q: number;
  /**
   * Where the REGISTER came from, `sip:<ip>:<port>;transport=<proto>`, byte for
   * byte the script's `Contact.received`; `null` when unknown. This, not `uri`,
   * is what an INVITE from the same phone comes from.
   */
  received?: string | null;
  /** The transport the REGISTER arrived on. */
  transport?: string | null;
  /** The transport the client used to reach a front that declared a different one. */
  client_transport?: string;
  /** The `+sip.instance` (RFC 5626). */
  instance?: string | null;
  /** The `reg-id` (RFC 5626). */
  reg_id?: number | null;
  /** The binding's Path (RFC 3327), topmost first. */
  path?: string[];
  /** The Call-ID of the REGISTER that last wrote the binding. */
  call_id?: string;
  /** The CSeq number of the REGISTER that last wrote the binding. */
  cseq?: number;
  /** The identity the REGISTER authenticated as, when it authenticated. */
  auth_user?: string;
  /**
   * The digest username the device answered with, verbatim. With several
   * credentials registering one AoR, this is what tells the devices apart.
   */
  auth_username?: string;
  /** The realm of that digest. */
  auth_realm?: string;
  /**
   * `connected` while the binding has the flow its REGISTER arrived on, `none`
   * once that is gone: an RFC 8599 push binding asleep after its connection
   * closed, which nothing reaches until the app registers again.
   */
  flow?: "connected" | "none";
  /** The Contact URI's RFC 8599 push parameters, when it names a `pn-provider`. */
  push?: RegistrationPush;
}

/**
 * The RFC 8599 §4.1.1 parameters of a binding's Contact URI, `%XX`-decoded:
 * what a controller pushes a suspended app through.
 */
export interface RegistrationPush {
  /** `pn-provider`, lowercase (`apns`, `fcm`, ...). */
  provider: string;
  /** `pn-prid`: the device's registration id at that service. */
  prid: string | null;
  /** `pn-param`: the service-specific parameter. */
  param: string | null;
}

/**
 * The `payload` of a `RegistrationChanged` event (`events: [registration]`).
 * A gap in `seq` means events were lost: call
 * {@link import("./sip").SipClient.registrations} and apply only events numbered
 * above its `seq`.
 */
export interface RegistrationChangedPayload {
  /** Per-process number, one higher per event published. */
  seq?: number;
  /**
   * The server process's boot epoch, new at every start: `seq` restarts with
   * it, so a changed epoch means the numbers began again. An identifier, not an
   * order; `null` without a registrar identity.
   */
  instance_epoch?: string | null;
  aor: string;
  /**
   * `registered`, `refreshed`, `deregistered`, `expired`, `asleep` (an RFC 8599
   * push binding's connection closed and it was kept without a flow) or
   * `snapshot` (a re-report after the server's event task fell behind, not a
   * change).
   */
  event: string;
  /** The AoR's bindings now; empty once it has none. */
  contacts: RegistrationContact[];
}

/** The reply of `registrations`, one page in AoR order. */
export interface RegistrationsReply {
  /** Every event numbered at or below this is reflected here; across pages keep the first's. */
  seq: number;
  /**
   * The server process's boot epoch, new at every start: `seq` restarts with
   * it, so a changed epoch means the numbers began again. An identifier, not an
   * order; `null` without a registrar identity.
   */
  instance_epoch?: string | null;
  /** The registered AoRs of this page; over the whole set, one not listed has no binding. */
  registrations: { aor: string; contacts: RegistrationContact[] }[];
  /** The `after` that asks for the next page; `null` on the last. */
  next?: string | null;
}

/** One outbound registration (a REGISTER the server sends upstream). */
export interface OutboundRegistration {
  aor: string;
  /** The registrar it registers with; `null` once removed. */
  registrar: string | null;
  /**
   * `unregistered`, `registering`, `challenging`, `registered`, `failed` or
   * `awaiting_address` (it needs an address of its own and has none); `null`
   * once removed.
   */
  state: string | null;
  /** Seconds left on the granted binding, `0` when none. */
  expires_in: number;
  /** Consecutive failed attempts. */
  failure_count: number;
  /** The status of the last failed attempt, `null` once one succeeded. */
  status_code: number | null;
}

/** The `payload` of a `RegistrantChanged` event (`events: [outbound_registration]`). */
export interface RegistrantChangedPayload extends OutboundRegistration {
  /** Per-process number, its own sequence. */
  seq?: number;
  /**
   * The server process's boot epoch, new at every start: `seq` restarts with
   * it, so a changed epoch means the numbers began again. An identifier, not an
   * order; `null` without a registrar identity.
   */
  instance_epoch?: string | null;
  /** `registered`, `refreshed`, `failed`, `deregistered`, `stood_down`, `awaiting_address` or `snapshot`. */
  event: string;
}

/** The reply of `outbound_registrations`, paged like {@link RegistrationsReply}. */
export interface OutboundRegistrationsReply {
  seq: number;
  /**
   * The server process's boot epoch, new at every start: `seq` restarts with
   * it, so a changed epoch means the numbers began again. An identifier, not an
   * order; `null` without a registrar identity.
   */
  instance_epoch?: string | null;
  registrations: OutboundRegistration[];
  /** The `after` that asks for the next page; `null` on the last. */
  next?: string | null;
}

/**
 * Whether an event name ends a `dial`. Exactly one `DialAnswered` or
 * `DialFailed` arrives per dial, so this is the signal to stop waiting;
 * `DialBranch` / `DialBranchFailed` are per-branch and may be many.
 */
export function isDialFinal(name: string): boolean {
  return name === "DialAnswered" || name === "DialFailed";
}

/**
 * A fax in progress as a channel snapshot (and so `resync`) carries it: the
 * engine keeps no fax state across a restart, so this is siphon's view.
 */
export interface FaxStatus {
  fax_id: string;
  /** `"receive"` or `"send"`. */
  direction: string;
  /** The T.38 policy the fax was armed with. */
  t38: "prefer" | "never";
  /** `"audio"` or `"t38"` once the engine reported one. */
  transport?: string | null;
  /** Pages transferred so far. */
  pages: number;
}

/** The `payload` of `FaxDetected`: a fax tone on a call no fax is armed on. */
export interface FaxDetectedPayload {
  /** `"ced"` or `"cng"`. */
  signal: string;
  frequency_hz: number;
  offset_ms: number;
  to_tag?: string | null;
  [extra: string]: unknown;
}

/** The `payload` of `FaxTransportChanged`: the fax moved to `audio` or `t38`. */
export interface FaxTransportChangedPayload {
  fax_id: string;
  transport: string;
  [extra: string]: unknown;
}

/** The `payload` of `FaxPage`, and each entry of `FaxCompleted.pages`. */
export interface FaxPageReport {
  fax_id?: string | null;
  direction?: string | null;
  page: number;
  width_px: number;
  x_resolution: number;
  y_resolution: number;
  compression: string;
  lines: number;
  bad_lines: number;
  result: string;
  [extra: string]: unknown;
}

/** The `payload` of `FaxCompleted`, sent only after the file is closed. */
export interface FaxCompletedPayload {
  fax_id: string;
  direction: string;
  path: string;
  pages: FaxPageReport[];
  remote_station_id?: string | null;
  transport: string;
  rate_bps: number;
  ecm: boolean;
  [extra: string]: unknown;
}

/** The `payload` of `FaxFailed`. */
export interface FaxFailedPayload {
  fax_id: string;
  direction: string;
  /**
   * `stopped`, `call_ended`, `t1_expired`, `timeout`, `remote_disconnect`,
   * `incompatible`, `unexpected`, `training_failed`, `page_rejected` or
   * `file_error`; treat an unknown one as a failure.
   */
  reason: string;
  detail?: string | null;
  pages_transferred: number;
  partial_path?: string | null;
  [extra: string]: unknown;
}
