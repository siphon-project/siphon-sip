/**
 * The **SIP facade** over the protocol-agnostic core.
 *
 * {@link Call} is a typed handle whose verbs (`answer`/`progress`/`reject`/
 * `terminate`/`refer`/…) are thin wrappers that send `command("sip", …)` on the
 * underlying core and await the correlated reply. The method names mirror the
 * in-process siphon scripting API (`call.answer()`, `call.terminate()`,
 * `call.transfer()`, `call.setHeader()`, …), so an out-of-process controller
 * reads like an in-process script. The `StasisStart`→{@link Call} dispatch and
 * the `onCall` handler live here (they are SIP/ARI concepts) on top of the
 * core's generic event stream, so a future `smpp` / `ss7` facade is an additive
 * sibling over the same core.
 */

import type { ControlClient, ClientConfig, ClientEvent } from "./client";
import { ControlClient as ControlClientImpl } from "./client";
import type { Credentials } from "./credentials";
import { credentialsToWire } from "./credentials";
import { ControlError } from "./errors";
import { AsyncQueue } from "./internal";
import {
  MODULE_SIP,
  SET_VAR,
  GET_VAR,
  REGISTRATIONS,
  OUTBOUND_REGISTRATIONS,
  SipVerb,
  sipEventKind,
} from "./protocol";
import type {
  BridgeParty,
  ChannelSnapshot,
  DialBranchPayload,
  EventFrame,
  HostedDialog,
  OutboundRegistrationsReply,
  PeerHangupPolicy,
  RegistrationsReply,
  SipEventKind,
  SipVerbToken,
} from "./protocol";
import type { ControlServer, ServerConfig } from "./server";
import { ControlServer as ControlServerImpl } from "./server";
import type { CommandTransport } from "./session";

// ---------------------------------------------------------------------------
// Call handle
// ---------------------------------------------------------------------------

/** One event delivered to a call's stream (`ChannelStateChange`,
 * `ChannelHangupRequest`, `ChannelDtmfReceived`, `TransferRequested`,
 * `TransferProgress`, `TransferCompleted`, `TransferFailed`, `ChannelBridged`,
 * `BridgeFailed`, `ChannelUnbridged`, `StasisEnd`, …).
 * Cast `payload` to
 * {@link import("./protocol").ChannelDtmfPayload} /
 * {@link import("./protocol").TransferRequestedPayload} /
 * {@link import("./protocol").TransferOutcomePayload} /
 * {@link import("./protocol").ChannelBridgedPayload} /
 * {@link import("./protocol").BridgeFailedPayload} /
 * {@link import("./protocol").ChannelUnbridgedPayload} by `kind`. */
export interface CallEvent {
  /** The parsed event kind. */
  kind: SipEventKind;
  /** The event-specific payload. */
  payload: unknown;
  /** The raw frame (for fields not surfaced above). */
  frame: EventFrame;
}

function callEventFromFrame(frame: EventFrame): CallEvent {
  return { kind: sipEventKind(frame.event), payload: frame.payload ?? null, frame };
}

/**
 * An application-level event: pushed to every connection of an app that opted
 * into its class (`control.apps[].events`), about the deployment rather than a
 * channel — `RegistrationChanged`, `RegistrantChanged`, `DialogStateChanged`
 * (cast `payload` to {@link import("./protocol").RegistrationChangedPayload},
 * {@link import("./protocol").RegistrantChangedPayload} or
 * {@link import("./protocol").DialogStateChangedPayload}). Its frame has no
 * channel, so it reaches {@link SipClient.onAppEvent}, never a call.
 */
export interface AppEvent {
  /** The parsed event kind. */
  kind: SipEventKind;
  /** The event-specific payload. */
  payload: unknown;
  /** The raw frame. */
  frame: EventFrame;
}

/** A handler for application-level events. */
export type AppEventHandler = (event: AppEvent) => void;

/** Called with the server's boot epoch each time the connection is re-established. */
export type ReconnectHandler = (instanceEpoch: string | null) => void;

/** Options for a UAS provisional / final response (`answer` / `progress`). */
export interface ResponseOptions {
  code?: number;
  reason?: string;
  body?: string;
  contentType?: string;
  /**
   * Host siphon presents in its own `Contact` toward the caller, in place of
   * the address it advertises, for a peer that identifies the tenant or
   * account by that host. Only the host changes, and every later Contact
   * siphon presents the caller carries it. Fixed once an 18x or 2xx went out:
   * the same host again is accepted, another rejects with `invalid_state`.
   */
  contactHost?: string;
  /**
   * User part siphon presents in its own `Contact` toward the caller, which is
   * otherwise userless (`<sip:trunk-7@sbc.example.net:5061;transport=tls>`),
   * for a peer that keys the account on the Contact user. An RFC 3261 SIP URI
   * user; the server refuses an empty or invalid one with `bad_request`. Fixed
   * as `contactHost` is: another one after an 18x or 2xx rejects with
   * `invalid_state`.
   */
  contactUser?: string;
}

/** Options for {@link Call.ring}. */
export interface RingOptions {
  /**
   * Host siphon presents in its own `Contact` toward the caller, in place of
   * the address it advertises, for a peer that identifies the tenant or
   * account by that host. Only the host changes, and every later Contact
   * siphon presents the caller carries it. Fixed once an 18x or 2xx went out:
   * the same host again is accepted, another rejects with `invalid_state`.
   */
  contactHost?: string;
  /**
   * User part siphon presents in its own `Contact` toward the caller, which is
   * otherwise userless (`<sip:trunk-7@sbc.example.net:5061;transport=tls>`),
   * for a peer that keys the account on the Contact user. An RFC 3261 SIP URI
   * user; the server refuses an empty or invalid one with `bad_request`. Fixed
   * as `contactHost` is: another one after an 18x or 2xx rejects with
   * `invalid_state`.
   */
  contactUser?: string;
}

/** Options for {@link Call.route}. */
export interface RouteOptions {
  /**
   * Host of siphon's own `Contact` toward the caller, as `contactHost` is on
   * {@link Call.answer}. Each target's `contactHost` is the host its attempt
   * presents the carrier.
   */
  callerContactHost?: string;
  /**
   * User part of siphon's own `Contact` toward the caller, as `contactUser` is
   * on {@link Call.answer}. Each target's `contactUser` is the user its
   * attempt presents the carrier.
   */
  callerContactUser?: string;
}

function responseArgs(options: ResponseOptions): Record<string, unknown> {
  const args: Record<string, unknown> = {};
  if (options.code !== undefined) {
    args.code = options.code;
  }
  if (options.reason !== undefined) {
    args.reason = options.reason;
  }
  if (options.body !== undefined) {
    args.body = options.body;
  }
  if (options.contentType !== undefined) {
    args.content_type = options.contentType;
  }
  if (options.contactHost !== undefined) {
    args.contact_host = options.contactHost;
  }
  if (options.contactUser !== undefined) {
    args.contact_user = options.contactUser;
  }
  return args;
}

/**
 * Per-call overrides of a media profile's processing settings, merged over the
 * profile (its answer half) for one call only and sent as `media_flags`, each
 * key in snake_case. A key left unset keeps the profile's value. The server
 * refuses an unknown key, a `null` or a value the engine would refuse with
 * `bad_request` whose `details.field` names the key.
 */
export interface MediaFlags {
  /** Echo cancellation on the leg's uplink. */
  echoCancellation?: boolean;
  /**
   * How far the canceller searches for the echo, in ms: 16-1000 as a search
   * window, or as a tail length when the merged `echoLongTail` is set.
   */
  echoDelaySearchMs?: number;
  /** Span the echo path with the adaptive filter (a tail length). */
  echoLongTail?: boolean;
  /** Chain the residual-echo suppressor after the canceller. */
  echoResidualSuppression?: boolean;
  /** Noise suppression on the leg's uplink. */
  noiseSuppression?: boolean;
  /** The WebSocket uplink voice-activity detector. */
  wsVad?: boolean;
  /** Which detector `wsVad` runs. */
  wsVadEngine?: "energy" | "neural";
  /** Leading speech run, in ms, before `speech_started` (and barge-in). */
  wsVadMinSpeechMs?: number;
  /** Energy threshold for the energy detector; higher is less sensitive. */
  wsVadThreshold?: number;
  /** Trailing hangover, in ms, before `speech_stopped`. */
  wsVadHangoverMs?: number;
  /** Flush the queued downlink when the caller starts speaking. */
  wsBargeIn?: boolean;
  /** L16 wire rate of a WebSocket bridge in Hz: a multiple of 1000 in 8000-48000. */
  wsSampleRate?: number;
}

const MEDIA_FLAG_WIRE_NAMES: ReadonlyArray<[keyof MediaFlags, string]> = [
  ["echoCancellation", "echo_cancellation"],
  ["echoDelaySearchMs", "echo_delay_search_ms"],
  ["echoLongTail", "echo_long_tail"],
  ["echoResidualSuppression", "echo_residual_suppression"],
  ["noiseSuppression", "noise_suppression"],
  ["wsVad", "ws_vad"],
  ["wsVadEngine", "ws_vad_engine"],
  ["wsVadMinSpeechMs", "ws_vad_min_speech_ms"],
  ["wsVadThreshold", "ws_vad_threshold"],
  ["wsVadHangoverMs", "ws_vad_hangover_ms"],
  ["wsBargeIn", "ws_barge_in"],
  ["wsSampleRate", "ws_sample_rate"],
];

/** `flags` as the `media_flags` argument: snake_case keys, unset ones left off. */
export function mediaFlagsArg(flags: MediaFlags): Record<string, unknown> {
  const wire: Record<string, unknown> = {};
  for (const [name, wireName] of MEDIA_FLAG_WIRE_NAMES) {
    const value = flags[name];
    if (value !== undefined) wire[wireName] = value;
  }
  return wire;
}

/** Options for an anchored answer ({@link Call.answerAnchored}). */
export interface AnchoredAnswerOptions {
  /** UAS 2xx code (default `200`). */
  code?: number;
  /** Reason phrase (default `OK`). */
  reason?: string;
  /** Media profile to anchor with (default `voice_ai`). */
  profile?: string;
  /**
   * Per-call WebSocket bridge URI, overriding the profile's own. Supports
   * `{call_id}` / `{from_tag}` / `{from_user}` / `{to_user}` templating;
   * `{call_id}` is the call's SIP Call-ID (`sipCallId`), not the control-plane
   * `callId`.
   */
  wsUri?: string;
  /** Overrides of the profile's processing settings for this call. */
  mediaFlags?: MediaFlags;
  /** Host of siphon's own `Contact` toward the caller; see {@link ResponseOptions}. */
  contactHost?: string;
  /** User part of siphon's own `Contact` toward the caller; see {@link ResponseOptions}. */
  contactUser?: string;
}

/** The RFC 3891 `Replaces` triple for an attended transfer. */
export interface ReferReplaces {
  callId: string;
  fromTag: string;
  toTag: string;
  earlyOnly?: boolean;
}

/** Options for {@link Call.acceptRefer}. */
/**
 * Who a transfer's new leg is dialled at: a SIP URI, `{ uri, route }`, or
 * `{ aor }` — a registered address-of-record, dialled over the flow its phone
 * registered on (the only way to reach one on TCP, TLS or WebSocket behind
 * NAT). An AoR nobody is registered at rejects with `not_found`. One with
 * several registered contacts rings them all: the first to answer is the party
 * brought into the call, and the server CANCELs the rest.
 *
 * `route` is the route set the new leg's first INVITE carries, topmost first,
 * each entry one Route value in name-addr form (`"<sip:scscf.example;lr>"`, RFC
 * 3261 §25.1); the INVITE goes to the topmost entry unless `nextHop` pins it.
 * It is how an IMS application server sends a transfer's leg back through the
 * S-CSCF with the Route it was given (TS 24.229 §5.7.5), as a
 * {@link Call.dial} target's `route` does. The leg's own route set is the 2xx's
 * Record-Route (RFC 3261 §12.1.2). An `{ aor }` takes none: its contacts follow
 * their own binding's Path. Refused with `mode: "transparent"`, which dials no
 * leg.
 *
 * `instance` (a `+sip.instance`, any quoting) and `regId` (a non-negative
 * integer, needs `instance`) narrow an `{ aor }` to that one registered device,
 * over its own flow: the app a push just woke, once it has registered again.
 * No such binding, or one with no flow, rejects with `not_found`.
 */
export type TransferTarget =
  | string
  | { uri: string; route?: string[] }
  | { aor: string; instance?: string; regId?: number };

/**
 * `instance` and `reg_id` as the wire carries them, refusing the shapes the
 * server refuses: an `instance` that is not a non-empty string, a `regId` that
 * is not a non-negative integer, or a `regId` without an `instance`.
 */
function bindingSelectorToWire(
  target: object,
  what: string,
): { instance?: string; reg_id?: number } {
  const { instance, regId } = target as { instance?: unknown; regId?: unknown };
  if (instance !== undefined && (typeof instance !== "string" || instance.trim() === "")) {
    throw new TypeError(`${what}'s "instance" is a non-empty +sip.instance string`);
  }
  if (regId !== undefined && (typeof regId !== "number" || !Number.isInteger(regId) || regId < 0)) {
    throw new TypeError(`${what}'s "regId" is a non-negative integer`);
  }
  if (regId !== undefined && instance === undefined) {
    throw new TypeError(`${what}'s "regId" needs the "instance" whose flow it names`);
  }
  const wire: { instance?: string; reg_id?: number } = {};
  if (instance !== undefined) wire.instance = instance as string;
  if (regId !== undefined) wire.reg_id = regId as number;
  return wire;
}

/** Only an `{ aor }` has bindings to choose between; the server refuses either beside a URI. */
function refuseSelectorWithoutAor(target: object, what: string): void {
  const { instance, regId } = target as { instance?: unknown; regId?: unknown };
  if (instance !== undefined || regId !== undefined) {
    throw new TypeError(
      `${what} takes no "instance" or "regId": they select a binding of an { aor } target`,
    );
  }
}

/**
 * A transfer target as the wire carries it: a URI string, a `{ uri, route }`
 * object only when it names a route set, or `{ aor }`. A route set beside an
 * `aor`, or one that is not a list of strings, throws before a frame goes out.
 */
function transferTargetToWire(target: TransferTarget): unknown {
  if (typeof target === "string") return target;
  const { uri, aor } = target as { uri?: unknown; aor?: unknown };
  const route = routeSetToWire((target as { route?: unknown }).route);
  if (typeof aor === "string" && typeof uri !== "string") {
    if (route !== undefined) {
      throw new TypeError(
        'an aor transfer target takes no "route": each of its contacts follows its own ' +
          "binding's Path",
      );
    }
    return { aor, ...bindingSelectorToWire(target, "an aor transfer target") };
  }
  if (typeof uri === "string" && typeof aor !== "string") {
    refuseSelectorWithoutAor(target, "a uri transfer target");
    return route === undefined ? uri : { uri, route };
  }
  throw new TypeError('a transfer target is a URI string, { uri, route? } or { aor }');
}

/**
 * The identity a transfer's new leg presents — the arguments {@link Call.dial}
 * takes. Unset, the leg presents what the call's own INVITE carried.
 */
export interface TransferIdentity {
  /** The calling identity — the From URI (RFC 3261 §8.1.1.3). */
  from?: string;
  /** The From display name. An empty one removes the caller's. */
  fromDisplay?: string;
  /** `P-Asserted-Identity` for a trusted next hop (RFC 3325 §9.1). */
  pAssertedIdentity?: string;
  /** Whether the calling identity may be presented (RFC 3323 §4.1). */
  privacy?: "allowed" | "restricted";
  /**
   * The name of a number policy configured on the server, which decides how
   * the numbers in the new leg's identity headers are written. Unset, the
   * server's default for the calls it dials applies. Not together with
   * `format`: the server refuses the two.
   */
  numberPolicy?: string;
  /**
   * One number format for the new leg's identity headers, in place of a named
   * policy.
   */
  format?: "e164" | "plain" | "international" | "national";
  /** Headers for the new leg's INVITE, injected after the header policy. */
  headers?: Record<string, string>;
  /**
   * The host the server presents in its own Contact on the new leg, in place
   * of the address it advertises, for a peer that assigns the call to a tenant
   * or account by that host, as a dial target's `contactHost` does. Kept for
   * the leg's dialog; every contact an `{ aor }` target rings presents it. A
   * hostname or IP address and nothing more; anything else is `bad_request`.
   */
  contactHost?: string;
  /**
   * The user part of that Contact, which is otherwise userless, for a peer
   * that keys the account on it. An RFC 3261 `user`; anything else is
   * `bad_request`.
   */
  contactUser?: string;
  /**
   * Whether siphon may send this party a re-INVITE or UPDATE. `"barred"` is
   * for a peer that fails the call on either: no session timer runs toward
   * it and siphon answers the other party's re-offers itself. Left out, the
   * gateway group the leg routes to decides.
   */
  sessionModification?: SessionModification;
  /**
   * The configured gateway group the new leg is sent through, as a dial
   * target's `gatewayGroup`: a member of it is the next hop and the leg
   * answers its challenges as that group's account. Not beside `nextHop` nor
   * with an `{ aor }` target (`bad_request`); a group the server does not know
   * is `not_found`, one with every member down `unavailable`.
   */
  gatewayGroup?: string;
  /**
   * Digest credentials the new leg answers its 401/407 challenges with,
   * ahead of its gateway group's and any a script set. Not with an `{ aor }`
   * target (`bad_request`).
   */
  credentials?: Credentials;
}

function insertTransferIdentity(
  args: Record<string, unknown>,
  identity: TransferIdentity | undefined,
): void {
  if (identity?.from !== undefined) args.from = identity.from;
  if (identity?.fromDisplay !== undefined) args.from_display = identity.fromDisplay;
  if (identity?.pAssertedIdentity !== undefined) {
    args.p_asserted_identity = identity.pAssertedIdentity;
  }
  if (identity?.privacy !== undefined) args.privacy = identity.privacy;
  if (identity?.numberPolicy !== undefined) args.number_policy = identity.numberPolicy;
  if (identity?.format !== undefined) args.format = identity.format;
  if (identity?.headers !== undefined) args.headers = identity.headers;
  if (identity?.contactHost !== undefined) args.contact_host = identity.contactHost;
  if (identity?.contactUser !== undefined) args.contact_user = identity.contactUser;
  if (identity?.gatewayGroup !== undefined) args.gateway_group = identity.gatewayGroup;
  const credentials = credentialsToWire(identity?.credentials, "a transfer's");
  if (credentials !== undefined) args.credentials = credentials;
  const sessionModification = sessionModificationToWire(identity?.sessionModification);
  if (sessionModification !== undefined) args.session_modification = sessionModification;
}

/**
 * Options for {@link Call.acceptRefer}. The {@link TransferIdentity} fields and
 * an `{ aor }` target apply to `mode: "terminate"`, which dials a leg; the
 * server refuses them with `"transparent"`, which relays the REFER, and with
 * `"controller"`, which dials nothing and takes `timeout` only.
 */
export interface AcceptReferOptions extends TransferIdentity {
  target?: TransferTarget;
  nextHop?: string;
  /**
   * Who carries the transfer out. `"terminate"`: the server dials the target.
   * `"transparent"`: it relays the REFER to the far end. `"controller"`: it
   * answers `202`, sends the first sipfrag NOTIFY and dials nothing — this
   * application moves the parties with its other verbs and then reports with
   * {@link Call.completeRefer}.
   */
  mode?: "terminate" | "transparent" | "controller";
  /**
   * With `mode: "controller"`, how many seconds there are to report in
   * (default 60, at most 180). Past it the server reports `503` to the
   * referrer itself and tells this application with a `TransferTimedOut`
   * event ({@link import("./protocol").TransferTimedOutPayload}). The server
   * refuses it with any other mode.
   */
  timeout?: number;
  /**
   * Media profile for the pairing the transfer creates.
   *
   * **Required when the call is anchored with a direction-bound profile** — one
   * whose offer and answer halves describe different sides, such as
   * `srtp_to_rtp` at an SRTP edge. A transfer moves the party that half was
   * written for out of the call, so inheriting the profile re-offers *that
   * party's* transport to whoever remains: SRTP toward a plain-RTP carrier,
   * which answers `m=audio 0`. The call connects and carries no audio in either
   * direction while the SIP trace looks healthy.
   *
   * Pass the profile for the pair that remains (commonly `"rtp_passthrough"`).
   * Omitted inherits the call's profile, which is correct only when it is
   * symmetric.
   */
  profile?: string;
}

/** Options for {@link Call.bridge}. */
export interface BridgeOptions {
  /**
   * What happens to the surviving leg when its bridge partner hangs up —
   * `"hangup"` (the default) tears it down too, `"hold"` keeps it up, held and
   * still owned so it can be bridged to somebody else. See
   * {@link import("./protocol").PeerHangupPolicy}.
   */
  onPeerHangup?: PeerHangupPolicy;
}

/** A {@link Call.route} target carrying per-target overrides. */
export interface RouteTargetObject {
  /** The B-leg request URI to dial. */
  uri: string;
  /** Route egress to this next hop instead of resolving `uri`. */
  nextHop?: string;
  /** Headers injected on this attempt's B-leg INVITE. */
  headers?: Record<string, string>;
  /**
   * Per-target ring timeout in seconds. It bounds the wait for this carrier to
   * show progress (a 101-199), not the wait for its answer.
   */
  timeout?: number;
  /**
   * Fail this carrier over at its ring timeout even after it has shown
   * progress. By default a carrier that has sent a 180/183 keeps the call past
   * `timeout`, and the call then fails with 408 rather than trying the next
   * target; `true` is for a carrier that plays its own ringback before it has
   * reached anyone. Default `false`, which is never sent.
   */
  rerouteAfterProgress?: boolean;
  /**
   * The route set this attempt's INVITE carries, topmost first, each entry one
   * Route value in name-addr form (`"<sip:scscf.example;lr>"`). The attempt
   * goes to the topmost entry unless `nextHop` pins it. See
   * {@link DialTarget}'s `route`.
   */
  route?: string[];
  /**
   * Host siphon presents in its own `Contact` on this attempt, in place of the
   * address it advertises. See {@link DialTarget}'s `contactHost`.
   */
  contactHost?: string;
  /**
   * User part siphon presents in its own `Contact` on this attempt, which is
   * otherwise userless. See {@link DialTarget}'s `contactUser`.
   */
  contactUser?: string;
  /**
   * Whether siphon may send this party a re-INVITE or UPDATE. `"barred"` is
   * for a peer that fails the call on either: no session timer runs toward
   * it and siphon answers the other party's re-offers itself. Left out, the
   * gateway group the leg routes to decides.
   */
  sessionModification?: SessionModification;
  /**
   * Verify (`true`) or not (`false`) the server certificate when this attempt
   * opens a new outbound TLS connection. See {@link DialTarget}'s
   * `verifyServer`.
   */
  verifyServer?: boolean;
}

/**
 * A target's `verifyServer` as the wire carries it. Anything but a boolean is
 * refused, as the server refuses it: read as `false`, it would send the call to
 * a peer the app asked to have authenticated without authenticating it.
 */
function verifyServerToWire(verifyServer: unknown): boolean | undefined {
  if (verifyServer === undefined || verifyServer === null) return undefined;
  if (typeof verifyServer !== "boolean") {
    throw new TypeError('a target\'s "verifyServer" is a boolean');
  }
  return verifyServer;
}

/**
 * A target's `contactHost` as the wire carries it. Anything but a string is
 * refused here; whether the string is a hostname or an IP address is the
 * server's call, which answers `bad_request` when it is not.
 */
function contactHostToWire(contactHost: unknown): string | undefined {
  if (contactHost === undefined || contactHost === null) return undefined;
  if (typeof contactHost !== "string") {
    throw new TypeError('a target\'s "contactHost" is a hostname or IP address string');
  }
  return contactHost;
}

/**
 * A target's `contactUser` as the wire carries it. Anything but a string is
 * refused here; whether the string is an RFC 3261 user is the server's call,
 * which answers `bad_request` when it is not.
 */
function contactUserToWire(contactUser: unknown): string | undefined {
  if (contactUser === undefined || contactUser === null) return undefined;
  if (typeof contactUser !== "string") {
    throw new TypeError('a target\'s "contactUser" is a SIP URI user string');
  }
  return contactUser;
}

/**
 * A target's `route` as the wire carries it: the list as given, or nothing for
 * an absent or empty one. A lone string is refused rather than read as a
 * one-entry list, since a request sent with the wrong route set goes somewhere
 * else entirely. Whether each entry is exactly one Route value is the server's
 * call, which answers `bad_request` when it is not.
 */
function routeSetToWire(route: unknown): string[] | undefined {
  if (route === undefined || route === null) return undefined;
  if (!Array.isArray(route) || route.some((entry) => typeof entry !== "string")) {
    throw new TypeError('a target\'s "route" is an array of Route entry strings');
  }
  return route.length === 0 ? undefined : [...(route as string[])];
}

/**
 * One entry in a {@link Call.route} target list: a bare URI string, or a
 * {@link RouteTargetObject} with per-target overrides.
 */
export type RouteTarget = string | RouteTargetObject;

function routeTargetToWire(target: RouteTarget): unknown {
  if (typeof target === "string") {
    return target;
  }
  const route = routeSetToWire(target.route);
  const contactHost = contactHostToWire(target.contactHost);
  const contactUser = contactUserToWire(target.contactUser);
  const verifyServer = verifyServerToWire(target.verifyServer);
  const sessionModification = sessionModificationToWire(target.sessionModification);
  const object: Record<string, unknown> = { uri: target.uri };
  if (sessionModification !== undefined) object.session_modification = sessionModification;
  if (target.nextHop !== undefined) {
    object.next_hop = target.nextHop;
  }
  if (target.headers !== undefined) {
    object.headers = target.headers;
  }
  if (target.timeout !== undefined) {
    object.timeout = target.timeout;
  }
  // Off is the server's default, so only `true` goes on the wire.
  if (target.rerouteAfterProgress === true) {
    object.reroute_after_progress = true;
  }
  if (route !== undefined) {
    object.route = route;
  }
  if (contactHost !== undefined) {
    object.contact_host = contactHost;
  }
  if (contactUser !== undefined) {
    object.contact_user = contactUser;
  }
  if (verifyServer !== undefined) {
    object.verify_server = verifyServer;
  }
  return object;
}

function stringValue(result: unknown): string | null {
  if (typeof result === "object" && result !== null) {
    const value = (result as { value?: unknown }).value;
    if (typeof value === "string") {
      return value;
    }
  }
  return null;
}

// ---------------------------------------------------------------------------
// play() / dtmf() / streamStart() args
// ---------------------------------------------------------------------------

/**
 * The audio source for {@link Call.play}: exactly one of a server-side file
 * path, an rtpengine media-DB id, or an inline blob. A blob is base64-encoded on
 * the wire (the control rail is JSON text).
 */
/**
 * The media plan for {@link SipClient.originate} — what the outbound INVITE
 * offers.
 *
 * Required, and a union, because the server requires exactly one plan and
 * rejects every combination of the raw `sdp` / `body` / `media` arguments that
 * names none or more than one. Expressed this way those errors cannot be
 * written down.
 */
export type OriginateMedia =
  /**
   * siphon anchors the leg on the media engine. The INVITE goes out offerless,
   * or with `offer: "early"` carries the engine's own offer, for a peer that
   * refuses an INVITE without SDP (an engine without `offer_local` rejects it
   * with `unsupported_verb`, `details.reason === "no_offer_local"`).
   */
  | {
      anchor: true;
      profile?: string;
      wsUri?: string;
      mediaFlags?: MediaFlags;
      offer?: DialOffer;
    }
  /** Your own SDP offer (`application/sdp` by definition). */
  | { sdp: string }
  /** Your own body with its own content type. */
  | { body: string; contentType: string };

/**
 * Who refreshes each dialog of an originated call where the RFC 4028 negotiation
 * leaves siphon the choice (§7.1): the UAC of each dialog, the UAS of each, or
 * siphon on both.
 */
export type SessionRefresher = "uac" | "uas" | "b2bua";

/** Whether siphon may send a leg's party a re-INVITE or UPDATE. */
export type SessionModification = "allowed" | "barred";

function sessionModificationToWire(setting: unknown): SessionModification | undefined {
  if (setting === undefined || setting === null) return undefined;
  if (setting !== "allowed" && setting !== "barred") {
    throw new TypeError('"sessionModification" is "allowed" or "barred"');
  }
  return setting;
}

/**
 * The RFC 4028 session timer siphon runs on an originated call, over its
 * `session_timer:` block. A field left out takes the server's default, as in the
 * script API's `call.session_timer()`: 1800 s, a `Min-SE` of 90 s, and `b2bua`.
 */
export interface SessionTimer {
  /** The session interval, in seconds. */
  expires?: number;
  /** The smallest session interval siphon accepts, in seconds. */
  minSe?: number;
  /** Who refreshes where the negotiation leaves siphon the choice. */
  refresher?: SessionRefresher;
}

/** Optional shaping for {@link SipClient.originate}. */
export interface OriginateOptions {
  /** From-URI to place the call as. */
  from?: string;
  /** From display name. */
  fromDisplay?: string;
  /** To display name. */
  toDisplay?: string;
  /** Route the INVITE here while keeping `to` as the R-URI. */
  nextHop?: string;
  /** P-Asserted-Identity to assert (RFC 3325). */
  pAssertedIdentity?: string;
  /** Caller-identity presentation (RFC 3323 §4.1). */
  privacy?: "allowed" | "restricted";
  /** Extra headers on the outbound INVITE. */
  headers?: Record<string, string>;
  /** Ring timeout in seconds. */
  timeout?: number;
  /** Control-loss policy for the created channel. */
  onLost?: string;
  /** Per-call variables carried on the channel. */
  vars?: Record<string, string>;
  /**
   * The RFC 4028 session timer to run on the call; left out, the one the server
   * has configured runs, if any, and `"off"` runs none.
   */
  sessionTimer?: SessionTimer | "off";
  /**
   * Whether siphon may send this party a re-INVITE or UPDATE. `"barred"` is
   * for a peer that fails the call on either: no session timer runs toward
   * it and siphon answers the other party's re-offers itself. Left out, the
   * gateway group the leg routes to decides.
   */
  sessionModification?: SessionModification;
  /**
   * Host siphon presents in its own `Contact` on the call (on every leg of an
   * {@link SipClient.originateAor}), in place of the address it advertises,
   * for a peer that identifies the tenant or account by that host. Only the
   * host changes, and every in-dialog request on the call presents it too.
   */
  contactHost?: string;
  /**
   * User part siphon presents in its own `Contact` on the call (on every leg
   * of an {@link SipClient.originateAor}), which is otherwise userless, for a
   * peer that keys the account on the Contact user. An RFC 3261 SIP URI user;
   * the server refuses anything else with `bad_request`.
   */
  contactUser?: string;
  /**
   * The configured gateway group the call is sent through: a member of it is
   * the next hop while `to` stays the Request-URI, and a 401/407 is answered
   * with that group's credentials alone. For {@link SipClient.originate} only,
   * never beside `nextHop`; the server refuses either with `bad_request`, a
   * group it does not know with `not_found` and one with every member down
   * with `unavailable`.
   */
  gatewayGroup?: string;
  /**
   * Digest credentials the call answers its 401/407 challenges with, ahead of
   * its gateway group's. For {@link SipClient.originate} only.
   */
  credentials?: Credentials;
}

/**
 * How {@link SipClient.originateAor} rings the phones registered at an AoR.
 * Anything left out takes the server's own default.
 */
export interface OriginateRing {
  /**
   * `"parallel"` (the server's default) rings every phone at once;
   * `"sequential"` rings them one at a time in registration q-value order,
   * moving on when one declines or rings out its own `timeout`.
   */
  strategy?: "parallel" | "sequential";
  /**
   * Seconds the whole group may ring before every phone still ringing is
   * CANCELled. Server-side it defaults to `timeout` for a parallel group and to
   * `timeout` times the number of phones for a sequential one; `0` is none.
   */
  totalTimeout?: number;
}

/**
 * What the server answers an accepted `originate {aor}` with: every registered
 * phone is being rung (`state: "calling"`) and none has answered yet.
 */
export interface OriginatedGroup {
  /** The caller-supplied channel id the group is addressed by. */
  channel: string;
  /**
   * The placed call: its events (`DialBranch`, `DialAnswered`, then the
   * winning phone's) and every verb on the channel.
   */
  call: Call;
  /**
   * siphon's id for the group of phones. Until one answers, the channel's
   * events carry it as their `call_id` / `sip_call_id`, since no single dialog
   * is the call yet; from `DialAnswered` on they carry the winning leg's own.
   */
  groupId?: string;
  /** The AoR as it is registered (its canonical key), which every leg's To carries. */
  aor?: string;
  /** The strategy in force (the server's default when none was asked for). */
  strategy?: string;
  /** The group's deadline in force, in seconds (`0` = none). */
  totalTimeout?: number;
  /** One entry per phone INVITE built so far (a sequential group adds more as it hunts). */
  branches: DialBranchPayload[];
}

function text(result: Record<string, unknown> | null, name: string): string | undefined {
  const value = result?.[name];
  return typeof value === "string" ? value : undefined;
}

export function originateArgs(
  channel: string,
  to: string,
  media: OriginateMedia,
  options?: OriginateOptions,
): Record<string, unknown> {
  return originateCommonArgs({ channel, to }, media, options);
}

/**
 * The args of an `originate {aor}`. `to` is never sent beside `aor` — the
 * server refuses both — and the ring shaping goes only here, since beside a
 * single `to` the server refuses it too.
 */
export function originateAorArgs(
  channel: string,
  aor: string,
  media: OriginateMedia,
  options?: OriginateOptions,
  ring?: OriginateRing,
): Record<string, unknown> {
  if (options?.credentials !== undefined) {
    throw new TypeError(
      'an originate to an aor takes no "credentials": each phone is reached over ' +
        "the flow it registered on",
    );
  }
  const args = originateCommonArgs({ channel, aor }, media, options);
  if (ring?.strategy !== undefined) args.strategy = ring.strategy;
  if (ring?.totalTimeout !== undefined) args.total_timeout = ring.totalTimeout;
  return args;
}

function originateCommonArgs(
  args: Record<string, unknown>,
  media: OriginateMedia,
  options?: OriginateOptions,
): Record<string, unknown> {
  if ("anchor" in media) {
    args.media = true;
    if (media.profile !== undefined) args.profile = media.profile;
    if (media.wsUri !== undefined) args.ws_uri = media.wsUri;
    if (media.mediaFlags !== undefined) args.media_flags = mediaFlagsArg(media.mediaFlags);
    if (media.offer !== undefined) args.offer = media.offer;
  } else if ("sdp" in media) {
    args.sdp = media.sdp;
  } else {
    args.body = media.body;
    args.content_type = media.contentType;
  }
  if (!options) return args;
  // Spelled out rather than looped: these are the exact wire names the server
  // parses, and a camelCase key would be silently ignored there — the call
  // still places, just without the identity or privacy that was asked for.
  if (options.from !== undefined) args.from = options.from;
  if (options.fromDisplay !== undefined) args.from_display = options.fromDisplay;
  if (options.toDisplay !== undefined) args.to_display = options.toDisplay;
  if (options.nextHop !== undefined) args.next_hop = options.nextHop;
  if (options.pAssertedIdentity !== undefined) {
    args.p_asserted_identity = options.pAssertedIdentity;
  }
  if (options.privacy !== undefined) args.privacy = options.privacy;
  if (options.headers !== undefined) args.headers = options.headers;
  if (options.timeout !== undefined) args.timeout = options.timeout;
  if (options.onLost !== undefined) args.on_lost = options.onLost;
  if (options.vars !== undefined) args.vars = options.vars;
  if (options.contactHost !== undefined) args.contact_host = options.contactHost;
  if (options.contactUser !== undefined) args.contact_user = options.contactUser;
  if (options.gatewayGroup !== undefined) args.gateway_group = options.gatewayGroup;
  const credentials = credentialsToWire(options.credentials, "an originate's");
  if (credentials !== undefined) args.credentials = credentials;
  const sessionModification = sessionModificationToWire(options.sessionModification);
  if (sessionModification !== undefined) args.session_modification = sessionModification;
  if (options.sessionTimer === "off") {
    args.session_timer = "off";
  } else if (options.sessionTimer !== undefined) {
    const timer: Record<string, unknown> = {};
    const { expires, minSe, refresher } = options.sessionTimer;
    if (expires !== undefined) timer.expires = expires;
    if (minSe !== undefined) timer.min_se = minSe;
    if (refresher !== undefined) timer.refresher = refresher;
    args.session_timer = timer;
  }
  return args;
}

/**
 * One {@link Call.dial} target: a URI dialed as written, or an AoR forked to
 * every contact registered against it.
 *
 * Two shapes rather than a bare string, because the server accepts both and they
 * do entirely different things. A URI is dialed as written and resolved by DNS.
 * An AoR is resolved against the registrar and forked to *every* registered
 * contact, each branch over that contact's own captured flow — the only way to
 * reach a phone registered over TCP, TLS or WSS behind NAT, since such a contact
 * is reachable only on the connection it registered over.
 * `"sip:204@pbx.example"` is a plausible spelling of both, and the wrong one
 * places a call that connects to nothing while the trace looks healthy.
 */
export type DialTarget =
  | {
      /** The B-leg request URI, dialed as written. */
      uri: string;
      /** Send the INVITE here instead; the R-URI keeps `uri`'s shape. */
      nextHop?: string;
      /**
       * The configured gateway group this branch is sent through: a member of
       * it (lowest priority tier first, as an LCR route's) is the next hop
       * while `uri` stays the Request-URI, and a 401/407 on the branch is
       * answered with that group's credentials alone. For two trunks on one
       * carrier host with different accounts. Not beside `nextHop` (a
       * `TypeError` before anything is sent); the server refuses a group it
       * does not know with `not_found` and one with every member down with
       * `unavailable`.
       */
      gatewayGroup?: string;
      /**
       * Digest credentials this branch answers its 401/407 challenges with,
       * and its dialog's later ones, ahead of its gateway group's and any a
       * script set. With a `realm` a challenge naming another is not answered
       * and the branch ends `unauthorized`. For a carrier with one host and
       * an account per number.
       */
      credentials?: Credentials;
      /** Headers injected on this branch's INVITE, over the command's. */
      headers?: Record<string, string>;
      /**
       * Called party: the B-leg's `To` URI. Without it `To` keeps the caller's
       * user at the target's host, right for a forward and wrong for a divert,
       * where a next hop routing on `To` would serve the call as one to the
       * original number. Kept as the leg's dialog `To`, so later in-dialog
       * requests carry it too, which a `To` header override cannot do.
       */
      to?: string;
      /**
       * The route set this branch's INVITE carries, topmost first, each entry
       * one Route value in name-addr form (`"<sip:scscf.example;lr>"`,
       * RFC 3261 §25.1). The branch goes to the topmost entry unless `nextHop`
       * pins it. This is how a controller acting as an IMS application server
       * continues a session through the S-CSCF with the Route the S-CSCF gave
       * it (TS 24.229 §5.7.5.2.1); `Route` cannot ride `headers`.
       */
      route?: string[];
      /**
       * Host siphon presents in its own `Contact` on this branch, in place of
       * the address it advertises, for a peer that identifies the tenant or
       * account by that host. Only the host changes (port, transport and user
       * part stay siphon's), and siphon keeps it as the leg's dialog Contact,
       * so every in-dialog request on the leg presents it too. A hostname or an
       * IP address; the server refuses anything else with `bad_request`.
       */
      contactHost?: string;
      /**
       * User part siphon presents in its own `Contact` on this branch, which is
       * otherwise userless (`<sip:trunk-7@sbc.example.net:5061;transport=tls>`),
       * for a peer that keys the account on the Contact user. Composes with
       * `contactHost`, sticks the same way, and outranks a script's
       * `call.set_contact_user()`. An RFC 3261 SIP URI user; the server
       * refuses anything else with `bad_request`.
       */
      contactUser?: string;
      /**
       * Whether siphon may send this party a re-INVITE or UPDATE: `"barred"`
       * for a peer that fails the call on either. Left out, the gateway group
       * the branch routes to decides.
       */
      sessionModification?: SessionModification;
      /**
       * Whether a sequential dial still moves on from this target once it has
       * rung (sent the far end's 101-199). Sent only when given; the server's
       * default is `true`, a hunt through phones moving on when one rings out
       * or is busy. `false` ends a sequential dial on this target once it has
       * rung: its ring timeout, busy or other failure is the dial's and no
       * later target is rung, for a hunt across several routes to the same
       * destination. A target that never rang, and a `503` carrying
       * `Retry-After`, still move the hunt on; a `6xx` ends a sequential dial
       * whatever this says. A parallel dial ignores it.
       */
      rerouteAfterProgress?: boolean;
      /**
       * Media profile for this branch alone, over the dial's own. A target
       * without one inherits the dial's. One ring can then reach a phone behind
       * NAT that needs a latching relay and a trunk that asks for SDES-SRTP. An
       * unknown name fails the dial as an unknown dial-level `profile` does; a
       * connecting dial that names no `profile` anchors every branch or none, so
       * either every target names one or none does (a mix is `bad_request`).
       */
      profile?: string;
      /**
       * When this branch's INVITE carries its SDP offer, over the dial's own
       * `offer` (see {@link DialOptions.offer}). Bridge dials only.
       */
      offer?: DialOffer;
      /**
       * Verify (`true`) or not (`false`) the server certificate when this branch
       * opens a new outbound TLS connection, over the gateway it routes to and
       * the server's `tls.verify_server`: the chain against the server's
       * `tls.server_ca` (or its bundled public roots), and the host this branch
       * routes to (`nextHop`, else `uri`) as a SIP domain (RFC 5922 §7: exact
       * match, no wildcards), or its IP address for an IP-literal target. A
       * branch that fails is not sent. Unset leaves it to the server.
       */
      verifyServer?: boolean;
    }
  | {
      /**
       * The address of record to fork to its registered contacts. It takes no
       * `nextHop` or `route`: each branch routes over its own binding's
       * captured flow and Path, so there would be nothing for one to apply to.
       */
      aor: string;
      /** Headers injected on every branch the AoR expands to. */
      headers?: Record<string, string>;
      /** Called party for every branch the AoR expands to (see the URI form). */
      to?: string;
      /** Host of siphon's own `Contact` on every branch the AoR expands to (see the URI form). */
      contactHost?: string;
      /** User part of siphon's own `Contact` on every branch the AoR expands to (see the URI form). */
      contactUser?: string;
      /**
       * Whether siphon may send this party a re-INVITE or UPDATE: `"barred"`
       * for a peer that fails the call on either. Left out, the gateway group
       * the branch routes to decides.
       */
      sessionModification?: SessionModification;
      /** `rerouteAfterProgress` for every branch the AoR expands to (see the URI form). */
      rerouteAfterProgress?: boolean;
      /** Media profile for every branch the AoR expands to (see the URI form). */
      profile?: string;
      /** When every branch the AoR expands to carries its offer (see the URI form). */
      offer?: DialOffer;
      /** Server certificate verification on every branch the AoR expands to (see the URI form). */
      verifyServer?: boolean;
      /**
       * Ring only the binding of this device: its `+sip.instance` (RFC 5626
       * §4.1), in any quoting, compared as a URN. For the app a push just woke
       * (RFC 8599), once it has registered again, and not every phone at the
       * AoR. A binding with no flow (an asleep push binding) is never rung; no
       * match contributes no branch, so a dial with nothing else answers
       * `not_found`.
       */
      instance?: string;
      /** With `instance`, only that device's flow of this `reg-id` (a non-negative integer). */
      regId?: number;
    };

/**
 * When a phone an `onAnswer: "bridge"` dial rings is sent its SDP offer:
 * `"delayed"` (the server's default) sends the INVITE offerless and the phone
 * offers in its 2xx; `"early"` sends an offer the media engine allocated from
 * the caller's media under the phone's profile, for peers that refuse a
 * delayed-offer INVITE. The phone then answers in its 2xx (one without SDP
 * fails that branch with 488) and only the caller is re-INVITEd at the bridge.
 */
export type DialOffer = "early" | "delayed";

/**
 * Optional shaping for {@link Call.dial}; anything left out takes the server's
 * own default rather than a copy of it pinned here.
 */
export interface DialOptions {
  /** How to try the targets (`"parallel"` server-side when unset). */
  strategy?: "parallel" | "sequential";
  /** Ring timeout in seconds (30 server-side when unset, clamped to 1..3600). */
  timeout?: number;
  /** Headers injected on every branch's INVITE, under each target's own. */
  headers?: Record<string, string>;
  /**
   * A configured media profile to anchor both legs through, so the caller and
   * the phones never exchange media directly.
   *
   * What a carrier-delivered call to a ring group needs: the carrier hands over
   * plain RTP at a routable address and every phone answers from an address on
   * its own LAN, so without the relay in the middle the two ends cannot reach
   * each other. Left out, the caller's own SDP passes through.
   */
  profile?: string;
  /**
   * The calling identity to present — the From URI (RFC 3261 §8.1.1.3).
   *
   * Without it a B-leg presents the caller's own From, which on a call out to a
   * trunk is the internal extension. A carrier that looks its account up by the
   * From user does not recognise that, so it challenges the INVITE and keeps
   * challenging however correct the digest is. A `headers` entry cannot do
   * this: From is framework-managed on a B-leg and is rewritten after the fact.
   */
  from?: string;
  /**
   * The From display name. Naming a `from` without one drops the caller's
   * rather than presenting it beside a number that replaced it.
   */
  fromDisplay?: string;
  /**
   * `P-Asserted-Identity` for a trusted next hop (RFC 3325 §9.1). Reaches the
   * wire after the header policy, so a preset that strips `P-*` at a trust
   * boundary cannot silently drop it.
   */
  pAssertedIdentity?: string;
  /**
   * Whether the calling identity may be presented (RFC 3323 §4.1 / TS 24.607).
   * `"restricted"` anonymises From and asserts `Privacy: id`, keeping the real
   * identity in `pAssertedIdentity` for the trusted next hop.
   */
  privacy?: "allowed" | "restricted";
  /**
   * What happens when a phone picks up (`"connect"` server-side when unset).
   *
   * `"connect"` answers the caller with the phone's answer, so it is refused on
   * a caller that is already answered. `"bridge"` is the end of an IVR flow: it
   * is accepted **only** on an answered caller with an anchored media session
   * (`answerAnchored`), rings each phone as a call siphon places itself, and
   * bridges the first one to answer to the caller as {@link Call.bridge} would,
   * with `onPeerHangup: "hangup"`. Its outcome arrives as `DialAnswered` (with
   * the `channel` siphon minted for the phone) then `ChannelBridged`, or as
   * `DialFailed` with the caller still answered and owned.
   */
  onAnswer?: "connect" | "bridge";
  /**
   * What the caller hears while the phones ring on an `onAnswer: "bridge"`
   * dial: a tone preset or cadence (`"ringback_eu"`, `"425/1000,0/4000*inf"`,
   * anything `play {tone}` takes), `true` for the default, or `false` for none
   * (the caller hears whatever the app left playing). `"ringback_eu"`
   * server-side when unset. It starts on the first 180-183 from any phone, never
   * talks over a prompt the app started, and its `PlayStarted` / `PlayFinished`
   * carry `origin: "ringback"`.
   *
   * Bridge-only: naming it without `onAnswer: "bridge"` throws a `TypeError`
   * before anything is sent, since the server refuses it on a connecting dial
   * (`bad_request`, `requires_bridge`).
   */
  ringback?: string | boolean;
  /**
   * Host of siphon's own `Contact` toward the caller, as `contactHost` is on
   * {@link Call.answer}; each target's `contactHost` is the host its leg
   * presents. On a bridging dial, whose caller is answered already, it can
   * only repeat the host that answer carried (another rejects with
   * `invalid_state`).
   */
  callerContactHost?: string;
  /**
   * User part of siphon's own `Contact` toward the caller, as `contactUser` is
   * on {@link Call.answer}; each target's `contactUser` is the user its leg
   * presents. On a bridging dial it can only repeat what the answer carried.
   */
  callerContactUser?: string;
  /**
   * When each phone of an `onAnswer: "bridge"` dial is sent its offer, where
   * its target names none ({@link DialOffer}). Bridge-only: naming it, on the
   * dial or on a target, without `onAnswer: "bridge"` throws a `TypeError`
   * before anything is sent, since the server refuses it on a connecting dial
   * (`bad_request`, `requires_bridge`).
   */
  offer?: DialOffer;
  /**
   * The gateway group every `{ uri }` target is sent through that names
   * neither a `gatewayGroup` nor a `nextHop` of its own (see the target's
   * `gatewayGroup`). An `{ aor }` target's phones take none.
   */
  gatewayGroup?: string;
  /**
   * The {@link Credentials} every `{ uri }` target answers its challenges with
   * that has none of its own. An `{ aor }` target's phones take none.
   */
  credentials?: Credentials;
}

/**
 * What the server answers an accepted `dial` with: the INVITEs are on the wire
 * and nobody has answered yet.
 */
export interface Dialing {
  /** The channel the targets are being rung for — still the caller's. */
  channel: string;
  /**
   * How many **branches** the server resolved, which an AoR expands: a single
   * AoR target registered on three devices reports three.
   */
  targets?: number;
  /** The strategy in force (the server's default when none was asked for). */
  strategy?: string;
  /** The ring timeout in force, in seconds. */
  timeout?: number;
  /** `"bridge"` on an `onAnswer: "bridge"` dial; absent on a connecting one. */
  onAnswer?: string;
  /** siphon's id for the group of phones a bridge dial rings. */
  groupId?: string;
  /**
   * How long a bridge dial as a whole rings, in seconds: `timeout` (parallel)
   * or `timeout` times the number of phones (sequential).
   */
  totalTimeout?: number;
  /** The ringback in force on a bridge dial (a preset or cadence, or `false`). */
  ringback?: string | boolean;
  /** The offer mode of a bridge dial's phones, where a target names none. */
  offer?: DialOffer;
  /** The phone INVITEs a bridge dial built, one per branch. */
  branches?: DialBranchPayload[];
}

/** Which side of the call {@link Call.recordStart} writes. */
export type RecordDirection = "ingress" | "egress" | "both";

/** The channel layout of the recorded file. */
export type RecordChannels = "mono" | "stereo";

/**
 * The file a recording is written as: `"wav"` (the server's default) or
 * `"ogg_opus"` (RFC 7845), about a seventh of the size. An engine that cannot
 * write Ogg Opus refuses the verb.
 */
export type RecordFormat = "wav" | "ogg_opus";

/** How an accepted recording session is recorded ({@link Call.acceptRecording}). */
export interface RecordingAcceptOptions {
  /** A media profile in place of `srs.rtpengine_profile`. */
  profile?: string;
  /** The file format; unset is `wav`. */
  format?: RecordFormat;
  /** Opus target bitrate (`ogg_opus` only). */
  bitrateBps?: number;
  /**
   * `"stereo"` writes a two-stream session as one file, a participant per
   * channel; unset or `"mono"` is a file per stream.
   */
  channels?: "mono" | "stereo";
  /** An absolute directory siphon writes the files to; it names them. */
  path?: string;
}

/** Optional shaping for {@link Call.recordStart}. */
export interface RecordOptions {
  /** Which side to record (`"ingress"` server-side when unset). */
  direction?: RecordDirection;
  /** The file's channel layout (`"mono"` server-side when unset). */
  channels?: RecordChannels;
  /** Stop after this many milliseconds of recording. */
  maxDurationMs?: number;
  /** Stop after this many milliseconds of silence. */
  silenceMs?: number;
  /** Where the engine writes the file. */
  path?: string;
  /** The file format (`"wav"` server-side when unset). */
  format?: RecordFormat;
  /**
   * Opus target bitrate in bits per second, `"ogg_opus"` only. The server
   * refuses it with `"wav"` and outside 6000 to 510000 (RFC 6716 §2.1.1);
   * unset is its per-channel default.
   */
  bitrateBps?: number;
}

/** What the server answers an accepted `record_start` with. */
export interface Recording {
  /** The channel being recorded. */
  channel: string;
  /**
   * The id a later {@link Call.recordStop} and the `RecordingFinished` event
   * carry.
   */
  recordingId?: string;
}

/** Optional shaping for {@link Call.faxReceive} / {@link Call.faxSend}. */
export interface FaxOptions {
  /**
   * `"prefer"` (the server's default) switches the call to T.38 when the peer
   * takes it; `"never"` keeps the fax on audio (needs an engine with
   * `fax_audio`).
   */
  t38?: "prefer" | "never";
  /** The station id (CSI/TSI): digits, `+` and space, at most 20. */
  stationId?: string;
  /** Offer error correction mode (on server-side when unset). */
  ecm?: boolean;
  /** Cap the rate in bit/s; below 2400 is refused. */
  maxRate?: number;
}

/** What the server answers an accepted `fax_receive` / `fax_send` with. */
export interface Fax {
  /** The channel the fax runs on. */
  channel: string;
  /** The id every fax event and a later {@link Call.faxStop} carry. */
  faxId?: string;
}

/**
 * Which channel of a running recording one direction of an added source is
 * summed into. A mono recording has one channel, and `left` and `right` both
 * mean it.
 */
export type SourceInput = "left" | "right" | "none";

/** Where {@link Call.recordAddSource} sums the source in; at least one direction. */
export interface SourceOptions {
  /** Where what the source's party says goes. */
  ingress?: SourceInput;
  /** Where what the source's party is sent goes (a bot's side of a consult). */
  egress?: SourceInput;
  /**
   * Record silence in place of what this call is sent while the source is on:
   * the consult replaces the hold music in the file.
   */
  muteOwnerEgress?: boolean;
}

function dialTargetToWire(target: DialTarget): unknown {
  const uri = (target as { uri?: unknown }).uri;
  const aor = (target as { aor?: unknown }).aor;
  const nextHop = (target as { nextHop?: unknown }).nextHop;
  const gatewayGroup = (target as { gatewayGroup?: unknown }).gatewayGroup ?? undefined;
  if (gatewayGroup !== undefined && (typeof gatewayGroup !== "string" || gatewayGroup === "")) {
    throw new TypeError('a dial target\'s "gatewayGroup" is a gateway group name string');
  }
  const credentials = credentialsToWire(
    (target as { credentials?: unknown }).credentials,
    "a dial target's",
  );
  const headers = (target as { headers?: Record<string, string> }).headers;
  const to = (target as { to?: unknown }).to;
  const route = routeSetToWire((target as { route?: unknown }).route);
  const contactHost = contactHostToWire((target as { contactHost?: unknown }).contactHost);
  const contactUser = contactUserToWire((target as { contactUser?: unknown }).contactUser);
  const rerouteAfterProgress = (target as { rerouteAfterProgress?: unknown })
    .rerouteAfterProgress;
  // A policy flag: anything but a boolean is refused, as the server refuses
  // it, rather than read as the default and quietly left on the old rule.
  if (rerouteAfterProgress !== undefined && typeof rerouteAfterProgress !== "boolean") {
    throw new TypeError('a dial target\'s "rerouteAfterProgress" is a boolean');
  }
  const profile = (target as { profile?: unknown }).profile ?? undefined;
  if (profile !== undefined && typeof profile !== "string") {
    throw new TypeError('a dial target\'s "profile" is a media profile name string');
  }
  const offer = (target as { offer?: unknown }).offer ?? undefined;
  if (offer !== undefined && offer !== "early" && offer !== "delayed") {
    throw new TypeError('a dial target\'s "offer" is "early" or "delayed"');
  }
  const verifyServer = verifyServerToWire((target as { verifyServer?: unknown }).verifyServer);
  const sessionModification = sessionModificationToWire(
    (target as { sessionModification?: unknown }).sessionModification,
  );
  if (to !== undefined && typeof to !== "string") {
    throw new TypeError('a dial target\'s "to" is a SIP URI string');
  }
  if (typeof uri === "string" && typeof aor === "string") {
    throw new TypeError(
      'a dial target names "uri" or "aor", never both — siphon reads the aor ' +
        "and ignores the uri beside it, so this would place a different call",
    );
  }
  if (typeof aor === "string") {
    if (nextHop !== undefined) {
      throw new TypeError(
        'an aor target takes no "nextHop": each of its branches routes over ' +
          "its own contact's captured flow",
      );
    }
    if (route !== undefined) {
      throw new TypeError(
        'an aor target takes no "route": each of its branches follows its own ' +
          "contact's Path",
      );
    }
    if (gatewayGroup !== undefined) {
      throw new TypeError(
        'an aor target takes no "gatewayGroup": each of its branches routes over ' +
          "its own contact's captured flow",
      );
    }
    if (credentials !== undefined) {
      throw new TypeError(
        'an aor target takes no "credentials": each phone is reached over the ' +
          "flow it registered on",
      );
    }
    const object: Record<string, unknown> = {
      aor,
      ...bindingSelectorToWire(target, "a dial target"),
    };
    if (headers !== undefined) object.headers = headers;
    if (to !== undefined) object.to = to;
    if (contactHost !== undefined) object.contact_host = contactHost;
    if (contactUser !== undefined) object.contact_user = contactUser;
    if (rerouteAfterProgress !== undefined) {
      object.reroute_after_progress = rerouteAfterProgress;
    }
    if (profile !== undefined) object.profile = profile;
    if (offer !== undefined) object.offer = offer;
    if (verifyServer !== undefined) object.verify_server = verifyServer;
    if (sessionModification !== undefined) object.session_modification = sessionModification;
    return object;
  }
  if (typeof uri !== "string") {
    throw new TypeError('a dial target requires a string "uri" or "aor"');
  }
  refuseSelectorWithoutAor(target, "a uri dial target");
  if (gatewayGroup !== undefined && nextHop !== undefined) {
    throw new TypeError(
      'a dial target names "gatewayGroup" or "nextHop", never both: each says ' +
        "where the branch goes",
    );
  }
  // A bare URI with no overrides is a plain string on the wire.
  if (
    nextHop === undefined &&
    gatewayGroup === undefined &&
    credentials === undefined &&
    headers === undefined &&
    to === undefined &&
    route === undefined &&
    contactHost === undefined &&
    contactUser === undefined &&
    rerouteAfterProgress === undefined &&
    profile === undefined &&
    offer === undefined &&
    verifyServer === undefined &&
    sessionModification === undefined
  ) {
    return uri;
  }
  const object: Record<string, unknown> = { uri };
  if (sessionModification !== undefined) object.session_modification = sessionModification;
  if (nextHop !== undefined) object.next_hop = nextHop;
  if (gatewayGroup !== undefined) object.gateway_group = gatewayGroup;
  if (credentials !== undefined) object.credentials = credentials;
  if (headers !== undefined) object.headers = headers;
  if (to !== undefined) object.to = to;
  if (route !== undefined) object.route = route;
  if (contactHost !== undefined) object.contact_host = contactHost;
  if (contactUser !== undefined) object.contact_user = contactUser;
  if (rerouteAfterProgress !== undefined) {
    object.reroute_after_progress = rerouteAfterProgress;
  }
  if (profile !== undefined) object.profile = profile;
  if (offer !== undefined) object.offer = offer;
  if (verifyServer !== undefined) object.verify_server = verifyServer;
  return object;
}

export function dialArgs(
  targets: DialTarget[],
  options?: DialOptions,
): Record<string, unknown> {
  const args: Record<string, unknown> = { targets: targets.map(dialTargetToWire) };
  const targetOffer = targets.some(
    (target) => (target as { offer?: unknown }).offer !== undefined,
  );
  if ((options?.offer !== undefined || targetOffer) && options?.onAnswer !== "bridge") {
    throw new TypeError(
      'dial "offer" requires onAnswer: "bridge" — a connecting dial\'s branches ' +
        "carry the caller's own offer, and siphon refuses it there",
    );
  }
  if (options?.offer !== undefined && options.offer !== "early" && options.offer !== "delayed") {
    throw new TypeError('dial "offer" is "early" or "delayed"');
  }
  if (!options) return args;
  if (options.strategy !== undefined) args.strategy = options.strategy;
  if (options.timeout !== undefined) args.timeout = options.timeout;
  if (options.headers !== undefined) args.headers = options.headers;
  if (options.profile !== undefined) args.profile = options.profile;
  if (options.from !== undefined) args.from = options.from;
  if (options.fromDisplay !== undefined) args.from_display = options.fromDisplay;
  if (options.pAssertedIdentity !== undefined) {
    args.p_asserted_identity = options.pAssertedIdentity;
  }
  if (options.privacy !== undefined) args.privacy = options.privacy;
  if (options.ringback !== undefined && options.onAnswer !== "bridge") {
    throw new TypeError(
      'dial "ringback" requires onAnswer: "bridge" — a connecting dial gives ' +
        "the caller the phones' own ringback, and siphon refuses it there",
    );
  }
  if (options.onAnswer !== undefined) args.on_answer = options.onAnswer;
  if (options.ringback !== undefined) args.ringback = options.ringback;
  if (options.offer !== undefined) args.offer = options.offer;
  if (options.callerContactHost !== undefined) {
    args.caller_contact_host = options.callerContactHost;
  }
  if (options.callerContactUser !== undefined) {
    args.caller_contact_user = options.callerContactUser;
  }
  if (options.gatewayGroup !== undefined) args.gateway_group = options.gatewayGroup;
  const credentials = credentialsToWire(options.credentials, "a dial's");
  if (credentials !== undefined) args.credentials = credentials;
  return args;
}

/**
 * The branch identities a reply lists (`branches`), keeping only well-formed
 * entries. `undefined` when the reply carries none.
 */
function branchList(value: unknown): DialBranchPayload[] | undefined {
  if (!Array.isArray(value)) return undefined;
  const branches: DialBranchPayload[] = [];
  for (const entry of value) {
    if (typeof entry !== "object" || entry === null) continue;
    const { leg_id, leg_sip_call_id, target, aor } = entry as Record<string, unknown>;
    if (
      typeof leg_id !== "string" ||
      typeof leg_sip_call_id !== "string" ||
      typeof target !== "string"
    ) {
      continue;
    }
    const branch: DialBranchPayload = { leg_id, leg_sip_call_id, target };
    if (typeof aor === "string") branch.aor = aor;
    branches.push(branch);
  }
  return branches;
}

export function recordStartArgs(options?: RecordOptions): Record<string, unknown> {
  const args: Record<string, unknown> = {};
  if (!options) return args;
  if (options.direction !== undefined) args.direction = options.direction;
  if (options.channels !== undefined) args.channels = options.channels;
  if (options.maxDurationMs !== undefined) args.max_duration_ms = options.maxDurationMs;
  if (options.silenceMs !== undefined) args.silence_ms = options.silenceMs;
  if (options.path !== undefined) args.path = options.path;
  if (options.format !== undefined) args.format = options.format;
  if (options.bitrateBps !== undefined) args.bitrate_bps = options.bitrateBps;
  return args;
}

export function faxArgs(path: string, options?: FaxOptions): Record<string, unknown> {
  const args: Record<string, unknown> = { path };
  if (!options) return args;
  if (options.t38 !== undefined) {
    if (options.t38 !== "prefer" && options.t38 !== "never") {
      throw new TypeError(`t38 must be "prefer" or "never", not ${JSON.stringify(options.t38)}`);
    }
    args.t38 = options.t38;
  }
  if (options.stationId !== undefined) args.station_id = options.stationId;
  if (options.ecm !== undefined) args.ecm = options.ecm;
  if (options.maxRate !== undefined) args.max_rate = options.maxRate;
  return args;
}

export function faxStopArgs(faxId?: string): Record<string, unknown> {
  // Absent, not null: the server then stops the fax armed on the call.
  return faxId === undefined ? {} : { fax_id: faxId };
}

export function recordStopArgs(recordingId?: string): Record<string, unknown> {
  // Absent, not null — which is what makes the server stop every recording on
  // the call rather than one named `null`.
  return recordingId === undefined ? {} : { recording_id: recordingId };
}

export function recordAddSourceArgs(
  recordingId: string,
  sourceChannel: string,
  options: SourceOptions,
): Record<string, unknown> {
  const args: Record<string, unknown> = {
    recording_id: recordingId,
    source_channel: sourceChannel,
  };
  // An unrecorded direction and the default owner egress stay absent: the
  // server's defaults, not this SDK's copy of them.
  if (options.ingress !== undefined && options.ingress !== "none") args.ingress = options.ingress;
  if (options.egress !== undefined && options.egress !== "none") args.egress = options.egress;
  if (options.muteOwnerEgress) args.owner_egress = "mute";
  return args;
}

/**
 * The audio source for {@link Call.play}: a server-side file, a media-DB id,
 * inline bytes, a tone the media engine generates (a preset name such as
 * `"ringback_eu"` or a cadence such as `"425/1000,0/4000*inf"`), or an
 * `http://` / `https://` URL it fetches.
 */
export type PlaySource =
  | { file: string }
  | { dbId: number }
  | { blob: Uint8Array }
  | { tone: string }
  | { url: string };

/** Optional shaping for {@link Call.play}. */
export interface PlayOptions {
  /**
   * How many times to play in total (undefined → once), or `"inf"` to play
   * until stopped — music on hold. The server refuses any other value.
   */
  repeat?: number | "inf";
  /** Start playback at this offset into the source, in milliseconds. */
  startMs?: number;
  /** Cap playback to this duration, in milliseconds. */
  durationMs?: number;
  /** Play louder (positive) or quieter (negative) by this many decibels. */
  gainDecibels?: number;
  /** Scope the prompt to one peer of an MPTY bridge (its To-tag). */
  toTag?: string;
  /**
   * The party that hears it (the offerer when unset): the parked party of a
   * takeover. Toward the party a bot holds it rejects with `invalid_state`.
   */
  party?: BridgeParty;
}

/** Optional shaping for {@link Call.dtmf}. */
export interface DtmfOptions {
  /** Per-digit tone duration, in milliseconds. */
  durationMs?: number;
  /** Tone volume in dBm0 (negative). */
  volumeDbm0?: number;
  /** Inter-digit pause, in milliseconds. */
  pauseMs?: number;
  /** Scope the tones to one peer of an MPTY bridge (its To-tag). */
  toTag?: string;
  /** The party that hears them, as {@link PlayOptions.party}. */
  party?: BridgeParty;
}

/**
 * Which kind of WebSocket stream {@link Call.streamStart} /
 * {@link Call.streamStop} address. A `"tee"` is additive (a copy streams out,
 * the call keeps relaying), a `"bridge"` is a takeover (the server becomes the
 * leg's far side and the call's own media path is unwired), and a `"split"`
 * streams both legs of an answered two-party call to one duplex stereo socket
 * and isolates the parties from each other (live translation). A `"join"`
 * adds a bot to the call that both parties hear, or one alone
 * (`whisperTo`); it needs an engine that lists `ws_bridge_join`.
 */
export type StreamMode = "tee" | "bridge" | "split" | "join";

/** Options for {@link Call.streamStart}. */
export interface StreamOptions {
  /**
   * `"tee"` (default), `"bridge"` or `"split"`. Always sent, the default
   * included, so a server whose default moved can never turn a transcription
   * into a takeover.
   */
  mode?: StreamMode;
  /**
   * Which leg(s) a tee streams — `"both"` (default), `"caller"`, or `"callee"`.
   * Tee only: the server refuses it alongside `mode: "bridge"`.
   */
  direction?: "both" | "caller" | "callee";
  /**
   * `1` = mixed mono, `2` = caller/callee stereo (only with `"both"`). Tee
   * only.
   */
  channels?: 1 | 2;
  /**
   * A tee's L16 sample rate in Hz: a multiple of 1000 within 8000–48000 (the
   * engine's default when unset); a split's: 8000, 16000, 24000 or 48000.
   * Refused alongside `mode: "bridge"`, and the server refuses any other rate.
   */
  sampleRate?: number;
  /**
   * Bridge only: the name of a media profile on the server whose bridge
   * settings (wire rate, noise suppression, echo cancellation, VAD, barge-in)
   * the bridge runs with, as an `answer` with `wsUri` would. Unset, the bridge
   * runs at the leg's own rate with uplink processing off. Refused on a tee,
   * and an unknown name rejects with `bad_request`.
   */
  profile?: string;
  /**
   * Bridge only: overrides of `profile`'s settings for this bridge. They need a
   * `profile` to merge over; without one, or on a tee, the server refuses them.
   */
  mediaFlags?: MediaFlags;
  /**
   * Split only: the name of a media profile whose `noise_suppression` runs on
   * the offerer's uplink. The engine applies only that setting and refuses a
   * profile that asks for more (echo cancellation, `ws_vad*`). An unknown name
   * rejects with `bad_request`.
   */
  offererProfile?: string;
  /** Split only: as `offererProfile`, for the answerer's uplink. */
  answererProfile?: string;
  /**
   * Tee only: the tee's name, so one call can carry several tees (one
   * transcribed, one to a second listener), up to 4. 1 to 64 characters of
   * `[A-Za-z0-9._:-]`; anything else rejects with `bad_request`. Unset is the
   * call's default tee, as before. Starting a name that is already running
   * re-points only that tee. An engine that cannot keep several tees rejects
   * with `unsupported_verb` rather than replacing the default tee, and a fifth
   * tee with `invalid_state` (`details.token` `"ws-tee-limit"`). The tee's
   * `WsTeeStarted` / `WsTeeEnded` carry it as `stream_id`.
   */
  streamId?: string;
  /**
   * Bridge only: a JSON object of at most {@link MAX_STREAM_METADATA_BYTES}
   * bytes as compact JSON, handed unchanged to the bot the takeover connects,
   * in its start frame. A re-pointed bridge sends its own. Something that is
   * not a plain object throws `TypeError`, one over the bound `RangeError`,
   * before anything is sent. Refused on a tee or a split, and with
   * `unsupported_verb` on an engine that cannot carry it.
   */
  metadata?: Record<string, unknown>;
  /**
   * Bridge only: the party the takeover takes, `"offerer"` (default) or
   * `"answerer"`, which needs an engine that lists `ws_takeover_party`
   * (`unsupported_verb` otherwise, never the offerer taken instead). The other
   * party is parked and hears what {@link Call.play} sends it with the same
   * `party`.
   */
  party?: BridgeParty;
  /** Join only: the party that hears the bot alone (a whisper). */
  whisperTo?: BridgeParty;
}

/** The most bytes a bridge's `metadata` may take as compact JSON. */
export const MAX_STREAM_METADATA_BYTES = 4096;

/**
 * A bridge's `metadata` checked against the bound the server and the engine
 * hold it to. The errors name the size, never the content.
 */
function streamMetadataArg(metadata: unknown): Record<string, unknown> {
  if (typeof metadata !== "object" || metadata === null || Array.isArray(metadata)) {
    throw new TypeError("stream_start metadata must be a JSON object");
  }
  const length = new TextEncoder().encode(JSON.stringify(metadata)).length;
  if (length > MAX_STREAM_METADATA_BYTES) {
    throw new RangeError(
      `stream_start metadata is ${length} bytes serialized, the limit is ${MAX_STREAM_METADATA_BYTES}`,
    );
  }
  return metadata as Record<string, unknown>;
}

/** Options for {@link Call.streamStop}. */
export interface StreamStopOptions {
  /**
   * Which stream to detach: `"tee"` (default, always sent), `"bridge"`,
   * `"split"` or `"join"`. A split detach puts the direct path back between
   * the parties without a re-INVITE and is idempotent; a join detach takes
   * the bot off the call, which keeps relaying.
   */
  mode?: StreamMode;
  /**
   * Tee only: detach the tee of this name and leave every other tee running.
   * Unset detaches the call's default tee, as before.
   */
  streamId?: string;
}

function playArgs(source: PlaySource, options?: PlayOptions): Record<string, unknown> {
  const args: Record<string, unknown> = {};
  if ("file" in source) {
    args.file = source.file;
  } else if ("dbId" in source) {
    args.db_id = source.dbId;
  } else if ("tone" in source) {
    args.tone = source.tone;
  } else if ("url" in source) {
    args.url = source.url;
  } else {
    args.blob = Buffer.from(source.blob).toString("base64");
  }
  if (options?.repeat !== undefined) {
    args.repeat = options.repeat;
  }
  if (options?.startMs !== undefined) {
    args.start_ms = options.startMs;
  }
  if (options?.durationMs !== undefined) {
    args.duration_ms = options.durationMs;
  }
  if (options?.gainDecibels !== undefined) {
    args.gain_decibels = options.gainDecibels;
  }
  if (options?.toTag !== undefined) {
    args.to_tag = options.toTag;
  }
  if (options?.party !== undefined) {
    args.party = options.party;
  }
  return args;
}

function dtmfArgs(digits: string, options?: DtmfOptions): Record<string, unknown> {
  const args: Record<string, unknown> = { digits };
  if (options?.durationMs !== undefined) {
    args.duration_ms = options.durationMs;
  }
  if (options?.volumeDbm0 !== undefined) {
    args.volume_dbm0 = options.volumeDbm0;
  }
  if (options?.pauseMs !== undefined) {
    args.pause_ms = options.pauseMs;
  }
  if (options?.toTag !== undefined) {
    args.to_tag = options.toTag;
  }
  if (options?.party !== undefined) {
    args.party = options.party;
  }
  return args;
}

/**
 * A handed-over SIP call. Cheap to hold (shares one connection + event stream).
 * Verb names mirror the in-process `call.*` scripting API.
 */
export class Call {
  constructor(
    private readonly transport: CommandTransport,
    /** The leg-scoped channel id — the address for every verb on this call. */
    readonly channelId: string,
    /** The internal `CallActor` id (the grouping key across legs), if known. */
    readonly callId: string | null,
    /** The per-leg SIP `Call-ID` — byte-identical to the CDR / HEP join key. */
    readonly sipCallId: string | null,
    /** The application this call was handed to. */
    readonly app: string | null,
    /**
     * The `StasisStart` payload (full SIP context), the `resync` snapshot, or
     * the `originate` reply for a call this client placed.
     */
    readonly payload: unknown,
    /** True when this call came from a `resync` re-attach after a reconnect. */
    readonly reattached: boolean,
    private readonly eventQueue: AsyncQueue<CallEvent>,
  ) {}

  private target(): { channel: string } {
    return { channel: this.channelId };
  }

  private sip(verb: string, args: unknown): Promise<unknown> {
    return this.transport.command(MODULE_SIP, verb, this.target(), args);
  }

  private substrate(verb: string, args: unknown): Promise<unknown> {
    return this.transport.command(null, verb, this.target(), args);
  }

  // --- SIP verbs (mirror the in-process scripting API) -------------------

  /** Send a UAS 2xx to the parked A-leg (default `200 OK`). */
  async answer(options?: ResponseOptions): Promise<void> {
    await this.sip(SipVerb.Answer, options ? responseArgs(options) : {});
  }

  /**
   * Answer the parked A-leg **and** anchor its media to the media engine in one
   * act — the verb form of the routing script's
   * `call.handover(answer=True, profile=…, ws_uri=…)`.
   *
   * This is how an application that accepted an **un-answered** handover
   * connects the call. It can already hold the call open for as long as its own
   * policy says with {@link Call.ring}; what it could not do is connect the
   * caller to anything, because a plain {@link Call.answer} sends a 2xx and
   * anchors nothing. Answering first and attaching a stream afterwards is not
   * the same thing: `received_from`, echo cancellation and the VAD engine are
   * properties of the answer, not of a bridge attached after it.
   *
   * Synthesizing the RFC 3264 answer against the media engine is a siphon-rtp
   * capability, so on rtpengine / rtpproxy this rejects with
   * `code === "unavailable"` rather than sending a 200 with nothing behind it.
   * On any media failure the 2xx is never sent and the call stays parked —
   * retry with another profile, or reject it.
   */
  async answerAnchored(options?: AnchoredAnswerOptions): Promise<void> {
    // `anchor` explicitly, rather than inferring it from `profile` being
    // present: with no options at all this still has to mean "answer through
    // the media engine on its default profile".
    const args: Record<string, unknown> = { anchor: true };
    if (options?.code !== undefined) {
      args.code = options.code;
    }
    if (options?.reason !== undefined) {
      args.reason = options.reason;
    }
    if (options?.profile !== undefined) {
      args.profile = options.profile;
    }
    if (options?.wsUri !== undefined) {
      args.ws_uri = options.wsUri;
    }
    if (options?.mediaFlags !== undefined) {
      args.media_flags = mediaFlagsArg(options.mediaFlags);
    }
    if (options?.contactHost !== undefined) {
      args.contact_host = options.contactHost;
    }
    if (options?.contactUser !== undefined) {
      args.contact_user = options.contactUser;
    }
    await this.sip(SipVerb.Answer, args);
  }

  /**
   * Send `180 Ringing`: alerting only, no early media.
   *
   * RFC 3261 §13.2.1 makes the 180 the "callee is being alerted" signal, and
   * RFC 3960 §3.1 puts early media on a response that carries SDP — two
   * different acts, so two verbs. Ring for as long as your own policy says,
   * then {@link Call.answer}; open an early-media path with
   * {@link Call.progress}.
   */
  async ring(reason?: string, options?: RingOptions): Promise<void> {
    const args: Record<string, unknown> = reason !== undefined ? { reason } : {};
    if (options?.contactHost !== undefined) {
      args.contact_host = options.contactHost;
    }
    if (options?.contactUser !== undefined) {
      args.contact_user = options.contactUser;
    }
    await this.sip(SipVerb.Ring, args);
  }

  /**
   * Send a UAS 1xx, optionally opening an early-media path with SDP (default
   * `183 Session Progress`). For plain alerting use {@link Call.ring}.
   */
  async progress(options?: ResponseOptions): Promise<void> {
    await this.sip(SipVerb.Progress, options ? responseArgs(options) : {});
  }

  /**
   * Accept a recording session (`StasisStart` with `kind: "siprec"`): siphon
   * answers the recording client and records each stream as `options` say.
   * Unset fields take siphon's `srs:` configuration. Refuse one with
   * {@link Call.reject}.
   */
  async acceptRecording(options: RecordingAcceptOptions = {}): Promise<void> {
    const args: Record<string, unknown> = {};
    if (options.profile !== undefined) {
      args.profile = options.profile;
    }
    if (options.format !== undefined) {
      args.format = options.format;
    }
    if (options.bitrateBps !== undefined) {
      args.bitrate_bps = options.bitrateBps;
    }
    if (options.channels !== undefined) {
      args.channels = options.channels;
    }
    if (options.path !== undefined) {
      args.path = options.path;
    }
    await this.sip(SipVerb.Accept, args);
  }

  /** Send a final non-2xx and tear the call down. */
  async reject(code: number, reason?: string): Promise<void> {
    const args: Record<string, unknown> = { code };
    if (reason !== undefined) {
      args.reason = reason;
    }
    await this.sip(SipVerb.Reject, args);
  }

  /**
   * Tear the call down: BYE an answered call (full teardown funnel), or reject
   * an unanswered one. Mirrors the in-process `call.terminate()`.
   */
  async terminate(reason?: string): Promise<void> {
    await this.sip(SipVerb.Hangup, reason !== undefined ? { reason } : {});
  }

  /** Alias for {@link Call.terminate}. */
  async hangup(reason?: string): Promise<void> {
    await this.terminate(reason);
  }

  /**
   * Abandon this **unanswered** call with nothing on the wire — no final
   * response, no CANCEL — and release it.
   *
   * The third way out of a parked call, and the only silent one.
   * {@link Call.reject} and an unanswered {@link Call.hangup} both answer, and
   * on a SIP port reachable from the internet that answer is the prize: a `404`
   * to an INVITE for a number nobody claims confirms the number to an
   * enumeration sweep, where silence leaves it unable to tell a missing
   * extension from a filtered one. Your controller holds the only knowledge of
   * which numbers are real, so it is the only thing that can decide an INVITE is
   * unsolicited.
   *
   * Not a way to hang up: an answered dialog is owed a BYE (RFC 3261 §15), so an
   * answered call rejects with `code === "invalid_state"` rather than being
   * orphaned — use {@link Call.hangup} there. A call that has already ended
   * rejects with `code === "not_found"`.
   *
   * `reason` is for the record, not the wire: it reaches siphon's log and the
   * CDR (`sip_reason`, beside `disconnect_initiator: "control"` and no response
   * code), so a dropped call reads as deliberate rather than as a leak.
   *
   * `options.ban` makes the verdict stick: siphon also scores the caller's
   * source address in the `security.failed_auth_ban` store, so a source the
   * controller keeps dropping is banned at the transport before its next INVITE
   * is parsed. The weight follows how far the address can be believed — a
   * strong signal over TCP / TLS / WS / WSS, whose handshake proved it, and
   * weight 1 over UDP, where one datagram can name any address. A no-op without
   * `security.failed_auth_ban`; `trusted_cidrs` are never scored; only a
   * successful drop scores, so a refused one leaves the source alone. Sent only
   * when `true`.
   */
  async drop(reason?: string, options?: { ban?: boolean }): Promise<void> {
    const args: Record<string, unknown> = {};
    if (reason !== undefined) {
      args.reason = reason;
    }
    // Off is the server's default, so only `true` goes on the wire.
    if (options?.ban === true) {
      args.ban = true;
    }
    await this.sip(SipVerb.Drop, args);
  }

  /**
   * Give up on the dial ringing for this call and leave the caller alone.
   *
   * Every phone still ringing is CANCELled (RFC 3261 §9.1), each reported by
   * `DialBranchFailed` with cause `cancelled`, and the dial ends in
   * `DialFailed` with code 487. The caller is exactly as the dial found it —
   * answered and anchored for an `onAnswer: "bridge"` dial, unanswered and
   * parked otherwise — still this app's, and free to be dialled for again.
   * {@link Call.hangup} ends the caller as well.
   *
   * `reason` is reported as the `cause` of a bridging dial's `DialFailed`
   * (default `cancelled`), so the handler that hears it can tell its own cancel
   * from a dial that failed by itself.
   *
   * Rejects with `invalid_state` when nothing is ringing (`details.reason` is
   * `no_dial_in_progress`), and once a phone has answered and is being bridged
   * (`dial_answered`), whose outcome arrives as `DialAnswered` or
   * `BridgeFailed`.
   */
  async cancelDial(reason?: string): Promise<void> {
    const args: Record<string, unknown> = {};
    if (reason !== undefined) {
      args.reason = reason;
    }
    await this.sip(SipVerb.CancelDial, args);
  }

  /**
   * Send an in-dialog REFER on the A-leg (blind transfer).
   *
   * Resolves as soon as siphon has sent the REFER — that is *sent*, not
   * *transferred*. RFC 3515 §2.4.4 delivers the outcome afterwards on the
   * implicit subscription, so read it off {@link Call.events}: zero or more
   * `TransferProgress`, then exactly one `TransferCompleted` /
   * `TransferFailed`, each carrying a
   * {@link import("./protocol").TransferOutcomePayload}. Use
   * {@link import("./protocol").isTransferFinal} to know when to stop waiting.
   */
  async refer(to: string): Promise<void> {
    await this.sip(SipVerb.Refer, { to });
  }

  /** Blind-transfer alias for {@link Call.refer}. */
  async transfer(to: string): Promise<void> {
    await this.refer(to);
  }

  /** Attended transfer — REFER with a `Replaces` triple (RFC 3891). */
  async referReplaces(to: string, replaces: ReferReplaces): Promise<void> {
    await this.sip(SipVerb.Refer, {
      to,
      replaces: {
        call_id: replaces.callId,
        from_tag: replaces.fromTag,
        to_tag: replaces.toTag,
        early_only: replaces.earlyOnly ?? false,
      },
    });
  }

  /**
   * Un-park this controlled call and dial the B-leg via siphon's LCR
   * sequential-failover engine, returning control to siphon.
   *
   * `targets` is a non-empty list of carriers tried cheapest-first: each entry
   * is a bare URI string or a {@link RouteTargetObject}
   * (`{uri, nextHop?, headers?, timeout?, rerouteAfterProgress?, route?, contactHost?, contactUser?}`). A target
   * that has shown progress keeps the call past its `timeout` unless it sets
   * `rerouteAfterProgress`. `strategy` defaults to
   * `"sequential"` (v1 supports only sequential/single — anything else rejects
   * with `code === "unsupported_verb"`). `headers` is applied to every
   * attempt's B-leg INVITE.
   *
   * Resolves to the reply `result` (`{channel, state: "routing", targets}`). An
   * empty / invalid `targets` list rejects with `code === "bad_request"`; a call
   * that is already gone rejects with `code === "not_found"`.
   */
  async route(
    targets: RouteTarget[],
    strategy = "sequential",
    headers?: Record<string, string>,
    options?: RouteOptions,
  ): Promise<unknown> {
    const args: Record<string, unknown> = {
      targets: targets.map(routeTargetToWire),
      strategy,
    };
    if (headers !== undefined) {
      args.headers = headers;
    }
    if (options?.callerContactHost !== undefined) {
      args.caller_contact_host = options.callerContactHost;
    }
    if (options?.callerContactUser !== undefined) {
      args.caller_contact_user = options.callerContactUser;
    }
    return this.sip(SipVerb.Route, args);
  }

  /**
   * Ring `targets` as B-legs while the caller stays **unanswered** and this
   * application keeps the channel.
   *
   * The difference from {@link Call.route} is who holds the call afterwards.
   * `route` hands it back to siphon, so the app gets `StasisEnd{reason: routed}`
   * and loses it; there is then no way to say "ring the extension, and if nobody
   * answers, voicemail" without answering the caller first — which starts
   * billing before anyone picks up, records an unanswered call as answered, and
   * denies the caller the callee's own ringback.
   *
   * The first 2xx answers the caller with the winner's SDP and the pair becomes
   * an ordinary two-leg call, still owned by this app. A failure or timeout
   * arrives as a `DialFailed` event with the caller still ringing and still
   * parked, so the app decides what happens next. Every branch is named as it is
   * created (`DialBranch`) and as it ends (`DialBranchFailed` / `DialAnswered`),
   * by its `leg_id` and `leg_sip_call_id` — see
   * {@link import("./protocol").DialBranchPayload} — and `DialFailed` lists them
   * all.
   *
   * Each target is a URI (dialed as written) or an `{aor}` (forked to every
   * registered contact over its own flow) — see {@link DialTarget}, and note
   * that a target naming both, or neither, throws before anything is sent.
   *
   * ```ts
   * const dialing = await call.dial(
   *   [{ aor: "sip:204@pbx.example" }],
   *   { strategy: "sequential", timeout: 20 },
   * );
   * ```
   *
   * Rejects with `code === "not_found"` (the call is gone, or no target yielded
   * a branch — an AoR nobody has registered), `"invalid_state"` (already
   * answered, which is what this verb exists to avoid), `"bad_request"` (an
   * empty or malformed target list) or `"unsupported_verb"` (a strategy siphon
   * does not implement).
   *
   * A caller the app answered on purpose, to play it prompts first, is what
   * `onAnswer: "bridge"` is for (see {@link DialOptions.onAnswer}): the phones
   * ring while the caller hears `ringback`, and the first to answer is bridged
   * to it. The reply then also carries `onAnswer`, `groupId`, `totalTimeout`,
   * `ringback` and the `branches` rung. It refuses with `"invalid_state"` a
   * caller that is not answered, not anchored, already bridged or already has
   * phones ringing for it.
   *
   * ```ts
   * await call.answerAnchored();
   * await call.play({ file: "/prompts/menu.wav" });
   * await call.dial([{ aor: "sip:204@pbx.example" }], {
   *   onAnswer: "bridge",
   *   ringback: "ringback_eu",
   * });
   * ```
   */
  async dial(targets: DialTarget[], options?: DialOptions): Promise<Dialing> {
    const result = (await this.sip(SipVerb.Dial, dialArgs(targets, options))) as
      | Record<string, unknown>
      | null;
    const text = (name: string): string | undefined => {
      const value = result?.[name];
      return typeof value === "string" ? value : undefined;
    };
    const count = (name: string): number | undefined => {
      const value = result?.[name];
      return typeof value === "number" ? value : undefined;
    };
    return {
      // The server echoes the channel back; fall back to the one addressed
      // rather than returning an empty id.
      channel: text("channel") ?? this.channelId,
      targets: count("targets"),
      strategy: text("strategy"),
      timeout: count("timeout"),
      onAnswer: text("on_answer"),
      groupId: text("group_id"),
      totalTimeout: count("total_timeout"),
      ringback: (() => {
        const value = result?.ringback;
        return typeof value === "string" || typeof value === "boolean" ? value : undefined;
      })(),
      offer: (() => {
        const value = result?.offer;
        return value === "early" || value === "delayed" ? value : undefined;
      })(),
      branches: branchList(result?.branches),
    };
  }

  /**
   * Accept a *pending inbound* REFER (surfaced as a `TransferRequested` event)
   * and run the transfer. `target` overrides the Refer-To URI, `nextHop` steers
   * egress, and `mode` (`"terminate"` / `"transparent"`) overrides
   * `b2bua.default_refer_mode`. No pending REFER (already decided, timed out, or
   * the call is gone) rejects with `code === "not_found"`.
   *
   * `mode: "controller"` leaves the transfer to this application — see
   * {@link AcceptReferOptions.mode} and {@link Call.completeRefer}.
   *
   * `profile` names the media profile for the pairing the transfer creates —
   * see {@link AcceptReferOptions.profile}, which is required at an SRTP edge.
   */
  async acceptRefer(options?: AcceptReferOptions): Promise<void> {
    const args: Record<string, unknown> = {};
    if (options?.target !== undefined) {
      args.target = transferTargetToWire(options.target);
    }
    if (options?.nextHop !== undefined) {
      args.next_hop = options.nextHop;
    }
    if (options?.mode !== undefined) {
      args.mode = options.mode;
    }
    if (options?.profile !== undefined) {
      args.profile = options.profile;
    }
    if (options?.timeout !== undefined) {
      args.timeout = options.timeout;
    }
    insertTransferIdentity(args, options);
    await this.sip(SipVerb.AcceptRefer, args);
  }

  /**
   * Report how a transfer accepted with `acceptRefer({ mode: "controller" })`
   * went: the server sends the referrer the sipfrag NOTIFY that ends its
   * subscription. `code` is the status in it (200-699), a 2xx for a transfer
   * that succeeded, and `reason` its reason phrase, used as given. Nothing
   * else happens to the call.
   *
   * **Report before releasing the referrer's leg.** The NOTIFY travels on its
   * dialog, so once that leg is hung up or replaced this rejects with
   * `code === "not_found"`. With no such transfer open on the call — already
   * reported, past its deadline, or its referrer hung up — it rejects with
   * `code === "invalid_state"` (`details.reason === "no_transfer_pending"`).
   */
  async completeRefer(code: number, reason?: string): Promise<void> {
    const args: Record<string, unknown> = { code };
    if (reason !== undefined) {
      args.reason = reason;
    }
    await this.sip(SipVerb.CompleteRefer, args);
  }

  /**
   * Reject a *pending inbound* REFER with a final non-2xx (default
   * `603 Decline`). No pending REFER rejects with `code === "not_found"`.
   */
  async rejectRefer(code: number, reason?: string): Promise<void> {
    const args: Record<string, unknown> = { code };
    if (reason !== undefined) {
      args.reason = reason;
    }
    await this.sip(SipVerb.RejectRefer, args);
  }

  /**
   * Join this call to another leg the app owns, so the two parties hear each
   * other.
   *
   * **This call is the anchor.** It keeps its media session — its ports and
   * everything attached to them; the `withChannel` leg's own media session is
   * deleted and it becomes the second party on this one's. So bridge *into* the
   * leg whose media you want to keep (the one being recorded, teed, or carrying
   * the prompt).
   *
   * Both legs must already be answered. `options.onPeerHangup` says what happens
   * to the survivor when its partner hangs up (see
   * {@link import("./protocol").PeerHangupPolicy}); omitted means `"hangup"`.
   *
   * Resolves as soon as the media has been re-pointed and the first re-INVITE is
   * on the wire — that is *offered*, not *bridged*. A bridge is two RFC 3261 §14
   * re-INVITEs across two dialogs, so the outcome arrives on {@link Call.events}
   * instead: exactly one `ChannelBridged`
   * ({@link import("./protocol").ChannelBridgedPayload}) / `BridgeFailed`
   * ({@link import("./protocol").BridgeFailedPayload}), on **both** channels.
   * {@link import("./protocol").isBridgeFinal} says when to stop waiting.
   *
   * Resolves to the reply `result` (`{channel, with, call_id, peer_call_id,
   * anchored, on_peer_hangup, state: "bridging"}`). Rejects with a `code` a
   * caller can act on: `"not_found"` (no such leg), `"invalid_state"` (a leg has
   * not answered, is already bridged, has a re-INVITE outstanding, or carries no
   * media description), `"bad_request"` (the same leg named twice, or a bad
   * `onPeerHangup`), `"forbidden"` (the other channel belongs to another app),
   * `"unsupported_verb"` (the media backend cannot express it).
   */
  async bridge(withChannel: string, options?: BridgeOptions): Promise<unknown> {
    const args: Record<string, unknown> = { with: withChannel };
    if (options?.onPeerHangup !== undefined) {
      args.on_peer_hangup = options.onPeerHangup;
    }
    return this.sip(SipVerb.Bridge, args);
  }

  /**
   * Break this call's bridge.
   *
   * Both legs stay answered, owned and held — re-offered `a=sendonly`
   * (RFC 3264 §8.4, which RFC 6337 §3.1 prefers to `c=0.0.0.0`). Neither is hung
   * up: that would be indistinguishable from two hangups and would take away the
   * calls the app still owns. A later {@link Call.bridge} re-offers `sendrecv`.
   *
   * `reason` is free text carried on the `ChannelUnbridged`
   * ({@link import("./protocol").ChannelUnbridgedPayload}) event both channels
   * receive; omitted means `"unbridged"`. Resolves to the reply `result`
   * (`{channel, with, reason, state: "unbridged"}`), where `with` is the channel
   * id of the leg that was on the other side. A call that is not bridged rejects
   * with `code === "invalid_state"`.
   */
  async unbridge(reason?: string): Promise<unknown> {
    return this.sip(SipVerb.Unbridge, reason !== undefined ? { reason } : {});
  }

  /**
   * Replace one leg of this answered call with a freshly dialed target, with no
   * REFER involved.
   *
   * The transfer siphon already runs for a REFER it terminates, reachable
   * because *this app* decided: an IVR that has worked out where the caller
   * should go, a controller handing a call from an AI to a human, a supervisor
   * take-over. siphon dials `target` as a new leg on the same call, re-anchors
   * the surviving party's media onto it, and once the target answers promotes
   * it into the surviving pair and BYEs the leg it replaced.
   *
   * The replaced leg **stays up while the target rings**, so the surviving
   * party hears ringback rather than silence, and a target that refuses or
   * never answers leaves the call exactly as it was.
   *
   * `replaceALeg` picks the direction: omitted/`false` replaces the callee and
   * keeps the caller, `true` does the reverse. `profile` names the media
   * profile for the pair this creates — required when the call is anchored with
   * a direction-bound one, whose answer half describes the party that is
   * leaving. `timeout` bounds the ring in seconds (`0` = no ring policy, only
   * siphon's guard against a target that answers nothing).
   *
   * Resolves as soon as the INVITE is on the wire
   * (`{channel, replacement: "dialing", target}`) and says nothing about the
   * target. Wait for the `PeerReplaced`
   * ({@link import("./protocol").PeerReplacedPayload}) or `ReplaceFailed`
   * ({@link import("./protocol").ReplaceFailedPayload}) event for the outcome —
   * acting on the reply alone would tear down a call whose replacement is still
   * ringing.
   *
   * Rejects with `code === "not_found"` (no such call), `"invalid_state"` (not
   * answered, no peer leg, or a replacement already in flight — all worth
   * retrying later) or `"bad_request"` (the target will not parse or route).
   */
  async replacePeer(
    target: TransferTarget,
    options: {
      nextHop?: string;
      replaceALeg?: boolean;
      profile?: string;
      timeout?: number;
    } & TransferIdentity = {},
  ): Promise<unknown> {
    const args: Record<string, unknown> = { target: transferTargetToWire(target) };
    if (options.nextHop !== undefined) args.next_hop = options.nextHop;
    if (options.replaceALeg !== undefined) args.replace_a_leg = options.replaceALeg;
    if (options.profile !== undefined) args.profile = options.profile;
    if (options.timeout !== undefined) args.timeout = options.timeout;
    insertTransferIdentity(args, options);
    return this.sip(SipVerb.ReplacePeer, args);
  }

  /**
   * Finish an attended transfer: move the party on the other end of the
   * consultation call `from` onto this call, in the place of the referrer.
   *
   * For a REFER whose `Replaces` named a call the server hosts, accepted with
   * `acceptRefer({ mode: "controller" })`. `from` is the `replaces.local` of the
   * `TransferRequested` event ({@link import("./protocol").HostedDialog}; only
   * its `call_actor_id` and `leg` are sent): the referrer's own dialog on the
   * consultation call. The server re-INVITEs the other party of that call (the
   * colleague) onto this call's media and, once it answers, puts it where the
   * referrer was.
   *
   * Resolves as soon as the re-INVITE is on the wire
   * (`{channel, adoption: "offering", peer_sip_call_id}`). Wait for
   * `PeerReplaced` (`origin: "adopt"`) or `ReplaceFailed`, then report with
   * `completeRefer` and hang up the consultation call. The referrer's dialog
   * here is not hung up for you: it BYEs it itself after the final NOTIFY, and
   * the server BYEs it 32 s after that if it does not.
   *
   * Rejects with `code === "invalid_state"` and `details.token` one of
   * `replaces-not-referrers`, `early-only`, `no-attended-transfer`,
   * `not-the-replaced-dialog`, `not-answered`, `busy`, `media-refused` or
   * `unanchored`; `"not_found"` for a call that is not there and
   * `"forbidden"` for another app's.
   */
  async adoptPeer(from: HostedDialog): Promise<unknown> {
    return this.sip(SipVerb.AdoptPeer, {
      from: { call_actor_id: from.call_actor_id, leg: from.leg },
    });
  }

  /** Set a header on the stored A-leg INVITE. */
  async setHeader(name: string, value: string): Promise<void> {
    await this.sip(SipVerb.SetHeader, { name, value });
  }

  /** Read a header from the stored A-leg INVITE (`null` when absent). */
  async getHeader(name: string): Promise<string | null> {
    const result = await this.sip(SipVerb.GetHeader, { name });
    return stringValue(result);
  }

  /** Remove a header from the stored A-leg INVITE. */
  async removeHeader(name: string): Promise<void> {
    await this.sip(SipVerb.RemoveHeader, { name });
  }

  // --- per-call variables (substrate verbs, no module) -------------------

  /** Set a per-call variable (survives a reconnect via `resync`). */
  async setVar(key: string, value: string): Promise<void> {
    await this.substrate(SET_VAR, { key, value });
  }

  /** Read a per-call variable (`null` when unset). */
  async getVar(key: string): Promise<string | null> {
    const result = await this.substrate(GET_VAR, { key });
    return stringValue(result);
  }

  // --- media -------------------------------------------------------------

  /**
   * Play an announcement on the A-leg media (fire-and-forget). `source` is a
   * {@link PlaySource} (a blob is base64-encoded on the wire); `options` shapes
   * playback. A call with no anchored media session rejects with
   * `code === "not_found"`.
   */
  async play(source: PlaySource, options?: PlayOptions): Promise<void> {
    await this.sip(SipVerb.Play, playArgs(source, options));
  }

  /** Convenience for {@link Call.play} of a server-side file with default options. */
  async playFile(file: string): Promise<void> {
    await this.play({ file });
  }

  /**
   * Stop the announcement currently playing on the A-leg media, or toward
   * `party` (the parked party of a takeover).
   */
  async stop(party?: BridgeParty): Promise<void> {
    await this.sip(SipVerb.Stop, party === undefined ? {} : { party });
  }

  /**
   * Inject DTMF digits toward the A-leg (fire-and-forget). `options` carries the
   * optional `durationMs` / `volumeDbm0` / `pauseMs` / `toTag` shaping.
   */
  async dtmf(digits: string, options?: DtmfOptions): Promise<void> {
    await this.sip(SipVerb.Dtmf, dtmfArgs(digits, options));
  }

  /**
   * Silence the call's media in both directions on the media engine.
   *
   * A media gate, not a SIP hold: nothing is sent on either dialog, so no
   * phone shows a held call. Rejects with `invalid_state` on a call the engine
   * only relays; to hold one party of a bridge, use {@link Call.unbridge}.
   */
  async hold(): Promise<void> {
    await this.sip(SipVerb.Hold, {});
  }

  /** Restore the call's media after a {@link Call.hold}. */
  async unhold(): Promise<void> {
    await this.sip(SipVerb.Unhold, {});
  }

  /**
   * Attach a WebSocket audio stream to `wsUri`: an additive tee (the default)
   * or a takeover bridge, as `options.mode` says.
   *
   * ```ts
   * // Transcribe the caller at 16 kHz; the call keeps relaying.
   * // siphon expands `{call_id}` to the call's SIP Call-ID.
   * await call.streamStart("wss://ai.example/stream/{call_id}", {
   *   direction: "caller",
   *   sampleRate: 16000,
   * });
   * // Hand the leg to a voice agent; the agent is now the far side, with the
   * // server's `voice_ai` profile's rate, echo cancellation and barge-in.
   * await call.streamStart("wss://ai.example/agent", { mode: "bridge", profile: "voice_ai" });
   * // Live translation: both parties of an answered call to one duplex socket,
   * // channel 0 the offerer and channel 1 the answerer, each hearing only what
   * // the server sends for them. `WsSplitStarted` names the SIP party on each
   * // channel; after a `WsSplitEnded` whose `isolated` is true the call stays
   * // isolated and silent until `streamStop({ mode: "split" })`.
   * await call.streamStart("wss://translate.example/call", {
   *   mode: "split",
   *   sampleRate: 16000,
   *   offererProfile: "denoise",
   * });
   * // Hand the callee to a bot; the caller is parked and hears what
   * // `play(source, { party: "offerer" })` sends it.
   * await call.streamStart("wss://bot.example.com/agent", { mode: "bridge", party: "answerer" });
   * // A coach only the caller hears; `streamStop({ mode: "join" })` ends it.
   * await call.streamStart("wss://coach.example.com/s", { mode: "join", whisperTo: "offerer" });
   * // A takeover that tells the bot why it was connected, in its start frame.
   * await call.streamStart("wss://ai.example/agent", {
   *   mode: "bridge",
   *   metadata: { reason: "breakout" },
   * });
   * ```
   *
   * A split needs an engine that lists `ws_split` (`unsupported_verb`
   * otherwise); an engine refusal carries its token (`ws-split-not-answered`,
   * `ws-split-answer-local`, `ws-split-seated`, `ws-split-already-bridged`, ...)
   * in the error's details.
   *
   * A bridge on a leg that already has one re-points it in place. `wsUri` may
   * use `{call_id}` / `{from_tag}` / `{from_user}` / `{to_user}`, which siphon
   * expands before the engine sees it: `{call_id}` expands to the call's SIP
   * Call-ID ({@link Call.sipCallId}), not the control-plane `callId`. An
   * unknown placeholder rejects with `bad_request`. siphon-rtp backend only: rtpengine / rtpproxy
   * reject with `code === "unsupported_verb"` (`error.isUnsupportedVerb()`).
   */
  async streamStart(wsUri: string, options?: StreamOptions): Promise<void> {
    const args: Record<string, unknown> = {
      ws_uri: wsUri,
      mode: options?.mode ?? "tee",
    };
    if (options?.direction !== undefined) {
      args.direction = options.direction;
    }
    if (options?.channels !== undefined) {
      args.channels = options.channels;
    }
    if (options?.sampleRate !== undefined) {
      args.sample_rate = options.sampleRate;
    }
    if (options?.profile !== undefined) {
      args.profile = options.profile;
    }
    if (options?.mediaFlags !== undefined) {
      args.media_flags = mediaFlagsArg(options.mediaFlags);
    }
    if (options?.offererProfile !== undefined) {
      args.offerer_profile = options.offererProfile;
    }
    if (options?.answererProfile !== undefined) {
      args.answerer_profile = options.answererProfile;
    }
    if (options?.streamId !== undefined) {
      args.stream_id = options.streamId;
    }
    if (options?.metadata !== undefined) {
      args.metadata = streamMetadataArg(options.metadata);
    }
    if (options?.party !== undefined) {
      args.party = options.party;
    }
    if (options?.whisperTo !== undefined) {
      args.whisper_to = options.whisperTo;
    }
    await this.sip(SipVerb.StreamStart, args);
  }

  /**
   * Detach the WebSocket stream of `options.mode` (`"tee"` by default, sent
   * explicitly). A tee detach is idempotent. A bridge detach is not: the
   * engine refuses one where there is no relay to hand the call back to, and
   * that rejects rather than leaving a live call with no audio path. A split
   * detach is idempotent, and is how a split that ended on its own is released.
   */
  async streamStop(options?: StreamStopOptions): Promise<void> {
    const args: Record<string, unknown> = { mode: options?.mode ?? "tee" };
    if (options?.streamId !== undefined) {
      args.stream_id = options.streamId;
    }
    await this.sip(SipVerb.StreamStop, args);
  }

  /**
   * Record this call's decoded audio to a file: wav by default, or Ogg Opus
   * with `format: "ogg_opus"`.
   *
   * The reply names the `recordingId` a later {@link Call.recordStop}
   * addresses. It is **not** the file: `RecordingFinished` fires when the file
   * is *closed* and names its path, which is what an app that mails the audio
   * has to wait for — acting on this reply races a half-written file.
   *
   * `maxDurationMs` and `silenceMs` are the two stop conditions a voicemail
   * greeting announces, and the engine evaluates both where the decoded audio
   * already is. Not SIPREC: this writes a file and works on a single-leg,
   * engine-terminated call, which is what a voicemail box is. siphon-rtp
   * backend only — rtpengine / rtpproxy reject with
   * `code === "unsupported_verb"`; a call with no anchored media session
   * rejects with `"not_found"`.
   */
  async recordStart(options?: RecordOptions): Promise<Recording> {
    const result = (await this.sip(
      SipVerb.RecordStart,
      recordStartArgs(options),
    )) as Record<string, unknown> | null;
    const text = (name: string): string | undefined => {
      const value = result?.[name];
      return typeof value === "string" ? value : undefined;
    };
    return {
      channel: text("channel") ?? this.channelId,
      recordingId: text("recording_id"),
    };
  }

  /**
   * Arm the media engine as the **fax receiver** of this call, writing the
   * TIFF Class F document to `path` (absolute; its directory must exist).
   *
   * The reply names the `faxId`; `FaxCompleted` fires once the file is closed,
   * `FaxFailed` otherwise. With `t38: "prefer"` siphon runs the T.38 re-INVITE
   * itself. siphon-rtp 1.16.0+ (`fax_t38`) only; a refusal rejects with the
   * engine's `fax-` token in `details.token`.
   */
  async faxReceive(path: string, options?: FaxOptions): Promise<Fax> {
    return this.faxArm(SipVerb.FaxReceive, path, options);
  }

  /** Arm the media engine as the **fax sender** of this call; `path` is the TIFF to send. */
  async faxSend(path: string, options?: FaxOptions): Promise<Fax> {
    return this.faxArm(SipVerb.FaxSend, path, options);
  }

  /**
   * Stop the fax `faxId`, or the one armed on this call when left out.
   * Resolves on the accept; `FaxFailed` reason `stopped` follows.
   */
  async faxStop(faxId?: string): Promise<void> {
    await this.sip(SipVerb.FaxStop, faxStopArgs(faxId));
  }

  private async faxArm(verb: SipVerbToken, path: string, options?: FaxOptions): Promise<Fax> {
    const result = (await this.sip(verb, faxArgs(path, options))) as Record<string, unknown> | null;
    const channel = result?.channel;
    const faxId = result?.fax_id;
    return {
      channel: typeof channel === "string" ? channel : this.channelId,
      faxId: typeof faxId === "string" ? faxId : undefined,
    };
  }

  /**
   * Stop the recording named by `recordingId`, or **every** recording on this
   * call when it is left out.
   *
   * Resolves once the engine has accepted the stop; the file is not closed yet.
   * `RecordingFinished` says that, and carries the path and the reason
   * (`stopped`, `max_duration`, `silence`, `call_ended`, `error`).
   */
  async recordStop(recordingId?: string): Promise<void> {
    await this.sip(SipVerb.RecordStop, recordStopArgs(recordingId));
  }

  /**
   * Sum another channel this app owns into `recordingId`, a recording running
   * on this call: a warm transfer's consult, on the caller's timeline, inside
   * the hold.
   *
   * The recording never ends because of the source. `RecordingSourceRemoved`
   * fires on this channel when it comes off, with reason `requested`,
   * `source_ended` or `source_released` (its media moved where the recording
   * cannot follow, as a bridge does). A channel of another app is `forbidden`;
   * a backend that is not siphon-rtp 1.4.0+ is `unsupported_verb`.
   */
  async recordAddSource(
    recordingId: string,
    sourceChannel: string,
    options: SourceOptions,
  ): Promise<void> {
    await this.sip(
      SipVerb.RecordAddSource,
      recordAddSourceArgs(recordingId, sourceChannel, options),
    );
  }

  /**
   * Take `sourceChannel` off `recordingId`; the recording goes on. Resolves on
   * the accept, and `RecordingSourceRemoved` with reason `requested` follows.
   */
  async recordRemoveSource(recordingId: string, sourceChannel: string): Promise<void> {
    await this.sip(SipVerb.RecordRemoveSource, {
      recording_id: recordingId,
      source_channel: sourceChannel,
    });
  }

  // --- escape hatch + events --------------------------------------------

  /** Send an arbitrary SIP-adapter verb + args and return the raw result. */
  async command(verb: string, args?: unknown): Promise<unknown> {
    return this.sip(verb, args ?? {});
  }

  /**
   * Await the next event for this call (`ChannelStateChange`,
   * `ChannelHangupRequest`, `ChannelBridged`, `BridgeFailed`,
   * `ChannelUnbridged`, `StasisEnd`). `null` once the stream closes.
   */
  nextEvent(): Promise<CallEvent | null> {
    return this.eventQueue.next();
  }

  /** Async-iterate this call's events until the stream closes. */
  events(): AsyncIterableIterator<CallEvent> {
    return this.eventQueue[Symbol.asyncIterator]();
  }
}

// ---------------------------------------------------------------------------
// Call dispatch (handler or pull stream) + per-channel event routing
// ---------------------------------------------------------------------------

/** A per-call handler. Both sync (`void`) and async (`Promise<void>`) supported. */
export type CallHandler = (call: Call) => void | Promise<void>;

/** A pull-style stream of handed-over calls (alternative to a handler). */
export class CallStream {
  constructor(private readonly queue: AsyncQueue<Call>) {}

  /** Await the next handed-over call. `null` once the client/server shuts down. */
  next(): Promise<Call | null> {
    return this.queue.next();
  }

  [Symbol.asyncIterator](): AsyncIterableIterator<Call> {
    return this.queue[Symbol.asyncIterator]();
  }
}

/**
 * The SIP facade's event router: builds `Call`s from `StasisStart`/reattach,
 * routes channel-scoped events to the owning call, and dispatches new calls to a
 * handler or pull stream. Mirrors the Rust `SipFacade`.
 */
class SipFacade {
  private handler: CallHandler | null = null;
  private callQueue: AsyncQueue<Call> | null = null;
  private appHandler: AppEventHandler | null = null;
  private reconnectHandler: ReconnectHandler | null = null;
  private readonly channels = new Map<string, AsyncQueue<CallEvent>>();

  setHandler(handler: CallHandler): void {
    this.handler = handler;
  }

  setAppHandler(handler: AppEventHandler): void {
    this.appHandler = handler;
  }

  setReconnectHandler(handler: ReconnectHandler): void {
    this.reconnectHandler = handler;
  }

  setStream(): CallStream {
    const queue = new AsyncQueue<Call>();
    this.callQueue = queue;
    return new CallStream(queue);
  }

  handleClientEvent(event: ClientEvent, transport: CommandTransport): void {
    if (event.type === "event") {
      this.handleEvent(event.frame, transport);
    } else if (event.type === "reattach") {
      this.reattach(event.snapshot, transport);
    } else if (event.type === "reconnected") {
      this.reconnectHandler?.(event.instanceEpoch);
    }
  }

  handleEvent(frame: EventFrame, transport: CommandTransport): void {
    const kind = sipEventKind(frame.event);
    if (kind === "StasisStart") {
      if (!frame.channel) {
        return; // StasisStart without a channel — drop.
      }
      const queue = new AsyncQueue<CallEvent>();
      this.channels.set(frame.channel, queue);
      const call = new Call(
        transport,
        frame.channel,
        frame.call_id ?? null,
        frame.sip_call_id ?? null,
        frame.app ?? null,
        frame.payload ?? null,
        false,
        queue,
      );
      this.dispatch(call);
    } else if (kind === "StasisEnd") {
      if (frame.channel) {
        this.route(frame.channel, callEventFromFrame(frame));
        const queue = this.channels.get(frame.channel);
        queue?.close();
        this.channels.delete(frame.channel);
      }
    } else if (frame.channel) {
      this.route(frame.channel, callEventFromFrame(frame));
    } else {
      // No channel: an application-level event.
      this.appHandler?.({
        kind: sipEventKind(frame.event),
        payload: frame.payload ?? null,
        frame,
      });
    }
  }

  private reattach(snapshot: ChannelSnapshot, transport: CommandTransport): void {
    const queue = new AsyncQueue<CallEvent>();
    this.channels.set(snapshot.channel, queue);
    const call = new Call(
      transport,
      snapshot.channel,
      snapshot.call_id,
      snapshot.sip_call_id,
      null,
      snapshot,
      true,
      queue,
    );
    this.dispatch(call);
  }

  /**
   * Open the event queue of a call this client is placing, before its
   * `originate` goes out: siphon sends no `StasisStart` for it, and its first
   * event can overtake the reply. `null` when the channel is already live here,
   * which must not be taken over.
   */
  openChannel(channel: string): AsyncQueue<CallEvent> | null {
    if (this.channels.has(channel)) {
      return null;
    }
    const queue = new AsyncQueue<CallEvent>();
    this.channels.set(channel, queue);
    return queue;
  }

  /** Close a channel {@link SipFacade.openChannel} opened for a refused originate. */
  closeChannel(channel: string): void {
    this.channels.get(channel)?.close();
    this.channels.delete(channel);
  }

  private route(channel: string, event: CallEvent): void {
    this.channels.get(channel)?.push(event);
  }

  private dispatch(call: Call): void {
    if (this.handler) {
      const handler = this.handler;
      void Promise.resolve()
        .then(() => handler(call))
        .catch((error: unknown) => {
          // A handler error must never take down the router.
          void error;
        });
    } else if (this.callQueue) {
      this.callQueue.push(call);
    }
    // No handler / stream → the call is dropped (nothing owns it).
  }
}

// ---------------------------------------------------------------------------
// Inbound-persistent SIP facade
// ---------------------------------------------------------------------------

/**
 * The SIP facade over an inbound-persistent {@link ControlClient}.
 *
 * ```ts
 * const client = await SipClient.connect({
 *   url: "ws://siphon:9090/control/ws",
 *   app: "ivr-app",
 *   token: "s3cr3t",
 * });
 * await client.onCall(async (call) => {
 *   await call.answer();
 *   await call.transfer("sip:agent@pbx");
 * });
 * ```
 */
export class SipClient {
  private readonly facade = new SipFacade();

  private constructor(private readonly client: ControlClient) {
    const commander = client.commander();
    client.onEvent((event) => this.facade.handleClientEvent(event, commander));
  }

  /** Connect + `hello`, then install the SIP event router. */
  static async connect(config: ClientConfig): Promise<SipClient> {
    const client = await ControlClientImpl.connect(config);
    return new SipClient(client);
  }

  /** Wrap an already-connected generic client with the SIP facade. */
  static wrap(client: ControlClient): SipClient {
    return new SipClient(client);
  }

  /** The underlying generic client (for raw `command` on any module). */
  get controlClient(): ControlClient {
    return this.client;
  }

  /** Register a call handler (does not block). */
  setCallHandler(handler: CallHandler): void {
    this.facade.setHandler(handler);
  }

  /**
   * Register a call handler **and drive the client to completion** (the
   * supervised reconnect + resync loop).
   */
  onCall(handler: CallHandler): Promise<void> {
    this.setCallHandler(handler);
    return this.client.run();
  }

  /** A pull-style stream of handed-over calls (alternative to a handler). */
  calls(): CallStream {
    return this.facade.setStream();
  }

  /**
   * Register a handler for application-level events — the ones an app opts
   * into with `control.apps[].events` (`RegistrationChanged`,
   * `DialogStateChanged`), which concern no channel and so reach no call.
   * Replaces any previous handler.
   */
  onAppEvent(handler: AppEventHandler): void {
    this.facade.setAppHandler(handler);
  }

  /**
   * Register a handler called each time the connection is lost and
   * re-established, after its channels were re-attached and before any event of
   * the new connection reaches {@link SipClient.onAppEvent}. Events pushed to
   * the app while it was away are gone, so re-read whatever state the app keeps
   * from events here ({@link SipClient.registrations}) and apply only events
   * numbered above the reply's `seq`. The argument is the server's boot epoch,
   * so a restart can be told from a dropped connection. Replaces any previous
   * handler.
   */
  onReconnected(handler: ReconnectHandler): void {
    this.facade.setReconnectHandler(handler);
  }

  /** The boot epoch the connection reached, as its last `hello` reported it. */
  get instanceEpoch(): string | null {
    return this.client.instanceEpoch;
  }

  /** Drive the supervised connection loop (reconnect + resync). */
  run(): Promise<void> {
    return this.client.run();
  }

  /** Fetch the registered adapters' schema (`describe`). */
  describe(): Promise<unknown> {
    return this.client.describe();
  }

  /**
   * Everything the registrar holds now and the `seq` it is current to
   * (`registrations`; the app must subscribe to `registration`). Fetches every
   * page and merges them, keeping the first page's `seq`. Ask on connecting
   * and whenever a `RegistrationChanged` `seq` skips a number: replace your
   * copy with the reply and apply only events numbered above it.
   */
  async registrations(): Promise<RegistrationsReply> {
    return this.everyPage<RegistrationsReply>(REGISTRATIONS);
  }

  /**
   * Every outbound registration's state and its `seq`
   * (`outbound_registrations`; the app must subscribe to `outbound_registration`).
   * Fetches every page, as {@link SipClient.registrations} does.
   */
  async outboundRegistrations(): Promise<OutboundRegistrationsReply> {
    return this.everyPage<OutboundRegistrationsReply>(OUTBOUND_REGISTRATIONS);
  }

  private async everyPage<Reply extends { registrations: unknown[]; next?: string | null }>(
    verb: string,
  ): Promise<Reply> {
    const whole = (await this.client.command(null, verb, null, null)) as Reply;
    let after = whole.next ?? null;
    while (after !== null) {
      const page = (await this.client.command(null, verb, null, { after })) as Reply;
      whole.registrations.push(...page.registrations);
      const next = page.next ?? null;
      // Pages run in AoR order: a next that does not move past `after` would
      // ask for the same page forever.
      if (next !== null && next <= after) {
        throw new Error(`${verb}: the page after ${after} named ${next} as the next`);
      }
      after = next;
    }
    whole.next = null;
    return whole;
  }

  /**
   * Place an outbound call under a caller-supplied channel id.
   *
   * The one verb that *creates* a channel rather than addressing one, which is
   * why it lives here and not on {@link Call}. It resolves as soon as the
   * INVITE is on the wire — the call is `calling` — to the {@link Call} it
   * placed: the answer, failure or timeout arrives on {@link Call.nextEvent},
   * exactly as a handed-over call's does, and `hangup` CANCELs or BYEs it.
   *
   * siphon sends no `StasisStart` for a channel its controller created, so the
   * channel is opened here before the command goes out (a fast 180 can
   * overtake the reply). An id still live on this client rejects with
   * `code === "conflict"` before anything is sent.
   *
   * ```ts
   * const call = await client.originate(
   *   "wake-up-42",
   *   "sip:1001@pbx.example",
   *   { anchor: true },
   *   { from: "sip:alarm@pbx.example", timeout: 20 },
   * );
   * ```
   */
  async originate(
    channel: string,
    to: string,
    media: OriginateMedia,
    options?: OriginateOptions,
  ): Promise<Call> {
    const { result, queue } = await this.place(channel, originateArgs(channel, to, media, options));
    return this.placedCall(channel, text(result, "call_id"), text(result, "sip_call_id"), result, queue);
  }

  /**
   * Ring every phone registered at `aor` under a caller-supplied channel id —
   * {@link SipClient.originate} for a phone rather than a URI.
   *
   * A phone registered over TCP, TLS or WSS behind NAT is reachable only on the
   * connection it registered over, and one registered through an edge proxy
   * only through its Path, so resolving its Contact as a `to` reaches nothing.
   * This rings each registered contact over its own flow and Path (RFC 5626
   * §5.3, RFC 3327 §5.3), each as its own originated call with `options`
   * applied. The first phone to answer wins; every other one still ringing is
   * CANCELled. `ring` says how the phones are rung ({@link OriginateRing}).
   *
   * An AoR with nobody registered rejects with `code === "not_found"` and
   * `details.reason === "no_contacts"`, with nothing on the wire.
   *
   * While the phones ring the channel is bound to the group: its events carry
   * the {@link OriginatedGroup.groupId} as their `call_id`, and each leg's own
   * Call-ID is in the payload (`DialBranch`, `DialBranchFailed`). From
   * `DialAnswered` on, the channel is the winning phone's call. A `hangup`
   * while they ring CANCELs every one; `drop` is refused (`invalid_state`),
   * since siphon is their caller and there is no response to withhold.
   *
   * ```ts
   * const group = await client.originateAor(
   *   "wake-201",
   *   "sip:201@pbx.example",
   *   { anchor: true },
   *   { from: "sip:reception@pbx.example", timeout: 25 },
   *   { strategy: "parallel" },
   * );
   * ```
   */
  async originateAor(
    channel: string,
    aor: string,
    media: OriginateMedia,
    options?: OriginateOptions,
    ring?: OriginateRing,
  ): Promise<OriginatedGroup> {
    const { result, queue } = await this.place(
      channel,
      originateAorArgs(channel, aor, media, options, ring),
    );
    const groupId = text(result, "group_id");
    const totalTimeout = result?.total_timeout;
    return {
      // The server echoes the id back; fall back to the one we asked for
      // rather than returning an empty channel a caller cannot address.
      channel: text(result, "channel") ?? channel,
      // Until a phone answers, the group stands in for the call, as its events say.
      call: this.placedCall(channel, groupId, groupId, result, queue),
      groupId,
      aor: text(result, "aor"),
      strategy: text(result, "strategy"),
      totalTimeout: typeof totalTimeout === "number" ? totalTimeout : undefined,
      branches: branchList(result?.branches) ?? [],
    };
  }

  /** Open `channel`, send the originate, and close it again if the server refuses. */
  private async place(
    channel: string,
    args: Record<string, unknown>,
  ): Promise<{ result: Record<string, unknown> | null; queue: AsyncQueue<CallEvent> }> {
    const queue = this.facade.openChannel(channel);
    if (queue === null) {
      throw ControlError.command("conflict", `channel ${channel} is already live on this client`);
    }
    try {
      const result = (await this.client.command(MODULE_SIP, "originate", null, args)) as Record<
        string,
        unknown
      > | null;
      return { result, queue };
    } catch (error) {
      this.facade.closeChannel(channel);
      throw error;
    }
  }

  private placedCall(
    channel: string,
    callId: string | undefined,
    sipCallId: string | undefined,
    reply: unknown,
    queue: AsyncQueue<CallEvent>,
  ): Call {
    return new Call(
      this.client.commander(),
      channel,
      callId ?? null,
      sipCallId ?? null,
      null,
      reply,
      false,
      queue,
    );
  }

  /** Send a raw command on any module (the generic escape hatch). */
  command(
    module: string | null,
    verb: string,
    target: unknown,
    args: unknown,
  ): Promise<unknown> {
    return this.client.command(module, verb, target, args);
  }

  /** Stop the client. */
  shutdown(): void {
    this.client.shutdown();
  }
}

// ---------------------------------------------------------------------------
// Per-call-connect SIP facade
// ---------------------------------------------------------------------------

/** The SIP facade over a per-call-connect {@link ControlServer}. */
export class SipServer {
  private readonly facade = new SipFacade();

  private constructor(private readonly server: ControlServer) {
    server.onConnectionEvent((frame, transport) => this.facade.handleEvent(frame, transport));
  }

  /** Bind the listener and install the SIP event router. */
  static async bind(config: ServerConfig): Promise<SipServer> {
    const server = await ControlServerImpl.bind(config);
    return new SipServer(server);
  }

  /** The actual bound address (useful when binding to port 0 in tests). */
  localAddr(): import("node:net").AddressInfo {
    return this.server.localAddr();
  }

  /** Register a call handler (does not block). */
  setCallHandler(handler: CallHandler): void {
    this.facade.setHandler(handler);
  }

  /** A pull-style stream of dialed-in calls (alternative to a handler). */
  calls(): CallStream {
    return this.facade.setStream();
  }

  /** Register a call handler **and run the accept loop** to completion. */
  onCall(handler: CallHandler): Promise<void> {
    this.setCallHandler(handler);
    return this.server.run();
  }

  /** Accept siphon's per-call dials until the server is closed. */
  run(): Promise<void> {
    return this.server.run();
  }

  /** Stop accepting dials and close the listener. */
  close(): Promise<void> {
    return this.server.close();
  }
}
