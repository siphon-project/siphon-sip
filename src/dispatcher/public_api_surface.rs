//! Pins every publicly-reachable item of this module by name.
//!
//! `siphon` is a published library crate and `lib.rs` declares `pub mod
//! dispatcher`, so each of these is `siphon::dispatcher::…` to an embedder.
//! 1.9.0 is a minor release, so none of them may move or disappear.
//!
//! The 1.9.0 split moves ~30,000 lines out of this file into `dispatcher/**`.
//! Each extraction re-exports what it took; forgetting one would compile fine
//! here and break an embedder at their next `cargo update`. Naming them
//! explicitly — no glob — turns that into a build failure in this crate.
//!
//! `siphon-bin` and the extension crates reach exactly six of these
//! (`run`, `DrainState`, `init_rtpengine`, `inject_python_singletons`,
//! `spawn_rtpengine_health_check`, `liveness_on_flow_close`); the rest are
//! reached from `control`, `script::api` and `admin` inside this crate.

#[allow(unused_imports)]
use super::{
    b2bua_accept_refer_call, b2bua_answer_call, b2bua_answer_call_anchored, b2bua_bridge_calls,
    b2bua_cancel_originated_call, b2bua_early_media_sdp, b2bua_local_tag,
    b2bua_media_set_ws_bridge_attached, b2bua_media_set_ws_split_attached, b2bua_media_set_ws_tee,
    b2bua_media_target, b2bua_originate, b2bua_originate_dial, b2bua_originate_prepare,
    b2bua_progress_call, b2bua_progress_call_anchored, b2bua_refer_call, b2bua_reject_call,
    b2bua_reject_refer_call, b2bua_replace_peer, b2bua_route_call, b2bua_terminate_call,
    b2bua_unbridge_call, init_rtpengine, inject_python_singletons, liveness_on_flow_close,
    publish_store_gauges, ro_authorize_b2bua, run, spawn_rtpengine_health_check, BridgeAccepted,
    BridgeParams, DrainState, OriginateError, OriginateMedia, OriginateParams, PreparedOriginate,
    ProxyRfState, ReliableProvisional, RoAuthorizeOutcome, RouteError, RouteTarget,
    RtpEngineComponents,
};

/// Coercing to a fn pointer pins arity and types, not merely the name — a
/// split that "keeps" a function but changes its signature fails here too.
///
/// `run` is deliberately absent: it takes 24 arguments and naming its type
/// would be unreadable. The import above pins its existence; `server.rs`
/// pins its signature by calling it.
#[test]
fn signatures_are_pinned() {
    let _: fn(&str, Option<&str>) -> bool = super::b2bua_terminate_call;
    let _: fn(&str, u16, &str) -> bool = super::b2bua_reject_call;
    let _: fn(&str, u16, &str) -> bool = super::b2bua_reject_refer_call;
    let _: fn(&str) -> Option<String> = super::b2bua_local_tag;
    let _: fn(&str, Option<&str>) -> bool = super::b2bua_cancel_originated_call;
    let _: fn(&str, Option<&str>, bool) -> super::DropOutcome = super::b2bua_drop_call;
    let _: fn(&str, Option<String>) = super::b2bua_media_set_ws_tee;
    let _: fn(&str, bool) = super::b2bua_media_set_ws_bridge_attached;
    let _: fn(&str, bool) = super::b2bua_media_set_ws_split_attached;
    let _: fn(&str) -> Result<crate::rtpengine::NgFlags, Vec<String>> = super::b2bua_media_profile;
    // Named, because clippy's type_complexity refuses the bare fn-pointer type.
    type AnchoredProgress =
        fn(&str, u16, &str, Option<&str>, Option<&str>, &[(String, String)]) -> Result<(), String>;
    let _: AnchoredProgress = super::b2bua_progress_call_anchored;
    let _: fn(&str) -> Option<String> = super::b2bua_early_media_sdp;
}

/// The count is the tripwire: adding a public item to this module is a
/// deliberate act with a semver consequence, so it has to be recorded here
/// as well as in the import list above.
///
/// As the split proceeds an item's *declaration* moves into a submodule and
/// its public path is kept by a `pub use` here, so the surface is what this
/// file declares plus what it re-exports. Counting only declarations would
/// shrink with every extraction and stop being a tripwire.
#[test]
fn the_public_surface_is_pinned() {
    let source = include_str!("mod.rs");

    let declared = source
        .lines()
        .filter(|line| {
            let line = line.trim_end();
            (line.starts_with("pub fn ")
                || line.starts_with("pub async fn ")
                || line.starts_with("pub struct ")
                || line.starts_with("pub enum ")
                || line.starts_with("pub(crate) async fn ")
                || line.starts_with("pub(crate) fn ")
                || line.starts_with("pub(crate) struct ")
                || line.starts_with("pub(crate) enum "))
                && !line.starts_with("pub use")
        })
        .count();

    // `pub use path::{a, b};` (on one line or wrapped by rustfmt across
    // several) or `pub use path::a;`. A glob would make the surface
    // uncountable, so it is rejected rather than guessed at.
    let mut re_exported = 0;
    let mut lines = source.lines();
    while let Some(line) = lines.next() {
        let line = line.trim();
        let Some(rest) = line
            .strip_prefix("pub use ")
            .or_else(|| line.strip_prefix("pub(crate) use "))
        else {
            continue;
        };
        assert!(
            !rest.contains('*'),
            "`{line}` re-exports a glob. The public surface of a published module has to be \
             countable and reviewable, so name the items."
        );
        let Some((_, head)) = rest.split_once('{') else {
            re_exported += 1;
            continue;
        };
        // A braced list rustfmt kept on one line ends with `};` here;
        // otherwise it continues until a line that is just `};`.
        let mut names = head.to_string();
        if !rest.trim_end().ends_with("};") {
            for next in lines.by_ref() {
                let next = next.trim();
                if next == "};" {
                    break;
                }
                names.push_str(next);
            }
        }
        re_exported += names
            .trim_end_matches("};")
            .split(',')
            .filter(|name| !name.trim().is_empty())
            .count();
    }

    // 49: the 39 the 1.9.0 split preserved, plus `b2bua_progress_call_anchored`
    // and `b2bua_early_media_sdp` for anchored early media, plus the 4
    // crate-internal control-adapter entry points the dial verb needs, plus the
    // crate-internal `b2bua_set_session_timer` `call.answer()` needs to negotiate
    // a session timer set in the same handler, plus the crate-internal
    // `DialShaping` carrying the dial verb's identity and media arguments, plus
    // the crate-internal `b2bua_drop_call` + `DropOutcome` the `drop` verb
    // abandons an un-answered call through without answering it, plus the 11
    // crate-internal items `originate {aor}` rings a registered AoR's phones
    // through: the originate group's create and start entry points, its spec,
    // strategy, sink trait and the three reports the sink receives, and the
    // three `Dial*` event payload builders its channel events share with
    // `dial`, plus the 15 crate-internal items `dial {on_answer: "bridge"}`
    // rings phones for an answered caller through: its caller check, spec,
    // start, join and phone release, their types and signals, the dispatcher
    // handle a coordinator task holds, and the two labels its events share
    // with the dispatcher, plus 2 for keeping an answer only once the phone
    // is bridged: the group's answer mode and the listener a bridged phone is
    // reported to, plus the crate-internal `bridge_calls_with_state` the
    // `bridge` verb names a pair media profile through (`BridgeParams` is
    // published and built literally, so it gains no field), plus the
    // crate-internal `b2bua_media_profile` a runtime `stream_start` bridge
    // resolves its profile through, plus the 3 crate-internal items the
    // `cancel_dial` verb ends a ringing dial through: its entry point, its
    // refusal and the default cause a cancelled dial fails with, plus the 3
    // crate-internal items `accept_refer` / `replace_peer` name how a transfer's
    // new leg is dialled through: the two entry points taking it and the type
    // itself (the published `b2bua_accept_refer_call` / `b2bua_replace_peer`
    // keep their signatures), plus the 3 crate-internal items a transfer its
    // controller carries out goes through: the `accept_refer` entry point for
    // mode `controller`, the `complete_refer` one, and the refusal they share,
    // plus the crate-internal `b2bua_reject_call_with_headers` the `reject`
    // verb puts the application's headers on its response through, plus the
    // crate-internal `proxy_release_call` `proxy.release` ends a session the
    // proxy Record-Routed through, plus the 2
    // crate-internal entry points `call.accept_refer(mode="script")` and
    // `b2bua.complete_refer()` reach the same subscription through, plus the
    // crate-internal `b2bua_set_local_contact` `call.answer(contact=…)` names
    // the caller's dialog's Contact through, plus the 3 crate-internal items
    // the Ro sessions of `diameter.ro_session()` go through: the charger
    // handle, binding a session to a B2BUA call, and answering the OCS's RAR
    // and ASR before the script sees them, plus the 2 crate-internal items
    // `b2bua.send_info()` sends a script's INFO in a call's dialog through and
    // stops waiting for its answer with,
    // plus the crate-internal `b2bua_take_over_is_anchored`
    // `call.take_over(reinvite=False)` refuses a media-anchored call through,
    // plus the 2 crate-internal items a `dial`, `route` or `originate` names
    // the host of siphon's own Contact through: the check of that host and the
    // originate entry point carrying it (`OriginateParams` is published and
    // built literally, so it gains no field), plus the 2 the caller's side of
    // it goes through: setting the host on a call and the refusal it can
    // answer with,
    // plus the crate-internal `b2bua_originate_with_route`
    // `b2bua.originate(route=…)` pre-loads a route set through, plus the 2
    // crate-internal items a script dials behind siphon's own early answer
    // through: `b2bua_dial_refusal` and `b2bua_progress_call_anchored_from`,
    // plus the 2 crate-internal items the `contact_user` twin of `contact_host`
    // goes through: the check of that user and setting it on the caller's
    // side of a call (the originate entry point and the refusal are shared),
    // plus the 2 crate-internal items a bridging dial's `offer` argument goes
    // through: the `DialOffer` mode and `any_early_offer`, plus the 2
    // crate-internal entry points an anchored `answer` / `progress` carries the
    // call's `media_flags` through (the published `b2bua_answer_call_anchored`
    // / `b2bua_progress_call_anchored` keep their signatures and send none),
    // plus the 3 crate-internal items `b2bua.reoffer()` and
    // `b2bua.session_sdp()` go through: the two entry points and the check of
    // the headers a script puts on its re-INVITE (the wait for the status,
    // its retries and its timeout are inside the entry point now, which took
    // `Reoffered` and `forget_reoffer` off this list), plus the 2
    // crate-internal items `b2bua.adopt_replaced()` goes through: its entry
    // point and `AdoptRequest`, plus the crate-internal `network_deregister`
    // `registrar.network_deregister()` ends a registration through, plus the 3
    // crate-internal items a request a script originates decides its RFC 3261
    // §18.1.1 transport through: `OriginatedOverMtu`, `OriginatedTcp`, and the
    // test-only `forget_tcp_probe`, plus the crate-internal
    // `inject_python_singletons_with_cache` the server hands the `cache`
    // namespace the cache manager it shares and watches through (the published
    // `inject_python_singletons` keeps its signature), plus the published
    // `b2bua_media_set_ws_split_attached`, the twin of
    // `b2bua_media_set_ws_bridge_attached` that `stream_start` with
    // `mode: "split"` flags a leg's session through, plus the 3 crate-internal
    // items the `adopt_peer` verb moves a consultation call's party through:
    // its entry point, its request and its refusal, plus the 2 crate-internal
    // items a transfer toward a party barring session modification is refused
    // through when it is asked for: `AcceptReferRefusal` (the controller's
    // `accept_refer`) and `b2bua_accept_refer_refusal` (the script's), plus
    // the 2 crate-internal entry points `call.capture_start(media=True)` and
    // `call.capture_stop()` tell the media engine to start and end the call's
    // media capture through, plus the crate-internal `push_on_flow_close` a
    // closed connection's RFC 8599 push bindings are put to sleep through when
    // registrar liveness is off, plus the crate-internal `BindingSelector` a
    // control `{aor, instance, reg_id}` target narrows its AoR to one
    // registered device through (the crate-internal `dial_targets_for_aor` gained
    // the selector as its second argument), plus the crate-internal
    // `b2bua_media_party_tags` a control `play` / `dtmf` / `stop` with
    // `party: "answerer"` finds the answerer's engine tag through, plus the 3
    // crate-internal items the fax verbs (control and script) arm and stop a
    // fax through: `b2bua_arm_fax`, `b2bua_stop_fax` and `FaxFailure`.
    // All additive, so a minor-compatible change — recorded here because that
    // is the tripwire.
    assert_eq!(
        declared + re_exported,
        136,
        "the dispatcher's public surface is {} items ({declared} declared here, \
         {re_exported} re-exported), not 136. Adding one is a semver commitment on a \
         published crate; removing one breaks embedders. An extraction should move the \
         declaration and add a `pub use`, leaving this total unchanged.",
        declared + re_exported,
    );
}
