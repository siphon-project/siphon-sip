//! A bridge that would move a browser's WebRTC leg onto another engine call is
//! formed by joining that leg into the other leg's call in place, on an engine
//! that lists `join_leg` (siphon-rtp 1.14.0).
//!
//! No re-INVITE reaches either leg: each keeps its own dialog and its own
//! engine call, and the engine relays between the two. The bridge has formed
//! by the time the verb replies (`state: bridged`, `joined: true`), and an
//! engine refusal is the verb's own error, its `join-leg-` token kept, with
//! both legs as they were. A re-INVITE on a joined leg is answered by its own
//! engine call (`reoffer`); `unbridge` is an `unjoin_leg`; a hangup takes its
//! own engine call with it, and the survivor follows the peer-hangup policy.
//!
//! Driven through the control consumer against the in-process native engine.

use super::control_bridge_media_tests::{second_leg, stored};
use super::control_bridge_webrtc_reanchor_tests::{browser_sdp, describe};
use super::control_originate_tests::Controller;
use super::dial_bridge_test_harness::{
    answered_caller, answered_caller_tagged, assert_drained, bridging_dispatcher, caller_sends,
    command, controller_owning, dial, eventually, invite_to, register, reinvites_to, sent_until,
    wait_drained, Caller,
};
use super::originate_test_harness::{
    drain, phone_offer, phone_response, phone_sends, requests_to, socket, Sent,
};
use super::*;
use crate::rtpengine::test_native_engine::NativeTestEngine;

const BROWSER: &str = "198.51.100.191:5060";

/// A caller (the anchor) and a browser (the peer, its own engine call, a
/// browser's description), both owned by one controller.
struct Pair {
    engine: NativeTestEngine,
    controller: Controller,
    caller: Caller,
    browser: Caller,
}

async fn pair(name: &str, on_peer_hangup_lost: &str) -> Pair {
    let engine = NativeTestEngine::start_with_join_leg().await;
    let dispatcher = bridging_dispatcher(&engine);
    let caller = answered_caller(&dispatcher, &format!("{name}@192.0.2.10"));
    let controller = controller_owning(name, dispatcher, &caller, "anchor", on_peer_hangup_lost);
    let browser = owned_leg(
        &controller,
        &format!("{name}-browser@198.51.100.191"),
        BROWSER,
        "peer",
        "browser-tag",
    );
    describe(
        &controller.dispatcher.state,
        &browser,
        &browser_sdp("198.51.100.191"),
    );
    drain(&controller.dispatcher.udp);
    crate::control::channel_event_capture::watch(&caller.call_id);
    crate::control::channel_event_capture::watch(&browser.call_id);
    Pair {
        engine,
        controller,
        caller,
        browser,
    }
}

impl Pair {
    fn state(&self) -> &DispatcherState {
        &self.controller.dispatcher.state
    }

    async fn bridge(&self, args: serde_json::Value) -> serde_json::Value {
        command(&self.controller, "bridge", "anchor", args).await.0
    }

    /// `unbridge` addressed to the caller, as the control adapter and the
    /// script API run it; the parted peer's SIP Call-ID on success.
    async fn unbridge(&self) -> Result<String, String> {
        b2bua_unbridge_with_state(self.state(), &self.caller.call_id, "unbridged")
            .await
            .map(|(_, peer_sip_call_id)| peer_sip_call_id)
            .map_err(|error| error.to_string())
    }

    /// The tag the leg's own engine call knows it by.
    fn tag(&self, leg: &Caller) -> String {
        stored(self.state(), &leg.call_id)
            .expect("the leg is anchored")
            .from_tag
    }

    fn events_of(&self, leg: &Caller, name: &str) -> Vec<serde_json::Value> {
        crate::control::channel_event_capture::take(&leg.call_id)
            .into_iter()
            .filter(|(event, _)| event == name)
            .map(|(_, payload)| payload)
            .collect()
    }

    fn halves(&self) -> [Option<crate::b2bua::bridge::BridgeContext>; 2] {
        [&self.caller, &self.browser]
            .map(|leg| self.state().call_actors.bridge(&leg.internal_call_id))
    }
}

/// [`second_leg`] whose dialog carries the From tag `tag`, so each party is
/// told apart by the tag its engine leg is keyed on.
fn owned_leg(
    controller: &Controller,
    call_id: &str,
    address: &str,
    channel: &str,
    tag: &str,
) -> Caller {
    let leg = answered_caller_tagged(
        &controller.dispatcher,
        call_id,
        address,
        "rtp_passthrough",
        101,
        tag,
    );
    controller.bus.register_channel(
        channel,
        &controller.connection,
        &leg.internal_call_id,
        &leg.call_id,
        "hangup",
        std::collections::HashMap::new(),
    );
    leg
}

/// Every in-dialog request siphon sent to `address` among `sent`.
fn in_dialog_to(sent: &[Sent], address: &str) -> usize {
    sent.iter()
        .filter(|frame| frame.destination == socket(address) && frame.message.is_request())
        .count()
}

/// The P53 case on an engine that joins: the browser is joined into the
/// caller's own engine call, nothing is re-INVITEd, nothing is offered or
/// deleted, and the bridge has formed when the verb replies.
#[tokio::test(flavor = "multi_thread")]
async fn a_browser_peer_is_joined_into_the_callers_call_with_no_reinvite() {
    let pair = pair("join-peer", "hangup").await;
    let caller_tag = pair.tag(&pair.caller);
    let browser_tag = pair.tag(&pair.browser);

    let reply = pair.bridge(serde_json::json!({ "with": "peer" })).await;

    assert_eq!(reply["status"], "ok", "{reply}");
    assert_eq!(reply["result"]["state"], "bridged", "{reply}");
    assert_eq!(reply["result"]["joined"], true, "{reply}");
    assert_eq!(reply["result"]["anchored"], true, "{reply}");
    let joins = pair.engine.commands("join_leg");
    assert_eq!(joins.len(), 1, "{joins:?}");
    assert_eq!(joins[0].call_id, pair.caller.call_id, "the caller hosts");
    assert_eq!(joins[0].from_tag, caller_tag);
    assert_eq!(
        joins[0].detail.as_deref(),
        Some(format!("{}/{browser_tag}", pair.browser.call_id).as_str()),
        "the browser's own call and tag are lent"
    );
    assert_eq!(pair.engine.join_count(), 1);
    assert!(pair.engine.commands("offer").is_empty(), "nothing offered");
    assert!(pair.engine.commands("delete").is_empty(), "nothing deleted");
    let sent = drain(&pair.controller.dispatcher.udp);
    assert!(
        sent.iter().all(|frame| !frame.message.is_request()),
        "no re-INVITE to either leg: {:?}",
        sent.iter()
            .map(|frame| frame.destination)
            .collect::<Vec<_>>()
    );
    for leg in [&pair.caller, &pair.browser] {
        let session = stored(pair.state(), &leg.call_id).expect("each leg keeps its own");
        assert_eq!(session.rtpengine_id(), leg.call_id);
        assert!(pair.engine.holds(&leg.call_id));
        let call = pair
            .state()
            .call_actors
            .get_call(&leg.internal_call_id)
            .expect("the call");
        assert!(!call.a_leg.pending_reinvite, "{} is unclaimed", leg.call_id);
        let bridged = pair.events_of(leg, "ChannelBridged");
        assert_eq!(bridged.len(), 1, "{bridged:?}");
        assert_eq!(bridged[0]["joined"], true);
        assert_eq!(bridged[0]["anchored"], true);
    }
    let [anchor_half, peer_half] = pair.halves();
    for half in [&anchor_half, &peer_half] {
        let half = half.as_ref().expect("both halves are set");
        assert_eq!(half.stage, crate::b2bua::bridge::BridgeStage::Bridged);
        let joined = half.joined.as_ref().expect("a joined bridge");
        assert_eq!(joined.host_sip_call_id, pair.caller.call_id);
        assert_eq!(joined.lender_sip_call_id, pair.browser.call_id);
    }
}

/// The browser as the anchor: it does not relay, so it is lent into the
/// desk phone's call.
#[tokio::test(flavor = "multi_thread")]
async fn a_browser_anchor_is_joined_into_the_peers_call() {
    const DESK: &str = "198.51.100.192:5060";
    let engine = NativeTestEngine::start_with_join_leg().await;
    let dispatcher = bridging_dispatcher(&engine);
    let browser = answered_caller(&dispatcher, "join-anchor@192.0.2.10");
    let controller = controller_owning("join-anchor", dispatcher, &browser, "anchor", "hangup");
    let desk = second_leg(&controller, "join-anchor-desk@198.51.100.192", DESK, "peer");
    let state = &controller.dispatcher.state;
    describe(state, &browser, &browser_sdp("192.0.2.10"));
    drain(&controller.dispatcher.udp);

    let (reply, _) = command(
        &controller,
        "bridge",
        "anchor",
        serde_json::json!({ "with": "peer" }),
    )
    .await;

    assert_eq!(reply["status"], "ok", "{reply}");
    assert_eq!(reply["result"]["joined"], true, "{reply}");
    let joins = engine.commands("join_leg");
    assert_eq!(joins.len(), 1);
    assert_eq!(joins[0].call_id, desk.call_id, "the desk phone hosts");
    assert!(joins[0]
        .detail
        .as_deref()
        .is_some_and(|lender| lender.starts_with(&format!("{}/", browser.call_id))));
    assert!(drain(&controller.dispatcher.udp)
        .iter()
        .all(|frame| !frame.message.is_request()));
}

/// The engine's refusal is the verb's error with its token, and both legs are
/// left as they were: unbridged, unclaimed, each on its own call, nothing
/// sent. The same two legs join on the next try.
#[tokio::test(flavor = "multi_thread")]
async fn an_engine_refusal_is_the_verbs_error_with_its_token_and_both_legs_are_left_as_they_were() {
    let pair = pair("join-refused", "hangup").await;
    pair.engine.refuse_next_join("join-leg-busy");

    let reply = pair.bridge(serde_json::json!({ "with": "peer" })).await;

    assert_eq!(reply["status"], "error", "{reply}");
    assert_eq!(reply["error"]["code"], "invalid_state", "{reply}");
    let details = &reply["error"]["details"];
    assert_eq!(details["verb"], "bridge", "{reply}");
    assert_eq!(details["reason"], "join_leg_refused", "{reply}");
    assert_eq!(details["token"], "join-leg-busy", "{reply}");
    assert_eq!(details["channel"], "peer", "{reply}");
    assert_eq!(
        details["sip_call_id"],
        pair.browser.call_id.as_str(),
        "{reply}"
    );
    assert_eq!(pair.halves(), [None, None], "no half is left");
    for leg in [&pair.caller, &pair.browser] {
        let call = pair
            .state()
            .call_actors
            .get_call(&leg.internal_call_id)
            .expect("the call");
        assert!(!call.a_leg.pending_reinvite, "{} is unclaimed", leg.call_id);
        assert!(pair.engine.holds(&leg.call_id));
        assert!(pair.events_of(leg, "ChannelBridged").is_empty());
    }
    assert_eq!(pair.engine.join_count(), 0);
    assert!(drain(&pair.controller.dispatcher.udp).is_empty());

    let reply = pair.bridge(serde_json::json!({ "with": "peer" })).await;
    assert_eq!(reply["status"], "ok", "the retry joins: {reply}");
    assert_eq!(pair.engine.join_count(), 1);
}

/// An engine without `join_leg` keeps the 1.27.0 refusal, with nothing sent
/// to it but the feature check.
#[tokio::test(flavor = "multi_thread")]
async fn an_engine_without_join_leg_keeps_the_reanchor_refusal() {
    let engine = NativeTestEngine::start().await;
    let dispatcher = bridging_dispatcher(&engine);
    let caller = answered_caller(&dispatcher, "join-absent@192.0.2.10");
    let controller = controller_owning("join-absent", dispatcher, &caller, "anchor", "hangup");
    let browser = second_leg(
        &controller,
        "join-absent-browser@198.51.100.193",
        "198.51.100.193:5060",
        "peer",
    );
    describe(
        &controller.dispatcher.state,
        &browser,
        &browser_sdp("198.51.100.193"),
    );

    let (reply, _) = command(
        &controller,
        "bridge",
        "anchor",
        serde_json::json!({ "with": "peer" }),
    )
    .await;

    assert_eq!(reply["status"], "error", "{reply}");
    assert_eq!(
        reply["error"]["details"]["reason"], "webrtc_peer_reanchor_unsupported",
        "{reply}"
    );
    assert!(engine.commands("join_leg").is_empty());
}

/// A re-INVITE on either joined leg is answered by that leg's own engine call
/// with `reoffer` (never `answer_local`, which the engine refuses while
/// joined) and goes nowhere else.
#[tokio::test(flavor = "multi_thread")]
async fn a_reinvite_on_a_joined_leg_is_answered_by_its_own_call_and_not_relayed() {
    let pair = pair("join-reoffer", "hangup").await;
    let reply = pair.bridge(serde_json::json!({ "with": "peer" })).await;
    assert_eq!(reply["status"], "ok", "{reply}");
    drain(&pair.controller.dispatcher.udp);

    for (leg, other, sdp) in [
        (&pair.browser, &pair.caller, browser_sdp("198.51.100.191")),
        (&pair.caller, &pair.browser, phone_offer("192.0.2.10")),
    ] {
        let tag = pair.tag(leg);
        let sent = leg_reinvites(&pair, leg, &sdp);
        let reoffers: Vec<_> = pair
            .engine
            .commands("reoffer")
            .into_iter()
            .filter(|command| command.call_id == leg.call_id)
            .collect();
        assert_eq!(reoffers.len(), 1, "{}: {reoffers:?}", leg.call_id);
        assert_eq!(reoffers[0].from_tag, tag);
        assert!(!reoffers[0].refused, "the engine took it");
        let ok = sent
            .iter()
            .find(|frame| {
                frame.destination == socket(&leg.address)
                    && frame.message.status_code() == Some(200)
            })
            .unwrap_or_else(|| panic!("{} gets its 200", leg.call_id));
        assert!(!ok.message.body.is_empty(), "the 200 carries the answer");
        assert_eq!(in_dialog_to(&sent, &other.address), 0, "nothing relayed");
    }
    assert!(
        pair.engine
            .commands("answer_local")
            .iter()
            .all(|command| !command.refused && command.detail.is_some()),
        "no answer_local was refused as call-joined"
    );
    assert_eq!(pair.engine.join_count(), 1, "the join stays");
}

/// Send a re-INVITE carrying `sdp` from `leg` and return what siphon sent.
fn leg_reinvites(pair: &Pair, leg: &Caller, sdp: &str) -> Vec<Sent> {
    let raw = format!(
        concat!(
            "INVITE sip:192.0.2.1:5060;transport=udp SIP/2.0\r\n",
            "Via: SIP/2.0/UDP {address};branch=z9hG4bK-joined-reinvite\r\n",
            "Max-Forwards: 70\r\n",
            "From: {from}\r\n",
            "To: {to}\r\n",
            "Call-ID: {call_id}\r\n",
            "CSeq: 7 INVITE\r\n",
            "Contact: <sip:15550100001@{address}>\r\n",
            "Content-Type: application/sdp\r\n",
            "Content-Length: {length}\r\n",
            "\r\n",
            "{sdp}",
        ),
        address = leg.address,
        from = leg.answer.headers.from().expect("a From"),
        to = leg.answer.headers.to().expect("a To"),
        call_id = leg.call_id,
        length = sdp.len(),
        sdp = sdp,
    );
    let message = parse_sip_message_bytes(raw.as_bytes()).expect("the request parses");
    let inbound = InboundMessage {
        client_transport: None,
        connection_id: ConnectionId::default(),
        transport: Transport::Udp,
        local_addr: socket("192.0.2.1:5060"),
        remote_addr: socket(&leg.address),
        data: Bytes::from(raw),
    };
    tokio::task::block_in_place(|| handle_b2bua_reinvite(inbound, message, pair.state()));
    drain(&pair.controller.dispatcher.udp)
}

/// `unbridge` of a joined pair ends the engine's join, re-INVITEs neither leg
/// and parts both halves; the engine's own `unjoined` ends that follow change
/// nothing. The two legs join again after it.
#[tokio::test(flavor = "multi_thread")]
async fn unbridge_ends_the_join_with_no_reinvite_and_the_pair_joins_again() {
    let pair = pair("join-unbridge", "hangup").await;
    let reply = pair.bridge(serde_json::json!({ "with": "peer" })).await;
    assert_eq!(reply["status"], "ok", "{reply}");
    drain(&pair.controller.dispatcher.udp);

    let parted = pair.unbridge().await;

    assert_eq!(
        parted,
        Ok(pair.browser.call_id.clone()),
        "the browser is parted"
    );
    let unjoins = pair.engine.commands("unjoin_leg");
    assert_eq!(unjoins.len(), 1);
    assert_eq!(unjoins[0].call_id, pair.caller.call_id, "on the host");
    assert_eq!(pair.engine.join_count(), 0);
    assert_eq!(pair.halves(), [None, None]);
    assert!(drain(&pair.controller.dispatcher.udp)
        .iter()
        .all(|frame| !frame.message.is_request()));
    for leg in [&pair.caller, &pair.browser] {
        let parted = pair.events_of(leg, "ChannelUnbridged");
        assert_eq!(parted.len(), 1, "{parted:?}");
        assert!(pair.engine.holds(&leg.call_id), "each keeps its own call");
    }
    let ends = pair.engine.take_join_ends();
    assert_eq!(ends.len(), 2, "both owners hear unjoined");
    for ended in ends {
        let crate::rtpengine::events::RtpEngineEvent::JoinEnded(ended) = ended else {
            panic!("a join end");
        };
        assert_eq!(ended.reason, "unjoined");
        on_join_ended(pair.state(), &ended);
    }
    for leg in [&pair.caller, &pair.browser] {
        assert!(
            pair.events_of(leg, "ChannelUnbridged").is_empty(),
            "parted once"
        );
    }

    let reply = pair.bridge(serde_json::json!({ "with": "peer" })).await;
    assert_eq!(reply["status"], "ok", "joins again: {reply}");
    assert_eq!(pair.engine.join_count(), 1);
}

/// A join the engine reports ended with `error` leaves the leg silent: the
/// pair is parted with reason `join_error` so its controller can end it. A
/// peer that lost its media leaves the halves to its own teardown.
#[tokio::test(flavor = "multi_thread")]
async fn a_join_that_ends_in_error_parts_the_pair_and_a_lost_peer_is_left_to_its_teardown() {
    let pair = pair("join-error", "hangup").await;
    let reply = pair.bridge(serde_json::json!({ "with": "peer" })).await;
    assert_eq!(reply["status"], "ok", "{reply}");
    let browser_tag = pair.tag(&pair.browser);
    let caller_tag = pair.tag(&pair.caller);
    for leg in [&pair.caller, &pair.browser] {
        pair.events_of(leg, "ChannelBridged");
    }

    on_join_ended(
        pair.state(),
        &crate::rtpengine::events::JoinEndedEvent {
            call_id: pair.caller.call_id.clone(),
            from_tag: caller_tag.clone(),
            peer_call_id: pair.browser.call_id.clone(),
            reason: "peer_media_timeout",
        },
    );
    assert!(
        pair.halves().iter().all(Option::is_some),
        "left to the teardown"
    );

    on_join_ended(
        pair.state(),
        &crate::rtpengine::events::JoinEndedEvent {
            call_id: pair.browser.call_id.clone(),
            from_tag: browser_tag,
            peer_call_id: pair.caller.call_id.clone(),
            reason: "error",
        },
    );
    assert_eq!(pair.halves(), [None, None]);
    for leg in [&pair.caller, &pair.browser] {
        let parted = pair.events_of(leg, "ChannelUnbridged");
        assert_eq!(parted.len(), 1, "{parted:?}");
        assert_eq!(parted[0]["reason"], "join_error");
    }
}

/// The peer hanging up deletes its own engine call, which ends the join on
/// the engine; the survivor follows the default policy and is hung up, and
/// both calls' engine calls go.
#[tokio::test(flavor = "multi_thread")]
async fn a_hangup_of_a_joined_leg_takes_its_call_and_the_survivor_follows_the_policy() {
    let pair = pair("join-hangup", "hangup").await;
    let reply = pair.bridge(serde_json::json!({ "with": "peer" })).await;
    assert_eq!(reply["status"], "ok", "{reply}");
    drain(&pair.controller.dispatcher.udp);

    caller_sends(pair.state(), &pair.browser, "BYE", "2 BYE");

    let engine = &pair.engine;
    assert!(
        eventually(|| !engine.holds(&pair.browser.call_id) && !engine.holds(&pair.caller.call_id))
            .await,
        "both engine calls go"
    );
    assert_eq!(engine.join_count(), 0);
    let sent = drain(&pair.controller.dispatcher.udp);
    assert_eq!(
        requests_to(&sent, socket(&pair.caller.address), Method::Bye).len(),
        1,
        "the survivor is hung up"
    );
    assert!(eventually(|| pair.state().call_actors.count() == 0).await);
}

/// Per-module leak gate: joins that end every way they can (unbridge, a hangup
/// of either leg, an engine refusal) leave no bridge half, no claim, no join
/// on the engine and no call behind. Run in iterations so a per-join leak
/// shows as growth.
#[tokio::test(flavor = "multi_thread")]
async fn joins_drain_to_baseline_however_they_end() {
    for round in 0..3 {
        for ending in ["unbridge", "browser-bye", "caller-bye", "refused"] {
            let name = format!("join-drain-{ending}-{round}");
            let pair = pair(&name, "hangup").await;
            if ending == "refused" {
                pair.engine.refuse_next_join("join-leg-dtls-pending");
            }
            let reply = pair.bridge(serde_json::json!({ "with": "peer" })).await;
            match ending {
                "refused" => assert_eq!(reply["status"], "error", "{reply}"),
                _ => assert_eq!(reply["status"], "ok", "{reply}"),
            }
            match ending {
                "unbridge" => {
                    assert!(pair.unbridge().await.is_ok(), "{name}");
                }
                "browser-bye" => caller_sends(pair.state(), &pair.browser, "BYE", "2 BYE"),
                "caller-bye" => caller_sends(pair.state(), &pair.caller, "BYE", "2 BYE"),
                _ => {}
            }
            for event in pair.engine.take_join_ends() {
                if let crate::rtpengine::events::RtpEngineEvent::JoinEnded(ended) = event {
                    on_join_ended(pair.state(), &ended);
                }
            }
            // Whatever is still up is hung up the way a caller does.
            for leg in [&pair.caller, &pair.browser] {
                if pair
                    .state()
                    .call_actors
                    .find_by_sip_call_id(&leg.call_id)
                    .is_some()
                {
                    caller_sends(pair.state(), leg, "BYE", "3 BYE");
                }
            }
            let state = pair.state();
            assert!(
                eventually(|| state.call_actors.count() == 0).await,
                "{name}: no call is left"
            );
            let engine = &pair.engine;
            assert!(
                eventually(|| engine.held_count() == 0).await,
                "{name}: no engine call is left, {} held",
                engine.held_count()
            );
            assert_eq!(engine.join_count(), 0, "{name}: no join is left");
            assert_eq!(pair.halves(), [None, None], "{name}");
            assert_drained(state);
        }
    }
}

/// A bridging dial whose phone answers with a browser's description, not
/// offered early: the phone is joined into the caller's call, the dial
/// answers, and the phone is never re-INVITEd.
#[tokio::test(flavor = "multi_thread")]
async fn a_bridging_dial_answered_by_a_browser_phone_joins_it() {
    const PHONE: &str = "198.51.100.194:5060";
    let aor = "sip:join-dial@siphon.example.com";
    let contact = format!("sip:join-dial@{PHONE}");
    register(aor, &contact, 1.0);
    let engine = NativeTestEngine::start_with_join_leg().await;
    let dispatcher = bridging_dispatcher(&engine);
    let caller = answered_caller(&dispatcher, "join-dial@192.0.2.10");
    let controller = controller_owning("join-dial", dispatcher, &caller, "dial", "hangup");
    crate::control::channel_event_capture::watch(&caller.call_id);
    let state = &controller.dispatcher.state;
    let udp = &controller.dispatcher.udp;
    let (reply, _) = dial(
        &controller,
        "dial",
        serde_json::json!({ "targets": [{ "aor": aor }], "on_answer": "bridge" }),
    )
    .await;
    assert_eq!(reply["status"], "ok", "{reply}");
    let invite = invite_to(&drain(udp), PHONE);

    phone_sends(
        state,
        socket(PHONE),
        &phone_response(
            &invite,
            200,
            "OK",
            "tag-browser-phone",
            &contact,
            Some(&browser_sdp("198.51.100.194")),
        ),
    );

    assert!(
        eventually(|| {
            crate::control::channel_event_capture::take(&caller.call_id)
                .iter()
                .any(|(event, payload)| event == "ChannelBridged" && payload["joined"] == true)
        })
        .await,
        "the caller is bridged by a join"
    );
    let joins = engine.commands("join_leg");
    assert_eq!(joins.len(), 1);
    assert_eq!(joins[0].call_id, caller.call_id, "the caller hosts");
    let sent = sent_until(udp, |_| false).await;
    assert!(
        reinvites_to(&sent, PHONE).is_empty(),
        "the phone is not re-INVITEd"
    );
    assert!(
        reinvites_to(&sent, &caller.address).is_empty(),
        "nor the caller"
    );
    assert!(
        engine.commands("offer").is_empty(),
        "no pair was negotiated"
    );
    wait_drained(state).await;
}

/// A browser caller bridged to a phone offered early: the phone's 2xx
/// completes its allocation, and the caller is joined into the allocation
/// (keeping the phone's leg) instead of being re-INVITEd from it.
#[tokio::test(flavor = "multi_thread")]
async fn a_browser_caller_is_joined_into_an_early_offered_phones_allocation() {
    const DESK: &str = "198.51.100.195:5060";
    let engine = NativeTestEngine::start_with_join_leg().await;
    let dispatcher = bridging_dispatcher(&engine);
    let caller = answered_caller(&dispatcher, "join-early@192.0.2.10");
    let controller = controller_owning("join-early", dispatcher, &caller, "caller", "hangup");
    let state = &controller.dispatcher.state;
    let udp = &controller.dispatcher.udp;
    describe(state, &caller, &browser_sdp("192.0.2.10"));
    crate::control::channel_event_capture::watch(&caller.call_id);

    let (reply, _) = dial(
        &controller,
        "caller",
        serde_json::json!({
            "on_answer": "bridge",
            "offer": "early",
            "targets": [format!("sip:300@{DESK}")],
        }),
    )
    .await;
    assert_eq!(reply["status"], "ok", "{reply}");
    let invite = invite_to(&drain(udp), DESK);
    let allocation = stored(state, invite.headers.call_id().expect("a Call-ID"))
        .expect("the phone holds its allocation")
        .rtpengine_id()
        .to_string();

    phone_sends(
        state,
        socket(DESK),
        &phone_response(
            &invite,
            200,
            "OK",
            "desk-tag",
            &format!("sip:300@{DESK}"),
            Some(&phone_offer("198.51.100.195")),
        ),
    );

    assert!(
        eventually(|| {
            crate::control::channel_event_capture::take(&caller.call_id)
                .iter()
                .any(|(event, payload)| event == "ChannelBridged" && payload["joined"] == true)
        })
        .await,
        "the browser caller is bridged by a join"
    );
    let answers = engine.commands("answer");
    assert_eq!(
        answers.len(),
        1,
        "the phone's answer completes its allocation"
    );
    assert_eq!(answers[0].call_id, allocation);
    let joins = engine.commands("join_leg");
    assert_eq!(joins.len(), 1);
    assert_eq!(joins[0].call_id, allocation, "the allocation hosts");
    assert_eq!(joins[0].from_tag, "desk-tag", "keeping the phone's leg");
    assert_eq!(
        joins[0].detail.as_deref(),
        Some(format!("{}/caller-tag", caller.call_id).as_str()),
        "the caller's own call is lent"
    );
    let sent = sent_until(udp, |_| false).await;
    assert!(
        reinvites_to(&sent, &caller.address).is_empty(),
        "the browser caller is never re-INVITEd from the allocation"
    );
    assert!(
        engine.holds(&caller.call_id),
        "the caller keeps its own call"
    );
    assert!(engine.holds(&allocation));
    wait_drained(state).await;
}

/// The same early dial on an engine that cannot join refuses the bridge for a
/// browser caller before anything moves: the phone is released, and the
/// caller is never re-INVITEd onto a call it would be silent on.
#[tokio::test(flavor = "multi_thread")]
async fn a_browser_caller_on_an_engine_that_cannot_join_is_refused_and_the_phone_released() {
    const DESK: &str = "198.51.100.196:5060";
    let engine = NativeTestEngine::start().await;
    let dispatcher = bridging_dispatcher(&engine);
    let caller = answered_caller(&dispatcher, "join-early-absent@192.0.2.10");
    let controller =
        controller_owning("join-early-absent", dispatcher, &caller, "caller", "hangup");
    let state = &controller.dispatcher.state;
    let udp = &controller.dispatcher.udp;
    describe(state, &caller, &browser_sdp("192.0.2.10"));
    let (reply, _) = dial(
        &controller,
        "caller",
        serde_json::json!({
            "on_answer": "bridge",
            "offer": "early",
            "targets": [format!("sip:300@{DESK}")],
        }),
    )
    .await;
    assert_eq!(reply["status"], "ok", "{reply}");
    let invite = invite_to(&drain(udp), DESK);

    phone_sends(
        state,
        socket(DESK),
        &phone_response(
            &invite,
            200,
            "OK",
            "desk-tag",
            &format!("sip:300@{DESK}"),
            Some(&phone_offer("198.51.100.196")),
        ),
    );

    let sent = sent_until(udp, |sent| {
        sent.iter()
            .any(|frame| frame.destination == socket(DESK) && frame.is(Method::Bye))
    })
    .await;
    assert!(
        sent.iter()
            .any(|frame| frame.destination == socket(DESK) && frame.is(Method::Bye)),
        "the phone is released"
    );
    assert!(reinvites_to(&sent, &caller.address).is_empty());
    assert!(engine.commands("answer").is_empty(), "nothing moved");
    assert!(engine.commands("join_leg").is_empty());
    assert!(engine.holds(&caller.call_id));
}

/// The tag of a `From` or `To` header value.
fn tag_of(header: &str) -> String {
    header
        .split(";tag=")
        .nth(1)
        .and_then(|rest| rest.split(';').next())
        .expect("a tag")
        .to_string()
}

/// The `join_leg` the engine took, the only one sent.
fn the_join(engine: &NativeTestEngine) -> crate::rtpengine::test_native_engine::NativeCommand {
    let joins = engine.commands("join_leg");
    assert_eq!(joins.len(), 1, "{joins:?}");
    assert!(
        !joins[0].refused,
        "the engine took the join: {:?}",
        joins[0]
    );
    joins[0].clone()
}

/// The host is the caller of a pair that relays: a bridge to a desk phone,
/// parted, leaves the caller's engine call relaying the caller (its offerer)
/// and the desk (its answerer). The browser joined into it keeps the caller's
/// leg, by the offerer's tag; the engine collapses the call to that leg, so
/// a re-INVITE from the caller while joined and the `unjoin_leg` name it by
/// that tag, and the pair joins again on it after the unbridge.
#[tokio::test(flavor = "multi_thread")]
async fn a_relaying_caller_hosts_the_join_by_its_offerer_tag() {
    use super::control_bridge_media_tests::{accepts, bridge_offer_to, caller_accepts};
    const DESK: &str = "198.51.100.198:5060";
    let pair = pair("join-relay", "hangup").await;
    let desk = owned_leg(
        &pair.controller,
        "join-relay-desk@198.51.100.198",
        DESK,
        "desk",
        "desk-tag",
    );
    let state = pair.state();
    let udp = &pair.controller.dispatcher.udp;
    drain(udp);
    let (reply, _) = command(
        &pair.controller,
        "bridge",
        "anchor",
        serde_json::json!({ "with": "desk" }),
    )
    .await;
    assert_eq!(reply["status"], "ok", "{reply}");
    let offer = bridge_offer_to(udp, DESK).await;
    accepts(state, DESK, &offer, &format!("sip:15550100001@{DESK}"));
    caller_accepts(state, udp, &pair.caller).await;
    assert!(
        eventually(|| [&pair.caller, &desk].into_iter().all(|leg| state
            .call_actors
            .bridge(&leg.internal_call_id)
            .is_some_and(|half| !half.stage.is_pending())))
        .await,
        "the caller and the desk are bridged"
    );
    b2bua_unbridge_with_state(state, &pair.caller.call_id, "unbridged")
        .await
        .expect("parted");
    let holds = sent_until(udp, |sent| {
        !reinvites_to(sent, DESK).is_empty() && !reinvites_to(sent, &pair.caller.address).is_empty()
    })
    .await;
    for address in [DESK, pair.caller.address.as_str()] {
        accepts(
            state,
            address,
            &reinvites_to(&holds, address).remove(0),
            &format!("sip:15550100001@{address}"),
        );
    }
    assert!(
        eventually(|| state
            .call_actors
            .bridge(&pair.caller.internal_call_id)
            .is_none())
        .await,
        "parted and held"
    );
    drain(udp);
    let relay = stored(state, &pair.caller.call_id).expect("the caller's pair session");
    let answerer = relay.to_tag.clone().expect("the pair relays the desk");
    let offerer = pair
        .engine
        .commands("offer")
        .into_iter()
        .rfind(|offer| offer.call_id == relay.rtpengine_id())
        .expect("the pair was offered")
        .from_tag;
    assert_ne!(offerer, answerer);

    let reply = pair.bridge(serde_json::json!({ "with": "peer" })).await;

    assert_eq!(reply["status"], "ok", "{reply}");
    assert_eq!(reply["result"]["joined"], true, "{reply}");
    let join = the_join(&pair.engine);
    assert_eq!(
        join.call_id,
        relay.rtpengine_id(),
        "the caller's pair hosts"
    );
    assert_eq!(join.from_tag, offerer, "the caller, the offerer, stays");
    leg_reinvites(&pair, &pair.caller, &phone_offer("192.0.2.10"));
    let reoffer = pair
        .engine
        .commands("reoffer")
        .pop()
        .expect("the caller's re-offer");
    assert_eq!(reoffer.from_tag, offerer);
    assert!(!reoffer.refused, "{reoffer:?}");
    assert!(pair.unbridge().await.is_ok());
    let unjoin = pair.engine.commands("unjoin_leg").pop().expect("an unjoin");
    assert_eq!(unjoin.from_tag, offerer);
    assert!(!unjoin.refused, "{unjoin:?}");

    let reply = pair.bridge(serde_json::json!({ "with": "peer" })).await;
    assert_eq!(
        reply["status"], "ok",
        "joins again on the kept leg: {reply}"
    );
    assert_eq!(
        pair.engine
            .commands("join_leg")
            .pop()
            .map(|join| join.from_tag),
        Some(offerer)
    );
}

/// An originated leg whose INVITE went offerless: the callee's 2xx offered
/// and the engine answered it (`answer_local`) on the callee's tag, its To
/// tag. That is the leg's one engine leg, and it hosts the join by it, not
/// by siphon's own From tag.
#[tokio::test(flavor = "multi_thread")]
async fn an_offerless_originated_leg_hosts_the_join_by_the_callees_tag() {
    const PHONE: &str = "198.51.100.199:5060";
    let engine = NativeTestEngine::start_with_join_leg().await;
    let (controller, sip_call_id, siphon_tag) =
        originated_beside_a_browser(&engine, "join-offerless", PHONE, None).await;

    let (reply, _) = command(
        &controller,
        "bridge",
        "orig",
        serde_json::json!({ "with": "browser" }),
    )
    .await;

    assert_eq!(reply["status"], "ok", "{reply}");
    let join = the_join(&engine);
    assert_eq!(join.call_id, sip_call_id);
    let made = engine
        .commands("answer_local")
        .into_iter()
        .find(|answer| answer.call_id == sip_call_id)
        .expect("the callee's offer was answered by the engine");
    assert_eq!(join.from_tag, made.from_tag, "the engine leg's own tag");
    assert_eq!(join.from_tag, "callee-tag");
    assert_ne!(join.from_tag, siphon_tag);
}

/// An originated leg offered early: the engine made the INVITE's offer
/// (`offer_local`) on siphon's From tag, and the callee's 2xx answer, with
/// its To tag, completed it as a one-leg call. It hosts the join by the tag
/// it was made with; the To tag names no leg of it.
#[tokio::test(flavor = "multi_thread")]
async fn an_early_originated_leg_hosts_the_join_by_the_tag_it_was_made_with() {
    const PHONE: &str = "198.51.100.200:5060";
    let engine = NativeTestEngine::start_with_offer_local_and_join_leg().await;
    let (controller, sip_call_id, siphon_tag) =
        originated_beside_a_browser(&engine, "join-offer-local", PHONE, Some("early")).await;

    let (reply, _) = command(
        &controller,
        "bridge",
        "orig",
        serde_json::json!({ "with": "browser" }),
    )
    .await;

    assert_eq!(reply["status"], "ok", "{reply}");
    let join = the_join(&engine);
    assert_eq!(join.call_id, sip_call_id);
    let made = engine
        .commands("offer_local")
        .into_iter()
        .find(|offer| offer.call_id == sip_call_id)
        .expect("the engine made the INVITE's offer");
    assert_eq!(
        join.from_tag, made.from_tag,
        "the tag the call was made with"
    );
    assert_eq!(join.from_tag, siphon_tag);
}

/// A browser (the `browser` channel) and a leg originated to `phone` (the
/// `orig` channel, with `offer` when given), both owned by one controller,
/// once the phone answered. Returns the controller, the originated leg's SIP
/// Call-ID and siphon's From tag on it.
async fn originated_beside_a_browser(
    engine: &NativeTestEngine,
    name: &str,
    phone: &str,
    offer: Option<&str>,
) -> (Controller, String, String) {
    use super::control_originate_tests::originate;
    let dispatcher = bridging_dispatcher(engine);
    let browser = answered_caller_tagged(
        &dispatcher,
        &format!("{name}@192.0.2.10"),
        "192.0.2.10:5060",
        "rtp_passthrough",
        101,
        "browser-tag",
    );
    let controller = controller_owning(name, dispatcher, &browser, "browser", "hangup");
    let state = &controller.dispatcher.state;
    let udp = &controller.dispatcher.udp;
    describe(state, &browser, &browser_sdp("192.0.2.10"));
    drain(udp);
    let mut args = serde_json::json!({
        "channel": "orig",
        "to": format!("sip:300@{phone}"),
        "media": true,
    });
    if let Some(offer) = offer {
        args["offer"] = offer.into();
    }
    let reply = originate(&controller, args).await;
    assert_eq!(reply["status"], "ok", "{reply}");
    let invite = requests_to(&drain(udp), socket(phone), Method::Invite)
        .pop()
        .expect("the phone is INVITEd")
        .message;
    let sip_call_id = invite.headers.call_id().expect("a Call-ID").to_string();
    let siphon_tag = tag_of(invite.headers.from().expect("a From"));
    let host = phone.split(':').next().expect("a host");
    phone_sends(
        state,
        socket(phone),
        &phone_response(
            &invite,
            200,
            "OK",
            "callee-tag",
            &format!("sip:300@{phone}"),
            Some(&phone_offer(host)),
        ),
    );
    let call_id = sip_call_id.clone();
    assert!(
        eventually(|| {
            state
                .call_actors
                .find_by_sip_call_id(&call_id)
                .and_then(|internal| state.call_actors.get_call(&internal))
                .is_some_and(|call| call.state == crate::b2bua::actor::CallState::Answered)
        })
        .await,
        "the originated leg is answered"
    );
    drain(udp);
    (controller, sip_call_id, siphon_tag)
}

/// The early-offered phone's allocation keeps the phone's leg, by its To tag
/// (the answerer stays). The engine collapses the allocation to that leg, so
/// once parted the browser caller joins it again by that tag.
#[tokio::test(flavor = "multi_thread")]
async fn an_early_offered_phone_hosts_by_its_to_tag_and_joins_again_by_it() {
    const DESK: &str = "198.51.100.201:5060";
    let engine = NativeTestEngine::start_with_join_leg().await;
    let dispatcher = bridging_dispatcher(&engine);
    let caller = answered_caller(&dispatcher, "join-early-again@192.0.2.10");
    let controller = controller_owning("join-early-again", dispatcher, &caller, "caller", "hangup");
    let state = &controller.dispatcher.state;
    let udp = &controller.dispatcher.udp;
    describe(state, &caller, &browser_sdp("192.0.2.10"));
    crate::control::channel_event_capture::watch(&caller.call_id);
    let (reply, _) = dial(
        &controller,
        "caller",
        serde_json::json!({
            "on_answer": "bridge",
            "offer": "early",
            "targets": [format!("sip:300@{DESK}")],
        }),
    )
    .await;
    assert_eq!(reply["status"], "ok", "{reply}");
    let invite = invite_to(&drain(udp), DESK);
    phone_sends(
        state,
        socket(DESK),
        &phone_response(
            &invite,
            200,
            "OK",
            "desk-tag",
            &format!("sip:300@{DESK}"),
            Some(&phone_offer("198.51.100.201")),
        ),
    );
    assert!(
        eventually(|| engine.join_count() == 1).await,
        "the caller is joined"
    );
    assert_eq!(the_join(&engine).from_tag, "desk-tag");

    b2bua_unbridge_with_state(state, &caller.call_id, "unbridged")
        .await
        .expect("parted");
    let unjoin = engine.commands("unjoin_leg").pop().expect("an unjoin");
    assert_eq!(unjoin.from_tag, "desk-tag");
    assert!(!unjoin.refused, "{unjoin:?}");
    let desk_sip_call_id = invite.headers.call_id().expect("a Call-ID").to_string();

    let bridged_again = bridge_calls_with_state(
        state,
        crate::dispatcher::BridgeParams {
            anchor_sip_call_id: caller.call_id.clone(),
            peer_sip_call_id: desk_sip_call_id,
            on_peer_hangup: crate::b2bua::bridge::PeerHangupPolicy::default(),
        },
        None,
    )
    .await
    .map(|accepted| accepted.joined)
    .map_err(|refusal| refusal.to_string());

    assert_eq!(bridged_again, Ok(true), "joins again");
    let again = engine.commands("join_leg").pop().expect("a second join");
    assert_eq!(again.from_tag, "desk-tag", "the leg the allocation kept");
    assert!(!again.refused, "{again:?}");
}
