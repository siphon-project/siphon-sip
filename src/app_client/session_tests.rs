use std::time::Duration;

use serde_json::{json, Value};

use super::*;
use crate::sip::builder::build_response_skeleton;

const RING_SDP: &str = concat!(
    "v=0\r\n",
    "o=- 1 3 IN IP4 127.0.0.1\r\n",
    "s=-\r\n",
    "t=0 0\r\n",
    "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n",
    "m=audio 9 UDP/TLS/RTP/SAVPF 0\r\n",
    "a=sendrecv\r\n",
);

const INACTIVE_SDP: &str = concat!(
    "v=0\r\n",
    "o=- 1 4 IN IP4 127.0.0.1\r\n",
    "s=-\r\n",
    "t=0 0\r\n",
    "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n",
    "m=audio 9 UDP/TLS/RTP/SAVPF 0\r\n",
    "a=inactive\r\n",
);

const ANSWER_SDP: &str = concat!(
    "v=0\r\n",
    "o=- 2 1 IN IP4 192.0.2.10\r\n",
    "s=-\r\n",
    "t=0 0\r\n",
    "m=application 40000 UDP/DTLS/SCTP webrtc-datachannel\r\n",
    "m=audio 40000 UDP/TLS/RTP/SAVPF 0\r\n",
    "a=sendrecv\r\n",
);

const IDLE: Duration = Duration::from_secs(300);
const GRACE: Duration = Duration::from_secs(5);
const LIFETIME: Duration = Duration::from_secs(43_200);

fn setup() -> Setup {
    Setup {
        endpoint: Endpoint {
            domain: "app.example.invalid".to_owned(),
            sent_by: "192.0.2.1:9443".to_owned(),
        },
        identity: "h:aaaa".to_owned(),
        dialled: "+15550100".to_owned(),
        session_id: "h:aaaa|+15550100".to_owned(),
        data_call_id: "data-1".to_owned(),
        data_from_tag: "dtag-1".to_owned(),
        idle_timeout: IDLE,
        release_grace: GRACE,
        max_session: LIFETIME,
        service_provider: Some("provider-a".to_owned()),
    }
}

fn started() -> Session {
    let (session, effects) = Session::new(setup());
    assert!(matches!(
        effects.as_slice(),
        [Effect::IdleAfter { epoch: 1, timeout: idle }, Effect::SessionAfter { timeout: lifetime }]
            if *idle == IDLE && *lifetime == LIFETIME
    ));
    session
}

fn ring(call_id: Value) -> Input {
    Input::App(Inbound::Ring {
        sdp: RING_SDP.to_owned(),
        call_id: Some(call_id),
    })
}

fn to_app(effects: &[Effect]) -> Vec<Value> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::ToApp(bytes) => Some(serde_json::from_slice(bytes).expect("json")),
            _ => None,
        })
        .collect()
}

fn to_siphon(effects: &[Effect]) -> Vec<SipMessage> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::ToSiphon(message) => Some(message.clone()),
            _ => None,
        })
        .collect()
}

fn header(message: &SipMessage, name: &str) -> String {
    message.headers.get(name).cloned().unwrap_or_default()
}

fn method(message: &SipMessage) -> Option<Method> {
    message.method().cloned()
}

/// A session with the app's first call placed; returns the INVITE.
fn ringing() -> (Session, SipMessage) {
    let mut session = started();
    let effects = session.handle(ring(json!(41)));
    let invite = to_siphon(&effects).remove(0);
    (session, invite)
}

fn response(invite: &SipMessage, status: u16, reason: &str) -> SipMessage {
    let mut response = build_response_skeleton(invite, status, reason);
    if status > 100 {
        let to = header(invite, "To");
        response.headers.set("To", format!("{to};tag=b2b-1"));
    }
    response
}

fn success(invite: &SipMessage) -> SipMessage {
    let mut ok = response(invite, 200, "OK");
    ok.headers.set(
        "Contact",
        "<sip:b2b@192.0.2.1:9443;transport=app>".to_owned(),
    );
    ok.headers.set("Content-Type", "application/sdp".to_owned());
    ok.body = ANSWER_SDP.as_bytes().to_vec();
    ok.headers
        .set("Content-Length", ANSWER_SDP.len().to_string());
    ok
}

/// A session whose call the far party answered; returns the INVITE.
fn answered() -> (Session, SipMessage) {
    let (mut session, invite) = ringing();
    session.handle(Input::Sip(response(&invite, 100, "Trying")));
    session.handle(Input::Sip(success(&invite)));
    (session, invite)
}

fn phone_call_id(invite: &SipMessage) -> String {
    header(invite, "Call-ID")
}

/// The BYE siphon sends the UA when the far party hangs up.
fn bye_from_siphon(invite: &SipMessage) -> SipMessage {
    let to = header(invite, "To");
    let from = header(invite, "From");
    let raw = format!(
        concat!(
            "BYE sip:h%3Aaaaa@192.0.2.1:9443;transport=app SIP/2.0\r\n",
            "Via: SIP/2.0/APP 192.0.2.1:9443;branch=z9hG4bKb2bbye1\r\n",
            "Max-Forwards: 70\r\n",
            "From: {to};tag=b2b-1\r\n",
            "To: {from}\r\n",
            "Call-ID: {call_id}\r\n",
            "CSeq: 7 BYE\r\n",
            "Content-Length: 0\r\n",
            "\r\n",
        ),
        to = to,
        from = from,
        call_id = phone_call_id(invite),
    );
    crate::sip::parser::parse_sip_message_bytes(raw.as_bytes()).expect("bye")
}

#[test]
fn a_new_session_waits_the_idle_timeout_for_a_ring() {
    started();
}

#[test]
fn the_first_ring_binds_the_phone_call_before_the_invite_goes_and_acks_the_app() {
    let mut session = started();
    let effects = session.handle(ring(json!(41)));
    let invite = to_siphon(&effects).remove(0);
    assert_eq!(method(&invite), Some(Method::Invite));
    assert_eq!(invite.body, RING_SDP.as_bytes());
    let from = header(&invite, "From");
    let app_tag = from.split(";tag=").nth(1).expect("tag").to_owned();

    let bind_at = effects
        .iter()
        .position(|effect| matches!(effect, Effect::Bind { .. }))
        .expect("bound");
    let invite_at = effects
        .iter()
        .position(|effect| matches!(effect, Effect::ToSiphon(_)))
        .expect("invited");
    assert!(
        bind_at < invite_at,
        "the B2BUA's offer must find the binding"
    );
    assert!(matches!(
        &effects[bind_at],
        Effect::Bind { phone_call_id, association }
            if *phone_call_id == phone_call_id_of(&invite)
                && *association == AppAssociation {
                    data_call_id: "data-1".to_owned(),
                    data_from_tag: "dtag-1".to_owned(),
                    app_tag: app_tag.clone(),
                }
    ));
    assert_eq!(
        to_app(&effects),
        vec![json!({"msgType": "call", "action": "ack", "ackFor": "ring", "callId": 41})]
    );
}

fn phone_call_id_of(invite: &SipMessage) -> String {
    phone_call_id(invite)
}

#[test]
fn the_far_partys_answer_reaches_the_app_and_is_acked() {
    let (mut session, invite) = ringing();
    assert!(session
        .handle(Input::Sip(response(&invite, 100, "Trying")))
        .is_empty());
    let effects = session.handle(Input::Sip(success(&invite)));
    let sent = to_siphon(&effects);
    assert_eq!(sent.len(), 1);
    assert_eq!(method(&sent[0]), Some(Method::Ack));
    let told = to_app(&effects);
    assert_eq!(told.len(), 2);
    assert_eq!(told[0]["msgType"], "signaling");
    assert_eq!(told[0]["payload"]["type"], "answer");
    assert_eq!(told[0]["payload"]["sdp"], ANSWER_SDP);
    assert_eq!(told[0]["payload"]["from"], "+15550100");
    assert_eq!(told[0]["payload"]["to"], "h:aaaa");
    assert_eq!(told[0]["payload"]["sessionId"], "h:aaaa|+15550100");
    assert_eq!(told[0]["callId"], 41);
    assert_eq!(
        told[1],
        json!({"msgType": "call", "action": "ack", "ackFor": "answer", "callId": 41})
    );
}

#[test]
fn the_apps_inactive_reoffer_is_answered_only_once_the_phone_call_is_released() {
    let (mut session, invite) = answered();
    let effects = session.handle(Input::App(Inbound::EndOffer {
        sdp: INACTIVE_SDP.to_owned(),
        reason: "hangup".to_owned(),
    }));
    let bye = to_siphon(&effects).remove(0);
    assert_eq!(method(&bye), Some(Method::Bye));
    assert!(to_app(&effects).is_empty());

    let effects = session.handle(Input::Sip(response(&bye, 200, "OK")));
    let phone = phone_call_id(&invite);
    assert!(matches!(
        effects.as_slice(),
        [Effect::ReleaseAfter { phone_call_id, grace }]
            if *phone_call_id == phone && *grace == GRACE
    ));

    let effects = session.handle(Input::Released {
        phone_call_id: phone,
    });
    assert!(matches!(
        effects.as_slice(),
        [Effect::ReofferData { sdp }] if sdp == INACTIVE_SDP
    ));

    let effects = session.handle(Input::DataReoffered(Ok(ANSWER_SDP.to_owned())));
    let told = to_app(&effects);
    assert_eq!(told.len(), 1);
    assert_eq!(told[0]["action"], "end-call");
    assert_eq!(told[0]["payload"]["type"], "answer");
    assert_eq!(told[0]["payload"]["sdp"], ANSWER_SDP);
    assert_eq!(told[0]["callId"], 41);
    assert!(effects
        .iter()
        .any(|effect| matches!(effect, Effect::IdleAfter { epoch: 2, .. })));
}

#[test]
fn a_release_heard_before_the_bye_completes_is_not_waited_for_again() {
    let (mut session, invite) = answered();
    let effects = session.handle(Input::App(Inbound::EndOffer {
        sdp: INACTIVE_SDP.to_owned(),
        reason: "hangup".to_owned(),
    }));
    let bye = to_siphon(&effects).remove(0);
    assert!(session
        .handle(Input::Released {
            phone_call_id: phone_call_id(&invite),
        })
        .is_empty());
    let effects = session.handle(Input::Sip(response(&bye, 200, "OK")));
    assert!(matches!(effects.as_slice(), [Effect::ReofferData { .. }]));
}

#[test]
fn a_far_hang_up_tells_the_app_bare_and_its_later_reoffer_is_answered() {
    let (mut session, invite) = answered();
    let effects = session.handle(Input::Sip(bye_from_siphon(&invite)));
    let sent = to_siphon(&effects);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].status_code(), Some(200));
    assert_eq!(
        to_app(&effects),
        vec![
            json!({"msgType": "call", "action": "end", "reason": "hangup", "callId": 41}),
            json!({"msgType": "signaling", "action": "end-call", "reason": "hangup", "callId": 41}),
        ]
    );
    assert!(effects
        .iter()
        .any(|effect| matches!(effect, Effect::ReleaseAfter { .. })));

    let effects = session.handle(Input::Released {
        phone_call_id: phone_call_id(&invite),
    });
    assert!(matches!(
        effects.as_slice(),
        [Effect::IdleAfter { epoch: 2, .. }]
    ));

    let effects = session.handle(Input::App(Inbound::EndOffer {
        sdp: INACTIVE_SDP.to_owned(),
        reason: "hangup".to_owned(),
    }));
    assert!(matches!(
        effects.as_slice(),
        [Effect::ReofferData { sdp }] if sdp == INACTIVE_SDP
    ));
}

#[test]
fn a_refused_call_whose_phone_call_never_existed_is_released_by_the_grace_timer() {
    let (mut session, invite) = ringing();
    let effects = session.handle(Input::Sip(response(&invite, 486, "Busy Here")));
    assert_eq!(method(&to_siphon(&effects)[0]), Some(Method::Ack));
    assert_eq!(
        to_app(&effects),
        vec![
            json!({"msgType": "call", "action": "end", "reason": "busy", "callId": 41}),
            json!({"msgType": "signaling", "action": "end-call", "reason": "busy", "callId": 41}),
        ]
    );
    let phone = phone_call_id(&invite);
    let effects = session.handle(Input::ReleaseTimedOut {
        phone_call_id: phone.clone(),
    });
    assert!(matches!(
        effects.as_slice(),
        [Effect::Unbind { phone_call_id }, Effect::IdleAfter { epoch: 2, .. }]
            if *phone_call_id == phone
    ));
    assert!(
        session
            .handle(Input::Released {
                phone_call_id: phone,
            })
            .is_empty(),
        "the unbind's own notice changes nothing"
    );
}

#[test]
fn a_release_timer_after_the_release_does_nothing() {
    let (mut session, invite) = answered();
    session.handle(Input::Sip(bye_from_siphon(&invite)));
    let phone = phone_call_id(&invite);
    session.handle(Input::Released {
        phone_call_id: phone.clone(),
    });
    assert!(session
        .handle(Input::ReleaseTimedOut {
            phone_call_id: phone,
        })
        .is_empty());
}

#[test]
fn a_release_of_some_other_call_is_ignored() {
    let (mut session, invite) = answered();
    session.handle(Input::Sip(bye_from_siphon(&invite)));
    assert!(session
        .handle(Input::Released {
            phone_call_id: "another-call".to_owned(),
        })
        .is_empty());
}

fn refused_not_allowed(effects: &[Effect], call_id: Value) {
    assert_eq!(
        to_app(effects),
        vec![
            json!({"msgType": "call", "action": "end", "reason": "not-allowed", "callId": call_id}),
            json!({"msgType": "signaling", "action": "end-call", "reason": "not-allowed", "callId": call_id}),
        ]
    );
    assert!(to_siphon(effects).is_empty());
    assert!(!effects
        .iter()
        .any(|effect| matches!(effect, Effect::Bind { .. })));
}

/// A session whose first call is over and released, idle again.
fn after_a_call() -> (Session, SipMessage) {
    let (mut session, invite) = answered();
    session.handle(Input::Sip(bye_from_siphon(&invite)));
    session.handle(Input::Released {
        phone_call_id: phone_call_id(&invite),
    });
    (session, invite)
}

fn rechecking() -> Session {
    let (mut session, _) = after_a_call();
    let effects = session.handle(ring(json!(42)));
    assert!(
        matches!(
            effects.as_slice(),
            [Effect::Recheck { identity, service_provider }]
                if identity == "h:aaaa" && service_provider.as_deref() == Some("provider-a")
        ),
        "{effects:?}"
    );
    session
}

fn refused(reason: &str, close: bool) -> Input {
    Input::Rechecked(Recheck::Refused {
        reason: reason.to_owned(),
        close,
    })
}

#[test]
fn a_ring_on_a_channel_that_carried_a_call_is_rechecked_before_it_is_placed() {
    let mut session = rechecking();
    let effects = session.handle(Input::Rechecked(Recheck::Allowed));
    let invite = to_siphon(&effects).remove(0);
    assert_eq!(method(&invite), Some(Method::Invite));
    assert!(effects
        .iter()
        .any(|effect| matches!(effect, Effect::Bind { .. })));
    assert_eq!(
        to_app(&effects),
        vec![json!({"msgType": "call", "action": "ack", "ackFor": "ring", "callId": 42})]
    );
    let effects = session.handle(Input::Sip(success(&invite)));
    assert_eq!(to_app(&effects)[0]["callId"], 42, "the new call's id");
}

#[test]
fn a_refused_recheck_tells_the_app_the_services_reason_and_keeps_the_channel() {
    let mut session = rechecking();
    let effects = session.handle(refused("suspended", false));
    assert_eq!(
        to_app(&effects),
        vec![
            json!({"msgType": "call", "action": "end", "reason": "suspended", "callId": 42}),
            json!({"msgType": "signaling", "action": "end-call", "reason": "suspended", "callId": 42}),
        ]
    );
    assert!(to_siphon(&effects).is_empty());
    assert!(matches!(
        effects.last(),
        Some(Effect::IdleAfter { epoch: 3, .. })
    ));
    assert!(!session.is_closed());
    assert!(matches!(
        session.handle(ring(json!(43))).as_slice(),
        [Effect::Recheck { .. }]
    ));
}

#[test]
fn a_refused_recheck_that_asks_to_close_closes_the_session() {
    let mut session = rechecking();
    let effects = session.handle(refused("auth-unavailable", true));
    assert_eq!(to_app(&effects)[0]["reason"], "auth-unavailable");
    assert!(matches!(effects.last(), Some(Effect::Close)));
    assert!(session.is_closed());
}

#[test]
fn a_ring_while_a_recheck_is_out_is_refused_and_the_first_goes_on() {
    let mut session = rechecking();
    let effects = session.handle(ring(json!(43)));
    refused_not_allowed(&effects, json!(43));
    let effects = session.handle(Input::Rechecked(Recheck::Allowed));
    assert_eq!(method(&to_siphon(&effects)[0]), Some(Method::Invite));
}

#[test]
fn a_channel_that_closes_during_a_recheck_closes_and_the_answer_is_ignored() {
    let mut session = rechecking();
    assert!(matches!(
        session.handle(Input::ChannelClosed).as_slice(),
        [Effect::Close]
    ));
    assert!(session
        .handle(Input::Rechecked(Recheck::Allowed))
        .is_empty());
}

#[test]
fn an_app_that_gives_up_its_ring_during_a_recheck_places_nothing() {
    let mut session = rechecking();
    let effects = session.handle(Input::App(Inbound::End {
        reason: "hangup".to_owned(),
    }));
    assert!(matches!(
        effects.as_slice(),
        [Effect::IdleAfter { epoch: 3, .. }]
    ));
    assert!(session
        .handle(Input::Rechecked(Recheck::Allowed))
        .is_empty());
}

#[test]
fn an_idle_session_closes_at_its_maximum_age() {
    let mut session = started();
    assert!(matches!(
        session.handle(Input::SessionExpired).as_slice(),
        [Effect::Close]
    ));
    assert!(session.is_closed());
}

#[test]
fn a_call_up_at_the_maximum_age_finishes_before_the_session_closes() {
    let (mut session, invite) = answered();
    assert!(session.handle(Input::SessionExpired).is_empty());
    let effects = session.handle(Input::Sip(bye_from_siphon(&invite)));
    assert_eq!(
        to_app(&effects)[0]["reason"],
        "hangup",
        "the call ended on its own"
    );
    let effects = session.handle(Input::Released {
        phone_call_id: phone_call_id(&invite),
    });
    assert!(matches!(effects.as_slice(), [Effect::Close]));
}

#[test]
fn a_revoked_identity_hangs_up_its_call_and_closes() {
    let (mut session, invite) = answered();
    let effects = session.handle(Input::Revoked);
    let bye = to_siphon(&effects).remove(0);
    assert_eq!(method(&bye), Some(Method::Bye));
    session.handle(Input::Sip(response(&bye, 200, "OK")));
    let effects = session.handle(Input::Released {
        phone_call_id: phone_call_id(&invite),
    });
    assert!(matches!(effects.as_slice(), [Effect::Close]));
}

#[test]
fn a_revoked_identity_with_no_call_closes_at_once() {
    let mut session = started();
    assert!(matches!(
        session.handle(Input::Revoked).as_slice(),
        [Effect::Close]
    ));
}

#[test]
fn a_second_ring_during_the_call_is_refused_and_the_call_goes_on() {
    let (mut session, invite) = answered();
    let effects = session.handle(ring(json!(42)));
    refused_not_allowed(&effects, json!(42));
    let effects = session.handle(Input::Sip(bye_from_siphon(&invite)));
    assert_eq!(
        to_app(&effects)[0]["callId"],
        41,
        "the first call is still up"
    );
}

#[test]
fn a_ring_whose_parties_make_no_sip_uri_fails_on_the_channel() {
    let mut setup = setup();
    setup.identity = " ".to_owned();
    let (mut session, _) = Session::new(setup);
    let effects = session.handle(ring(json!(41)));
    assert_eq!(to_app(&effects)[0]["reason"], "failed");
    assert!(to_siphon(&effects).is_empty());
}

#[test]
fn only_the_current_idle_timer_closes_the_session() {
    let (mut session, invite) = answered();
    assert!(session.handle(Input::IdleExpired { epoch: 1 }).is_empty());
    session.handle(Input::Sip(bye_from_siphon(&invite)));
    session.handle(Input::Released {
        phone_call_id: phone_call_id(&invite),
    });
    assert!(session.handle(Input::IdleExpired { epoch: 1 }).is_empty());
    let effects = session.handle(Input::IdleExpired { epoch: 2 });
    assert!(matches!(effects.as_slice(), [Effect::Close]));
    assert!(session.is_closed());
    assert!(session.handle(ring(json!(42))).is_empty());
}

#[test]
fn a_channel_that_closes_mid_call_hangs_up_and_closes_once_released() {
    let (mut session, invite) = answered();
    let effects = session.handle(Input::ChannelClosed);
    let bye = to_siphon(&effects).remove(0);
    assert_eq!(method(&bye), Some(Method::Bye));
    assert!(!session.is_closed());
    session.handle(Input::Sip(response(&bye, 200, "OK")));
    let effects = session.handle(Input::Released {
        phone_call_id: phone_call_id(&invite),
    });
    assert!(matches!(effects.as_slice(), [Effect::Close]));
    assert!(session.is_closed());
}

#[test]
fn a_channel_that_closes_before_any_provisional_cancels_on_the_first() {
    let (mut session, invite) = ringing();
    assert!(to_siphon(&session.handle(Input::ChannelClosed)).is_empty());
    let effects = session.handle(Input::Sip(response(&invite, 100, "Trying")));
    assert_eq!(method(&to_siphon(&effects)[0]), Some(Method::Cancel));
    let effects = session.handle(Input::Sip(response(&invite, 487, "Request Terminated")));
    assert_eq!(method(&to_siphon(&effects)[0]), Some(Method::Ack));
    assert!(to_app(&effects).is_empty(), "the app has gone");
    let effects = session.handle(Input::ReleaseTimedOut {
        phone_call_id: phone_call_id(&invite),
    });
    assert!(matches!(
        effects.as_slice(),
        [Effect::Unbind { .. }, Effect::Close]
    ));
}

#[test]
fn an_idle_channel_that_closes_closes_the_session() {
    let mut session = started();
    assert!(matches!(
        session.handle(Input::ChannelClosed).as_slice(),
        [Effect::Close]
    ));
}

#[test]
fn a_data_call_that_cannot_be_reoffered_closes_the_session() {
    let mut session = started();
    session.handle(Input::App(Inbound::EndOffer {
        sdp: INACTIVE_SDP.to_owned(),
        reason: "hangup".to_owned(),
    }));
    let effects = session.handle(Input::DataReoffered(Err(
        "association-audio-changed".to_owned()
    )));
    assert!(matches!(effects.as_slice(), [Effect::Close]));
}

#[test]
fn a_reoffer_that_arrives_while_one_is_in_flight_is_answered_next() {
    let mut session = started();
    let hang_up = || {
        Input::App(Inbound::EndOffer {
            sdp: INACTIVE_SDP.to_owned(),
            reason: "hangup".to_owned(),
        })
    };
    assert!(matches!(
        session.handle(hang_up()).as_slice(),
        [Effect::ReofferData { .. }]
    ));
    assert!(session.handle(hang_up()).is_empty());
    let effects = session.handle(Input::DataReoffered(Ok(ANSWER_SDP.to_owned())));
    assert_eq!(to_app(&effects).len(), 1);
    assert!(matches!(effects.last(), Some(Effect::ReofferData { .. })));
    let effects = session.handle(Input::DataReoffered(Ok(ANSWER_SDP.to_owned())));
    assert!(matches!(effects.last(), Some(Effect::IdleAfter { .. })));
}

#[test]
fn a_bare_app_hang_up_ends_the_call_with_nothing_to_answer() {
    let (mut session, invite) = answered();
    let effects = session.handle(Input::App(Inbound::End {
        reason: "hangup".to_owned(),
    }));
    let bye = to_siphon(&effects).remove(0);
    session.handle(Input::Sip(response(&bye, 200, "OK")));
    let effects = session.handle(Input::Released {
        phone_call_id: phone_call_id(&invite),
    });
    assert!(matches!(effects.as_slice(), [Effect::IdleAfter { .. }]));
}

#[test]
fn a_request_for_a_call_that_is_over_is_answered_481() {
    let (mut session, invite) = answered();
    let bye = bye_from_siphon(&invite);
    session.handle(Input::Sip(bye.clone()));
    session.handle(Input::Released {
        phone_call_id: phone_call_id(&invite),
    });
    let effects = session.handle(Input::Sip(bye));
    let sent = to_siphon(&effects);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].status_code(), Some(481));
    assert!(to_app(&effects).is_empty());
}
