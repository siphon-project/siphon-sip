//! A call to the app: the front door rings a session, which makes the phone
//! call from the caller's side and rings the app over its channel.

use std::time::Duration;

use serde_json::{json, Value};

use super::*;

const CALLER_OFFER: &str = concat!(
    "v=0\r\n",
    "o=- 1 1 IN IP4 192.0.2.10\r\n",
    "s=-\r\n",
    "t=0 0\r\n",
    "c=IN IP4 192.0.2.10\r\n",
    "m=audio 40000 RTP/AVP 0\r\n",
);

/// The engine's offer for the app: the data call's bundle with audio added.
const APP_OFFER: &str = concat!(
    "v=0\r\n",
    "o=- 3 2 IN IP4 198.51.100.7\r\n",
    "s=-\r\n",
    "t=0 0\r\n",
    "a=group:BUNDLE 0 1\r\n",
    "m=application 40000 UDP/DTLS/SCTP webrtc-datachannel\r\n",
    "a=mid:0\r\n",
    "m=audio 40000 UDP/TLS/RTP/SAVPF 0\r\n",
    "a=mid:1\r\n",
    "a=sendrecv\r\n",
);

const APP_ANSWER: &str = concat!(
    "v=0\r\n",
    "o=- 4 2 IN IP4 127.0.0.1\r\n",
    "s=-\r\n",
    "t=0 0\r\n",
    "a=group:BUNDLE 0 1\r\n",
    "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n",
    "a=mid:0\r\n",
    "m=audio 9 UDP/TLS/RTP/SAVPF 0\r\n",
    "a=mid:1\r\n",
    "a=sendrecv\r\n",
);

const INACTIVE_OFFER: &str = concat!(
    "v=0\r\n",
    "o=- 4 3 IN IP4 127.0.0.1\r\n",
    "s=-\r\n",
    "t=0 0\r\n",
    "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n",
    "m=audio 9 UDP/TLS/RTP/SAVPF 0\r\n",
    "a=inactive\r\n",
);

/// The engine's answer for the caller's side.
const CALLER_ANSWER: &str = concat!(
    "v=0\r\n",
    "o=- 5 1 IN IP4 198.51.100.7\r\n",
    "s=-\r\n",
    "t=0 0\r\n",
    "c=IN IP4 198.51.100.7\r\n",
    "m=audio 41000 RTP/AVP 0\r\n",
);

const TOKEN: &str = "0f8e2c1a7b3d4e5f9a6b1c2d3e4f5a6b";
const GRACE: Duration = Duration::from_secs(5);

fn setup() -> Setup {
    Setup {
        endpoint: Endpoint {
            domain: "app.example.invalid".to_owned(),
            sent_by: "192.0.2.1:9443".to_owned(),
        },
        identity: "h:aaaa".to_owned(),
        dialled: "+15550100".to_owned(),
        session_id: "+15550100|h:aaaa".to_owned(),
        data_call_id: "data-1".to_owned(),
        data_from_tag: "dtag-1".to_owned(),
        idle_timeout: Duration::from_secs(300),
        release_grace: GRACE,
        max_session: Duration::from_secs(43_200),
        service_provider: None,
    }
}

fn rung_input() -> Input {
    Input::Rung {
        sip_call_id: "b2b-call-1".to_owned(),
        offer: CALLER_OFFER.to_owned(),
        call_token: TOKEN.to_owned(),
    }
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

fn to_front_door(effects: &[Effect]) -> Vec<DeviceEvent> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::ToFrontDoor { sip_call_id, event } => {
                assert_eq!(sip_call_id, "b2b-call-1");
                Some(event.clone())
            }
            _ => None,
        })
        .collect()
}

/// The phone call the session made: its id, the caller's side's tag, and
/// the app's side's tag.
struct Phone {
    call_id: String,
    sip_tag: String,
    app_tag: String,
}

/// A session rung and its phone call offered; the app not yet rung.
fn offering() -> (Session, Phone) {
    let (mut session, _) = Session::new(setup());
    let effects = session.handle(rung_input());
    let [Effect::Bind {
        phone_call_id,
        association,
    }, Effect::OfferPhone {
        phone_call_id: offered,
        from_tag,
        sdp,
    }] = effects.as_slice()
    else {
        panic!("bind, then offer: {effects:?}");
    };
    assert_eq!(phone_call_id, offered);
    assert!(phone_call_id.starts_with("app-in-"));
    assert_eq!(association.data_call_id, "data-1");
    assert_eq!(association.data_from_tag, "dtag-1");
    assert_ne!(
        &association.app_tag, from_tag,
        "the offer is the caller's side's, so the app is the far side"
    );
    assert_eq!(sdp, CALLER_OFFER);
    let phone = Phone {
        call_id: phone_call_id.clone(),
        sip_tag: from_tag.clone(),
        app_tag: association.app_tag.clone(),
    };
    (session, phone)
}

/// A session whose app is being rung.
fn ringing() -> (Session, Phone) {
    let (mut session, phone) = offering();
    let effects = session.handle(Input::PhoneOffered(Ok(APP_OFFER.to_owned())));
    let told = to_app(&effects);
    assert_eq!(told.len(), 1);
    assert_eq!(
        told[0],
        json!({
            "msgType": "signaling",
            "action": "offer",
            "callId": TOKEN,
            "payload": {
                "type": "offer",
                "from": "+15550100",
                "to": "h:aaaa",
                "sessionId": "+15550100|h:aaaa",
                "sdp": APP_OFFER,
                "callId": TOKEN,
            },
        })
    );
    (session, phone)
}

/// A session whose app answered and the engine took the answer.
fn up() -> (Session, Phone) {
    let (mut session, phone) = ringing();
    let effects = session.handle(Input::App(Inbound::Answer {
        sdp: APP_ANSWER.to_owned(),
    }));
    let [Effect::AnswerPhone {
        phone_call_id,
        from_tag,
        to_tag,
        sdp,
    }] = effects.as_slice()
    else {
        panic!("the engine takes the app's answer: {effects:?}");
    };
    assert_eq!(phone_call_id, &phone.call_id);
    assert_eq!(from_tag, &phone.sip_tag);
    assert_eq!(to_tag, &phone.app_tag);
    assert_eq!(sdp, APP_ANSWER);
    let effects = session.handle(Input::PhoneAnswered(Ok(CALLER_ANSWER.to_owned())));
    assert_eq!(
        to_front_door(&effects),
        [DeviceEvent::Answered {
            sdp: CALLER_ANSWER.to_owned()
        }]
    );
    assert_eq!(
        to_app(&effects),
        [json!({"msgType": "call", "action": "ack", "ackFor": "answer", "callId": TOKEN})]
    );
    (session, phone)
}

/// The phone call deleted and its release awaited.
fn deletes(effects: &[Effect], phone: &Phone) {
    assert!(
        effects.iter().any(|effect| matches!(
            effect,
            Effect::DeletePhone { phone_call_id, from_tag }
                if *phone_call_id == phone.call_id && *from_tag == phone.sip_tag
        )),
        "deletes the phone call: {effects:?}"
    );
    assert!(effects.iter().any(|effect| matches!(
        effect,
        Effect::ReleaseAfter { phone_call_id, grace }
            if *phone_call_id == phone.call_id && *grace == GRACE
    )));
}

#[test]
fn a_rung_session_answers_the_call_through_the_engine() {
    let (session, _) = up();
    assert!(!session.is_closed());
}

#[test]
fn a_session_with_a_call_of_its_own_cannot_be_rung() {
    let (mut session, _) = offering();
    let effects = session.handle(rung_input());
    assert_eq!(to_front_door(&effects), [DeviceEvent::Lost]);
    assert!(effects
        .iter()
        .all(|effect| matches!(effect, Effect::ToFrontDoor { .. })));
}

#[test]
fn an_engine_that_will_not_offer_loses_this_device() {
    let (mut session, phone) = offering();
    let effects = session.handle(Input::PhoneOffered(Err("no".to_owned())));
    assert_eq!(to_front_door(&effects), [DeviceEvent::Lost]);
    assert!(to_app(&effects).is_empty(), "the app was never rung");
    deletes(&effects, &phone);
}

#[test]
fn the_app_ending_before_it_answers_declines_the_call() {
    for end in [
        Inbound::End {
            reason: "declined".to_owned(),
        },
        Inbound::EndOffer {
            sdp: INACTIVE_OFFER.to_owned(),
            reason: "hangup".to_owned(),
        },
    ] {
        let (mut session, phone) = ringing();
        let effects = session.handle(Input::App(end));
        assert_eq!(to_front_door(&effects), [DeviceEvent::Declined]);
        deletes(&effects, &phone);
    }
}

#[test]
fn a_cancelled_ring_tells_the_app_why_and_releases_the_channel() {
    let (mut session, phone) = ringing();
    let effects = session.handle(Input::RingCancelled(CancelReason::AnsweredElsewhere));
    assert!(to_front_door(&effects).is_empty(), "the front door knows");
    let told = to_app(&effects);
    assert_eq!(
        told[0],
        json!({"msgType": "call", "action": "end", "reason": "answered-elsewhere", "callId": TOKEN})
    );
    deletes(&effects, &phone);
    let effects = session.handle(Input::Released {
        phone_call_id: phone.call_id.clone(),
    });
    assert!(
        matches!(effects.as_slice(), [Effect::IdleAfter { .. }]),
        "the channel is idle again: {effects:?}"
    );
}

#[test]
fn the_apps_hang_up_ends_the_call_and_its_inactive_offer_is_answered_after() {
    let (mut session, phone) = up();
    let effects = session.handle(Input::App(Inbound::EndOffer {
        sdp: INACTIVE_OFFER.to_owned(),
        reason: "hangup".to_owned(),
    }));
    assert_eq!(to_front_door(&effects), [DeviceEvent::HungUp]);
    deletes(&effects, &phone);
    let effects = session.handle(Input::Released {
        phone_call_id: phone.call_id.clone(),
    });
    assert!(
        matches!(effects.as_slice(), [Effect::ReofferData { sdp }] if sdp == INACTIVE_OFFER),
        "the data call renegotiates once the phone call has gone: {effects:?}"
    );
}

#[test]
fn the_far_partys_hang_up_reaches_the_app() {
    let (mut session, phone) = up();
    let effects = session.handle(Input::RungHungUp);
    assert_eq!(
        to_app(&effects)[0],
        json!({"msgType": "call", "action": "end", "reason": "hangup", "callId": TOKEN})
    );
    assert!(to_front_door(&effects).is_empty());
    deletes(&effects, &phone);
}

#[test]
fn the_channel_going_tells_the_front_door_and_closes_after_the_release() {
    for (session_phone, expected) in [(ringing(), DeviceEvent::Lost), (up(), DeviceEvent::HungUp)] {
        let (mut session, phone) = session_phone;
        let effects = session.handle(Input::ChannelClosed);
        assert_eq!(to_front_door(&effects), std::slice::from_ref(&expected));
        assert!(to_app(&effects).is_empty(), "nobody to tell");
        deletes(&effects, &phone);
        let effects = session.handle(Input::Released {
            phone_call_id: phone.call_id.clone(),
        });
        assert!(matches!(effects.as_slice(), [Effect::Close]));
        assert!(session.is_closed());
    }
}

#[test]
fn a_release_that_never_comes_is_waited_out() {
    let (mut session, phone) = ringing();
    session.handle(Input::RingCancelled(CancelReason::CallerCancelled));
    let effects = session.handle(Input::ReleaseTimedOut {
        phone_call_id: phone.call_id.clone(),
    });
    assert!(matches!(
        effects.as_slice(),
        [Effect::Unbind { phone_call_id }, Effect::IdleAfter { .. }] if *phone_call_id == phone.call_id
    ));
}

#[test]
fn an_answer_the_engine_refuses_ends_the_call_on_both_sides() {
    let (mut session, phone) = ringing();
    session.handle(Input::App(Inbound::Answer {
        sdp: APP_ANSWER.to_owned(),
    }));
    let effects = session.handle(Input::PhoneAnswered(Err("no".to_owned())));
    assert_eq!(to_front_door(&effects), [DeviceEvent::Lost]);
    assert_eq!(to_app(&effects)[0]["action"], "end");
    deletes(&effects, &phone);
}

#[test]
fn a_late_answer_or_a_second_ring_is_not_taken() {
    let (mut session, _) = ringing();
    session.handle(Input::RingCancelled(CancelReason::CallerCancelled));
    assert!(session
        .handle(Input::App(Inbound::Answer {
            sdp: APP_ANSWER.to_owned()
        }))
        .is_empty());
    let (mut session, _) = ringing();
    let effects = session.handle(Input::App(Inbound::Ring {
        sdp: APP_ANSWER.to_owned(),
        call_id: Some(json!(7)),
    }));
    assert_eq!(to_app(&effects)[0]["reason"], "not-allowed");
}

#[test]
fn a_session_that_reaches_its_age_while_rung_closes_after_the_call() {
    let (mut session, phone) = up();
    assert!(session.handle(Input::SessionExpired).is_empty());
    let effects = session.handle(Input::RungHungUp);
    deletes(&effects, &phone);
    let effects = session.handle(Input::Released {
        phone_call_id: phone.call_id.clone(),
    });
    assert!(matches!(effects.as_slice(), [Effect::Close]));
}
