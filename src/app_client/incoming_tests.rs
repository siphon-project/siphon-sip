use super::*;
use crate::app_client::ua::Endpoint;
use crate::sip::builder::build_response_skeleton;
use crate::sip::parser::parse_sip_message_bytes;

const OFFER: &str = concat!(
    "v=0\r\n",
    "o=- 1 1 IN IP4 192.0.2.10\r\n",
    "s=-\r\n",
    "t=0 0\r\n",
    "c=IN IP4 192.0.2.10\r\n",
    "m=audio 40000 RTP/AVP 0\r\n",
);

const ANSWER: &str = concat!(
    "v=0\r\n",
    "o=- 2 1 IN IP4 192.0.2.20\r\n",
    "s=-\r\n",
    "t=0 0\r\n",
    "c=IN IP4 192.0.2.20\r\n",
    "m=audio 41000 RTP/AVP 0\r\n",
);

const TOKEN: &str = "0f8e2c1a7b3d4e5f9a6b1c2d3e4f5a6b";
const TIMEOUT: Duration = Duration::from_secs(30);
const A: Device = ConnectionId(11);
const B: Device = ConnectionId(12);
const C: Device = ConnectionId(13);

fn invite() -> SipMessage {
    let raw = format!(
        concat!(
            "INVITE sip:h%3Aaaaa@app.example.invalid SIP/2.0\r\n",
            "Via: SIP/2.0/APP 192.0.2.1:9443;branch=z9hG4bK-b2b-1\r\n",
            "Max-Forwards: 70\r\n",
            "From: \"Front Desk\" <sip:+15550100@pbx.example.invalid>;tag=b2b-from\r\n",
            "To: <sip:h%3Aaaaa@app.example.invalid>\r\n",
            "Call-ID: b2b-call-1\r\n",
            "CSeq: 1 INVITE\r\n",
            "Contact: <sip:b2bua@192.0.2.1:9443;transport=app>\r\n",
            "Content-Type: application/sdp\r\n",
            "Content-Length: {}\r\n",
            "\r\n",
            "{}",
        ),
        OFFER.len(),
        OFFER
    );
    parse_sip_message_bytes(raw.as_bytes()).expect("invite")
}

fn request(method: &str, extra: &str, to: &str) -> SipMessage {
    let cseq = match method {
        "CANCEL" | "ACK" => "1",
        _ => "2",
    };
    let raw = format!(
        concat!(
            "{method} sip:h%3Aaaaa@app.example.invalid SIP/2.0\r\n",
            "Via: SIP/2.0/APP 192.0.2.1:9443;branch={branch}\r\n",
            "Max-Forwards: 70\r\n",
            "From: \"Front Desk\" <sip:+15550100@pbx.example.invalid>;tag=b2b-from\r\n",
            "To: {to}\r\n",
            "Call-ID: b2b-call-1\r\n",
            "CSeq: {cseq} {method}\r\n",
            "{extra}",
            "Content-Length: 0\r\n",
            "\r\n",
        ),
        method = method,
        branch = if method == "CANCEL" {
            "z9hG4bK-b2b-1".to_owned()
        } else {
            format!("z9hG4bK-{}", method.to_ascii_lowercase())
        },
        to = to,
        cseq = cseq,
        extra = extra,
    );
    parse_sip_message_bytes(raw.as_bytes()).expect("request")
}

fn call() -> (IncomingCall, Vec<Effect>) {
    let callee = AppCallee::take(
        Endpoint {
            domain: "app.example.invalid".to_owned(),
            sent_by: "192.0.2.1:9443".to_owned(),
        },
        "h:aaaa",
        &invite(),
    )
    .expect("taken");
    IncomingCall::new(
        callee,
        Parties {
            identity: "h:aaaa".to_owned(),
            caller: "+15550100".to_owned(),
            caller_display: Some("Front Desk".to_owned()),
        },
        TOKEN.to_owned(),
        Some(TIMEOUT),
        Vec::new(),
    )
}

/// A call to an app that already has `live` sessions with the caller, woken
/// only when `can_wake`.
fn call_live(live: Vec<Device>, can_wake: bool) -> (IncomingCall, Vec<Effect>) {
    let callee = AppCallee::take(
        Endpoint {
            domain: "app.example.invalid".to_owned(),
            sent_by: "192.0.2.1:9443".to_owned(),
        },
        "h:aaaa",
        &invite(),
    )
    .expect("taken");
    IncomingCall::new(
        callee,
        Parties {
            identity: "h:aaaa".to_owned(),
            caller: "+15550100".to_owned(),
            caller_display: Some("Front Desk".to_owned()),
        },
        TOKEN.to_owned(),
        can_wake.then_some(TIMEOUT),
        live,
    )
}

/// One line per effect, for asserts that read like the flow.
fn describe(effects: &[Effect]) -> Vec<String> {
    effects
        .iter()
        .map(|effect| match effect {
            Effect::Send(message) => match message.status_code() {
                Some(status) => {
                    let cseq = message.headers.cseq().cloned().unwrap_or_default();
                    let method = cseq.split_whitespace().nth(1).unwrap_or_default();
                    format!("send {status} {method}")
                }
                None => format!(
                    "send {}",
                    message
                        .method()
                        .map(|method| method.as_str().to_owned())
                        .unwrap_or_default()
                ),
            },
            Effect::Wake => "wake".to_owned(),
            Effect::CancelWake(reason) => format!("cancel wake {reason:?}"),
            Effect::AnswerAfter(timeout) => format!("answer after {}s", timeout.as_secs()),
            Effect::Tell { device, notice } => match notice {
                Notice::Ring { .. } => format!("ring {}", device.0),
                Notice::Cancel(reason) => format!("cancel {} {reason:?}", device.0),
                Notice::HangUp => format!("hang up {}", device.0),
            },
            Effect::Over => "over".to_owned(),
        })
        .collect()
}

fn sent(effects: &[Effect], status: u16) -> &SipMessage {
    effects
        .iter()
        .find_map(|effect| match effect {
            Effect::Send(message) if message.status_code() == Some(status) => Some(message),
            _ => None,
        })
        .expect("sent")
}

fn header(message: &SipMessage, name: &str) -> String {
    message.headers.get(name).cloned().unwrap_or_default()
}

/// A call that has been pushed and has `devices` rung, the effects since.
fn ringing(devices: &[Device]) -> IncomingCall {
    let (mut call, _) = call();
    call.handle(Input::Woken(Woken::Pushed { devices: Some(2) }));
    for device in devices {
        call.handle(Input::DeviceArrived(*device));
    }
    call
}

#[test]
fn a_call_is_tried_and_the_app_woken() {
    let (call, effects) = call();
    assert_eq!(describe(&effects), ["send 100 INVITE", "wake"]);
    assert_eq!(call.call_id(), "b2b-call-1");
    assert_eq!(call.call_token(), TOKEN);
    assert_eq!(call.parties().caller_display.as_deref(), Some("Front Desk"));
}

#[test]
fn a_pushed_wake_waits_for_a_device_and_none_coming_is_480_app_not_reached() {
    let (mut call, _) = call();
    let effects = call.handle(Input::Woken(Woken::Pushed { devices: Some(2) }));
    assert_eq!(describe(&effects), ["answer after 30s"]);
    let effects = call.handle(Input::AnswerTimedOut);
    assert_eq!(
        describe(&effects),
        ["cancel wake CallerCancelled", "send 480 INVITE", "over"]
    );
    let refused = sent(&effects, 480);
    assert_eq!(
        header(refused, "Reason"),
        "SIP;cause=480;text=\"App Not Reached\""
    );
    assert!(call.is_over());
}

#[test]
fn no_device_and_a_failed_wake_are_480_with_their_own_reason() {
    for (woken, why) in [
        (Woken::NoDevice, "App Not Reached"),
        (Woken::Failed("HTTP 500".to_owned()), "Wake Failed"),
    ] {
        let (mut call, _) = call();
        let effects = call.handle(Input::Woken(woken));
        assert_eq!(describe(&effects), ["send 480 INVITE", "over"], "{why}");
        assert_eq!(
            header(sent(&effects, 480), "Reason"),
            format!("SIP;cause=480;text=\"{why}\"")
        );
    }
}

#[test]
fn each_device_is_rung_with_the_callers_offer_and_the_first_starts_ringback() {
    let (mut call, _) = call();
    call.handle(Input::Woken(Woken::Pushed { devices: Some(2) }));
    let effects = call.handle(Input::DeviceArrived(A));
    assert_eq!(describe(&effects), ["ring 11", "send 180 INVITE"]);
    let Effect::Tell {
        notice:
            Notice::Ring {
                offer,
                sip_call_id,
                call_token,
            },
        ..
    } = &effects[0]
    else {
        panic!("a ring");
    };
    assert_eq!(offer, OFFER);
    assert_eq!(sip_call_id, "b2b-call-1");
    assert_eq!(call_token, TOKEN);
    assert_eq!(
        describe(&call.handle(Input::DeviceArrived(B))),
        ["ring 12"],
        "one ringback"
    );
    assert!(
        call.handle(Input::AnswerTimedOut).is_empty(),
        "a device came: the dial's own timeout bounds the ringing now"
    );
}

#[test]
fn a_device_that_beats_the_webhooks_answer_is_rung_and_the_answer_then_ignored() {
    let (mut call, _) = call();
    assert_eq!(
        describe(&call.handle(Input::DeviceArrived(A))),
        ["ring 11", "send 180 INVITE"]
    );
    assert!(call
        .handle(Input::Woken(Woken::Failed("late".to_owned())))
        .is_empty());
    assert!(!call.is_over());
}

#[test]
fn the_first_device_to_answer_takes_the_call_and_the_others_are_told() {
    let mut call = ringing(&[A, B]);
    let effects = call.handle(Input::DeviceAnswered {
        device: B,
        sdp: ANSWER.to_owned(),
    });
    assert_eq!(
        describe(&effects),
        [
            "send 200 INVITE",
            "cancel 11 AnsweredElsewhere",
            "cancel wake AnsweredElsewhere"
        ]
    );
    assert_eq!(sent(&effects, 200).body, ANSWER.as_bytes());
    assert_eq!(
        describe(&call.handle(Input::DeviceAnswered {
            device: A,
            sdp: ANSWER.to_owned(),
        })),
        ["cancel 11 AnsweredElsewhere"],
        "a second answer loses"
    );
    assert_eq!(
        describe(&call.handle(Input::DeviceArrived(C))),
        ["cancel 13 AnsweredElsewhere"],
        "a late device is told at once"
    );
    assert!(!call.is_over(), "the answered call is up");
}

#[test]
fn the_winners_repeated_answer_is_neither_answered_again_nor_cancelled() {
    let mut call = ringing(&[A, B]);
    call.handle(Input::DeviceAnswered {
        device: A,
        sdp: ANSWER.to_owned(),
    });
    assert!(
        call.handle(Input::DeviceAnswered {
            device: A,
            sdp: ANSWER.to_owned(),
        })
        .is_empty(),
        "no second 200, and the winner's own call is not cancelled"
    );
}

#[test]
fn a_cancel_before_any_device_ends_the_call_and_the_wake() {
    let (mut call, _) = call();
    call.handle(Input::Woken(Woken::Pushed { devices: Some(1) }));
    let effects = call.handle(Input::Sip(request(
        "CANCEL",
        "",
        "<sip:h%3Aaaaa@app.example.invalid>",
    )));
    assert_eq!(
        describe(&effects),
        [
            "send 200 CANCEL",
            "send 487 INVITE",
            "cancel wake CallerCancelled",
            "over"
        ]
    );
    assert_eq!(
        describe(&call.handle(Input::DeviceArrived(A))),
        ["cancel 11 CallerCancelled"],
        "a device after the end is told"
    );
}

#[test]
fn a_cancel_saying_answered_elsewhere_reaches_every_ringing_device() {
    let mut call = ringing(&[A, B]);
    let effects = call.handle(Input::Sip(request(
        "CANCEL",
        "Reason: SIP;cause=200;text=\"Call completed elsewhere\"\r\n",
        "<sip:h%3Aaaaa@app.example.invalid>",
    )));
    assert_eq!(
        describe(&effects),
        [
            "send 200 CANCEL",
            "send 487 INVITE",
            "cancel 11 AnsweredElsewhere",
            "cancel 12 AnsweredElsewhere",
            "cancel wake AnsweredElsewhere",
            "over"
        ]
    );
}

#[test]
fn a_decline_on_one_device_declines_the_call() {
    let mut call = ringing(&[A, B]);
    let effects = call.handle(Input::DeviceDeclined(A));
    assert_eq!(
        describe(&effects),
        [
            "send 603 INVITE",
            "cancel 12 Declined",
            "cancel wake Declined",
            "over"
        ]
    );
}

#[test]
fn a_reject_from_the_woken_app_declines_the_call_rung_or_not() {
    let (mut call, _) = call();
    call.handle(Input::Woken(Woken::Pushed { devices: Some(1) }));
    let effects = call.handle(Input::Rejected);
    assert_eq!(
        describe(&effects),
        ["send 603 INVITE", "cancel wake Declined", "over"]
    );

    let mut call = ringing(&[A]);
    let effects = call.handle(Input::Rejected);
    assert_eq!(
        describe(&effects),
        [
            "send 603 INVITE",
            "cancel 11 Declined",
            "cancel wake Declined",
            "over"
        ]
    );
}

#[test]
fn a_reject_after_the_answer_leaves_the_call_up() {
    let mut call = ringing(&[A]);
    call.handle(Input::DeviceAnswered {
        device: A,
        sdp: ANSWER.to_owned(),
    });
    assert!(call.handle(Input::Rejected).is_empty());
    assert!(!call.is_over());
}

#[test]
fn an_answer_the_engine_refused_fails_the_call_channel_lost() {
    let (mut call, _) = call();
    call.handle(Input::Woken(Woken::Pushed { devices: Some(1) }));
    let effects = call.handle(Input::AnswerFailed);
    assert_eq!(
        describe(&effects),
        ["cancel wake CallerCancelled", "send 480 INVITE", "over"]
    );
    assert_eq!(
        header(sent(&effects, 480), "Reason"),
        "SIP;cause=480;text=\"Channel Lost\""
    );
}

#[test]
fn the_call_fails_channel_lost_only_when_every_rung_device_has_gone() {
    let mut call = ringing(&[A, B]);
    assert!(call.handle(Input::DeviceLost(A)).is_empty());
    let effects = call.handle(Input::DeviceLost(B));
    assert_eq!(
        describe(&effects),
        ["cancel wake CallerCancelled", "send 480 INVITE", "over"]
    );
    assert_eq!(
        header(sent(&effects, 480), "Reason"),
        "SIP;cause=480;text=\"Channel Lost\""
    );
}

#[test]
fn a_bye_from_siphon_hangs_up_the_answering_device() {
    let mut call = ringing(&[A]);
    let effects = call.handle(Input::DeviceAnswered {
        device: A,
        sdp: ANSWER.to_owned(),
    });
    let to = header(sent(&effects, 200), "To");
    call.handle(Input::Sip(request("ACK", "", &to)));
    let effects = call.handle(Input::Sip(request("BYE", "", &to)));
    assert_eq!(describe(&effects), ["send 200 BYE", "hang up 11", "over"]);
    assert!(call.is_over());
}

#[test]
fn the_answering_devices_hang_up_is_a_bye_and_its_answer_ends_the_call() {
    let mut call = ringing(&[A, B]);
    let effects = call.handle(Input::DeviceAnswered {
        device: A,
        sdp: ANSWER.to_owned(),
    });
    let to = header(sent(&effects, 200), "To");
    call.handle(Input::Sip(request("ACK", "", &to)));
    assert!(
        call.handle(Input::AppHungUp(B)).is_empty(),
        "only the device that took the call can hang it up"
    );
    let effects = call.handle(Input::AppHungUp(A));
    assert_eq!(describe(&effects), ["send BYE"]);
    let Effect::Send(bye) = &effects[0] else {
        panic!("a BYE");
    };
    let mut ok = build_response_skeleton(bye, 200, "OK");
    ok.headers.set("To", header(bye, "To"));
    assert_eq!(describe(&call.handle(Input::Sip(ok))), ["over"]);
}

#[test]
fn the_answering_devices_channel_going_mid_call_hangs_up_for_it() {
    let mut call = ringing(&[A]);
    let effects = call.handle(Input::DeviceAnswered {
        device: A,
        sdp: ANSWER.to_owned(),
    });
    let to = header(sent(&effects, 200), "To");
    call.handle(Input::Sip(request("ACK", "", &to)));
    assert_eq!(describe(&call.handle(Input::DeviceLost(A))), ["send BYE"]);
}

#[test]
fn a_live_session_with_the_caller_is_rung_on_its_channel_without_a_wake() {
    let (mut call, effects) = call_live(vec![A], true);
    assert_eq!(
        describe(&effects),
        ["send 100 INVITE", "ring 11", "send 180 INVITE"],
        "no push for an app whose channel is up"
    );
    let effects = call.handle(Input::DeviceAnswered {
        device: A,
        sdp: ANSWER.to_owned(),
    });
    assert_eq!(
        describe(&effects),
        ["send 200 INVITE"],
        "no wake to cancel: none was posted"
    );
}

#[test]
fn a_live_session_that_cannot_take_the_call_falls_back_to_the_wake() {
    let (mut call, _) = call_live(vec![A], true);
    let effects = call.handle(Input::DeviceLost(A));
    assert_eq!(describe(&effects), ["wake"]);
    let effects = call.handle(Input::Woken(Woken::Pushed { devices: Some(1) }));
    assert_eq!(describe(&effects), ["answer after 30s"]);
    let effects = call.handle(Input::DeviceArrived(B));
    assert_eq!(
        describe(&effects),
        ["ring 12"],
        "180 went with the first ring"
    );
    let effects = call.handle(Input::DeviceAnswered {
        device: B,
        sdp: ANSWER.to_owned(),
    });
    assert_eq!(
        describe(&effects),
        ["send 200 INVITE", "cancel wake AnsweredElsewhere"]
    );
}

#[test]
fn a_live_session_lost_with_no_wake_configured_is_480_channel_lost() {
    let (mut call, _) = call_live(vec![A], false);
    let effects = call.handle(Input::DeviceLost(A));
    assert_eq!(describe(&effects), ["send 480 INVITE", "over"]);
    assert_eq!(
        header(sent(&effects, 480), "Reason"),
        "SIP;cause=480;text=\"Channel Lost\""
    );
}

#[test]
fn a_caller_cancelling_a_directly_rung_call_posts_no_wake_cancel() {
    let (mut call, _) = call_live(vec![A, B], true);
    let effects = call.handle(Input::Sip(request(
        "CANCEL",
        "",
        "<sip:h%3Aaaaa@app.example.invalid>",
    )));
    let described = describe(&effects);
    assert!(
        !described
            .iter()
            .any(|effect| effect.starts_with("cancel wake")),
        "{described:?}"
    );
    assert!(
        described.contains(&"cancel 11 CallerCancelled".to_owned()),
        "{described:?}"
    );
    assert!(
        described.contains(&"cancel 12 CallerCancelled".to_owned()),
        "{described:?}"
    );
}
