use super::*;
use crate::sip::parser::parse_sip_message_bytes;

const OFFER: &str = concat!(
    "v=0\r\n",
    "o=- 1 1 IN IP4 192.0.2.10\r\n",
    "s=-\r\n",
    "t=0 0\r\n",
    "c=IN IP4 192.0.2.10\r\n",
    "m=audio 40000 RTP/AVP 0\r\n",
    "a=sendrecv\r\n",
);

const ANSWER: &str = concat!(
    "v=0\r\n",
    "o=- 2 1 IN IP4 192.0.2.20\r\n",
    "s=-\r\n",
    "t=0 0\r\n",
    "c=IN IP4 192.0.2.20\r\n",
    "m=audio 41000 RTP/AVP 0\r\n",
    "a=sendrecv\r\n",
);

/// The B-leg INVITE siphon sends an app's front door.
fn invite() -> SipMessage {
    let raw = format!(
        concat!(
            "INVITE sip:h%3Aaaaa@app.example.invalid SIP/2.0\r\n",
            "Via: SIP/2.0/APP 192.0.2.1:9443;branch=z9hG4bK-b2b-1\r\n",
            "Record-Route: <sip:192.0.2.1:9443;transport=app;lr>\r\n",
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

fn endpoint() -> Endpoint {
    Endpoint {
        domain: "app.example.invalid".to_owned(),
        sent_by: "192.0.2.1:9443".to_owned(),
    }
}

fn taken() -> AppCallee {
    AppCallee::take(endpoint(), "h:aaaa", &invite()).expect("taken")
}

/// What siphon's parser reads back from `message`'s wire bytes.
fn on_the_wire(message: &SipMessage) -> SipMessage {
    parse_sip_message_bytes(&message.to_bytes()).expect("siphon parses what the UA sends")
}

fn sent(actions: &[CalleeAction]) -> Vec<SipMessage> {
    actions
        .iter()
        .filter_map(|action| match action {
            CalleeAction::Send(message) => Some(on_the_wire(message)),
            _ => None,
        })
        .collect()
}

fn header(message: &SipMessage, name: &str) -> String {
    message.headers.get(name).cloned().unwrap_or_default()
}

/// A request siphon sends in the call's dialog, from the caller's side.
fn in_dialog(method: &str, to_tag_of: &SipMessage, extra: &str) -> SipMessage {
    let raw = format!(
        concat!(
            "{method} sip:h%3Aaaaa@192.0.2.1:9443;transport=app SIP/2.0\r\n",
            "Via: SIP/2.0/APP 192.0.2.1:9443;branch=z9hG4bK-{branch}\r\n",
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
        branch = method.to_ascii_lowercase(),
        to = header(to_tag_of, "To"),
        cseq = if method == "ACK" { 1 } else { 2 },
        extra = extra,
    );
    parse_sip_message_bytes(raw.as_bytes()).expect("request")
}

fn cancel(reason: Option<&str>) -> SipMessage {
    let reason = reason
        .map(|reason| format!("Reason: {reason}\r\n"))
        .unwrap_or_default();
    let raw = format!(
        concat!(
            "CANCEL sip:h%3Aaaaa@app.example.invalid SIP/2.0\r\n",
            "Via: SIP/2.0/APP 192.0.2.1:9443;branch=z9hG4bK-b2b-1\r\n",
            "Max-Forwards: 70\r\n",
            "From: \"Front Desk\" <sip:+15550100@pbx.example.invalid>;tag=b2b-from\r\n",
            "To: <sip:h%3Aaaaa@app.example.invalid>\r\n",
            "Call-ID: b2b-call-1\r\n",
            "CSeq: 1 CANCEL\r\n",
            "{}",
            "Content-Length: 0\r\n",
            "\r\n",
        ),
        reason
    );
    parse_sip_message_bytes(raw.as_bytes()).expect("cancel")
}

#[test]
fn an_invite_without_a_contact_or_call_id_is_not_taken() {
    let mut no_contact = invite();
    no_contact.headers.remove("Contact");
    assert_eq!(
        AppCallee::take(endpoint(), "h:aaaa", &no_contact).unwrap_err(),
        CalleeError::Missing("Contact")
    );
    let mut no_call_id = invite();
    no_call_id.headers.remove("Call-ID");
    assert_eq!(
        AppCallee::take(endpoint(), "h:aaaa", &no_call_id).unwrap_err(),
        CalleeError::Missing("Call-ID")
    );
}

#[test]
fn trying_has_no_tag_and_ringing_and_the_answer_share_one() {
    let mut callee = taken();
    assert_eq!(callee.call_id(), "b2b-call-1");
    assert_eq!(callee.offer(), OFFER.as_bytes());

    let trying = sent(&callee.trying());
    assert_eq!(trying[0].status_code(), Some(100));
    assert!(!header(&trying[0], "To").contains("tag="));

    let ringing = sent(&callee.ringing());
    assert_eq!(ringing[0].status_code(), Some(180));
    let tagged = header(&ringing[0], "To");
    assert!(tagged.starts_with("<sip:h%3Aaaaa@app.example.invalid>;tag=app-"));

    let ok = sent(&callee.answer(ANSWER));
    assert_eq!(ok[0].status_code(), Some(200));
    assert_eq!(header(&ok[0], "To"), tagged, "one dialog, one tag");
    assert_eq!(header(&ok[0], "Via"), header(&invite(), "Via"));
    assert_eq!(header(&ok[0], "CSeq"), "1 INVITE");
    assert_eq!(
        header(&ok[0], "Contact"),
        "<sip:h%3Aaaaa@app.example.invalid;transport=app>",
        "the listener's domain: what siphon sends in the dialog finds the front door by it"
    );
    assert_eq!(header(&ok[0], "Content-Type"), "application/sdp");
    assert_eq!(ok[0].body, ANSWER.as_bytes());
    assert!(callee.is_answered_or_refused());
    assert!(callee.answer(ANSWER).is_empty(), "answered once");
    assert!(callee.ringing().is_empty(), "no provisional after a final");
}

#[test]
fn a_refusal_carries_its_reason_and_ends_the_call() {
    let mut callee = taken();
    let refused = sent(&callee.refuse(
        480,
        "App Not Reached",
        Some("SIP;cause=480;text=\"App Not Reached\""),
    ));
    assert_eq!(refused[0].status_code(), Some(480));
    assert!(
        matches!(
            &refused[0].start_line,
            crate::sip::message::StartLine::Response(line) if line.reason_phrase == "App Not Reached"
        ),
        "the phrase names why"
    );
    assert_eq!(
        header(&refused[0], "Reason"),
        "SIP;cause=480;text=\"App Not Reached\""
    );
    assert!(header(&refused[0], "To").contains(";tag=app-"));
    assert!(callee.is_ended());
    assert!(callee.refuse(603, "Decline", None).is_empty());
    let ack = in_dialog("ACK", &refused[0], "");
    assert!(callee.on_request(&ack).is_empty(), "its ACK is absorbed");
}

#[test]
fn a_cancel_before_the_answer_ends_the_invite_with_487() {
    let mut callee = taken();
    callee.ringing();
    let actions = callee.on_request(&cancel(None));
    let messages = sent(&actions);
    assert_eq!(messages[0].status_code(), Some(200));
    assert_eq!(header(&messages[0], "CSeq"), "1 CANCEL");
    assert_eq!(messages[1].status_code(), Some(487));
    assert_eq!(header(&messages[1], "CSeq"), "1 INVITE");
    assert_eq!(
        actions.last(),
        Some(&CalleeAction::Cancelled {
            answered_elsewhere: false
        })
    );
    assert!(callee.is_ended());
}

#[test]
fn a_cancel_saying_answered_elsewhere_is_told_apart() {
    for (reason, elsewhere) in [
        ("SIP;cause=200;text=\"Call completed elsewhere\"", true),
        ("sip ; cause = 200", true),
        ("Q.850;cause=16, SIP;cause=200;text=\"x, y\"", true),
        ("Q.850;cause=200", false),
        ("SIP;cause=487", false),
        ("SIP;text=\"cause=200\"", false),
    ] {
        let mut callee = taken();
        let actions = callee.on_request(&cancel(Some(reason)));
        assert_eq!(
            actions.last(),
            Some(&CalleeAction::Cancelled {
                answered_elsewhere: elsewhere
            }),
            "{reason}"
        );
    }
}

#[test]
fn a_cancel_after_the_answer_is_answered_and_changes_nothing() {
    let mut callee = taken();
    callee.answer(ANSWER);
    let actions = callee.on_request(&cancel(None));
    let messages = sent(&actions);
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0].status_code(), Some(200));
    assert!(!callee.is_ended());
}

#[test]
fn a_bye_from_siphon_ends_an_answered_call() {
    let mut callee = taken();
    let ok = sent(&callee.answer(ANSWER));
    callee.on_request(&in_dialog("ACK", &ok[0], ""));
    let actions = callee.on_request(&in_dialog("BYE", &ok[0], ""));
    assert_eq!(sent(&actions)[0].status_code(), Some(200));
    assert_eq!(actions.last(), Some(&CalleeAction::RemoteHangUp));
    assert!(callee.is_ended());
}

#[test]
fn the_apps_hang_up_is_a_bye_in_the_dialog_once_the_answer_is_acked() {
    let mut callee = taken();
    let ok = sent(&callee.answer(ANSWER));
    assert!(callee.hang_up().is_empty(), "no BYE before the ACK (§15)");
    let bye = sent(&callee.on_request(&in_dialog("ACK", &ok[0], "")));
    assert_eq!(bye.len(), 1);
    let bye = &bye[0];
    assert_eq!(bye.method(), Some(&Method::Bye));
    assert_eq!(
        bye.request_uri().map(ToString::to_string),
        Some("sip:b2bua@192.0.2.1:9443;transport=app".to_owned()),
        "the INVITE's Contact is the remote target"
    );
    assert_eq!(
        header(bye, "Route"),
        "<sip:192.0.2.1:9443;transport=app;lr>"
    );
    assert_eq!(
        header(bye, "From"),
        header(&ok[0], "To"),
        "our side, tagged"
    );
    assert_eq!(
        header(bye, "To"),
        "\"Front Desk\" <sip:+15550100@pbx.example.invalid>;tag=b2b-from"
    );
    assert_eq!(header(bye, "Call-ID"), "b2b-call-1");
    assert_eq!(header(bye, "CSeq"), "1 BYE");
    assert!(header(bye, "Via").starts_with("SIP/2.0/APP 192.0.2.1:9443;branch=z9hG4bK"));

    let mut ok_to_bye = build_response_skeleton(bye, 200, "OK");
    ok_to_bye.headers.set("To", header(bye, "To"));
    assert_eq!(callee.on_response(&ok_to_bye), vec![CalleeAction::Done]);
    assert!(callee.is_ended());
}

#[test]
fn a_bye_crossing_the_apps_own_is_answered_and_ends_it() {
    let mut callee = taken();
    let ok = sent(&callee.answer(ANSWER));
    callee.on_request(&in_dialog("ACK", &ok[0], ""));
    callee.hang_up();
    let actions = callee.on_request(&in_dialog("BYE", &ok[0], ""));
    assert_eq!(actions.last(), Some(&CalleeAction::Done));
    assert!(callee.is_ended());
}

#[test]
fn a_mid_call_re_offer_is_refused_and_a_repeated_invite_ignored() {
    let mut callee = taken();
    assert!(callee.on_request(&invite()).is_empty(), "the INVITE again");
    let ok = sent(&callee.answer(ANSWER));
    let reinvite = in_dialog("INVITE", &ok[0], "");
    assert_eq!(
        sent(&callee.on_request(&reinvite))[0].status_code(),
        Some(488)
    );
    let info = in_dialog("INFO", &ok[0], "");
    assert_eq!(sent(&callee.on_request(&info))[0].status_code(), Some(501));
}

#[test]
fn quoted_commas_and_semicolons_stay_whole() {
    assert_eq!(
        split_outside_quotes("a;text=\"x;y\";b", ';'),
        ["a", "text=\"x;y\"", "b"]
    );
    assert_eq!(
        split_outside_quotes("one, \"two, \\\"three\\\"\", four", ','),
        ["one", " \"two, \\\"three\\\"\"", " four"]
    );
}
