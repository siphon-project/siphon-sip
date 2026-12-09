use super::*;
use crate::sip::parser::parse_sip_message_bytes;

const OFFER: &str = concat!(
    "v=0\r\n",
    "o=- 1 3 IN IP4 127.0.0.1\r\n",
    "s=-\r\n",
    "t=0 0\r\n",
    "m=audio 9 UDP/TLS/RTP/SAVPF 0\r\n",
    "a=sendrecv\r\n",
);

const ANSWER: &str = concat!(
    "v=0\r\n",
    "o=- 2 1 IN IP4 192.0.2.10\r\n",
    "s=-\r\n",
    "t=0 0\r\n",
    "m=audio 40000 UDP/TLS/RTP/SAVPF 0\r\n",
    "a=sendrecv\r\n",
);

fn endpoint() -> Endpoint {
    Endpoint {
        domain: "app.example.invalid".to_owned(),
        sent_by: "192.0.2.1:9443".to_owned(),
    }
}

fn placed() -> (AppCall, SipMessage) {
    AppCall::place(
        endpoint(),
        "h:aaaa",
        "+15550100",
        OFFER,
        Some(serde_json::json!(4_000_000_001_u64)),
    )
    .expect("placed")
}

/// What siphon's parser reads back from `message`'s wire bytes.
fn on_the_wire(message: &SipMessage) -> SipMessage {
    parse_sip_message_bytes(&message.to_bytes()).expect("siphon parses what the UA sends")
}

fn header(message: &SipMessage, name: &str) -> String {
    message.headers.get(name).cloned().unwrap_or_default()
}

fn branch(message: &SipMessage) -> String {
    let via = header(message, "Via");
    via.split(";branch=").nth(1).unwrap_or_default().to_owned()
}

/// siphon's response to the UA's INVITE, from the B2BUA's side of the dialog.
fn response(invite: &SipMessage, status: u16, reason: &str) -> SipMessage {
    let mut response = build_response_skeleton(invite, status, reason);
    let to = header(invite, "To");
    if status > 100 {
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
    ok.headers.add(
        "Record-Route",
        "<sip:first.example.invalid;lr>, <sip:second.example.invalid;lr>".to_owned(),
    );
    ok.headers.set("Content-Type", "application/sdp".to_owned());
    ok.body = ANSWER.as_bytes().to_vec();
    ok.headers.set("Content-Length", ANSWER.len().to_string());
    ok
}

fn sent(actions: &[Action]) -> Vec<SipMessage> {
    actions
        .iter()
        .filter_map(|action| match action {
            Action::Send(message) => Some(on_the_wire(message)),
            _ => None,
        })
        .collect()
}

fn method_of(message: &SipMessage) -> Method {
    message.method().cloned().expect("a request")
}

#[test]
fn the_invite_comes_from_the_apps_identity_in_the_domain() {
    let (call, invite) = placed();
    let invite = on_the_wire(&invite);
    assert_eq!(method_of(&invite), Method::Invite);
    assert_eq!(
        invite.request_uri().map(ToString::to_string).as_deref(),
        Some("sip:+15550100@app.example.invalid")
    );
    assert_eq!(
        header(&invite, "From"),
        format!(
            "<sip:h%3Aaaaa@app.example.invalid>;tag={}",
            call.local_tag()
        )
    );
    assert_eq!(header(&invite, "To"), "<sip:+15550100@app.example.invalid>");
    assert_eq!(
        header(&invite, "P-Asserted-Identity"),
        "<sip:h%3Aaaaa@app.example.invalid>"
    );
    assert_eq!(
        header(&invite, "Contact"),
        "<sip:h%3Aaaaa@192.0.2.1:9443;transport=app>"
    );
    assert!(header(&invite, "Via").starts_with("SIP/2.0/APP 192.0.2.1:9443;branch=z9hG4bK"));
    assert_eq!(header(&invite, "CSeq"), "1 INVITE");
    assert_eq!(header(&invite, "Call-ID"), call.call_id());
    assert_eq!(header(&invite, "Content-Type"), "application/sdp");
    assert_eq!(header(&invite, "Content-Length"), OFFER.len().to_string());
    assert_eq!(invite.body, OFFER.as_bytes());
    assert_eq!(call.app_call_id, Some(serde_json::json!(4_000_000_001_u64)));
}

#[test]
fn a_party_that_makes_no_uri_is_refused() {
    assert!(AppCall::place(endpoint(), "", "+15550100", OFFER, None).is_err());
    assert!(AppCall::place(endpoint(), "h:aaaa", "  ", OFFER, None).is_err());
}

#[test]
fn a_user_part_is_escaped_per_rfc_3261() {
    assert_eq!(escape_user("h:aaaa"), "h%3Aaaaa");
    assert_eq!(escape_user("+15550100"), "+15550100");
    assert_eq!(escape_user("a|b c@d"), "a%7Cb%20c%40d");
    assert_eq!(escape_user("alice.smith-1_x"), "alice.smith-1_x");
}

#[test]
fn a_2xx_is_acked_to_its_contact_along_the_reversed_route_set_and_answers_the_app() {
    let (mut call, invite) = placed();
    assert!(call
        .on_response(&response(&invite, 100, "Trying"))
        .is_empty());
    assert!(call
        .on_response(&response(&invite, 180, "Ringing"))
        .is_empty());
    let actions = call.on_response(&success(&invite));
    assert_eq!(
        actions.last(),
        Some(&Action::Answered {
            sdp: ANSWER.to_owned()
        })
    );
    let acks = sent(&actions);
    assert_eq!(acks.len(), 1);
    let ack = &acks[0];
    assert_eq!(method_of(ack), Method::Ack);
    assert_eq!(
        ack.request_uri().map(ToString::to_string).as_deref(),
        Some("sip:b2b@192.0.2.1:9443;transport=app")
    );
    assert_eq!(
        ack.headers.get_all("Route").cloned().unwrap_or_default(),
        vec![
            "<sip:second.example.invalid;lr>".to_owned(),
            "<sip:first.example.invalid;lr>".to_owned()
        ]
    );
    assert_eq!(header(ack, "CSeq"), "1 ACK");
    assert!(header(ack, "To").ends_with(";tag=b2b-1"));
    assert_ne!(
        branch(ack),
        branch(&invite),
        "a 2xx ACK is its own transaction"
    );

    // A retransmitted 2xx is ACKed again and answers nothing more.
    let again = call.on_response(&success(&invite));
    assert_eq!(again.len(), 1);
    assert_eq!(method_of(&sent(&again)[0]), Method::Ack);
}

#[test]
fn a_bye_from_siphon_is_answered_and_ends_the_call_for_the_app() {
    let (mut call, invite) = placed();
    call.on_response(&success(&invite));
    let bye = SipMessageBuilder::new()
        .request(
            Method::Bye,
            parse_uri_complete("sip:h%3Aaaaa@192.0.2.1:9443").expect("uri"),
        )
        .via("SIP/2.0/APP 192.0.2.1:5060;branch=z9hG4bK-bye".to_owned())
        .from(format!("{};tag=b2b-1", header(&invite, "To")))
        .to(header(&invite, "From"))
        .call_id(call.call_id().to_owned())
        .cseq("7 BYE".to_owned())
        .content_length(0)
        .build()
        .expect("bye");
    let actions = call.on_request(&bye);
    let ok = &sent(&actions)[0];
    assert_eq!(ok.status_code(), Some(200));
    assert_eq!(header(ok, "CSeq"), "7 BYE");
    assert_eq!(
        header(ok, "Via"),
        "SIP/2.0/APP 192.0.2.1:5060;branch=z9hG4bK-bye"
    );
    assert_eq!(
        actions.last(),
        Some(&Action::Ended {
            cause: EndCause::RemoteHangUp,
            tell_app: true
        })
    );
    assert!(call.is_ended());
    // A retransmitted BYE is answered again and ends nothing twice.
    let again = call.on_request(&bye);
    assert_eq!(again.len(), 1);
}

#[test]
fn the_apps_hang_up_on_an_answered_call_is_a_bye_in_the_dialog() {
    let (mut call, invite) = placed();
    call.on_response(&success(&invite));
    let actions = call.hang_up();
    let bye = &sent(&actions)[0];
    assert_eq!(method_of(bye), Method::Bye);
    assert_eq!(
        bye.request_uri().map(ToString::to_string).as_deref(),
        Some("sip:b2b@192.0.2.1:9443;transport=app")
    );
    assert_eq!(header(bye, "CSeq"), "2 BYE");
    assert!(header(bye, "To").ends_with(";tag=b2b-1"));
    assert_eq!(header(bye, "From"), header(&invite, "From"));
    assert!(!call.is_ended(), "until the BYE is answered");

    let ok = build_response_skeleton(bye, 200, "OK");
    assert_eq!(
        call.on_response(&ok),
        vec![Action::Ended {
            cause: EndCause::AppHangUp,
            tell_app: false
        }]
    );
    assert!(call.is_ended());
    assert!(call.hang_up().is_empty(), "a second hang-up does nothing");
}

#[test]
fn a_refusal_is_acked_in_its_transaction_and_tells_the_app_why() {
    let (mut call, invite) = placed();
    call.on_response(&response(&invite, 100, "Trying"));
    let actions = call.on_response(&response(&invite, 486, "Busy Here"));
    let ack = &sent(&actions)[0];
    assert_eq!(method_of(ack), Method::Ack);
    assert_eq!(
        branch(ack),
        branch(&invite),
        "a non-2xx ACK is the INVITE's"
    );
    assert_eq!(ack.request_uri(), invite.request_uri());
    assert_eq!(header(ack, "CSeq"), "1 ACK");
    assert!(header(ack, "To").ends_with(";tag=b2b-1"));
    assert_eq!(
        actions.last(),
        Some(&Action::Ended {
            cause: EndCause::Refused(486),
            tell_app: true
        })
    );
    assert_eq!(EndCause::Refused(486).reason(), "busy");
    assert_eq!(EndCause::Refused(603).reason(), "declined");
    assert_eq!(EndCause::Refused(404).reason(), "failed");
}

#[test]
fn a_hang_up_before_any_provisional_cancels_on_the_first_one() {
    let (mut call, invite) = placed();
    assert!(
        call.hang_up().is_empty(),
        "RFC 3261 §9.1: no CANCEL before a provisional"
    );
    let actions = call.on_response(&response(&invite, 100, "Trying"));
    let cancel = &sent(&actions)[0];
    assert_eq!(method_of(cancel), Method::Cancel);
    assert_eq!(branch(cancel), branch(&invite));
    assert_eq!(cancel.request_uri(), invite.request_uri());
    assert_eq!(header(cancel, "CSeq"), "1 CANCEL");
    assert_eq!(header(cancel, "To"), header(&invite, "To"));

    let cancelled = call.on_response(&response(&invite, 487, "Request Terminated"));
    assert_eq!(method_of(&sent(&cancelled)[0]), Method::Ack);
    assert_eq!(
        cancelled.last(),
        Some(&Action::Ended {
            cause: EndCause::AppHangUp,
            tell_app: false
        })
    );
}

#[test]
fn a_2xx_that_crosses_the_cancel_is_acked_and_hung_up_without_answering_the_app() {
    let (mut call, invite) = placed();
    call.on_response(&response(&invite, 180, "Ringing"));
    let cancel = call.hang_up();
    assert_eq!(method_of(&sent(&cancel)[0]), Method::Cancel);
    let actions = call.on_response(&success(&invite));
    let methods: Vec<Method> = sent(&actions).iter().map(method_of).collect();
    assert_eq!(methods, vec![Method::Ack, Method::Bye]);
    assert!(
        !actions
            .iter()
            .any(|action| matches!(action, Action::Answered { .. })),
        "the app hung up; it is not answered"
    );
}

#[test]
fn a_2xx_without_a_contact_is_acked_hung_up_and_reported() {
    let (mut call, invite) = placed();
    let mut ok = success(&invite);
    ok.headers.remove("Contact");
    let actions = call.on_response(&ok);
    let methods: Vec<Method> = sent(&actions).iter().map(method_of).collect();
    assert_eq!(methods, vec![Method::Ack, Method::Bye]);
    assert_eq!(
        actions.last(),
        Some(&Action::Ended {
            cause: EndCause::Refused(500),
            tell_app: true
        })
    );
}

#[test]
fn a_mid_call_re_offer_is_refused_and_other_requests_are_not_implemented() {
    let (mut call, invite) = placed();
    call.on_response(&success(&invite));
    let call_id = call.call_id().to_owned();
    let request = |method: Method| {
        SipMessageBuilder::new()
            .request(
                method.clone(),
                parse_uri_complete("sip:h%3Aaaaa@192.0.2.1:9443").expect("uri"),
            )
            .via("SIP/2.0/APP 192.0.2.1:5060;branch=z9hG4bK-x".to_owned())
            .from(format!("{};tag=b2b-1", header(&invite, "To")))
            .to(header(&invite, "From"))
            .call_id(call_id.clone())
            .cseq(format!("8 {}", method.as_str()))
            .content_length(0)
            .build()
            .expect("request")
    };
    let reinvite = call.on_request(&request(Method::Invite));
    assert_eq!(sent(&reinvite)[0].status_code(), Some(488));
    let options = call.on_request(&request(Method::Options));
    assert_eq!(sent(&options)[0].status_code(), Some(501));
    assert!(!call.is_ended(), "the dialog stays as it was");
}

#[test]
fn a_user_part_unescapes_to_what_was_escaped() {
    for user in [
        "h:aaaa",
        "+15550100",
        "a b@c",
        "plain",
        "h%3A",
        "\u{e9}t\u{e9}",
    ] {
        assert_eq!(unescape_user(&escape_user(user)), user, "{user}");
    }
    assert_eq!(unescape_user("h%3aaaaa"), "h:aaaa", "either case of hex");
    assert_eq!(unescape_user("100%"), "100%", "a short escape is kept");
    assert_eq!(unescape_user("a%zzb"), "a%zzb", "a bad escape is kept");
}
