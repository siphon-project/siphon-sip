//! In-dialog requests on a call siphon placed with `originate` on a deployment
//! that is not otherwise a B2BUA: no `@b2bua.*` handler and no
//! `control.inbound`, so initial INVITEs take the proxy path.
//!
//! The originated call is still a B2BUA call: siphon is the UAC of its dialog
//! and holds it in the call store. A request the phone sends on that dialog
//! (a BYE, a session refresh, an UPDATE, an INFO) is siphon's to answer, as the
//! UAS of the dialog (RFC 3261 §12.2.2). Handed to the proxy path instead, the
//! BYE matched no proxied dialog and drew `481`, leaving the call up on siphon's
//! side with the phone already gone.

use super::originate_test_harness::{drain, phone_response, phone_sends, socket, Sent};
use super::test_dispatcher::{test_dispatcher, test_dispatcher_with_script, TestDispatcher};
use super::*;

const PHONE: &str = "198.51.100.81:5060";
const PHONE_TAG: &str = "phone-tag";

const OFFER: &str = concat!(
    "v=0\r\n",
    "o=- 1 1 IN IP4 192.0.2.1\r\n",
    "s=-\r\n",
    "c=IN IP4 192.0.2.1\r\n",
    "t=0 0\r\n",
    "m=audio 40000 RTP/AVP 0\r\n",
);

const PHONE_SDP: &str = concat!(
    "v=0\r\n",
    "o=phone 1 1 IN IP4 198.51.100.81\r\n",
    "s=-\r\n",
    "c=IN IP4 198.51.100.81\r\n",
    "t=0 0\r\n",
    "m=audio 42000 RTP/AVP 0\r\n",
);

/// A script with one `@b2bua.on_invite` handler that decides nothing: it turns
/// B2BUA mode on, the positive control for the plain dispatcher.
const B2BUA_MODE: &str = concat!(
    "from siphon import b2bua\n",
    "\n",
    "@b2bua.on_invite\n",
    "def on_invite(call):\n",
    "    pass\n",
);

/// A dispatcher with its state shared, as the request path takes it.
struct Shared {
    state: Arc<DispatcherState>,
    udp: flume::Receiver<OutboundMessage>,
}

/// Place a call to [`PHONE`] on `dispatcher` and have the phone answer it.
fn answered_on(dispatcher: TestDispatcher) -> (Shared, PreparedOriginate) {
    let params = OriginateParams {
        to: format!("sip:callee@{PHONE}"),
        to_display: None,
        from: Some("sip:server@siphon.example.com".to_string()),
        from_display: None,
        next_hop: None,
        p_asserted_identity: None,
        privacy: None,
        headers: Vec::new(),
        timeout_secs: 30,
        media: OriginateMedia::Offer {
            body: OFFER.as_bytes().to_vec(),
            content_type: "application/sdp".to_string(),
        },
        session_timer: None,
    };
    let prepared =
        prepare_originate_with_route(&dispatcher.state, params, vec![format!("<sip:{PHONE};lr>")])
            .expect("the originate stages");
    assert!(dial_originate(&dispatcher.state, &prepared));
    phone_sends(
        &dispatcher.state,
        socket(PHONE),
        &phone_response(
            &prepared.invite,
            200,
            "OK",
            PHONE_TAG,
            &format!("sip:callee@{PHONE}"),
            Some(PHONE_SDP),
        ),
    );
    let sent = drain(&dispatcher.udp);
    assert!(
        sent.iter().any(|frame| frame.is(Method::Ack)),
        "the 2xx is ACKed: {sent:?}"
    );
    let TestDispatcher { state, udp } = dispatcher;
    let shared = Shared {
        state: Arc::new(state),
        udp,
    };
    (shared, prepared)
}

/// The phone's `method` on the dialog siphon's INVITE formed: its From is the
/// INVITE's To with the phone's tag, its To the INVITE's From.
fn phone_request(invite: &SipMessage, method: &str, sdp: Option<&str>) -> SipMessage {
    let header = |name: &str| invite.headers.get(name).cloned().expect("a header");
    let (content, length) = match sdp {
        Some(sdp) => ("Content-Type: application/sdp\r\n", sdp.len()),
        None => ("", 0),
    };
    let raw = format!(
        concat!(
            "{method} sip:server@192.0.2.1:5060 SIP/2.0\r\n",
            "Via: SIP/2.0/UDP {phone};branch=z9hG4bK-phone-{lower}\r\n",
            "Max-Forwards: 70\r\n",
            "From: {to};tag={tag}\r\n",
            "To: {from}\r\n",
            "Call-ID: {call_id}\r\n",
            "CSeq: 7 {method}\r\n",
            "Contact: <sip:callee@{phone}>\r\n",
            "{content}",
            "Content-Length: {length}\r\n",
            "\r\n",
            "{body}",
        ),
        method = method,
        lower = method.to_ascii_lowercase(),
        phone = PHONE,
        to = header("To"),
        tag = PHONE_TAG,
        from = header("From"),
        call_id = header("Call-ID"),
        content = content,
        length = length,
        body = sdp.unwrap_or_default(),
    );
    crate::sip::parser::parse_sip_message_bytes(raw.as_bytes()).expect("the request parses")
}

/// `request` arrives from the phone at the dispatcher's request path.
fn phone_sends_request(state: &Arc<DispatcherState>, request: SipMessage) {
    let method = request
        .method()
        .map(|method| method.as_str().to_string())
        .expect("a request");
    let arrived = InboundMessage {
        client_transport: None,
        connection_id: ConnectionId::default(),
        transport: Transport::Udp,
        local_addr: socket("192.0.2.1:5060"),
        remote_addr: socket(PHONE),
        data: Bytes::from(request.to_bytes()),
    };
    tokio::task::block_in_place(|| super::request::handle_request(arrived, request, method, state));
}

/// The final response the phone got to its `method`.
fn final_to_phone(sent: &[Sent], method: &str) -> u16 {
    sent.iter()
        .filter(|frame| frame.destination == socket(PHONE))
        .filter(|frame| {
            frame
                .message
                .headers
                .cseq()
                .is_some_and(|cseq| cseq.trim_end().ends_with(method))
        })
        .filter_map(|frame| frame.message.status_code())
        .find(|code| *code >= 200)
        .unwrap_or_else(|| panic!("the phone's {method} is answered: {sent:?}"))
}

/// The phone hangs up an originated call on a dispatcher with no B2BUA
/// handlers: siphon, the UAS of that dialog, answers `200` and lets the call go.
#[tokio::test(flavor = "multi_thread")]
async fn the_phones_bye_on_an_originate_only_deployment_ends_the_call() {
    let (dispatcher, prepared) = answered_on(test_dispatcher());
    let sip_call_id = prepared.sip_call_id.clone();
    assert!(
        dispatcher
            .state
            .call_actors
            .find_by_sip_call_id(&sip_call_id)
            .is_some(),
        "positive control: the answered call is tracked"
    );

    phone_sends_request(
        &dispatcher.state,
        phone_request(&prepared.invite, "BYE", None),
    );

    assert_eq!(final_to_phone(&drain(&dispatcher.udp), "BYE"), 200);
    assert!(
        dispatcher
            .state
            .call_actors
            .find_by_sip_call_id(&sip_call_id)
            .is_none(),
        "the call is released once the phone has hung up"
    );
}

/// Every in-dialog request the phone may send on an originated call is
/// answered on an originate-only deployment exactly as it is in B2BUA mode.
#[tokio::test(flavor = "multi_thread")]
async fn in_dialog_requests_on_an_originate_only_deployment_are_answered_as_in_b2bua_mode() {
    let cases: [(&str, Option<&str>); 4] = [
        ("INVITE", Some(PHONE_SDP)),
        ("UPDATE", Some(PHONE_SDP)),
        ("INFO", None),
        ("BYE", None),
    ];
    for (method, body) in cases {
        let answer = |dispatcher: TestDispatcher| {
            let (dispatcher, prepared) = answered_on(dispatcher);
            phone_sends_request(
                &dispatcher.state,
                phone_request(&prepared.invite, method, body),
            );
            final_to_phone(&drain(&dispatcher.udp), method)
        };
        let in_b2bua_mode = answer(test_dispatcher_with_script(B2BUA_MODE));
        let originate_only = answer(test_dispatcher());
        assert_eq!(
            originate_only, in_b2bua_mode,
            "the phone's {method} on an originate-only deployment"
        );
        assert_ne!(originate_only, 481, "the {method} matched its dialog");
    }
}
