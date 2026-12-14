//! The Contact a transfer's new leg presents.
//!
//! A peer that assigns an INVITE to a tenant by the host of its Contact serves
//! a call whose Contact names siphon's advertised address as nobody's. A `dial`
//! target names the host (and user) to present with `contact_host` and
//! `contact_user`; `replace_peer` and a siphon-terminated `accept_refer` take
//! them the same way, for the new leg's INVITE and for the rest of its dialog.

use super::dialog_state_events_tests::{header, wire, Sent};
use super::dialog_state_transfer_tests::{answer, establish, respond, Established};
use super::transfer_route_tests::{accept_held, each_verb, hold_refer};
use super::*;
use crate::script::api::call::ReferMode;

const TENANT_HOST: &str = "tenant-a.example.com";
const TENANT_USER: &str = "trunk-7";

fn presenting(host: Option<&str>, user: Option<&str>) -> ReplacementDial {
    ReplacementDial {
        contact_host: host.map(str::to_string),
        contact_user: user.map(str::to_string),
        ..Default::default()
    }
}

fn contact(message: &SipMessage) -> String {
    header(message, "Contact")
}

/// The Contact the new leg's dialog keeps once it answered: what every request
/// siphon sends on it, and every response it gives, presents.
fn dialog_contact(call: &Established, new_call_id: &str) -> Option<String> {
    let stored = call
        .dispatcher
        .state
        .call_actors
        .get_call(&call.call_id())
        .expect("the call is live");
    std::iter::once(&stored.a_leg)
        .chain(stored.b_legs.iter())
        .find(|leg| leg.dialog.call_id == new_call_id)
        .and_then(|leg| leg.dialog.local_contact.clone())
}

/// The new leg's INVITE presents the named host and user, and its dialog keeps
/// them once the leg answers.
#[tokio::test(flavor = "multi_thread")]
async fn the_new_leg_presents_the_named_contact_host_and_user() {
    each_verb(60000, |verb, call, place| {
        let to_c = place(
            call,
            &presenting(Some(TENANT_HOST), Some(TENANT_USER)),
            None,
        )
        .message;
        let presented = contact(&to_c);
        assert!(
            presented.contains(&format!("sip:{TENANT_USER}@{TENANT_HOST}")),
            "{verb}: {presented}"
        );

        let new_call_id = header(&to_c, "Call-ID");
        respond(
            &call.dispatcher,
            &call.call_id(),
            call.c.1,
            &to_c,
            answer(&to_c, call.c.1, "c-tag"),
        );
        let _ = wire(&call.dispatcher);
        let kept = dialog_contact(call, &new_call_id).expect("the new leg's dialog");
        assert!(
            kept.contains(&format!("sip:{TENANT_USER}@{TENANT_HOST}")),
            "{verb}: {kept}"
        );
    });
}

/// A host alone keeps the Contact userless.
#[tokio::test(flavor = "multi_thread")]
async fn a_host_alone_keeps_the_contact_userless() {
    each_verb(60060, |verb, call, place| {
        let presented = contact(&place(call, &presenting(Some(TENANT_HOST), None), None).message);
        assert!(
            presented.contains(&format!("sip:{TENANT_HOST}")),
            "{verb}: {presented}"
        );
        assert!(!presented.contains('@'), "{verb}: {presented}");
    });
}

/// Positive control: without either the leg presents siphon's advertised
/// Contact, as it did before the arguments were taken.
#[tokio::test(flavor = "multi_thread")]
async fn without_either_the_new_leg_presents_the_advertised_contact() {
    each_verb(60120, |verb, call, place| {
        let presented = contact(&place(call, &ReplacementDial::default(), None).message);
        assert!(!presented.contains(TENANT_HOST), "{verb}: {presented}");
    });
}

/// A registered AoR with several contacts rings each on an INVITE of its own,
/// and every one presents the named host, as a `dial` to an `{aor}` does.
#[tokio::test(flavor = "multi_thread")]
async fn every_contact_an_aor_rings_presents_the_named_host() {
    let call = establish(60180, "terminate");
    let dial = ReplacementDial {
        also: vec![ReplacementContact {
            uri: "sip:phone2@203.0.113.41:5060".to_string(),
            ..Default::default()
        }],
        ..presenting(Some(TENANT_HOST), None)
    };
    let _ = wire(&call.dispatcher);
    tokio::task::block_in_place(|| {
        b2bua_replace_peer_with_state(
            &call.dispatcher.state,
            &call.a_call_id,
            &call.c_uri(),
            None,
            false,
            None,
            None,
            30,
            &dial,
        )
    })
    .expect("the replacement is dialled");
    let invites: Vec<Sent> = wire(&call.dispatcher)
        .into_iter()
        .filter(|sent| sent.message.method() == Some(&Method::Invite))
        .collect();
    assert_eq!(invites.len(), 2);
    for sent in &invites {
        let presented = contact(&sent.message);
        assert!(presented.contains(TENANT_HOST), "{presented}");
    }
}

/// A transfer siphon relays (mode `transparent`) dials nothing, so a Contact
/// host named for the new leg is refused, and the held REFER stays pending.
#[tokio::test(flavor = "multi_thread")]
async fn a_relayed_transfer_refuses_a_contact_host() {
    let call = establish(60240, "terminate");
    hold_refer(&call);
    assert!(accept_held(
        &call,
        Some(ReferMode::Transparent),
        None,
        &presenting(Some(TENANT_HOST), None)
    )
    .is_err());
    assert_eq!(
        accept_held(
            &call,
            Some(ReferMode::Terminate),
            None,
            &presenting(Some(TENANT_HOST), None)
        ),
        Ok(true),
        "still pending, and accepted in a mode that dials"
    );
}
