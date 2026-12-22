//! Transfers that name how their new leg is dialled.
//!
//! [`Call::accept_refer`] and [`Call::replace_peer`] dial a URI and present the
//! identity the call already carried. These are the same two verbs with the
//! rest of what the server takes: a target named by its registered AoR, reached
//! over the flow its phone registered on, and the identity arguments
//! [`Call::dial`] takes. Split from [`sip`](crate::sip), which is at its size
//! budget.
//!
//! Also the transfer the application carries out itself:
//! [`Call::accept_refer_controller`] has the server answer the REFER and dial
//! nothing, and [`Call::complete_refer`] reports how it went.

use serde_json::json;

use siphon_control_proto::sip::{HostedDialog, SipEvent, SipVerb, TransferTimedOutPayload};

use crate::error::ControlError;
use crate::originate::OriginatePrivacy;
use crate::sip::{Call, CallEvent};

/// Who a transfer's new leg is dialled at.
///
/// `#[non_exhaustive]`: a later target form is not a breaking change. Adding
/// [`TransferTarget::UriRouted`] was one for an exhaustive `match`, and so is
/// this attribute for code that wrote one; match with a wildcard arm.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TransferTarget {
    /// A SIP URI, resolved as written.
    Uri(String),
    /// A SIP URI whose new leg's first INVITE carries `route` as its route set,
    /// topmost first, and is sent to the topmost entry unless the
    /// [`TransferDial::next_hop`] pins it. Built by [`TransferTarget::uri_routed`].
    UriRouted {
        /// The URI to dial: the Request-URI.
        uri: String,
        /// The route set, one name-addr Route entry each.
        route: Vec<String>,
    },
    /// A registered address-of-record. The server dials its registered contact
    /// over the flow it registered on and through the Path of its binding —
    /// the only way to reach a phone on TCP, TLS or WebSocket behind NAT.
    ///
    /// Refused `not_found` when nobody is registered at it. One with several
    /// registered contacts rings them all: the first to answer is the party
    /// brought into the call, and the server CANCELs the rest.
    Aor(String),
    /// One registered device of an AoR: only the binding whose `+sip.instance`
    /// is `instance` (and, given `reg_id`, whose `reg-id` is that), over its
    /// own flow. Built by [`TransferTarget::aor_binding`].
    AorBinding {
        /// The registered address-of-record.
        aor: String,
        /// The device's `+sip.instance` (RFC 5626 §4.1), in any quoting.
        instance: String,
        /// With `instance`, only that device's flow of this `reg-id`.
        reg_id: Option<u32>,
    },
}

impl TransferTarget {
    /// A target named by its URI.
    pub fn uri(uri: impl Into<String>) -> Self {
        TransferTarget::Uri(uri.into())
    }

    /// A target named by its URI, whose new leg's INVITE carries `route` as its
    /// route set, topmost first, and is sent to the topmost entry.
    ///
    /// Each entry is one Route value in name-addr form
    /// (`"<sip:scscf.example;lr>"`, RFC 3261 §25.1); the server refuses one that
    /// is not exactly one Route value with `bad_request`. This is how a
    /// controller acting as an IMS application server sends a transfer's new
    /// leg back through the S-CSCF with the Route it was given (TS 24.229
    /// §5.7.5), as [`DialTarget::uri_routed`](crate::sip::DialTarget::uri_routed)
    /// does for a dial. The route set rides the first INVITE only: the leg's own
    /// route set is the 2xx's Record-Route (RFC 3261 §12.1.2). An empty `route`
    /// is [`TransferTarget::Uri`]. A [`TransferTarget::Aor`] cannot carry a route
    /// set, which is why this is a constructor of its own. Not for
    /// `accept_refer` with `mode` `"transparent"`, which dials no leg: the
    /// server refuses it.
    pub fn uri_routed<I, S>(uri: impl Into<String>, route: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        TransferTarget::UriRouted {
            uri: uri.into(),
            route: route.into_iter().map(Into::into).collect(),
        }
    }

    /// A target named by its registered AoR.
    pub fn aor(aor: impl Into<String>) -> Self {
        TransferTarget::Aor(aor.into())
    }

    /// One registered device of an AoR, by its `+sip.instance` and, given,
    /// its `reg-id`: the app a push just woke (RFC 8599), once it has
    /// registered again, and not every phone at the AoR.
    ///
    /// The server compares instances as URNs, whatever their quoting or case.
    /// No matching binding, or one with no flow (an asleep push binding), is
    /// refused `not_found`, as an AoR nobody is registered at is.
    pub fn aor_binding(
        aor: impl Into<String>,
        instance: impl Into<String>,
        reg_id: Option<u32>,
    ) -> Self {
        TransferTarget::AorBinding {
            aor: aor.into(),
            instance: instance.into(),
            reg_id,
        }
    }

    fn to_json(&self) -> serde_json::Value {
        match self {
            TransferTarget::Uri(uri) => json!(uri),
            TransferTarget::UriRouted { uri, route } if route.is_empty() => json!(uri),
            TransferTarget::UriRouted { uri, route } => json!({ "uri": uri, "route": route }),
            TransferTarget::Aor(aor) => json!({ "aor": aor }),
            TransferTarget::AorBinding {
                aor,
                instance,
                reg_id: None,
            } => json!({ "aor": aor, "instance": instance }),
            TransferTarget::AorBinding {
                aor,
                instance,
                reg_id: Some(reg_id),
            } => json!({ "aor": aor, "instance": instance, "reg_id": reg_id }),
        }
    }
}

/// How a transfer's new leg is routed and what it presents.
///
/// Every field is optional; unset, the leg goes where its target resolves and
/// presents the identity the call's own INVITE carried.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TransferDial {
    /// Routing destination when it differs from the target (a trunk, an
    /// outbound proxy). Not for a [`TransferTarget::Aor`], which is reached
    /// over its own flow: the server refuses the two together.
    pub next_hop: Option<String>,
    /// The calling identity to present — the From URI (RFC 3261 §8.1.1.3).
    pub from: Option<String>,
    /// The From display name. An empty one removes the caller's.
    pub from_display: Option<String>,
    /// `P-Asserted-Identity` for a trusted next hop (RFC 3325 §9.1).
    pub p_asserted_identity: Option<String>,
    /// Whether the calling identity may be presented (RFC 3323 §4.1).
    pub privacy: Option<OriginatePrivacy>,
    /// The name of a number policy configured on the server, which decides how
    /// the numbers in the new leg's identity headers are written. Unset, the
    /// server's default for the calls it dials applies. Not together with
    /// [`format`](Self::format): the server refuses the two.
    pub number_policy: Option<String>,
    /// One number format for the new leg's identity headers, in place of a
    /// named policy: `"e164"`, `"plain"`, `"international"` or `"national"`.
    pub format: Option<String>,
    /// Headers for the new leg's INVITE, injected after the header policy.
    pub headers: Vec<(String, String)>,
    /// The host the server presents in its own Contact on the new leg, in
    /// place of the address it advertises, for a peer that assigns the call to
    /// a tenant or account by that host, as
    /// [`DialTarget::contact_host`](crate::sip::DialTarget::contact_host) does
    /// on a dial. Kept for the leg's dialog. A hostname or IP address and
    /// nothing more; anything else is `bad_request`. Every contact a
    /// [`TransferTarget::Aor`] rings presents it. Not for `accept_refer` with
    /// `mode` `"transparent"`, which dials no leg.
    pub contact_host: Option<String>,
    /// The user part of that Contact, which is otherwise userless, for a peer
    /// that keys the account on it. An RFC 3261 `user`; anything else is
    /// `bad_request`.
    pub contact_user: Option<String>,
    /// Whether siphon may send the new party a re-INVITE or UPDATE, as
    /// [`DialTarget::session_modification`](crate::sip::DialTarget::session_modification)
    /// on a dial; `None` leaves it to the gateway group the leg routes to.
    pub session_modification: Option<crate::SessionModification>,
    /// The gateway group the new leg is sent through, as
    /// [`DialTarget::uri_through`](crate::sip::DialTarget::uri_through) on a
    /// dial: a member of it is the next hop and the leg answers its challenges
    /// as that group's account. Not beside [`next_hop`](Self::next_hop), nor
    /// for a [`TransferTarget::Aor`]: the server refuses either with
    /// `bad_request`. A group it does not know is `not_found`, one with every
    /// member down `unavailable`, and the REFER stays pending.
    pub gateway_group: Option<String>,
    /// Digest credentials the new leg answers its challenges with, as
    /// [`DialTarget::credentials`](crate::sip::DialTarget::credentials) on a
    /// dial. Not for a [`TransferTarget::Aor`]: the server refuses it with
    /// `bad_request`.
    pub credentials: Option<crate::Credentials>,
}

impl TransferDial {
    fn insert_into(&self, args: &mut serde_json::Map<String, serde_json::Value>) {
        for (name, value) in [
            ("next_hop", &self.next_hop),
            ("from", &self.from),
            ("from_display", &self.from_display),
            ("p_asserted_identity", &self.p_asserted_identity),
            ("number_policy", &self.number_policy),
            ("format", &self.format),
            ("contact_host", &self.contact_host),
            ("contact_user", &self.contact_user),
            ("gateway_group", &self.gateway_group),
        ] {
            if let Some(value) = value {
                args.insert(name.to_string(), json!(value));
            }
        }
        if let Some(credentials) = &self.credentials {
            args.insert("credentials".to_string(), credentials.to_json());
        }
        if let Some(privacy) = self.privacy {
            args.insert("privacy".to_string(), json!(privacy.as_str()));
        }
        if let Some(setting) = self.session_modification {
            args.insert("session_modification".to_string(), json!(setting.as_str()));
        }
        if !self.headers.is_empty() {
            let headers: serde_json::Map<String, serde_json::Value> = self
                .headers
                .iter()
                .map(|(name, value)| (name.clone(), json!(value)))
                .collect();
            args.insert("headers".to_string(), serde_json::Value::Object(headers));
        }
    }
}

impl Call {
    /// [`Call::accept_refer`], naming who the transfer dials and how.
    ///
    /// `target` overrides the Refer-To; `None` dials what the referrer named.
    /// `dial`'s fields apply to a siphon-terminated transfer, which is the
    /// one that dials a leg: the server refuses them with `mode`
    /// `"transparent"`, which relays the REFER and dials nothing.
    pub async fn accept_refer_dialling(
        &self,
        target: Option<&TransferTarget>,
        mode: Option<&str>,
        profile: Option<&str>,
        dial: &TransferDial,
    ) -> Result<(), ControlError> {
        let mut args = serde_json::Map::new();
        if let Some(target) = target {
            args.insert("target".to_string(), target.to_json());
        }
        if let Some(mode) = mode {
            args.insert("mode".to_string(), json!(mode));
        }
        if let Some(profile) = profile {
            args.insert("profile".to_string(), json!(profile));
        }
        dial.insert_into(&mut args);
        self.sip(SipVerb::AcceptRefer, serde_json::Value::Object(args))
            .await
            .map(drop)
    }

    /// Accept a pending inbound REFER for this application to carry out.
    ///
    /// The server answers `202 Accepted`, sends the referrer the first sipfrag
    /// NOTIFY (`100 Trying`) and dials nothing. Move the parties with the other
    /// verbs — [`Call::bridge`], [`Call::unbridge`], [`Call::replace_peer`],
    /// [`Call::dial`] — and then report with [`Call::complete_refer`].
    ///
    /// `timeout` is how many seconds there are to report in (default 60, at
    /// most 180). Past it the server reports `503` to the referrer itself,
    /// tells this application with [`SipEvent::TransferTimedOut`]
    /// ([`CallEvent::transfer_timed_out`]), and refuses a later
    /// [`Call::complete_refer`]. Until the report, a further REFER on the call
    /// is answered `491 Request Pending`.
    ///
    /// ```no_run
    /// # use siphon_control_client::sip::Call;
    /// # async fn example(call: &Call) -> Result<(), siphon_control_client::ControlError> {
    /// call.accept_refer_controller(Some(30)).await?;
    /// // ... bridge the parties that remain ...
    /// call.complete_refer(200, None).await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn accept_refer_controller(&self, timeout: Option<u32>) -> Result<(), ControlError> {
        self.sip(SipVerb::AcceptRefer, accept_refer_controller_args(timeout))
            .await
            .map(drop)
    }

    /// Report how a transfer accepted with [`Call::accept_refer_controller`]
    /// went.
    ///
    /// The server sends the referrer the sipfrag NOTIFY that ends its
    /// subscription: `code` is the status in it (200-699), a 2xx for a transfer
    /// that succeeded, and `reason` its reason phrase, used as given. Nothing
    /// else happens to the call.
    ///
    /// **Report before releasing the referrer's leg.** The NOTIFY travels on
    /// its dialog, so once that leg is hung up or replaced there is nothing to
    /// send it in, and this resolves to `ControlErrorCode::NotFound`.
    ///
    /// Resolves to [`ControlError::Command`] with
    /// `ControlErrorCode::InvalidState` (`details.reason` is
    /// `no_transfer_pending`) when the call has no such transfer open: already
    /// reported, past its deadline, or its referrer hung up.
    pub async fn complete_refer(
        &self,
        code: u16,
        reason: Option<&str>,
    ) -> Result<(), ControlError> {
        self.sip(SipVerb::CompleteRefer, complete_refer_args(code, reason))
            .await
            .map(drop)
    }

    /// Finish an attended transfer: move the party on the other end of the
    /// consultation call `from` onto this call, in the place of the referrer.
    ///
    /// For a REFER whose `Replaces` named a call this server hosts and that was
    /// accepted with [`Call::accept_refer_controller`]. `from` is the
    /// `replaces.local` of the `TransferRequested` event
    /// ([`HostedDialog`]): the referrer's own dialog on the consultation call.
    /// The server re-INVITEs the *other* party of that call (the colleague)
    /// onto this call's media and, once it answers, puts it where the referrer
    /// was. The reply says the re-INVITE is on the wire; wait for
    /// `PeerReplaced` (`origin` `"adopt"`, [`CallEvent::peer_replaced`]) or
    /// `ReplaceFailed`, then report with [`Call::complete_refer`] and hang up
    /// the consultation call. Neither of the referrer's dialogs is hung up for
    /// you: it BYEs its dialog here itself after the final NOTIFY.
    ///
    /// Resolves to [`ControlError::Command`] with `invalid_state` and a
    /// `details.token` (`replaces-not-referrers`, `early-only`,
    /// `no-attended-transfer`, `not-the-replaced-dialog`, `not-answered`,
    /// `busy`, `media-refused`, `unanchored`) when the calls are not in a state
    /// it can act on, `not_found` for a call that is not there and `forbidden`
    /// for another app's.
    pub async fn adopt_peer(&self, from: &HostedDialog) -> Result<serde_json::Value, ControlError> {
        self.sip(SipVerb::AdoptPeer, adopt_peer_args(from)).await
    }

    /// [`Call::replace_peer`], naming who the replacement dials and how.
    pub async fn replace_peer_dialling(
        &self,
        target: &TransferTarget,
        replace_a_leg: Option<bool>,
        profile: Option<&str>,
        timeout: Option<u32>,
        dial: &TransferDial,
    ) -> Result<serde_json::Value, ControlError> {
        let mut args = serde_json::Map::new();
        args.insert("target".to_string(), target.to_json());
        if let Some(replace_a_leg) = replace_a_leg {
            args.insert("replace_a_leg".to_string(), json!(replace_a_leg));
        }
        if let Some(profile) = profile {
            args.insert("profile".to_string(), json!(profile));
        }
        if let Some(timeout) = timeout {
            args.insert("timeout".to_string(), json!(timeout));
        }
        dial.insert_into(&mut args);
        self.sip(SipVerb::ReplacePeer, serde_json::Value::Object(args))
            .await
    }
}

impl CallEvent {
    /// The typed [`TransferTimedOutPayload`] when this is a
    /// [`SipEvent::TransferTimedOut`] event, else `None`.
    ///
    /// A transfer accepted with [`Call::accept_refer_controller`] passed its
    /// deadline with no [`Call::complete_refer`]: the server has told the
    /// referrer the transfer failed, and there is nothing left to report on.
    pub fn transfer_timed_out(&self) -> Option<TransferTimedOutPayload> {
        if self.kind != SipEvent::TransferTimedOut {
            return None;
        }
        serde_json::from_value(self.payload.clone()).ok()
    }
}

/// The `accept_refer` arguments of a transfer the application carries out:
/// the mode, and the timeout only when one is given, so the server's default
/// applies otherwise.
fn accept_refer_controller_args(timeout: Option<u32>) -> serde_json::Value {
    match timeout {
        Some(timeout) => json!({ "mode": "controller", "timeout": timeout }),
        None => json!({ "mode": "controller" }),
    }
}

/// The `complete_refer` arguments: the reason only when one is given, so the
/// server's phrase for the status applies otherwise.
fn complete_refer_args(code: u16, reason: Option<&str>) -> serde_json::Value {
    match reason {
        Some(reason) => json!({ "code": code, "reason": reason }),
        None => json!({ "code": code }),
    }
}

/// The `adopt_peer` arguments: the dialog named by the pair `TransferRequested`
/// reported, and nothing else of it.
fn adopt_peer_args(from: &HostedDialog) -> serde_json::Value {
    json!({ "from": { "call_actor_id": from.call_actor_id, "leg": from.leg } })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_adoption_names_the_dialog_by_call_and_leg_only() {
        let hosted = HostedDialog {
            call_actor_id: "call-3".to_string(),
            channel: Some("ch3".to_string()),
            leg: "b".to_string(),
            bridged_with: Some("ch4".to_string()),
            peer: None,
        };
        assert_eq!(
            adopt_peer_args(&hosted),
            json!({ "from": { "call_actor_id": "call-3", "leg": "b" } })
        );
    }

    #[test]
    fn a_controller_accept_names_its_mode_and_only_a_given_timeout() {
        assert_eq!(
            accept_refer_controller_args(None),
            json!({ "mode": "controller" })
        );
        assert_eq!(
            accept_refer_controller_args(Some(90)),
            json!({ "mode": "controller", "timeout": 90 })
        );
    }

    #[test]
    fn a_missed_report_deadline_parses_from_its_frame() {
        let frame = |event: &str, payload: serde_json::Value| {
            let frame = siphon_control_proto::EventFrame::new(
                event,
                "ch1",
                "ivr-app",
                "call-uuid",
                "sip@host",
                payload,
            );
            CallEvent {
                kind: frame.sip_kind(),
                payload: frame.payload.clone(),
                frame,
            }
        };
        let timed_out = frame(
            "TransferTimedOut",
            json!({ "reason": "timeout", "code": 503, "referrer_leg": "a" }),
        );
        assert_eq!(timed_out.kind, SipEvent::TransferTimedOut);
        let payload = timed_out.transfer_timed_out().expect("timeout payload");
        assert_eq!(payload.reason, "timeout");
        assert_eq!(payload.code, Some(503));
        assert_eq!(payload.referrer_leg.as_deref(), Some("a"));
        // An outbound REFER's verdict is another event altogether.
        assert!(timed_out.transfer_outcome().is_none());
        assert!(!timed_out.is_transfer_final());
        let other = frame(
            "TransferRequested",
            json!({ "refer_to": "sip:x@example.com" }),
        );
        assert!(other.transfer_timed_out().is_none());
    }

    #[test]
    fn a_report_names_its_status_and_only_a_given_reason() {
        assert_eq!(complete_refer_args(200, None), json!({ "code": 200 }));
        assert_eq!(
            complete_refer_args(486, Some("Busy Here")),
            json!({ "code": 486, "reason": "Busy Here" })
        );
    }

    fn args_of(dial: &TransferDial) -> serde_json::Value {
        let mut args = serde_json::Map::new();
        dial.insert_into(&mut args);
        serde_json::Value::Object(args)
    }

    #[test]
    fn a_target_is_a_uri_string_or_an_aor_object() {
        assert_eq!(
            TransferTarget::uri("sip:204@198.51.100.7").to_json(),
            json!("sip:204@198.51.100.7")
        );
        assert_eq!(
            TransferTarget::aor("sip:204@example.com").to_json(),
            json!({ "aor": "sip:204@example.com" })
        );
    }

    /// One device of an AoR is the `{aor, instance, reg_id?}` object the
    /// server reads, `reg_id` only when given.
    #[test]
    fn a_binding_target_names_its_instance_and_reg_id() {
        let instance = "<urn:uuid:f81d4fae-7dec-11d0-a765-00a0c91e6bf6>";
        assert_eq!(
            TransferTarget::aor_binding("sip:204@example.com", instance, Some(2)).to_json(),
            json!({ "aor": "sip:204@example.com", "instance": instance, "reg_id": 2 })
        );
        assert_eq!(
            TransferTarget::aor_binding("sip:204@example.com", instance, None).to_json(),
            json!({ "aor": "sip:204@example.com", "instance": instance })
        );
    }

    /// A routed URI target is the `{uri, route}` object the server reads, the
    /// route set in the order given; none is a bare URI, as for a dial.
    #[test]
    fn a_routed_uri_target_is_a_uri_object_with_its_route_set() {
        assert_eq!(
            TransferTarget::uri_routed(
                "sip:+15550100@ims.example.test",
                [
                    "<sip:term@scscf.example.test;lr;odi=4f1c>",
                    "<sip:edge.example.test;lr>"
                ],
            )
            .to_json(),
            json!({
                "uri": "sip:+15550100@ims.example.test",
                "route": ["<sip:term@scscf.example.test;lr;odi=4f1c>", "<sip:edge.example.test;lr>"],
            })
        );
        assert_eq!(
            TransferTarget::uri_routed("sip:+15550100@ims.example.test", Vec::<String>::new())
                .to_json(),
            json!("sip:+15550100@ims.example.test")
        );
    }

    #[test]
    fn only_what_is_named_goes_on_the_wire() {
        assert_eq!(args_of(&TransferDial::default()), json!({}));
        let dial = TransferDial {
            next_hop: Some("sip:edge.example.com".to_string()),
            from: Some("sip:+15550100000@trunk.example.com".to_string()),
            from_display: Some(String::new()),
            p_asserted_identity: Some("sip:+15550100000@trunk.example.com".to_string()),
            privacy: Some(OriginatePrivacy::Restricted),
            number_policy: None,
            format: None,
            headers: vec![("X-Account".to_string(), "main".to_string())],
            contact_host: None,
            contact_user: None,
            session_modification: Some(crate::SessionModification::Barred),
            gateway_group: None,
            credentials: None,
        };
        assert_eq!(
            args_of(&dial),
            json!({
                "next_hop": "sip:edge.example.com",
                "session_modification": "barred",
                "from": "sip:+15550100000@trunk.example.com",
                "from_display": "",
                "p_asserted_identity": "sip:+15550100000@trunk.example.com",
                "privacy": "restricted",
                "headers": { "X-Account": "main" }
            })
        );
    }

    /// How the new leg's numbers are written goes out under the names the
    /// server reads: a named policy, or one format.
    #[test]
    fn a_transfer_names_a_number_policy_or_a_format() {
        let named = TransferDial {
            number_policy: Some("carrier_e164".to_string()),
            ..Default::default()
        };
        assert_eq!(args_of(&named), json!({ "number_policy": "carrier_e164" }));
        let inline = TransferDial {
            format: Some("national".to_string()),
            ..Default::default()
        };
        assert_eq!(args_of(&inline), json!({ "format": "national" }));
    }

    /// The new leg's credentials go out as the object the server reads, at the
    /// top level of the verb's arguments, and `Debug` never prints the
    /// password.
    #[test]
    fn a_transfer_carries_the_new_legs_credentials() {
        let dial = TransferDial {
            credentials: Some(
                crate::Credentials::new("org-7", "leg-secret").realm("carrier.example"),
            ),
            ..Default::default()
        };
        assert_eq!(
            args_of(&dial),
            json!({ "credentials": {"username": "org-7", "password": "leg-secret", "realm": "carrier.example"} })
        );
        assert!(!format!("{dial:?}").contains("leg-secret"));
    }

    /// The gateway group the new leg goes through goes out under the name the
    /// server reads, at the top level of the verb's arguments.
    #[test]
    fn a_transfer_names_the_gateway_group_its_new_leg_goes_through() {
        let through = TransferDial {
            gateway_group: Some("trunk-b".to_string()),
            ..Default::default()
        };
        assert_eq!(args_of(&through), json!({ "gateway_group": "trunk-b" }));
    }

    /// The Contact host and user of the new leg go out under the names the
    /// server reads, at the top level of the verb's arguments.
    #[test]
    fn a_transfer_names_the_contact_host_and_user_of_its_new_leg() {
        let presenting = TransferDial {
            contact_host: Some("tenant-a.example.com".to_string()),
            contact_user: Some("trunk-7".to_string()),
            ..Default::default()
        };
        assert_eq!(
            args_of(&presenting),
            json!({ "contact_host": "tenant-a.example.com", "contact_user": "trunk-7" })
        );
    }
}
