//! Creating a call under an id chosen before the call existed.
//!
//! Lawful interception decides a warranted session on its dialog-forming
//! INVITE, before routing, which is before there is a call to name it by. So it
//! mints the session's id there and the call adopts it. The call's internal id,
//! the key its CDR and Rf records are written under, is then the value every
//! leg's X2/X3 Correlation ID is derived from.

use super::*;

impl CallActorStore {
    /// Create a new call from an A-leg and return the internal call ID.
    ///
    /// `id` is adopted when given and not already a live call's; otherwise the
    /// call gets a fresh one. The collision is not hypothetical: in a spiral the
    /// inbound Call-ID already belongs to another call's B-leg, so the session
    /// it resolves to is that call's, and two calls cannot share one key.
    ///
    /// Registers the A-leg's SIP Call-ID in the registry.
    pub fn create_call_with_id(&self, a_leg: Leg, id: Option<String>) -> String {
        let sip_call_id = a_leg.dialog.call_id.clone();
        let mut call = CallActor::new(a_leg);
        if let Some(id) = id.filter(|id| !self.calls.contains_key(id.as_str())) {
            call.id = id;
        }
        let id = call.id.clone();
        // In the store before it is registered: a mapping to a call that is
        // not in the store is taken for one a finished call left behind.
        self.calls.insert(id.clone(), Box::new(call));
        self.forget_ended_owners(&sip_call_id);
        self.registry
            .register_call_id(&sip_call_id, &id, LegSide::A);
        // The A-leg's Via branch is not registered: the branch index routes
        // responses, and no response is ever addressed to a caller's branch,
        // which the caller minted for its own client transaction. Registering
        // it took the branch over from the call whose B-leg sent the INVITE
        // when that INVITE came back to this node (a spiral), so the 2xx relayed
        // upstream was routed into this call and never reached the dialler.
        id
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::{ConnectionId, Transport};

    fn a_leg(sip_call_id: &str) -> Leg {
        Leg::new_a_leg(
            sip_call_id.into(),
            "caller-tag".into(),
            "z9hG4bK-reserved".into(),
            TransportInfo {
                remote_addr: "192.0.2.10:5060".parse().expect("an address"),
                connection_id: ConnectionId::default(),
                transport: Transport::Udp,
                local_addr: None,
            },
        )
    }

    /// A leg with `branch` on its INVITE, for the spiral tests.
    fn leg_on(sip_call_id: &str, branch: &str) -> Leg {
        Leg::new_a_leg(
            sip_call_id.into(),
            "spiral-tag".into(),
            branch.into(),
            TransportInfo {
                remote_addr: "192.0.2.10:5060".parse().expect("an address"),
                connection_id: ConnectionId::default(),
                transport: Transport::Udp,
                local_addr: None,
            },
        )
    }

    /// A call whose B-leg INVITE came back to this node (a spiral, or an
    /// INVITE siphon sent itself) and opened a second call: that INVITE's top
    /// Via is the B-leg's, so the second call's A-leg has the B-leg's branch.
    /// Returns (dialling call, call the INVITE opened).
    fn spiral(store: &CallActorStore) -> (String, String) {
        let dialling = store.create_call(leg_on("caller@example.com", "z9hG4bK-caller"));
        assert!(store.add_b_leg(&dialling, leg_on("spiral@example.com", "z9hG4bK-spiral")));
        let reached = store.create_call(leg_on("spiral@example.com", "z9hG4bK-spiral"));
        assert_ne!(dialling, reached);
        (dialling, reached)
    }

    /// A response on the B-leg's branch is the dialling call's: it answers the
    /// INVITE that call sent (RFC 3261 §17.1.3 matches a response to its client
    /// transaction by the top Via branch). The call the INVITE reached is its
    /// server side and sends that response; it never receives it. Before, the
    /// second call's A-leg took the branch over, and the 2xx siphon relayed
    /// upstream came back into the second call as a B-leg response it could not
    /// place, so the dialling call never ACKed it.
    #[test]
    fn a_spiral_leaves_the_b_legs_branch_with_the_call_that_dialled() {
        let store = CallActorStore::new();
        let (dialling, _) = spiral(&store);
        assert_eq!(
            store.call_id_for_branch("z9hG4bK-spiral").as_deref(),
            Some(dialling.as_str())
        );
    }

    /// And the call the INVITE reached ending does not take the dialling
    /// call's branch with it.
    #[test]
    fn the_spiralled_call_ending_keeps_the_dialling_calls_branch() {
        let store = CallActorStore::new();
        let (dialling, reached) = spiral(&store);
        store.remove_call(&reached);
        assert_eq!(
            store.call_id_for_branch("z9hG4bK-spiral").as_deref(),
            Some(dialling.as_str())
        );
    }

    /// No response is ever addressed to a caller's branch: the caller minted
    /// it for its own client transaction. Only legs siphon dials are routed.
    #[test]
    fn an_a_legs_branch_routes_no_response() {
        let store = CallActorStore::new();
        store.create_call(leg_on("caller@example.com", "z9hG4bK-caller"));
        assert!(store.call_id_for_branch("z9hG4bK-caller").is_none());
    }

    #[test]
    fn a_reserved_id_is_adopted() {
        let store = CallActorStore::new();
        let id = store.create_call_with_id(a_leg("a@example.com"), Some("session-1".into()));
        assert_eq!(id, "session-1");
        assert!(store.contains_call("session-1"));
        assert_eq!(
            store.find_by_sip_call_id("a@example.com").as_deref(),
            Some("session-1"),
            "the A-leg's Call-ID must resolve to the adopted id"
        );
    }

    #[test]
    fn no_reserved_id_gets_a_fresh_one() {
        let store = CallActorStore::new();
        let first = store.create_call_with_id(a_leg("a@example.com"), None);
        let second = store.create_call(a_leg("b@example.com"));
        assert_ne!(first, second);
        assert!(store.contains_call(&first));
        assert!(store.contains_call(&second));
    }

    #[test]
    fn a_reserved_id_already_in_use_is_not_shared() {
        let store = CallActorStore::new();
        let first = store.create_call_with_id(a_leg("a@example.com"), Some("session-1".into()));
        let second = store.create_call_with_id(a_leg("b@example.com"), Some("session-1".into()));
        assert_eq!(first, "session-1");
        assert_ne!(second, "session-1", "two calls cannot share one key");
        assert_eq!(store.count(), 2);
        assert_eq!(
            store.find_by_sip_call_id("a@example.com").as_deref(),
            Some("session-1"),
            "the first call must keep its id"
        );
    }
}
