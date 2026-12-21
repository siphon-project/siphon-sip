//! A leg sent through the gateway group its placer names.
//!
//! A `dial` target, an `originate`, a transfer's new leg or a script's
//! `call.dial()` can name the gateway group it goes through instead of the host
//! it goes to. A member of the group is the leg's next hop, chosen as an LCR
//! route's member is ([`crate::gateway::group_member`]), and the leg records the
//! group so a challenge on it is answered with that group's credentials alone
//! ([`crate::b2bua::leg_auth::LegAuth`]). A group that is unknown, or that has
//! no member able to take a call, never falls back to the host of the dialled
//! URI: that would put the call on the wire to a number's domain with nothing
//! to answer its challenge. The leg is refused, or, in a dial with other
//! targets that can ring, skipped.

use crate::b2bua::leg_auth::LegAuth;
use crate::dispatcher::*;
use crate::gateway::group_member::{self, GroupMemberRefusal};

/// Refuse a dial before a branch rings when a target names a group that is not
/// configured (`not_found`), or when every target names a group and none of
/// them has a member up (`unavailable`): nothing could ring. A target whose
/// group is down beside one that can ring is not refused here: its member is
/// chosen when it is placed, which for a sequential dial's later targets is
/// later, and a target with none then is skipped as an LCR carrier with no
/// member is.
pub(super) fn check_target_groups(
    targets: &[DialTarget],
    state: &DispatcherState,
) -> Result<(), DialError> {
    let manager = state.gateway.as_deref();
    let mut first_unavailable = None;
    let mut any_can_ring = false;
    for target in targets {
        let Some(group) = target.gateway_group.as_deref() else {
            any_can_ring = true;
            continue;
        };
        match group_member::check_member_available(manager, group) {
            Ok(()) => any_can_ring = true,
            Err(refusal @ GroupMemberRefusal::Unknown(_)) => {
                return Err(DialError::GatewayGroup(refusal))
            }
            Err(refusal @ GroupMemberRefusal::Unavailable(_)) => {
                first_unavailable.get_or_insert(refusal);
            }
        }
    }
    match first_unavailable {
        Some(refusal) if !any_can_ring => Err(DialError::GatewayGroup(refusal)),
        _ => Ok(()),
    }
}

/// The next hop of a leg sent through `group`: a member selected now.
pub(super) fn group_next_hop(
    group: &str,
    state: &DispatcherState,
) -> Result<String, GroupMemberRefusal> {
    group_member::member_next_hop(state.gateway.as_deref(), group)
}

/// How a leg routed through `group`, if it names one, authenticates: with the
/// `credentials` its placer gave it, else as that group's account and no
/// other's.
pub(super) fn leg_auth(
    group: Option<&str>,
    credentials: Option<&Arc<crate::b2bua::leg_auth::LegCredentials>>,
) -> LegAuth {
    LegAuth::new(group, credentials.cloned())
}

/// Where a branch of a `dial` goes and how it authenticates: through its
/// target's group when it names one, else to its own `next_hop`. `None` when
/// the group had no member by the time the branch was placed; the refusal is
/// logged, naming the group, and nothing is sent.
pub(super) fn branch_route(
    call_id: &str,
    target: &DialTarget,
    state: &DispatcherState,
) -> Option<(Option<String>, LegAuth)> {
    let credentials = target.credentials.as_ref();
    let Some(group) = target.gateway_group.as_deref() else {
        return Some((target.next_hop.clone(), leg_auth(None, credentials)));
    };
    match group_next_hop(group, state) {
        Ok(member) => Some((Some(member), leg_auth(Some(group), credentials))),
        Err(refusal) => {
            warn!(
                call_id = %call_id,
                target = %target.uri,
                group,
                "dial: {refusal} — branch not sent"
            );
            None
        }
    }
}

/// Where a script's `call.dial()` leg goes and how it authenticates: through
/// the `gateway_group` it names, else to its own `next_hop`. `None` when the
/// group had no member by the time the leg was sent (the script checked it
/// when it dialled); the refusal is logged, naming the group.
pub(super) fn script_dial_route(
    call_id: &str,
    next_hop: Option<String>,
    gateway_group: Option<&str>,
    state: &DispatcherState,
) -> Option<(Option<String>, LegAuth)> {
    let Some(group) = gateway_group else {
        return Some((next_hop, LegAuth::default()));
    };
    match group_next_hop(group, state) {
        Ok(member) => Some((Some(member), LegAuth::through_group(group))),
        Err(refusal) => {
            warn!(call_id = %call_id, group, "call.dial(): {refusal} — nothing sent");
            None
        }
    }
}

/// The next hop of a transfer's new leg: the one named, else a member of the
/// gateway group the transfer names, selected now. A transfer names one or the
/// other, never both; with both the named next hop is kept.
pub(super) fn transfer_next_hop(
    next_hop: Option<&str>,
    dial: &ReplacementDial,
    state: &DispatcherState,
) -> Result<Option<String>, GroupMemberRefusal> {
    match (next_hop, dial.gateway_group.as_deref()) {
        (Some(next_hop), _) => Ok(Some(next_hop.to_string())),
        (None, Some(group)) => group_next_hop(group, state).map(Some),
        (None, None) => Ok(None),
    }
}

/// Send an originated leg through the gateway group its route names: a member
/// of it, selected now, is its next hop, and never the host of its URI
/// instead. A leg that names its own next hop keeps it.
pub(super) fn originate_through_group(
    params: &mut OriginateParams,
    route: &OriginateRoute,
    state: &DispatcherState,
) -> Result<(), OriginateError> {
    if let (Some(group), None) = (route.auth.gateway_group.as_deref(), &params.next_hop) {
        params.next_hop = Some(group_next_hop(group, state).map_err(originate_refusal)?);
    }
    Ok(())
}

/// Refuse an originate or an originate group whose leg names a group that
/// could take no leg now, with the code a controller branches on: an unknown
/// group is `not_found`, one with no member `unavailable`.
pub(super) fn originate_refusal(refusal: GroupMemberRefusal) -> OriginateError {
    match refusal {
        GroupMemberRefusal::Unknown(_) => OriginateError::Unroutable(refusal.to_string()),
        GroupMemberRefusal::Unavailable(_) => OriginateError::Unavailable(refusal.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_leg_through_a_group_authenticates_as_it_and_one_through_none_names_none() {
        assert_eq!(
            leg_auth(Some("trunk-b"), None).gateway_group.as_deref(),
            Some("trunk-b")
        );
        assert!(leg_auth(None, None).gateway_group.is_none());
    }

    #[test]
    fn a_leg_given_credentials_keeps_them_beside_its_group() {
        let own = Arc::new(crate::b2bua::leg_auth::LegCredentials::new(
            Arc::new(crate::auth::StoredCredentials {
                username: "org-7".to_string(),
                secret: crate::auth::StoredSecret::Password("p".to_string()),
            }),
            crate::b2bua::leg_auth::CredentialSource::Leg,
        ));
        let auth = leg_auth(Some("trunk-b"), Some(&own));
        assert_eq!(auth.gateway_group.as_deref(), Some("trunk-b"));
        assert_eq!(auth.credentials, Some(own));
    }

    #[test]
    fn an_originate_through_an_unknown_group_is_unroutable_and_one_with_no_member_unavailable() {
        assert_eq!(
            originate_refusal(GroupMemberRefusal::Unknown("trunk-z".to_string())),
            OriginateError::Unroutable("no gateway group named 'trunk-z'".to_string())
        );
        assert_eq!(
            originate_refusal(GroupMemberRefusal::Unavailable("trunk-b".to_string())),
            OriginateError::Unavailable(
                "gateway group 'trunk-b' has no member available".to_string()
            )
        );
    }
}
