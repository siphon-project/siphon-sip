//! Phone calls that ride a WebRTC app's data-only call.
//!
//! An app reaches siphon over a data-only engine call (`answer_local` on its
//! HTTPS offer). Each phone call it then makes or takes is an engine call of
//! its own whose app side borrows that call's ICE session and DTLS association
//! (RFC 8843 bundling, RFC 8841): its `offer` and `answer` must name the
//! data-only call and go to the engine instance that holds it. The app-client
//! adapter binds the phone call's Call-ID here before the call reaches the
//! B2BUA, so every media path (script or control plane) carries the
//! association without knowing about apps.

use dashmap::DashMap;
use siphon_rtp_proto::{Association, AssociationSide};

/// The data-only call a phone call borrows its app side from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppAssociation {
    /// The engine `call_id` of the app's data-only call.
    pub data_call_id: String,
    /// The `from_tag` the data-only call was made with.
    pub data_from_tag: String,
    /// The tag of the phone call's app side: an `offer` or `answer` made with
    /// it as `from_tag` is the app's (`near`); with any other, the far party's
    /// side is offering, so the app is the answerer (`far`).
    pub app_tag: String,
}

/// Who is told, with the phone call's `call_id`, when its binding goes: the
/// phone call was deleted, so the data-only call's shared transport is the
/// app's alone again.
pub type ReleaseNotice = flume::Sender<String>;

/// One phone call's binding: the data call it borrows from, who hears when it
/// goes, and the engine calls that carry it.
#[derive(Debug)]
struct Binding {
    association: AppAssociation,
    on_release: Option<ReleaseNotice>,
    /// Engine call-ids the app's side was offered or answered on. The phone
    /// call is over for the data call when the last of them is deleted.
    holders: Vec<String>,
}

/// Phone calls bound to a data-only call, by the phone call's SIP Call-ID.
///
/// The app-client adapter binds under the SIP Call-ID, which is also the
/// engine call-id of a call anchored in answer mode. A controller that anchors
/// the call itself (a `dial` with a media profile, a bridge, an early leg
/// offer) mints an engine call-id of its own and stamps the command with the
/// SIP dialog it speaks for; such an engine call is followed to the binding
/// through that stamp and remembered as an alias, so its later commands and its
/// delete find the binding by engine call-id alone.
#[derive(Debug, Default)]
pub(crate) struct AppAssociations {
    by_call: DashMap<String, Binding>,
    /// Minted engine call-id → the SIP Call-ID it is bound under.
    aliases: DashMap<String, String>,
}

impl AppAssociations {
    /// Bind the phone call `call_id` to an app's data-only call, replacing an
    /// earlier binding of the same call. `on_release` hears when it goes.
    pub(crate) fn bind(
        &self,
        call_id: &str,
        association: AppAssociation,
        on_release: Option<ReleaseNotice>,
    ) {
        let replaced = self.by_call.insert(
            call_id.to_owned(),
            Binding {
                association,
                on_release,
                holders: Vec::new(),
            },
        );
        if let Some(replaced) = replaced {
            self.forget_aliases(call_id, &replaced.holders);
        }
    }

    /// Forget the binding of `call_id` and every engine call aliased to it,
    /// telling whoever asked to hear; whether there was one.
    pub(crate) fn unbind(&self, call_id: &str) -> bool {
        let Some((_, binding)) = self.by_call.remove(call_id) else {
            return false;
        };
        self.forget_aliases(call_id, &binding.holders);
        if let Some(on_release) = binding.on_release {
            // A listener that has gone has nothing left to wait for.
            let _ = on_release.send(call_id.to_owned());
        }
        true
    }

    fn forget_aliases(&self, call_id: &str, holders: &[String]) {
        for holder in holders.iter().filter(|holder| holder.as_str() != call_id) {
            self.aliases
                .remove_if(holder, |_, bound| bound.as_str() == call_id);
        }
    }

    /// The SIP Call-ID of the binding an `offer` or `answer` on the engine
    /// call `call_id`, stamped with `sip_call_id`, speaks for: the engine
    /// call's own binding, the one it was aliased to, else the binding of the
    /// dialog the command is stamped with, else that of `peer_dialog`, the
    /// other dialog of a pair whose offer the stamped one makes (a bridge
    /// offering the app's call the anchor's media). A command for no bound
    /// dialog carries no association.
    pub(crate) fn resolve(
        &self,
        call_id: &str,
        sip_call_id: Option<&str>,
        peer_dialog: Option<&str>,
    ) -> Option<String> {
        if self.by_call.contains_key(call_id) {
            return Some(call_id.to_owned());
        }
        if let Some(bound) = self.aliases.get(call_id) {
            return Some(bound.clone());
        }
        [sip_call_id, peer_dialog]
            .into_iter()
            .flatten()
            .find(|dialog| self.by_call.contains_key(*dialog))
            .map(str::to_owned)
    }

    /// Record that the engine call `call_id` now carries the binding `bound`
    /// (a command on it was accepted).
    pub(crate) fn hold(&self, bound: &str, call_id: &str) {
        {
            let Some(mut binding) = self.by_call.get_mut(bound) else {
                return;
            };
            if binding.holders.iter().any(|holder| holder == call_id) {
                return;
            }
            binding.holders.push(call_id.to_owned());
        }
        if bound != call_id {
            self.aliases.insert(call_id.to_owned(), bound.to_owned());
        }
    }

    /// The engine call `call_id` was deleted. The binding it carried goes with
    /// the last engine call that carried it, or with the phone call's own
    /// engine call-id when none ever did; whether a binding went.
    pub(crate) fn release_engine_call(&self, call_id: &str) -> bool {
        let bound = match self.aliases.remove(call_id) {
            Some((_, bound)) => bound,
            None => call_id.to_owned(),
        };
        let last = {
            let Some(mut binding) = self.by_call.get_mut(&bound) else {
                return false;
            };
            let carried = binding.holders.iter().any(|holder| holder == call_id);
            binding.holders.retain(|holder| holder != call_id);
            // An alias that was never accepted carries nothing; the phone
            // call's own id ends a binding no engine call ever carried.
            binding.holders.is_empty() && (carried || bound == call_id)
        };
        last && self.unbind(&bound)
    }

    /// The data-only call the binding `bound` names, if any.
    pub(crate) fn data_call(&self, bound: &str) -> Option<String> {
        self.by_call
            .get(bound)
            .map(|binding| binding.association.data_call_id.clone())
    }

    /// The `association` a command made with `from_tag` on an engine call
    /// carrying the binding `bound` names: none for a call no app is on.
    pub(crate) fn for_command(&self, bound: &str, from_tag: &str) -> Option<Association> {
        let entry = self.by_call.get(bound)?;
        let binding = &entry.association;
        Some(Association {
            call_id: binding.data_call_id.clone(),
            from_tag: binding.data_from_tag.clone(),
            side: if binding.app_tag == from_tag {
                AssociationSide::Near
            } else {
                AssociationSide::Far
            },
        })
    }

    /// How many phone calls are bound.
    pub(crate) fn len(&self) -> usize {
        self.by_call.len()
    }

    /// How many minted engine calls are aliased to a binding.
    pub(crate) fn aliases(&self) -> usize {
        self.aliases.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn binding() -> AppAssociation {
        AppAssociation {
            data_call_id: "data-1".to_owned(),
            data_from_tag: "data-tag".to_owned(),
            app_tag: "app-tag".to_owned(),
        }
    }

    #[test]
    fn a_call_no_app_is_on_carries_no_association() {
        let associations = AppAssociations::default();
        assert_eq!(associations.for_command("phone-1", "app-tag"), None);
        assert_eq!(associations.data_call("phone-1"), None);
    }

    #[test]
    fn the_apps_own_offer_is_the_near_side_of_the_data_call() {
        let associations = AppAssociations::default();
        associations.bind("phone-1", binding(), None);
        assert_eq!(
            associations.for_command("phone-1", "app-tag"),
            Some(Association {
                call_id: "data-1".to_owned(),
                from_tag: "data-tag".to_owned(),
                side: AssociationSide::Near,
            })
        );
    }

    #[test]
    fn a_far_partys_offer_makes_the_app_the_far_side() {
        let associations = AppAssociations::default();
        associations.bind("phone-1", binding(), None);
        let association = associations
            .for_command("phone-1", "desk-tag")
            .expect("bound");
        assert_eq!(association.side, AssociationSide::Far);
        assert_eq!(association.call_id, "data-1");
    }

    #[test]
    fn unbinding_drains_the_store() {
        let associations = AppAssociations::default();
        for call in 0..100 {
            associations.bind(&format!("phone-{call}"), binding(), None);
        }
        assert_eq!(associations.len(), 100);
        for call in 0..100 {
            assert!(associations.unbind(&format!("phone-{call}")));
        }
        assert_eq!(associations.len(), 0);
        assert!(!associations.unbind("phone-0"));
        assert_eq!(associations.for_command("phone-0", "app-tag"), None);
    }

    #[test]
    fn concurrent_binds_and_unbinds_leave_nothing_behind() {
        let associations = std::sync::Arc::new(AppAssociations::default());
        let threads: Vec<_> = (0..8)
            .map(|thread| {
                let associations = associations.clone();
                std::thread::spawn(move || {
                    for call in 0..500 {
                        let id = format!("phone-{thread}-{call}");
                        associations.bind(&id, binding(), None);
                        assert!(associations.for_command(&id, "app-tag").is_some());
                        assert!(associations.unbind(&id));
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().expect("no panic");
        }
        assert_eq!(associations.len(), 0);
    }

    #[test]
    fn unbinding_tells_whoever_asked_once() {
        let associations = AppAssociations::default();
        let (notice, released) = flume::unbounded();
        associations.bind("phone-1", binding(), Some(notice));
        assert!(released.try_recv().is_err(), "nothing released yet");
        assert!(associations.unbind("phone-1"));
        assert_eq!(released.try_recv(), Ok("phone-1".to_owned()));
        assert!(!associations.unbind("phone-1"));
        assert!(released.try_recv().is_err(), "told once");
    }

    #[test]
    fn a_listener_that_has_gone_does_not_stop_the_unbind() {
        let associations = AppAssociations::default();
        let (notice, released) = flume::unbounded();
        associations.bind("phone-1", binding(), Some(notice));
        drop(released);
        assert!(associations.unbind("phone-1"));
        assert_eq!(associations.len(), 0);
    }
}
