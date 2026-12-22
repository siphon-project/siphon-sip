//! One registered binding of an AoR, chosen by the device it belongs to.
//!
//! A controller that has just pushed a suspended app (RFC 8599) wants to ring
//! that app when it registers again, and not every phone at the AoR. The app
//! names itself by its `+sip.instance` (RFC 5626 §4.1), and by its `reg-id`
//! when it keeps more than one flow, so a `dial`, `accept_refer` or
//! `replace_peer` `{aor}` target may carry `instance` and `reg_id` to ring just
//! that binding.

use crate::registrar::push::normalise_instance;
use crate::registrar::Contact;

/// Which binding of an AoR a target rings: the one whose `+sip.instance`
/// matches (compared as URNs, whatever their quoting or case) and, when given,
/// whose `reg-id` matches, provided it has a flow to ring it over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindingSelector {
    /// The instance, normalised by [`normalise_instance`].
    instance: String,
    reg_id: Option<u32>,
}

impl BindingSelector {
    /// A selector for `instance` (any quoting or case) and `reg_id`.
    pub fn new(instance: &str, reg_id: Option<u32>) -> Self {
        Self {
            instance: normalise_instance(instance),
            reg_id,
        }
    }

    /// Whether `contact` is the binding this selects. A binding with no flow
    /// is never selected: an asleep push binding has nothing to ring it over
    /// until the app registers again, which is what the controller waits for.
    pub fn matches(&self, contact: &Contact) -> bool {
        contact.flow().is_some()
            && contact
                .sip_instance
                .as_deref()
                .is_some_and(|instance| normalise_instance(instance) == self.instance)
            && self
                .reg_id
                .is_none_or(|reg_id| contact.reg_id == Some(reg_id))
    }
}

#[cfg(test)]
#[path = "binding_selector_tests.rs"]
mod tests;
