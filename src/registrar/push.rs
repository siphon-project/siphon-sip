//! RFC 8599 push-notification bindings.
//!
//! A mobile app that its OS suspends closes its connection, and can then only
//! be reached through a push notification (RFC 8599 §1). It says so in its
//! REGISTER: the Contact URI carries `pn-provider`, `pn-prid` and `pn-param`
//! (§4.1.1). When `registrar.push` lists that provider, the binding is a **push
//! binding**: it is granted up to `push.max_expires` instead of the desk-phone
//! `max_expires`, and when its connection closes it is detached and kept
//! (**asleep**, no flow) instead of being removed, so whoever sends the push
//! still finds it. An asleep binding is never sent to: nothing listens on its
//! address until the app wakes and registers again on a new connection, which
//! repoints it.
//!
//! The provider list is read when each question is asked, from the URI the
//! binding was stored with, so nothing about it is persisted: a binding
//! restored after a restart is a push binding exactly when today's config lists
//! its provider.

use std::collections::HashSet;

use super::{is_stream_transport, Aor, Contact, ContactKind, Registrar, RegistrarError};
use crate::sip::uri::SipUri;

/// The RFC 8599 §4.1.1 parameters of a Contact URI, `%XX`-decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushParams {
    /// `pn-provider`: which push notification service (`apns`, `fcm`, ...).
    pub provider: String,
    /// `pn-prid`: the device's registration id at that service.
    pub prid: Option<String>,
    /// `pn-param`: the service-specific parameter (an APNs topic, an FCM
    /// project id, ...).
    pub param: Option<String>,
}

impl PushParams {
    /// The parameters `uri` carries, or `None` when it names no `pn-provider`.
    pub fn of(uri: &SipUri) -> Option<Self> {
        let decoded = |name| {
            uri.get_param(name)
                .filter(|value| !value.is_empty())
                .map(crate::app_client::ua::unescape_user)
        };
        Some(Self {
            provider: decoded("pn-provider")?.to_ascii_lowercase(),
            prid: decoded("pn-prid"),
            param: decoded("pn-param"),
        })
    }
}

impl Contact {
    /// The binding's RFC 8599 parameters, whatever the configured providers.
    pub fn push_params(&self) -> Option<PushParams> {
        PushParams::of(&self.uri)
    }
}

/// `registrar.push`, as the registrar applies it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushPolicy {
    /// The `pn-provider` values this deployment can push through, lowercase.
    pub providers: Vec<String>,
    /// The longest lifetime a push binding is granted.
    pub max_expires: u32,
}

impl PushPolicy {
    /// Whether `provider` is one this deployment pushes through.
    pub fn lists(&self, provider: &str) -> bool {
        self.providers
            .iter()
            .any(|listed| listed.eq_ignore_ascii_case(provider))
    }

    /// The `Feature-Caps` value naming every listed provider (RFC 8599 §5.3.1,
    /// RFC 6809): `*;+sip.pns="apns";+sip.pns="fcm"`.
    pub fn feature_caps(&self) -> String {
        let mut value = String::from("*");
        for provider in &self.providers {
            value.push_str(";+sip.pns=\"");
            value.push_str(provider);
            value.push('"');
        }
        value
    }
}

/// A `+sip.instance` value as RFC 5626 §4.1 compares it: the URN inside the
/// optional double quotes and angle brackets, lowercase (a `urn:uuid` is
/// case-insensitive, RFC 4122 §3).
pub fn normalise_instance(instance: &str) -> String {
    let mut value = instance.trim();
    if let Some(inner) = value
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
    {
        value = inner.trim();
    }
    if let Some(inner) = value
        .strip_prefix('<')
        .and_then(|rest| rest.strip_suffix('>'))
    {
        value = inner.trim();
    }
    value.to_ascii_lowercase()
}

impl Registrar {
    /// Apply `registrar.push`. Call once at startup, before traffic; later
    /// calls are ignored.
    pub fn set_push_policy(&self, policy: PushPolicy) {
        let _ = self.push.set(policy);
    }

    /// The applied `registrar.push`, if one is configured.
    pub fn push_policy(&self) -> Option<&PushPolicy> {
        self.push.get()
    }

    /// Whether `contact` is a push binding: a UE binding whose `pn-provider`
    /// the configured `registrar.push` lists.
    pub fn is_push_binding(&self, contact: &Contact) -> bool {
        contact.kind == ContactKind::Ue && self.is_push_uri(&contact.uri)
    }

    /// Whether a binding of `uri` is a push binding: its `pn-provider` is one
    /// the configured `registrar.push` lists.
    pub fn is_push_uri(&self, uri: &SipUri) -> bool {
        self.push.get().is_some_and(|policy| {
            uri.get_param("pn-provider")
                .is_some_and(|provider| policy.lists(provider))
        })
    }

    /// Whether `contact` is an asleep push binding: one with no flow, that
    /// nothing may be sent to until it registers again.
    pub fn is_asleep(&self, contact: &Contact) -> bool {
        self.push.get().is_some() && contact.flow().is_none() && self.is_push_binding(contact)
    }

    /// The longest lifetime a binding for `uri` is granted: `push.max_expires`
    /// for a push binding, `max_expires` for anything else.
    pub fn max_expires_for(&self, uri: &SipUri) -> u32 {
        match self.push.get() {
            Some(policy) if self.is_push_uri(uri) => policy.max_expires,
            _ => self.config.max_expires,
        }
    }

    /// The cap on what a REGISTER for `uri` is granted: [`max_expires_for`],
    /// except that one which arrived over an IPsec SA (sec-agree) gets
    /// `max_expires` even for a push binding. The SA's hard lifetime follows
    /// the grant, and an IMS UE neither needs days (its binding outlives a
    /// closed flow through the SA) nor keeps its SAs across a wake (it
    /// registers again with fresh ones).
    ///
    /// [`max_expires_for`]: Self::max_expires_for
    pub fn grant_cap(&self, uri: &SipUri, ipsec_protected: bool) -> u32 {
        if ipsec_protected {
            self.config.max_expires
        } else {
            self.max_expires_for(uri)
        }
    }

    /// RFC 8599 §5.2: a REGISTER whose Contact names a push service this
    /// registrar does not support is refused with 555. Only when
    /// `registrar.push` is configured; without it pn-* parameters are opaque.
    pub(crate) fn refuse_unlisted_push_provider(&self, uri: &SipUri) -> Result<(), RegistrarError> {
        let Some(policy) = self.push.get() else {
            return Ok(());
        };
        match uri.get_param("pn-provider") {
            Some(provider) if !provider.is_empty() && !policy.lists(provider) => {
                Err(RegistrarError::PushNotSupported)
            }
            _ => Ok(()),
        }
    }

    /// The URIs of the push bindings among `bindings`, which a closing flow
    /// detaches instead of removing.
    pub fn push_keep_set(&self, bindings: &[(Aor, Contact)]) -> HashSet<String> {
        bindings
            .iter()
            .filter(|(_, contact)| self.is_push_binding(contact))
            .map(|(_, contact)| contact.uri.to_string())
            .collect()
    }

    /// [`close_flow`](Self::close_flow) with every push binding on the flow
    /// detached as well as those in `keep`, and each AoR that had one told
    /// `asleep`. Returns the removed bindings.
    pub fn close_flow_keeping_push(
        &self,
        connection_id: u64,
        mut keep: HashSet<String>,
    ) -> Vec<(Aor, Contact)> {
        let asleep = self.asleep_aors(connection_id);
        keep.extend(asleep.iter().map(|(_, uri)| uri.clone()));
        let removed = self.close_flow(connection_id, &keep);
        self.announce_asleep(asleep);
        removed
    }

    /// Detach only the push bindings on a closed stream flow, leaving every
    /// other binding as it is: what a close does when `registrar.liveness` is
    /// off (nothing else on a closed flow is touched then). Returns how many
    /// went to sleep.
    pub fn detach_push_bindings(&self, connection_id: u64) -> usize {
        let asleep = self.asleep_aors(connection_id);
        let mut detached = 0;
        for aor in asleep.iter().map(|(aor, _)| aor).collect::<HashSet<_>>() {
            let still_attached = {
                let Some(mut entry) = self.bindings.get_mut(aor) else {
                    continue;
                };
                let mut still_attached = false;
                for contact in entry.value_mut().iter_mut() {
                    if !on_flow(contact, connection_id) {
                        continue;
                    }
                    if self.is_push_binding(contact) {
                        contact.inbound_connection_id = None;
                        detached += 1;
                    } else {
                        still_attached = true;
                    }
                }
                still_attached
            };
            if !still_attached {
                self.deindex_connection(connection_id, aor);
            }
        }
        self.announce_asleep(asleep);
        detached
    }

    /// Put the push bindings a restore brought back to sleep: the connection
    /// they were registered on belonged to an earlier process (or another
    /// instance), so they have no flow here until the app registers again. The
    /// bindings this process accepted (`own_epoch`) hold live connections and
    /// are not touched.
    pub(crate) fn sleep_restored_push_bindings(&self, own_epoch: Option<&str>) {
        if self.push.get().is_none() {
            return;
        }
        let mut stale: Vec<(u64, Aor)> = Vec::new();
        for mut entry in self.bindings.iter_mut() {
            let aor = entry.key().clone();
            for contact in entry.value_mut().iter_mut() {
                let accepted_here = matches!(
                    (own_epoch, contact.instance_epoch()),
                    (Some(own), Some(accepted)) if own == accepted
                );
                if accepted_here || !self.is_push_binding(contact) {
                    continue;
                }
                if let Some(id) = contact.inbound_connection_id.take() {
                    if is_stream_transport(contact.source_transport) {
                        stale.push((id, aor.clone()));
                    }
                }
            }
        }
        for (id, aor) in stale {
            self.deindex_connection(id, &aor);
        }
    }

    /// The (AoR, URI) of every push binding on `connection_id`.
    fn asleep_aors(&self, connection_id: u64) -> Vec<(Aor, String)> {
        self.bindings_for_connection(connection_id)
            .into_iter()
            .filter(|(_, contact)| self.is_push_binding(contact))
            .map(|(aor, contact)| (aor, contact.uri.to_string()))
            .collect()
    }

    /// Emit one `Asleep` per AoR in `asleep`.
    fn announce_asleep(&self, asleep: Vec<(Aor, String)>) {
        let mut told: HashSet<Aor> = HashSet::new();
        for (aor, _) in asleep {
            if told.insert(aor.clone()) {
                self.emit_event(super::RegistrationEvent::Asleep { aor });
            }
        }
    }
}

/// Whether `contact` is a stream binding registered on `connection_id`.
fn on_flow(contact: &Contact, connection_id: u64) -> bool {
    contact.inbound_connection_id == Some(connection_id)
        && is_stream_transport(contact.source_transport)
}

#[cfg(test)]
#[path = "push_tests.rs"]
mod tests;
