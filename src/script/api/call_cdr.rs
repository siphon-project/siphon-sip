//! The Rust-side CDR accessors of a B2BUA [`PyCall`], which `cdr.write(call)`
//! reads. Split from `call.rs` to keep that file inside its size budget.

use super::*;

impl PyCall {
    // --- CDR helper accessors (Rust-side, no PyResult) ---
    //
    // Mirror the `cdr_*` accessors on `PyRequest` so `cdr.write(call)` from a
    // B2BUA handler produces the same record shape as `cdr.write(request)` from
    // a proxy handler.  The B2BUA `Call` is always driven by the A-leg INVITE,
    // so `cdr_method()` is INVITE and the URIs/Call-ID come off that INVITE.

    /// SIP method string for CDR (always INVITE for a B2BUA call).
    pub fn cdr_method(&self) -> String {
        let message = match self.message.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                tracing::warn!("lock poisoned in cdr_method, using poisoned guard");
                poisoned.into_inner()
            }
        };
        match &message.start_line {
            crate::sip::message::StartLine::Request(request_line) => {
                request_line.method.as_str().to_string()
            }
            _ => "INVITE".to_string(),
        }
    }

    /// Call-ID for CDR.
    pub fn cdr_call_id(&self) -> String {
        let message = match self.message.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                tracing::warn!("lock poisoned in cdr_call_id, using poisoned guard");
                poisoned.into_inner()
            }
        };
        message.headers.call_id().cloned().unwrap_or_default()
    }

    /// From URI string for CDR.
    pub fn cdr_from_uri(&self) -> String {
        let message = match self.message.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                tracing::warn!("lock poisoned in cdr_from_uri, using poisoned guard");
                poisoned.into_inner()
            }
        };
        message
            .headers
            .from()
            .and_then(|v| crate::sip::headers::nameaddr::NameAddr::parse(v).ok())
            .map(|na| na.uri.to_string())
            .unwrap_or_default()
    }

    /// To URI string for CDR.
    pub fn cdr_to_uri(&self) -> String {
        let message = match self.message.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                tracing::warn!("lock poisoned in cdr_to_uri, using poisoned guard");
                poisoned.into_inner()
            }
        };
        message
            .headers
            .to()
            .and_then(|v| crate::sip::headers::nameaddr::NameAddr::parse(v).ok())
            .map(|na| na.uri.to_string())
            .unwrap_or_default()
    }

    /// Request-URI string for CDR.
    pub fn cdr_ruri(&self) -> String {
        let message = match self.message.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                tracing::warn!("lock poisoned in cdr_ruri, using poisoned guard");
                poisoned.into_inner()
            }
        };
        match &message.start_line {
            crate::sip::message::StartLine::Request(request_line) => {
                request_line.request_uri.to_string()
            }
            _ => String::new(),
        }
    }

    /// Source IP for CDR.
    pub fn cdr_source_ip(&self) -> String {
        self.source_ip.clone()
    }

    /// Transport name for CDR (the A-leg's arrival transport).
    pub fn cdr_transport(&self) -> String {
        self.transport_name.clone()
    }

    /// Candidate `cdr_sessions` key for this call's auto-emit CDR.
    ///
    /// A B2BUA call is tracked under its internal call UUID (both legs carry
    /// different Call-IDs and resolve to one record), which is exactly what
    /// `call.id` exposes.
    pub fn cdr_session_key_candidates(&self) -> Vec<String> {
        vec![self.id.clone()]
    }

    /// Candidate Rf-session storage keys for the CDR auto-stamp lookup.
    ///
    /// Mirrors [`PyRequest::cdr_rf_dialog_key_candidates`](super::request::PyRequest)
    /// so a `cdr.write(call)` from a B2BUA handler is annotated with the same
    /// `rf_session_id` / `rf_result_code` the proxy path stamps.
    ///
    /// The B2BUA record itself is keyed on the internal call UUID
    /// (`rf_b2bua_key`), so that is offered first; the dialog-derived
    /// candidates follow for a call whose Rf record was opened on the proxy
    /// path (an AS leg, a call that changed mode mid-flight).
    pub fn cdr_rf_dialog_key_candidates(&self) -> Vec<String> {
        let message = match self.message.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                tracing::warn!(
                    "lock poisoned in cdr_rf_dialog_key_candidates, using poisoned guard"
                );
                poisoned.into_inner()
            }
        };
        let icid = message
            .headers
            .get("P-Charging-Vector")
            .and_then(|v| crate::sip::headers::charging::ChargingVector::parse(v).icid);
        let call_id = message.headers.call_id();
        let from_tag = message
            .headers
            .from()
            .and_then(|v| crate::sip::headers::nameaddr::NameAddr::parse(v).ok())
            .and_then(|na| na.tag);
        let to_tag = message
            .headers
            .to()
            .and_then(|v| crate::sip::headers::nameaddr::NameAddr::parse(v).ok())
            .and_then(|na| na.tag);

        let mut keys = vec![crate::diameter::rf_service::rf_b2bua_key(&self.id)];
        keys.extend(crate::diameter::rf_service::rf_lookup_candidates(
            icid.as_deref(),
            call_id.map(|s| s.as_str()),
            from_tag.as_deref(),
            to_tag.as_deref(),
        ));
        keys
    }
}
