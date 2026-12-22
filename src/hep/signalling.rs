//! The HEP side of the Diameter and SBI taps: every message, not only those
//! of captured calls, rendered as a JSON document and queued to the
//! collector. One load of the installed sender and one flag check when the
//! kind is not enabled.

use std::time::SystemTime;

use super::correlation::Kind;
use super::encoder::{IpProtocol, ProtocolType};
use super::{diameter, installed, sbi, HepSender, Packet};
use crate::diameter::wire::{self, Endpoints};
use crate::pcap_spool::http::Exchange;

/// A Diameter message crossed a connection: `outbound` when siphon sent it.
/// Called from every connection's reader and writer and from the CER/CEA
/// handshake.
#[inline]
pub fn tap_diameter(outbound: bool, endpoints: &Endpoints, message: &[u8]) {
    if let Some(sender) = installed().filter(|sender| sender.diameter) {
        sender.capture_diameter(outbound, endpoints, message, SystemTime::now());
    }
}

/// The Diameter session `session_id` is run for the SIP call `sip_call_id`:
/// its packets carry that Call-ID from now until the session ends.
pub fn bind_diameter(session_id: &str, sip_call_id: &str) {
    if let Some(sender) = installed().filter(|sender| sender.diameter) {
        sender
            .correlations
            .bind(Kind::Diameter, session_id, sip_call_id);
    }
}

/// The SBI app session `app_session_id` is run for the SIP call
/// `sip_call_id`.
pub fn bind_sbi(app_session_id: &str, sip_call_id: &str) {
    if let Some(sender) = installed().filter(|sender| sender.sbi) {
        sender
            .correlations
            .bind(Kind::Sbi, app_session_id, sip_call_id);
    }
}

/// The installed sender when it sends SBI, for the exchange helper and the
/// notification listener to copy exchanges to.
#[inline]
pub fn sbi_sender() -> Option<&'static HepSender> {
    installed()
        .map(|sender| &**sender)
        .filter(|sender| sender.sbi)
}

impl HepSender {
    pub(super) fn capture_diameter(
        &self,
        outbound: bool,
        endpoints: &Endpoints,
        message: &[u8],
        at: SystemTime,
    ) {
        let masked = wire::mask_secrets(message);
        let sip_call_id = wire::session_id(&masked)
            .and_then(|session_id| self.correlations.get(Kind::Diameter, session_id));
        let Some(rendered) = diameter::render(&masked, sip_call_id.as_deref()) else {
            return;
        };
        // heplify's key is the Session-Id, or "unknown"; a bound session's
        // is its call's Call-ID, the key a collector joins a call's rows by.
        let correlation_id = sip_call_id
            .as_deref()
            .or(rendered.session_id.as_deref())
            .unwrap_or("unknown");
        let (source, destination) = if outbound {
            (endpoints.local, endpoints.remote)
        } else {
            (endpoints.remote, endpoints.local)
        };
        self.send(Packet {
            source,
            destination,
            ip_protocol: if endpoints.sctp {
                IpProtocol::Sctp
            } else {
                IpProtocol::Tcp
            },
            protocol_type: ProtocolType::Diameter,
            at,
            payload: &rendered.json,
            correlation_id: Some(correlation_id.as_bytes()),
        });
        if rendered.ends_session {
            if let Some(session_id) = &rendered.session_id {
                self.correlations.end(Kind::Diameter, session_id);
            }
        }
    }

    /// Whether this sender sends SBI.
    pub fn sends_sbi(&self) -> bool {
        self.sbi
    }

    /// Send `exchange`: the request, and the response when one came.
    /// `sip_call_id` is the call it is run for when the caller knows it;
    /// `app_session_id` the app session it addresses.
    pub fn capture_sbi(
        &self,
        exchange: &Exchange,
        sip_call_id: Option<&str>,
        app_session_id: Option<&str>,
    ) {
        let app_session_id = app_session_id
            .map(String::from)
            .or_else(|| sbi::created_app_session(exchange));
        let bound = match (sip_call_id, &app_session_id) {
            (None, Some(app_session_id)) => self.correlations.get(Kind::Sbi, app_session_id),
            _ => None,
        };
        let sip_call_id = sip_call_id.or(bound.as_deref());
        let correlation = sbi::Correlation::of(exchange, sip_call_id, app_session_id.as_deref());
        let correlation_id = sip_call_id.or(app_session_id.as_deref());

        let request = sbi::request_document(exchange, &correlation);
        self.send_sbi(
            exchange.client,
            exchange.server,
            exchange.requested_at,
            &request,
            correlation_id,
        );
        if let Some((response, answered_at)) = &exchange.response {
            let document = sbi::response_document(exchange, response, &correlation);
            self.send_sbi(
                exchange.server,
                exchange.client,
                *answered_at,
                &document,
                correlation_id,
            );
            if sbi::ends_app_session(exchange, response.status) {
                if let Some(app_session_id) = &app_session_id {
                    self.correlations.end(Kind::Sbi, app_session_id);
                }
            }
        }
    }

    fn send_sbi(
        &self,
        source: std::net::SocketAddr,
        destination: std::net::SocketAddr,
        at: SystemTime,
        document: &[u8],
        correlation_id: Option<&str>,
    ) {
        self.send(Packet {
            source,
            destination,
            ip_protocol: IpProtocol::Tcp,
            protocol_type: ProtocolType::Sbi,
            at,
            payload: document,
            correlation_id: correlation_id.map(str::as_bytes),
        });
    }
}

#[cfg(test)]
#[path = "signalling_tests.rs"]
mod tests;
