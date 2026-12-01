//! The Session Recording Server a recording session goes to (RFC 7866).
//!
//! `lawful_intercept.siprec.srs_uri` is parsed once into an [`SrsTarget`]. The
//! URI is kept as written: its host, a name or an IP literal, is the host of
//! the Request-URI of every request in the recording dialog, so an SRS that
//! routes by domain sees its own domain. Where the requests are sent is a
//! separate matter, resolved by the caller per RFC 3263 (a name) or read off
//! the URI (an IP literal), and kept with the session so the ACK and the BYE
//! go where the INVITE went.

use std::net::{IpAddr, SocketAddr};

use crate::sip::parser::parse_uri_complete;
use crate::sip::uri::{strip_ipv6_brackets, Scheme, SipUri};
use crate::transport::Transport;

/// Why an SRS URI cannot be used.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SrsUriError {
    #[error("srs_uri {uri:?} is not a SIP URI: {reason}")]
    Malformed { uri: String, reason: String },
    #[error("srs_uri {0:?} must be a sip: or sips: URI")]
    Scheme(String),
    #[error("SIPREC transport {0:?} is not one of udp, tcp, tls")]
    Transport(String),
}

/// A SIP transport by its name in a URI `transport=` parameter or in
/// `lawful_intercept.siprec.transport`.
pub fn transport_from_name(name: &str) -> Result<Transport, SrsUriError> {
    match name.trim().to_ascii_lowercase().as_str() {
        "udp" => Ok(Transport::Udp),
        "tcp" => Ok(Transport::Tcp),
        "tls" => Ok(Transport::Tls),
        _ => Err(SrsUriError::Transport(name.to_string())),
    }
}

/// The SRS of `lawful_intercept.siprec`, parsed once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SrsTarget {
    /// The URI as configured: the To of every request in the recording dialog.
    pub uri: String,
    /// The user part, kept in the Request-URI.
    pub user: Option<String>,
    /// The host as written, a name or an IP literal.
    pub host: String,
    /// The port as written; `None` leaves it to RFC 3263.
    pub port: Option<u16>,
    /// The URI's `transport=` parameter, else TLS for `sips:`, else the
    /// configured `lawful_intercept.siprec.transport`.
    pub transport: Transport,
    /// A `sips:` URI.
    pub secure: bool,
}

impl SrsTarget {
    /// Parse `srs_uri`; `default_transport` applies when the URI names none.
    pub fn parse(srs_uri: &str, default_transport: Transport) -> Result<Self, SrsUriError> {
        let written = srs_uri.trim();
        let uri = parse_uri_complete(written).map_err(|reason| SrsUriError::Malformed {
            uri: written.to_string(),
            reason,
        })?;
        let secure = match uri.scheme {
            Scheme::Sip => false,
            Scheme::Sips => true,
            _ => return Err(SrsUriError::Scheme(written.to_string())),
        };
        let named = uri
            .params
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("transport"))
            .and_then(|(_, value)| value.as_deref());
        // RFC 3261 §26.2: a sips: URI is reached over TLS whatever it names.
        let transport = match (secure, named) {
            (true, _) => Transport::Tls,
            (false, Some(name)) => transport_from_name(name)?,
            (false, None) => default_transport,
        };
        Ok(Self {
            uri: written.to_string(),
            user: uri.user,
            host: uri.host,
            port: uri.port,
            transport,
            secure,
        })
    }

    /// The URI scheme, as the RFC 3263 resolver takes it.
    pub fn scheme(&self) -> &'static str {
        if self.secure {
            "sips"
        } else {
            "sip"
        }
    }

    /// The transport as it is written in a Via and a `transport=` parameter.
    pub fn transport_name(&self) -> &'static str {
        match self.transport {
            Transport::Tcp => "TCP",
            Transport::Tls => "TLS",
            _ => "UDP",
        }
    }

    /// The address when the host is an IP literal: no DNS to ask.
    pub fn literal_address(&self) -> Option<SocketAddr> {
        let address: IpAddr = strip_ipv6_brackets(&self.host).parse().ok()?;
        let default_port = if self.transport == Transport::Tls {
            5061
        } else {
            5060
        };
        Some(SocketAddr::new(address, self.port.unwrap_or(default_port)))
    }

    /// The name to present and check on a TLS connection: the host, unless it
    /// is an IP literal (RFC 6066 §3 sends no SNI for one).
    pub fn server_name(&self) -> Option<String> {
        (self.transport == Transport::Tls && self.literal_address().is_none())
            .then(|| self.host.clone())
    }

    /// The Request-URI of every request in the recording dialog: the SRS URI
    /// as written, host included, with the transport the requests go over.
    pub fn request_uri(&self) -> SipUri {
        let mut request_uri = SipUri::new(self.host.clone());
        if self.secure {
            request_uri.scheme = Scheme::Sips;
        }
        if let Some(user) = &self.user {
            request_uri = request_uri.with_user(user.clone());
        }
        if let Some(port) = self.port {
            request_uri = request_uri.with_port(port);
        }
        if self.transport != Transport::Udp {
            request_uri = request_uri.with_param(
                "transport".to_string(),
                Some(self.transport_name().to_string()),
            );
        }
        request_uri
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_kept_as_the_host() {
        let target = SrsTarget::parse("sip:srs@recorder.example.com", Transport::Udp).unwrap();
        assert_eq!(target.host, "recorder.example.com");
        assert_eq!(target.user.as_deref(), Some("srs"));
        assert_eq!(target.port, None);
        assert_eq!(target.literal_address(), None);
        assert_eq!(
            target.request_uri().to_string(),
            "sip:srs@recorder.example.com"
        );
    }

    #[test]
    fn the_configured_transport_applies_when_the_uri_names_none() {
        let target = SrsTarget::parse("sip:recorder.example.com", Transport::Tcp).unwrap();
        assert_eq!(target.transport, Transport::Tcp);
        assert_eq!(
            target.request_uri().to_string(),
            "sip:recorder.example.com;transport=TCP"
        );
    }

    #[test]
    fn the_uri_transport_wins_over_the_configured_one() {
        let target =
            SrsTarget::parse("sip:recorder.example.com;transport=udp", Transport::Tcp).unwrap();
        assert_eq!(target.transport, Transport::Udp);
    }

    #[test]
    fn a_sips_uri_is_tls_with_the_host_as_server_name() {
        let target = SrsTarget::parse("sips:recorder.example.com", Transport::Udp).unwrap();
        assert_eq!(target.transport, Transport::Tls);
        assert_eq!(target.scheme(), "sips");
        assert_eq!(
            target.server_name().as_deref(),
            Some("recorder.example.com")
        );
    }

    #[test]
    fn tls_to_a_name_presents_the_name() {
        let target =
            SrsTarget::parse("sip:recorder.example.com;transport=tls", Transport::Udp).unwrap();
        assert_eq!(
            target.server_name().as_deref(),
            Some("recorder.example.com")
        );
    }

    #[test]
    fn an_ip_literal_is_its_own_address() {
        let target = SrsTarget::parse("sip:srs@192.0.2.5:5080", Transport::Udp).unwrap();
        assert_eq!(
            target.literal_address(),
            Some("192.0.2.5:5080".parse().unwrap())
        );
        assert_eq!(target.server_name(), None);
    }

    #[test]
    fn an_ip_literal_without_a_port_takes_the_transport_default() {
        let udp = SrsTarget::parse("sip:192.0.2.5", Transport::Udp).unwrap();
        assert_eq!(
            udp.literal_address(),
            Some("192.0.2.5:5060".parse().unwrap())
        );
        let tls = SrsTarget::parse("sip:192.0.2.5", Transport::Tls).unwrap();
        assert_eq!(
            tls.literal_address(),
            Some("192.0.2.5:5061".parse().unwrap())
        );
        assert_eq!(tls.server_name(), None, "RFC 6066 sends no SNI for an IP");
    }

    #[test]
    fn an_ipv6_literal_is_its_own_address() {
        let target = SrsTarget::parse("sip:[2001:db8::5]:5060", Transport::Udp).unwrap();
        assert_eq!(
            target.literal_address(),
            Some("[2001:db8::5]:5060".parse().unwrap())
        );
    }

    #[test]
    fn a_non_sip_uri_is_refused() {
        assert!(matches!(
            SrsTarget::parse("tel:+15550100", Transport::Udp),
            Err(SrsUriError::Scheme(_)) | Err(SrsUriError::Malformed { .. })
        ));
    }

    #[test]
    fn garbage_is_refused() {
        assert!(matches!(
            SrsTarget::parse("not a uri", Transport::Udp),
            Err(SrsUriError::Malformed { .. })
        ));
    }

    #[test]
    fn an_unknown_transport_is_refused() {
        assert_eq!(
            SrsTarget::parse(
                "sip:recorder.example.com;transport=carrier-pigeon",
                Transport::Udp
            ),
            Err(SrsUriError::Transport("carrier-pigeon".to_string()))
        );
        assert!(transport_from_name("ws").is_err());
        assert_eq!(transport_from_name("TCP"), Ok(Transport::Tcp));
    }
}
