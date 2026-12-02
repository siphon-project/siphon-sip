//! The `proxy` of an outbound registrant entry or gateway destination.
//!
//! A carrier's registrar or gateway is often a SIP *domain* with no DNS
//! record of its own: every request has to be sent to the carrier's edge
//! (SBC) host instead, while the Request-URI keeps naming the domain. The
//! `proxy` setting names that host, as a SIP URI
//! (`sip:host[:port][;transport=udp|tcp|tls]`, or `sips:host[:port]`).
//!
//! Only the host, port and transport of the URI are used: it is a next hop,
//! not a request target. A `sips:` URI means TLS (RFC 3261 §19.1.1) and may not
//! be combined with a `transport` parameter naming anything else. The
//! transport parameter wins over the transport of the entry it belongs to;
//! when the URI names none, the entry's own transport applies. (An entry on
//! `transport: tcp` with `proxy: "sip:sbc.example.com"` therefore goes to the
//! proxy over TCP, and one with `proxy: "sip:sbc.example.com;transport=udp"`
//! over UDP whatever the entry says.)

use crate::transport::Transport;

/// A parsed outbound proxy: where requests go, and over what.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundProxy {
    /// Host name or IP literal (IPv6 without brackets).
    pub host: String,
    /// Port: the URI's, else 5061 for TLS and 5060 otherwise.
    pub port: u16,
    /// UDP, TCP or TLS.
    pub transport: Transport,
}

impl OutboundProxy {
    /// Parse `value`, the content of `field` (named in the refusal).
    /// `fallback` is the transport of the entry the proxy belongs to, used
    /// when the URI names none.
    pub fn parse(field: &str, value: &str, fallback: Transport) -> Result<Self, String> {
        let value = value.trim();
        let uri = crate::sip::parser::parse_uri_complete(value)
            .map_err(|reason| format!("{field}: not a SIP URI: {reason}"))?;
        let secure = match uri.scheme {
            crate::sip::uri::Scheme::Sip => false,
            crate::sip::uri::Scheme::Sips => true,
            _ => {
                return Err(format!(
                    "{field}: {value:?} must be a sip: or sips: URI, for example \
                     \"sip:sbc.example.com:5060;transport=tcp\""
                ))
            }
        };
        if uri.user.is_some() {
            return Err(format!(
                "{field}: {value:?} names a user; a proxy is a host, \
                 \"sip:host[:port][;transport=udp|tcp|tls]\""
            ));
        }
        let host = crate::sip::uri::strip_ipv6_brackets(&uri.host).to_string();
        if host.is_empty() {
            return Err(format!("{field}: {value:?} has no host"));
        }
        let named = match uri.get_param("transport") {
            Some(token) => Some(
                crate::config::parse_outbound_transport(token)
                    .ok_or_else(|| crate::config::outbound_transport_error(field, token))?,
            ),
            None => None,
        };
        let transport = match (secure, named) {
            (true, None) | (true, Some(Transport::Tls)) => Transport::Tls,
            (true, Some(other)) => {
                return Err(format!(
                    "{field}: {value:?} is a sips: URI, which is TLS, but names transport {other}"
                ))
            }
            (false, named) => named.unwrap_or(fallback),
        };
        let port = uri.port.unwrap_or(if transport == Transport::Tls {
            5061
        } else {
            5060
        });
        Ok(Self {
            host,
            port,
            transport,
        })
    }

    /// [`parse`](Self::parse) for an optional setting: `None`, or an empty or
    /// blank string (a database column left empty), is no proxy.
    pub fn parse_optional(
        field: &str,
        value: Option<&str>,
        fallback: Transport,
    ) -> Result<Option<Self>, String> {
        match value.map(str::trim) {
            None | Some("") => Ok(None),
            Some(value) => Self::parse(field, value, fallback).map(Some),
        }
    }

    /// `host:port`, an IPv6 literal bracketed: what the resolver takes.
    pub fn host_port(&self) -> String {
        format!(
            "{}:{}",
            crate::sip::uri::format_sip_host(&self.host),
            self.port
        )
    }

    /// The proxy as a URI [`parse`](Self::parse) reads back to the same value,
    /// for what is stored (a restart's clean-up record).
    pub fn to_uri(&self) -> String {
        format!(
            "sip:{};transport={}",
            self.host_port(),
            self.transport.to_string().to_ascii_lowercase()
        )
    }

    /// Whether the host is a name that needs DNS, not an IP literal.
    pub fn is_hostname(&self) -> bool {
        self.host.parse::<std::net::IpAddr>().is_err()
    }

    /// The name a TLS connection to this proxy presents and verifies: its own
    /// host, since the Request-URI names the domain behind it (RFC 5922 §4
    /// checks the host the connection is made to). `None` off TLS.
    pub fn tls_server_name(&self) -> Option<String> {
        (self.transport == Transport::Tls).then(|| self.host.clone())
    }

    /// Resolve to a socket address (the system resolver, as the registrar and
    /// gateway addresses are).
    pub fn resolve(&self) -> Result<std::net::SocketAddr, String> {
        crate::gateway::resolve_address(&self.host_port())
            .map_err(|error| format!("cannot resolve proxy {}: {error}", self.host))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(value: &str) -> Result<OutboundProxy, String> {
        OutboundProxy::parse("proxy", value, Transport::Udp)
    }

    #[test]
    fn the_entry_transport_applies_when_the_uri_names_none() {
        let proxy =
            OutboundProxy::parse("proxy", "sip:sbc.example.com", Transport::Tcp).expect("valid");
        assert_eq!(proxy.transport, Transport::Tcp);
        let tls =
            OutboundProxy::parse("proxy", "sip:sbc.example.com", Transport::Tls).expect("valid");
        assert_eq!(tls.port, 5061);
    }

    #[test]
    fn the_uri_wins_over_the_entry_transport() {
        let named =
            OutboundProxy::parse("proxy", "sip:sbc.example.com;transport=udp", Transport::Tls)
                .expect("valid");
        assert_eq!(named.transport, Transport::Udp);
        assert_eq!(named.port, 5060);
        let sips =
            OutboundProxy::parse("proxy", "sips:sbc.example.com", Transport::Tcp).expect("valid");
        assert_eq!(sips.transport, Transport::Tls);
    }

    #[test]
    fn a_bare_sip_uri_is_udp_on_5060() {
        let proxy = parse("sip:sbc.example.com").expect("valid");
        assert_eq!(proxy.host, "sbc.example.com");
        assert_eq!(proxy.port, 5060);
        assert_eq!(proxy.transport, Transport::Udp);
        assert_eq!(proxy.host_port(), "sbc.example.com:5060");
        assert!(proxy.is_hostname());
        assert_eq!(proxy.tls_server_name(), None);
    }

    #[test]
    fn the_port_and_transport_parameter_are_taken() {
        let proxy = parse("sip:192.0.2.10:5080;transport=tcp").expect("valid");
        assert_eq!(proxy.host_port(), "192.0.2.10:5080");
        assert_eq!(proxy.transport, Transport::Tcp);
        assert!(!proxy.is_hostname());
    }

    #[test]
    fn tls_defaults_to_5061_and_names_its_host_for_verification() {
        let proxy = parse("sip:sbc.example.com;transport=TLS").expect("valid");
        assert_eq!(proxy.port, 5061);
        assert_eq!(proxy.transport, Transport::Tls);
        assert_eq!(proxy.tls_server_name().as_deref(), Some("sbc.example.com"));
    }

    #[test]
    fn sips_is_tls() {
        let proxy = parse("sips:sbc.example.com").expect("valid");
        assert_eq!(proxy.transport, Transport::Tls);
        assert_eq!(proxy.port, 5061);
        let explicit = parse("sips:sbc.example.com:5071;transport=tls").expect("valid");
        assert_eq!(explicit.port, 5071);
    }

    #[test]
    fn sips_with_a_plaintext_transport_is_refused() {
        let error = parse("sips:sbc.example.com;transport=udp").expect_err("refused");
        assert!(error.contains("sips"), "{error}");
    }

    #[test]
    fn an_ipv6_literal_is_bracketed_in_host_port() {
        let proxy = parse("sip:[2001:db8::1]:5070").expect("valid");
        assert_eq!(proxy.host, "2001:db8::1");
        assert_eq!(proxy.host_port(), "[2001:db8::1]:5070");
        assert!(!proxy.is_hostname());
    }

    #[test]
    fn bad_uris_are_refused_with_the_field_named() {
        for bad in [
            "",
            "sbc.example.com",
            "tel:+15550100",
            "http://sbc.example.com",
            "sip:user@sbc.example.com",
            "sip:sbc.example.com;transport=sctp",
            "sip:sbc.example.com;transport=ws",
            "sip:sbc.example.com garbage",
        ] {
            let error = parse(bad).expect_err(bad);
            assert!(error.starts_with("proxy:"), "{bad}: {error}");
        }
    }

    #[test]
    fn an_empty_or_blank_optional_is_no_proxy() {
        let udp = Transport::Udp;
        assert_eq!(OutboundProxy::parse_optional("proxy", None, udp), Ok(None));
        assert_eq!(
            OutboundProxy::parse_optional("proxy", Some(""), udp),
            Ok(None)
        );
        assert_eq!(
            OutboundProxy::parse_optional("proxy", Some("  "), udp),
            Ok(None)
        );
        assert!(
            OutboundProxy::parse_optional("proxy", Some("sip:sbc.example.com"), udp)
                .expect("valid")
                .is_some()
        );
        assert!(OutboundProxy::parse_optional("proxy", Some("nonsense"), udp).is_err());
    }

    #[test]
    fn to_uri_parses_back_to_the_same_proxy() {
        for uri in [
            "sip:sbc.example.com",
            "sip:192.0.2.10:5080;transport=tcp",
            "sips:sbc.example.com:5071",
            "sip:[2001:db8::1]:5070;transport=udp",
        ] {
            let proxy = parse(uri).expect("valid");
            assert_eq!(parse(&proxy.to_uri()), Ok(proxy), "{uri}");
        }
    }

    #[test]
    fn an_ip_literal_resolves_without_dns() {
        let proxy = parse("sip:127.0.0.1:5090").expect("valid");
        assert_eq!(proxy.resolve(), Ok("127.0.0.1:5090".parse().expect("addr")));
    }
}
