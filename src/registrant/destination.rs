//! Where an entry's requests are sent: the registrar's host, or its outbound
//! `proxy` (see [`crate::config::OutboundProxy`]).
//!
//! The one place the choice is made, so the YAML entry, a source row and
//! `registration.add` cannot disagree. The Request-URI is not decided here: it
//! stays the registrar in every case, and with a proxy the registrar's host is
//! never looked up (it may have no DNS record).

use crate::config::OutboundProxy;
use crate::transport::Transport;

/// The host to resolve and the transport to send over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistrarDestination {
    /// `host:port` to resolve, kept on the entry for re-resolution when it is
    /// a hostname.
    pub address_str: String,
    /// What the REGISTER is sent over.
    pub transport: Transport,
    /// The proxy, when that is where it goes.
    pub proxy: Option<OutboundProxy>,
}

impl RegistrarDestination {
    /// The destination of an entry registering at `registrar` over `transport`
    /// (its own transport), through `proxy` when it has one.
    ///
    /// With a proxy: the proxy's `host:port` and transport, the registrar
    /// untouched. Without: the registrar's host and port (5061 over TLS, else
    /// 5060) over `transport`, exactly as before the setting existed.
    pub fn plan(registrar: &str, transport: Transport, proxy: Option<OutboundProxy>) -> Self {
        if let Some(proxy) = proxy {
            return Self {
                address_str: proxy.host_port(),
                transport: proxy.transport,
                proxy: Some(proxy),
            };
        }
        let registrar_host = registrar
            .strip_prefix("sip:")
            .or_else(|| registrar.strip_prefix("sips:"))
            .unwrap_or(registrar);
        let default_port: u16 = if transport == Transport::Tls {
            5061
        } else {
            5060
        };
        let address_str = if registrar_host.contains(':') {
            registrar_host.to_string()
        } else {
            format!("{registrar_host}:{default_port}")
        };
        Self {
            address_str,
            transport,
            proxy: None,
        }
    }

    /// Whether `address_str` is a name to re-resolve on failure, not an
    /// `IP:port` literal.
    pub fn is_hostname(&self) -> bool {
        self.address_str.parse::<std::net::SocketAddr>().is_err()
    }

    /// Resolve it (blocking DNS for a hostname). The refusal names the proxy,
    /// or else `registrar_label` (how the caller words the registrar).
    pub fn resolve(&self, registrar_label: &str) -> Result<std::net::SocketAddr, String> {
        self.resolve_all(registrar_label)
            .map(|(destination, _)| destination)
    }

    /// [`resolve`](Self::resolve), with every address the name resolved to:
    /// the peers a call on this registration may come from.
    pub fn resolve_all(
        &self,
        registrar_label: &str,
    ) -> Result<(std::net::SocketAddr, Vec<std::net::IpAddr>), String> {
        let refuse = |error: String| match self.proxy {
            Some(_) => format!("cannot resolve proxy {}: {error}", self.address_str),
            None => format!("cannot resolve {registrar_label}: {error}"),
        };
        if let Ok(literal) = self.address_str.parse::<std::net::SocketAddr>() {
            return Ok((literal, vec![literal.ip()]));
        }
        let addresses = crate::script::waits::resolve_socket_addrs(&self.address_str)
            .map_err(|error| refuse(error.to_string()))?;
        let first = *addresses
            .first()
            .ok_or_else(|| refuse("DNS returned no addresses".to_string()))?;
        Ok((
            first,
            addresses.iter().map(|address| address.ip()).collect(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proxy(uri: &str, fallback: Transport) -> Option<OutboundProxy> {
        Some(OutboundProxy::parse("proxy", uri, fallback).expect("valid proxy"))
    }

    #[test]
    fn without_a_proxy_the_registrar_is_the_destination() {
        let plain = RegistrarDestination::plan("sip:registrar.example.com", Transport::Udp, None);
        assert_eq!(plain.address_str, "registrar.example.com:5060");
        assert_eq!(plain.transport, Transport::Udp);
        assert!(plain.is_hostname());
        let tls = RegistrarDestination::plan("sips:registrar.example.com", Transport::Tls, None);
        assert_eq!(tls.address_str, "registrar.example.com:5061");
        let literal = RegistrarDestination::plan("sip:192.0.2.1:5080", Transport::Tcp, None);
        assert_eq!(literal.address_str, "192.0.2.1:5080");
        assert!(!literal.is_hostname());
    }

    #[test]
    fn with_a_proxy_the_proxy_is_the_destination_and_the_registrar_is_ignored() {
        let planned = RegistrarDestination::plan(
            "sip:registrar.invalid",
            Transport::Udp,
            proxy("sip:sbc.example.com:5070;transport=tcp", Transport::Udp),
        );
        assert_eq!(planned.address_str, "sbc.example.com:5070");
        assert_eq!(planned.transport, Transport::Tcp);
        assert!(planned.is_hostname());
        assert!(planned.proxy.is_some());
    }

    #[test]
    fn a_proxy_that_is_a_literal_needs_no_re_resolution() {
        let planned = RegistrarDestination::plan(
            "sip:registrar.invalid",
            Transport::Udp,
            proxy("sip:127.0.0.1:5090", Transport::Udp),
        );
        assert!(!planned.is_hostname());
        // The registrar has no DNS record, and is never looked up.
        assert_eq!(
            planned.resolve("registrar"),
            Ok("127.0.0.1:5090".parse().expect("addr"))
        );
    }
}
