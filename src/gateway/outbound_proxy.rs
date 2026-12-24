//! Outbound `proxy` on a gateway destination: requests to it are sent to the
//! proxy, while its `uri` stays the Request-URI and is never resolved.

use std::net::SocketAddr;

use super::{extract_address_from_uri, resolve_address, Destination, DispatcherManager};
use crate::transport::Transport;

impl Destination {
    /// Send requests to `proxy` instead of the host of `uri`.
    ///
    /// The destination must have been built with the proxy's resolved address
    /// (see [`resolve_destination_route`]): `address` is where requests go, and
    /// `address_str` is the proxy's hostname, so the prober re-resolves that
    /// and never `uri`'s host (which may have no DNS record).
    pub fn with_proxy(mut self, proxy: crate::config::OutboundProxy) -> Self {
        self.address_str = proxy.is_hostname().then(|| proxy.host_port());
        self.proxy = Some(proxy);
        self
    }

    /// The transport requests to this destination leave over: the proxy's when
    /// it has one, else [`transport`](Self::transport). (The Request-URI keeps
    /// naming `transport`.)
    pub fn send_transport(&self) -> Transport {
        self.proxy
            .as_ref()
            .map_or(self.transport, |proxy| proxy.transport)
    }

    /// The `host:port` `uri` names, as [`extract_address_from_uri`] reads it:
    /// what a next hop that is this destination is matched on.
    pub fn uri_host_port(&self) -> String {
        extract_address_from_uri(&self.uri)
    }
}

impl DispatcherManager {
    /// Where a next hop `host_port` (as [`extract_address_from_uri`] reads a
    /// request URI) is sent when it is a destination with an outbound proxy:
    /// the proxy's address, transport and TLS name. Empty for anything else.
    ///
    /// One carrier domain is often fronted by several edge hosts, so every
    /// proxied destination with this `uri` is returned: healthy ones first,
    /// then by priority (lower first), so a caller walking the candidates
    /// fails over from one to the next.
    ///
    /// The request datapath asks before it resolves the URI, so a destination
    /// whose domain has no DNS record is never looked up. Matched on the
    /// destination's own `uri`, not on the proxy.
    pub fn proxy_routes_for(&self, host_port: &str) -> Vec<ProxyRoute> {
        self.proxy_routes_via_group(None, host_port)
    }

    /// [`Self::proxy_routes_for`], only `group`'s proxied destinations when the
    /// leg's gateway group is known: a leg routed through one group never goes
    /// to another group's proxy for the same carrier domain. Without a group
    /// every group's stay failover candidates.
    pub fn proxy_routes_via_group(&self, group: Option<&str>, host_port: &str) -> Vec<ProxyRoute> {
        let mut matches: Vec<(u8, u32, ProxyRoute)> = Vec::new();
        let _ = self.visit_groups(group, |group| {
            for destination in group.all_destinations() {
                let Some(proxy) = destination.proxy.as_ref() else {
                    continue;
                };
                if destination.uri_host_port().eq_ignore_ascii_case(host_port) {
                    matches.push((
                        failover_rank(destination),
                        destination.priority,
                        ProxyRoute {
                            address: destination.address(),
                            transport: proxy.transport,
                            server_name: proxy.host.clone(),
                            verify_server: destination.verify_server,
                        },
                    ));
                }
            }
            std::ops::ControlFlow::Continue(())
        });
        // Stable: equal health and priority keep configuration order.
        matches.sort_by_key(|(rank, priority, _)| (*rank, *priority));
        matches.into_iter().map(|(_, _, route)| route).collect()
    }
}

/// Failover order by health: healthy first, then a destination no probe has
/// answered yet, then one that is down.
fn failover_rank(destination: &super::Destination) -> u8 {
    match destination.state() {
        super::HealthState::Up | super::HealthState::Unprobed => 0,
        super::HealthState::Unknown => 1,
        super::HealthState::Down => 2,
    }
}

/// Where requests to a destination with an outbound proxy go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyRoute {
    /// The proxy's current resolved address.
    pub address: SocketAddr,
    /// What requests are sent over: the proxy's transport.
    pub transport: Transport,
    /// The proxy's host: the TLS name presented (and verified) to it.
    pub server_name: String,
    /// The destination's own server verification setting.
    pub verify_server: Option<bool>,
}

/// Where a destination's requests are sent, resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DestinationRoute {
    /// The socket address requests go to.
    pub address: SocketAddr,
    /// The hostname `address` came from, kept for re-resolution; `None` for a
    /// literal.
    pub address_str: Option<String>,
    /// The outbound proxy, when the destination has one.
    pub proxy: Option<crate::config::OutboundProxy>,
}

/// Resolve where a destination's requests go.
///
/// With a `proxy`: the proxy, and nothing else is looked up, neither `uri`'s
/// host (a carrier domain with no DNS record) nor `explicit_address`, which a
/// proxy overrides (`warn`ed about by the caller, see
/// [`address_is_overridden`]). Without one: `explicit_address`, else the host of
/// `uri`, exactly as a destination has always been resolved.
pub fn resolve_destination_route(
    uri: &str,
    explicit_address: Option<&str>,
    proxy: Option<crate::config::OutboundProxy>,
) -> Result<DestinationRoute, String> {
    if let Some(proxy) = proxy {
        let address = proxy.resolve()?;
        return Ok(DestinationRoute {
            address,
            address_str: proxy.is_hostname().then(|| proxy.host_port()),
            proxy: Some(proxy),
        });
    }
    let address_str = explicit_address
        .map(str::to_string)
        .unwrap_or_else(|| extract_address_from_uri(uri));
    let address = resolve_address(&address_str)
        .map_err(|error| format!("cannot resolve {address_str:?}: {error}"))?;
    let is_hostname = address_str.parse::<SocketAddr>().is_err();
    Ok(DestinationRoute {
        address,
        address_str: is_hostname.then_some(address_str),
        proxy: None,
    })
}

/// Whether an `address` the destination also names is ignored because a
/// `proxy` is set: the proxy wins.
pub fn address_is_overridden(
    address: Option<&str>,
    proxy: Option<&crate::config::OutboundProxy>,
) -> bool {
    address.is_some_and(|address| !address.trim().is_empty()) && proxy.is_some()
}
