//! One `gateway.groups[].destinations` entry turned into a [`Destination`].
//!
//! A destination that cannot be built is skipped, loudly, rather than failing
//! start-up: one bad carrier must not take the rest of the estate with it. The
//! reason comes back so `gateway.rejected()` can show it to a script.

use tracing::{error, warn};

use crate::config::{GatewayDestConfig, GatewayGroupConfig};
use crate::gateway::{outbound_proxy::resolve_destination_route, Destination};

/// Build one configured destination of `group_config`, or say why it was
/// skipped.
pub(super) fn configured_destination(
    group_config: &GatewayGroupConfig,
    dest_config: &GatewayDestConfig,
) -> Result<Destination, String> {
    // Config field, else the URI's ;transport= param. Refused at load
    // by `Config::validate_gateway_transports`; skipped loudly here
    // rather than defaulting to plaintext UDP.
    let transport_type = match dest_config.outbound_transport("gateway destination") {
        Ok(transport) => transport,
        Err(reason) => {
            error!(uri = %dest_config.uri, "{reason}");
            return Err(reason);
        }
    };
    // An outbound proxy takes every request instead of the URI's host,
    // which is then never resolved. Refused at load too.
    let proxy = match dest_config.outbound_proxy("gateway destination proxy") {
        Ok(proxy) => proxy,
        Err(reason) => {
            error!(uri = %dest_config.uri, "{reason}");
            return Err(reason);
        }
    };
    if crate::gateway::outbound_proxy::address_is_overridden(
        dest_config.address.as_deref(),
        proxy.as_ref(),
    ) {
        warn!(
            uri = %dest_config.uri,
            group = %group_config.name,
            "gateway destination sets both `address` and `proxy`: the proxy wins, \
             `address` is ignored"
        );
    }
    let route =
        match resolve_destination_route(&dest_config.uri, dest_config.address.as_deref(), proxy) {
            Ok(route) => route,
            Err(error) => {
                error!(
                    uri = %dest_config.uri,
                    error = %error,
                    "cannot resolve gateway destination address, skipping"
                );
                return Err(error);
            }
        };
    let address_str = route.address_str.clone();
    let mut dest = Destination::new(
        dest_config.uri.clone(),
        route.address,
        transport_type,
        dest_config.weight,
        dest_config.priority,
    )
    .with_attrs(dest_config.attrs.clone())
    .with_verify_server(dest_config.verify_server.or(group_config.verify_server));
    // Store original hostname string for DNS re-resolution on failure
    if let Some(proxy) = route.proxy {
        dest = dest.with_proxy(proxy);
    } else if let Some(address_str) = address_str {
        dest = dest.with_address_str(address_str);
    }
    if let Some(ref aor) = dest_config.registers {
        dest = dest.with_registration(aor.clone(), dest_config.require_registration);
    } else if dest_config.require_registration {
        error!(
            uri = %dest_config.uri,
            group = %group_config.name,
            "require_registration needs a `registers` AoR to gate on, skipping destination"
        );
        return Err("require_registration needs a `registers` AoR to gate on".to_string());
    }
    if let Some(ref auth) = dest_config.auth {
        match crate::auth::StoredSecret::from_config(
            auth.password.as_deref(),
            auth.ha1.as_deref(),
            &auth.ha1_algorithm,
        ) {
            Ok(secret) => {
                dest = dest.with_credentials(crate::auth::StoredCredentials {
                    username: auth.username.clone(),
                    secret,
                });
            }
            Err(error) => {
                // Skip the destination rather than the credential: a
                // gateway that challenges and is dialled without one
                // fails every call, which is harder to read than a
                // destination that is plainly absent.
                error!(
                    uri = %dest_config.uri,
                    group = %group_config.name,
                    %error,
                    "invalid gateway destination credentials, skipping destination"
                );
                return Err(format!("invalid credentials: {error}"));
            }
        }
    }
    Ok(dest)
}
