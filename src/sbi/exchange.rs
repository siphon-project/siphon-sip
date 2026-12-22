//! One SBI request and its response: the single place every client in
//! [`crate::sbi`] sends a request, so a call's capture sees each exchange.
//!
//! [`exchange`] executes the request, reads the whole body, and hands back
//! status, headers and body. When the exchange belongs to a captured call
//! ([`Capture`]: the SIP Call-ID it is run for, or the app session it
//! addresses), it is also written into that call's file
//! ([`crate::pcap_spool::http`]) with credential fields redacted; with
//! `tracing.hep.sbi` every exchange also goes to the HEP collector
//! ([`crate::hep::sbi`]). With neither, the request is not copied at all.
//!
//! reqwest exposes the server's address (`Response::remote_addr`) but not the
//! local socket, so the file's local side is the address the kernel routes to
//! that server from, with a port derived from the server's address: stable for
//! one server, not the connection's real ephemeral port. A request that got no
//! response is filed alone, against the URL's address (unspecified when the
//! URL names a host).

use std::hash::{Hash, Hasher};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::SystemTime;

use bytes::Bytes;

use crate::pcap_spool::http::{self, Exchange, Version};

/// What ties an exchange to a call's capture.
#[derive(Debug, Clone, Copy, Default)]
pub struct Capture<'a> {
    /// The SIP Call-ID the exchange is run for.
    pub sip_call_id: Option<&'a str>,
    /// The app session the exchange addresses, bound to a call earlier.
    pub app_session_id: Option<&'a str>,
}

/// A response, read whole.
#[derive(Debug)]
pub struct Answer {
    pub status: reqwest::StatusCode,
    pub headers: reqwest::header::HeaderMap,
    pub body: Bytes,
}

/// Execute `request` on `client` and read the response. Files the exchange in
/// the capture `capture` finds, if any.
pub async fn exchange(
    client: &reqwest::Client,
    request: reqwest::Request,
    capture: Capture<'_>,
) -> Result<Answer, reqwest::Error> {
    let target = if capture.sip_call_id.is_some() || capture.app_session_id.is_some() {
        crate::pcap_spool::sbi_target(capture.sip_call_id, capture.app_session_id)
    } else {
        None
    };
    let hep = crate::hep::signalling::sbi_sender();
    if target.is_none() && hep.is_none() {
        return read(client.execute(request).await?)
            .await
            .map(|(answer, _)| answer);
    }

    let copied = copy_request(&request);
    let url_server = url_address(request.url());
    let requested_at = SystemTime::now();
    let outcome = match client.execute(request).await {
        Ok(response) => {
            let server = response.remote_addr();
            read(response)
                .await
                .map(|(answer, version)| (answer, version, server))
        }
        Err(error) => Err(error),
    };
    let answered_at = SystemTime::now();

    let (version, server, response) = match &outcome {
        Ok((answer, version, server)) => (
            *version,
            server.unwrap_or(url_server),
            Some((
                http::Response {
                    status: answer.status.as_u16(),
                    headers: copy_headers(&answer.headers),
                    body: answer.body.clone(),
                },
                answered_at,
            )),
        ),
        Err(_) => (Version::Http2, url_server, None),
    };
    let exchange = Exchange {
        version,
        client: local_address(server),
        server,
        request: copied,
        requested_at,
        response,
    };
    if let Some(hep) = hep {
        hep.capture_sbi(&exchange, capture.sip_call_id, capture.app_session_id);
    }
    if let Some(target) = target {
        crate::pcap_spool::record_sbi(&target, exchange);
    }
    outcome.map(|(answer, _, _)| answer)
}

/// The app session id in an Npcf_PolicyAuthorization URI (TS 29.514
/// §5.3): the segment after `/app-sessions/`.
pub fn app_session_in(uri: &str) -> Option<String> {
    let (_, after) = uri.split_once("/app-sessions/")?;
    let id = after.split(['/', '?']).next()?;
    (!id.is_empty()).then(|| id.to_string())
}

async fn read(response: reqwest::Response) -> Result<(Answer, Version), reqwest::Error> {
    let status = response.status();
    let version = if response.version() == reqwest::Version::HTTP_2 {
        Version::Http2
    } else {
        Version::Http11
    };
    let headers = response.headers().clone();
    let body = response.bytes().await?;
    Ok((
        Answer {
            status,
            headers,
            body,
        },
        version,
    ))
}

/// The request as a capture records it, credentials redacted.
fn copy_request(request: &reqwest::Request) -> http::Request {
    let url = request.url();
    let authority = match (url.host_str(), url.port()) {
        (Some(host), Some(port)) => format!("{host}:{port}"),
        (Some(host), None) => host.to_string(),
        (None, _) => String::new(),
    };
    let path = match url.query() {
        Some(query) => format!("{}?{query}", url.path()),
        None => url.path().to_string(),
    };
    http::Request {
        method: request.method().as_str().to_string(),
        scheme: url.scheme().to_string(),
        authority,
        path,
        headers: copy_headers(request.headers()),
        body: request
            .body()
            .and_then(reqwest::Body::as_bytes)
            .map(Bytes::copy_from_slice)
            .unwrap_or_default(),
    }
}

fn copy_headers(headers: &reqwest::header::HeaderMap) -> Vec<(String, Bytes)> {
    headers
        .iter()
        .map(|(name, value)| {
            let value = if http::is_credential(name.as_str()) {
                Bytes::from_static(http::REDACTED)
            } else {
                Bytes::copy_from_slice(value.as_bytes())
            };
            (name.as_str().to_string(), value)
        })
        .collect()
}

/// The URL's address when it is an IP literal; unspecified otherwise.
fn url_address(url: &reqwest::Url) -> SocketAddr {
    let port = url.port_or_known_default().unwrap_or(80);
    let ip = url
        .host_str()
        .map(|host| host.trim_start_matches('[').trim_end_matches(']'))
        .and_then(|host| host.parse::<IpAddr>().ok())
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    SocketAddr::new(ip, port)
}

/// The address the kernel would send to `server` from, with a port derived
/// from `server` in the dynamic range (RFC 6335 §6). A UDP `connect` only
/// routes; nothing is sent.
fn local_address(server: SocketAddr) -> SocketAddr {
    let unspecified = if server.is_ipv4() {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    };
    let ip = std::net::UdpSocket::bind(SocketAddr::new(unspecified, 0))
        .and_then(|socket| {
            socket.connect(server)?;
            socket.local_addr()
        })
        .map(|address| address.ip())
        .unwrap_or(unspecified);
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    server.hash(&mut hasher);
    let port = 49_152 + (hasher.finish() % 16_384) as u16;
    SocketAddr::new(ip, port)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_local_side_routes_to_the_server_on_a_stable_dynamic_port() {
        let server: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let local = local_address(server);
        assert_eq!(local.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert!(local.port() >= 49_152);
        assert_eq!(local, local_address(server));
        assert_ne!(
            local.port(),
            local_address("127.0.0.1:8081".parse().unwrap()).port(),
            "another server gets its own flow"
        );
    }

    #[test]
    fn a_url_address_is_its_ip_literal_or_unspecified() {
        let url = reqwest::Url::parse("http://192.0.2.30:8080/x").unwrap();
        assert_eq!(url_address(&url), "192.0.2.30:8080".parse().unwrap());
        let url = reqwest::Url::parse("https://pcf.example.invalid/x").unwrap();
        assert_eq!(url_address(&url), "0.0.0.0:443".parse().unwrap());
        let url = reqwest::Url::parse("http://[2001:db8::1]/x").unwrap();
        assert_eq!(url_address(&url), "[2001:db8::1]:80".parse().unwrap());
    }

    #[test]
    fn the_copied_request_redacts_credentials_and_keeps_the_rest() {
        let client = reqwest::Client::new();
        let request = client
            .post("http://192.0.2.30:8080/npcf-policyauthorization/v1/app-sessions?x=1")
            .header("authorization", "Bearer secret-token")
            .header("content-type", "application/json")
            .body("{\"a\":1}")
            .build()
            .unwrap();
        let copied = copy_request(&request);
        assert_eq!(copied.method, "POST");
        assert_eq!(copied.scheme, "http");
        assert_eq!(copied.authority, "192.0.2.30:8080");
        assert_eq!(copied.path, "/npcf-policyauthorization/v1/app-sessions?x=1");
        assert_eq!(copied.body, Bytes::from_static(b"{\"a\":1}"));
        let authorization = copied
            .headers
            .iter()
            .find(|(name, _)| name == "authorization")
            .map(|(_, value)| value.clone());
        assert_eq!(authorization, Some(Bytes::from_static(http::REDACTED)));
        assert!(copied
            .headers
            .iter()
            .all(|(_, value)| !value.windows(6).any(|window| window == b"secret")));
    }
}
