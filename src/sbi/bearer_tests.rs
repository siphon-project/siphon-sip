//! The static bearer token on the wire, in the header the configuration names.
use super::{SbiBearerHeader, SbiConfig, SbiManager};

/// One request's headers, as a loopback producer received them.
async fn request_headers(header: SbiBearerHeader, name: &str) -> http::HeaderMap {
    let path = std::env::temp_dir().join(format!("sbi-bearer-{}-{name}", std::process::id()));
    std::fs::write(&path, "t0ken-value\n").expect("token file");
    let (address, mut received) = super::test_server::spawn().await;
    let manager = SbiManager::new(SbiConfig {
        bearer_token_file: Some(path.to_string_lossy().into_owned()),
        bearer_token_header: header,
        npcf_url: Some(format!("http://{address}")),
        ..SbiConfig::default()
    })
    .expect("manager");
    manager
        .client()
        .get(format!(
            "http://{address}/npcf-policyauthorization/v1/app-sessions"
        ))
        .send()
        .await
        .expect("request sent");
    let request = received.recv().await.expect("one request");
    let _ = std::fs::remove_file(&path);
    request.headers
}

#[tokio::test]
async fn the_token_is_sent_in_authorization_by_default() {
    let headers = request_headers(SbiBearerHeader::Authorization, "authorization").await;
    assert_eq!(
        headers.get("authorization").map(|value| value.as_bytes()),
        Some(b"Bearer t0ken-value".as_slice()),
        "{headers:?}"
    );
    assert!(!headers.contains_key("proxy-authorization"), "{headers:?}");
}

#[tokio::test]
async fn a_token_for_the_scp_is_sent_in_proxy_authorization() {
    let headers = request_headers(SbiBearerHeader::ProxyAuthorization, "proxy").await;
    assert_eq!(
        headers
            .get("proxy-authorization")
            .map(|value| value.as_bytes()),
        Some(b"Bearer t0ken-value".as_slice()),
        "{headers:?}"
    );
    assert!(!headers.contains_key("authorization"), "{headers:?}");
}
