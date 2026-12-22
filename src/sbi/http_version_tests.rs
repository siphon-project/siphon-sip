//! The SBI client's HTTP version on the wire (TS 29.500 §5.2).
use super::{SbiConfig, SbiHttpVersion, SbiManager};
use std::time::Duration;

async fn version_on_the_wire(http_version: SbiHttpVersion) -> http::Version {
    let (address, mut received) = super::test_server::spawn().await;
    let manager = SbiManager::new(SbiConfig {
        http_version,
        ..SbiConfig::default()
    })
    .expect("manager");
    for client in [
        manager.client().clone(),
        manager
            .client_with_timeout(Duration::from_secs(2))
            .expect("timeout client"),
    ] {
        let response = client
            .post(format!(
                "http://{address}/npcf-policyauthorization/v1/app-sessions"
            ))
            .json(&serde_json::json!({"ascReqData": {}}))
            .send()
            .await
            .expect("request sent");
        assert_eq!(response.status(), 204);
    }
    let first = received.recv().await.expect("first request");
    let second = received.recv().await.expect("second request");
    assert_eq!(first.method, "POST");
    assert_eq!(
        first.path_and_query,
        "/npcf-policyauthorization/v1/app-sessions"
    );
    assert_eq!(first.version, second.version, "both clients agree");
    first.version
}

#[tokio::test]
async fn the_default_client_speaks_h2c_with_prior_knowledge() {
    assert_eq!(SbiConfig::default().http_version, SbiHttpVersion::Http2);
    assert_eq!(
        version_on_the_wire(SbiHttpVersion::Http2).await,
        http::Version::HTTP_2
    );
}

#[tokio::test]
async fn http_version_1_1_speaks_http1() {
    assert_eq!(
        version_on_the_wire(SbiHttpVersion::Http11).await,
        http::Version::HTTP_11
    );
}

#[tokio::test]
async fn an_http2_client_does_not_fall_back_to_an_http1_only_producer() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("loopback listener");
    let address = listener.local_addr().expect("listener address");
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buffer = [0; 1024];
            let _ = stream.read(&mut buffer).await;
            let _ = stream
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await;
        }
    });
    let manager = SbiManager::new(SbiConfig::default()).expect("manager");
    assert!(manager
        .client()
        .get(format!("http://{address}/"))
        .send()
        .await
        .is_err());
}

#[test]
fn http_version_parses_quoted_and_unquoted() {
    let parse = |yaml: &str| {
        serde_saphyr::from_str::<crate::config::SbiYamlConfig>(yaml)
            .map(|config| config.to_sbi_config().http_version)
    };
    assert_eq!(parse("{}").unwrap(), SbiHttpVersion::Http2);
    for yaml in [
        "http_version: \"2\"",
        "http_version: 2",
        "http_version: '2.0'",
    ] {
        assert_eq!(parse(yaml).unwrap(), SbiHttpVersion::Http2, "{yaml}");
    }
    for yaml in ["http_version: \"1.1\"", "http_version: 1.1"] {
        assert_eq!(parse(yaml).unwrap(), SbiHttpVersion::Http11, "{yaml}");
    }
    for yaml in [
        "http_version: 3",
        "http_version: \"h2\"",
        "http_version: 1.0",
    ] {
        let error = parse(yaml).unwrap_err().to_string();
        assert!(error.contains("sbi.http_version"), "{yaml}: {error}");
    }
}
