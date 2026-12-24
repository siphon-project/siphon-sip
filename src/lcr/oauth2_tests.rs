//! `lcr.oauth2`: the LCR query authenticated by a client-credentials token,
//! against a loopback token endpoint and LCR API.

use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;
use crate::config::{HttpOAuth2Config, LcrConfig, OAuth2ClientAuth};
use crate::http_oauth2::tests::{oauth2_config, token_body, Stub};

const DECISION: &str =
    r#"{"routes":[{"carrier_id":"carrier-a","gateway_group":"pool-a"}],"cache_ttl_secs":0}"#;

fn request() -> LcrRequest {
    LcrRequest {
        version: LCR_CONTRACT_VERSION.to_string(),
        call_id: "lcr-oauth2@example.com".to_string(),
        from: "sip:+31301234567@example.com".to_string(),
        to: "sip:+31201234567@example.com".to_string(),
        dialed_number: "+31201234567".to_string(),
        source: LcrSource {
            ip: "192.0.2.10".to_string(),
            trunk_group: None,
            transport: "udp".to_string(),
        },
        attributes: HashMap::new(),
    }
}

fn lcr_config(api_url: String, timeout_ms: u64, oauth2: HttpOAuth2Config) -> LcrConfig {
    LcrConfig {
        api_url,
        timeout_ms,
        cache: None,
        cache_ttl_secs: 300,
        auth_header: None,
        oauth2: Some(oauth2),
        fallback_gateway_group: Some("emergency".to_string()),
        reroute_causes: None,
    }
}

fn client(config: &LcrConfig) -> LcrClient {
    LcrClient::from_config(config, None).expect("the client builds")
}

fn carrier(outcome: &LcrOutcome) -> &str {
    match outcome {
        LcrOutcome::Decision(decision) => decision
            .routes
            .first()
            .map(|route| route.carrier_id.as_str())
            .unwrap_or("no route"),
        LcrOutcome::Unavailable => "unavailable",
    }
}

fn authorizations(stub: &Stub, path: &str) -> Vec<String> {
    stub.seen(path)
        .iter()
        .map(|request| {
            request
                .header("authorization")
                .unwrap_or_default()
                .to_string()
        })
        .collect()
}

fn lcr_token_failures(reason: &str) -> u64 {
    let registry = prometheus::Registry::new();
    // Registering is the only public way to read the shared counter.
    let _ = crate::http_oauth2::register(&registry);
    registry
        .gather()
        .iter()
        .filter(|family| family.name() == "siphon_http_source_token_failures_total")
        .flat_map(|family| family.get_metric().iter())
        .filter(|metric| {
            let labels: Vec<_> = metric
                .get_label()
                .iter()
                .map(|label| (label.name(), label.value()))
                .collect();
            labels.contains(&("source", "lcr")) && labels.contains(&("reason", reason))
        })
        .map(|metric| metric.get_counter().value() as u64)
        .sum()
}

#[tokio::test]
async fn basic_client_auth_fetches_a_token_and_sends_it_as_bearer() {
    let stub = Stub::start(vec![
        ("/token", vec![(200, token_body("lcr-basic", Some(3600)))]),
        ("/route", vec![(200, DECISION.to_string())]),
    ])
    .await;
    let (_directory, oauth2) = oauth2_config(&format!("{}/token", stub.base), "lcr-basic-secret");
    let config = lcr_config(format!("{}/route", stub.base), 2000, oauth2);

    let outcome = client(&config).route(&request()).await;

    assert_eq!(carrier(&outcome), "carrier-a");
    let token = stub.seen("/token");
    assert_eq!(token.len(), 1);
    assert!(token[0]
        .header("authorization")
        .is_some_and(|value| value.starts_with("Basic ")));
    assert_eq!(token[0].body, "grant_type=client_credentials");
    assert_eq!(authorizations(&stub, "/route"), vec!["Bearer lcr-basic"]);
    assert_eq!(stub.seen("/route")[0].method, "POST");
}

#[tokio::test]
async fn post_client_auth_sends_the_credentials_scope_and_params_in_the_body() {
    let stub = Stub::start(vec![
        ("/token", vec![(200, token_body("lcr-post", Some(3600)))]),
        ("/route", vec![(200, DECISION.to_string())]),
    ])
    .await;
    let (_directory, mut oauth2) =
        oauth2_config(&format!("{}/token", stub.base), "lcr-post-secret");
    oauth2.client_auth = OAuth2ClientAuth::Post;
    oauth2.client_id = "lcr-post-client".to_string();
    oauth2.scope = Some("lcr.route".to_string());
    oauth2
        .params
        .insert("resource".to_string(), "urn:example:lcr".to_string());
    let config = lcr_config(format!("{}/route", stub.base), 2000, oauth2);

    let outcome = client(&config).route(&request()).await;

    assert_eq!(carrier(&outcome), "carrier-a");
    let token = stub.seen("/token");
    assert_eq!(token[0].header("authorization"), None);
    assert_eq!(
        token[0].body,
        "grant_type=client_credentials&client_id=lcr-post-client&client_secret=lcr-post-secret\
         &scope=lcr.route&resource=urn%3Aexample%3Alcr"
    );
    assert_eq!(authorizations(&stub, "/route"), vec!["Bearer lcr-post"]);
}

#[tokio::test]
async fn the_token_is_reused_across_queries() {
    let stub = Stub::start(vec![
        ("/token", vec![(200, token_body("lcr-reused", Some(3600)))]),
        ("/route", vec![(200, DECISION.to_string())]),
    ])
    .await;
    let (_directory, oauth2) = oauth2_config(&format!("{}/token", stub.base), "lcr-reuse-secret");
    let config = lcr_config(format!("{}/route", stub.base), 2000, oauth2);
    let client = client(&config);

    for _ in 0..3 {
        assert_eq!(carrier(&client.route(&request()).await), "carrier-a");
    }

    assert_eq!(stub.seen("/token").len(), 1);
    assert_eq!(stub.seen("/route").len(), 3);
}

#[tokio::test]
async fn a_401_refreshes_the_token_and_retries_once() {
    let stub = Stub::start(vec![
        (
            "/token",
            vec![
                (200, token_body("lcr-old", Some(3600))),
                (200, token_body("lcr-new", Some(3600))),
            ],
        ),
        (
            "/route",
            vec![(401, "{}".to_string()), (200, DECISION.to_string())],
        ),
    ])
    .await;
    let (_directory, oauth2) = oauth2_config(&format!("{}/token", stub.base), "lcr-401-secret");
    let config = lcr_config(format!("{}/route", stub.base), 2000, oauth2);

    let outcome = client(&config).route(&request()).await;

    assert_eq!(carrier(&outcome), "carrier-a");
    assert_eq!(
        authorizations(&stub, "/route"),
        vec!["Bearer lcr-old", "Bearer lcr-new"]
    );
}

#[tokio::test]
async fn a_second_401_falls_back() {
    let stub = Stub::start(vec![
        ("/token", vec![(200, token_body("lcr-refused", Some(3600)))]),
        ("/route", vec![(401, "{}".to_string())]),
    ])
    .await;
    let (_directory, oauth2) = oauth2_config(&format!("{}/token", stub.base), "lcr-refused-secret");
    let config = lcr_config(format!("{}/route", stub.base), 2000, oauth2);

    let outcome = client(&config).route(&request()).await;

    assert_eq!(carrier(&outcome), "fallback:emergency");
    assert_eq!(stub.seen("/route").len(), 2);
    assert_eq!(stub.seen("/token").len(), 2);
}

#[tokio::test]
async fn a_token_endpoint_that_is_down_falls_back_and_is_counted() {
    let stub = Stub::start(vec![("/route", vec![(200, DECISION.to_string())])]).await;
    let token_url = format!(
        "http://{}/token",
        crate::transport::testutil::free_tcp_port()
    );
    let (_directory, oauth2) = oauth2_config(&token_url, "lcr-down-secret");
    let mut config = lcr_config(format!("{}/route", stub.base), 2000, oauth2);
    let before = lcr_token_failures("connect");

    assert_eq!(
        carrier(&client(&config).route(&request()).await),
        "fallback:emergency"
    );
    config.fallback_gateway_group = None;
    assert_eq!(
        client(&config).route(&request()).await,
        LcrOutcome::Unavailable
    );

    assert!(stub.seen("/route").is_empty(), "no query without a token");
    assert!(lcr_token_failures("connect") >= before + 2);
}

/// A server that answers every request with `body` after `delay`.
async fn slow_server(delay: Duration, body: String) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let base = format!("http://{}", listener.local_addr().expect("addr"));
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let body = body.clone();
            tokio::spawn(async move {
                let mut buffer = [0u8; 4096];
                let _ = stream.read(&mut buffer).await;
                tokio::time::sleep(delay).await;
                let answer = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(answer.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    base
}

/// The token request and the query each finish inside `timeout_ms`, but not
/// both: the call must fall back at the deadline, not wait for the two.
#[tokio::test]
async fn the_token_request_and_the_query_share_one_timeout() {
    let delay = Duration::from_millis(300);
    let token = slow_server(delay, token_body("lcr-slow", Some(3600))).await;
    let api = slow_server(delay, DECISION.to_string()).await;
    let (_directory, oauth2) = oauth2_config(&format!("{token}/token"), "lcr-slow-secret");
    let config = lcr_config(format!("{api}/route"), 450, oauth2);
    let client = client(&config);

    let started = Instant::now();
    let outcome = client.route(&request()).await;
    let waited = started.elapsed();

    assert_eq!(carrier(&outcome), "fallback:emergency");
    assert!(
        waited < Duration::from_millis(450 + 150),
        "waited {waited:?} for a 450 ms budget"
    );
}

#[tokio::test]
async fn lcr_and_the_gateway_source_share_one_provider() {
    let stub = Stub::start(vec![(
        "/token",
        vec![(200, token_body("shared", Some(3600)))],
    )])
    .await;
    let (_directory, oauth2) = oauth2_config(&format!("{}/token", stub.base), "lcr-shared-secret");
    let gateway = crate::http_oauth2::SourceAuth::new(
        "gateway",
        "gateway.http",
        None,
        Some(&oauth2),
        Duration::from_secs(2),
    )
    .expect("gateway");
    let config = lcr_config("https://lcr.example.com/route".to_string(), 1000, oauth2);
    let lcr = client(&config);

    let (
        crate::http_oauth2::SourceAuth::OAuth2 {
            provider: first, ..
        },
        crate::http_oauth2::SourceAuth::OAuth2 {
            provider: second,
            source,
        },
    ) = (&gateway, &lcr.auth)
    else {
        panic!("both authenticate with oauth2");
    };
    assert!(Arc::ptr_eq(first, second));
    assert_eq!(*source, "lcr");
}

#[test]
fn a_fixed_auth_header_is_still_sent_as_configured() {
    let config = LcrConfig {
        auth_header: Some("Bearer fixed".to_string()),
        oauth2: None,
        ..lcr_config(
            "https://lcr.example.com/route".to_string(),
            1000,
            HttpOAuth2Config {
                token_url: String::new(),
                client_id: String::new(),
                client_secret_file: String::new(),
                client_auth: OAuth2ClientAuth::Basic,
                scope: None,
                params: Default::default(),
            },
        )
    };
    let client = client(&config);
    assert!(matches!(
        &client.auth,
        crate::http_oauth2::SourceAuth::Header(header) if header == "Bearer fixed"
    ));
}

// --- config load --------------------------------------------------------

fn load(lcr_block: &str) -> Result<crate::config::Config, String> {
    crate::config::Config::from_str(&format!(
        "listen:\n  udp: [\"0.0.0.0:5060\"]\ndomain:\n  local: [\"example.com\"]\n{lcr_block}"
    ))
    .map_err(|error| error.to_string())
}

#[test]
fn auth_header_and_oauth2_together_are_refused_at_load() {
    let (_directory, oauth2) = oauth2_config("https://auth.example.com/token", "lcr-both");
    let error = load(&format!(
        "lcr:\n  api_url: https://lcr.example.com/route\n  auth_header: \"Bearer fixed\"\n  \
         oauth2:\n    token_url: https://auth.example.com/token\n    client_id: siphon-node\n    \
         client_secret_file: {}\n",
        oauth2.client_secret_file
    ))
    .expect_err("refused");
    assert!(
        error.contains("lcr") && error.contains("auth_header") && error.contains("oauth2"),
        "{error}"
    );
}

#[test]
fn an_insecure_token_url_is_refused_at_load() {
    let (_directory, oauth2) = oauth2_config("https://auth.example.com/token", "lcr-insecure");
    let error = load(&format!(
        "lcr:\n  api_url: https://lcr.example.com/route\n  oauth2:\n    \
         token_url: http://auth.example.com/token\n    client_id: siphon-node\n    \
         client_secret_file: {}\n",
        oauth2.client_secret_file
    ))
    .expect_err("refused");
    assert!(error.contains("lcr.oauth2.token_url"), "{error}");
}

#[cfg(unix)]
#[test]
fn a_world_readable_secret_is_refused_at_load() {
    use std::os::unix::fs::PermissionsExt;
    let (_directory, oauth2) = oauth2_config("https://auth.example.com/token", "lcr-open");
    std::fs::set_permissions(
        &oauth2.client_secret_file,
        std::fs::Permissions::from_mode(0o644),
    )
    .expect("chmod");
    let error = load(&format!(
        "lcr:\n  api_url: https://lcr.example.com/route\n  oauth2:\n    \
         token_url: https://auth.example.com/token\n    client_id: siphon-node\n    \
         client_secret_file: {}\n",
        oauth2.client_secret_file
    ))
    .expect_err("refused");
    assert!(error.contains("readable by every user"), "{error}");
}

#[test]
fn a_valid_oauth2_block_loads() {
    let (_directory, oauth2) = oauth2_config("https://auth.example.com/token", "lcr-ok");
    let config = load(&format!(
        "lcr:\n  api_url: https://lcr.example.com/route\n  oauth2:\n    \
         token_url: https://auth.example.com/token\n    client_id: siphon-node\n    \
         client_secret_file: {}\n    client_auth: post\n    params: {{resource: \"urn:example\"}}\n",
        oauth2.client_secret_file
    ))
    .expect("loads");
    let oauth2 = config
        .lcr
        .and_then(|lcr| lcr.oauth2)
        .expect("the block is kept");
    assert_eq!(oauth2.client_auth, OAuth2ClientAuth::Post);
    assert_eq!(
        oauth2.params.get("resource").map(String::as_str),
        Some("urn:example")
    );
}
