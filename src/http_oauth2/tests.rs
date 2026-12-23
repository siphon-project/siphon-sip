//! The token client against a loopback stub token endpoint and source.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::*;

/// One request the stub saw.
#[derive(Debug, Clone)]
pub(crate) struct SeenRequest {
    pub(crate) method: String,
    pub(crate) path: String,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: String,
}

impl SeenRequest {
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

/// Each path's queue of `(status, body)` answers.
type Routes = HashMap<String, VecDeque<(u16, String)>>;

/// A scripted HTTP server: each path answers from its queue of
/// `(status, body)`, repeating the last answer once the queue is down to one.
pub(crate) struct Stub {
    pub(crate) base: String,
    seen: Arc<Mutex<Vec<SeenRequest>>>,
}

impl Stub {
    pub(crate) async fn start(routes: Vec<(&str, Vec<(u16, String)>)>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let base = format!("http://{}", listener.local_addr().expect("addr"));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let routes: Arc<Mutex<Routes>> = Arc::new(Mutex::new(
            routes
                .into_iter()
                .map(|(path, answers)| (path.to_string(), answers.into_iter().collect()))
                .collect(),
        ));
        let recorder = Arc::clone(&seen);
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let recorder = Arc::clone(&recorder);
                let routes = Arc::clone(&routes);
                tokio::spawn(async move {
                    let Some(request) = read_request(&mut stream).await else {
                        return;
                    };
                    let (status, body) = {
                        let mut routes = routes.lock().expect("routes");
                        match routes.get_mut(&request.path) {
                            Some(queue) if queue.len() > 1 => queue.pop_front().expect("non-empty"),
                            Some(queue) => queue.front().cloned().expect("one answer"),
                            None => (404, "{}".to_string()),
                        }
                    };
                    recorder.lock().expect("seen").push(request);
                    let answer = format!(
                        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(answer.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        Stub { base, seen }
    }

    pub(crate) fn seen(&self, path: &str) -> Vec<SeenRequest> {
        self.seen
            .lock()
            .expect("seen")
            .iter()
            .filter(|request| request.path == path)
            .cloned()
            .collect()
    }
}

/// Read one request: the head, then `Content-Length` bytes of body.
async fn read_request(stream: &mut tokio::net::TcpStream) -> Option<SeenRequest> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        let read = stream.read(&mut chunk).await.ok()?;
        if read == 0 {
            return None;
        }
        buffer.extend_from_slice(&chunk[..read]);
        if let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            break position + 4;
        }
    };
    let head = String::from_utf8_lossy(&buffer[..head_end]).into_owned();
    let mut lines = head.split("\r\n");
    let mut request_line = lines.next()?.split(' ');
    let method = request_line.next()?.to_string();
    let path = request_line.next()?.to_string();
    let headers: Vec<(String, String)> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(key, value)| (key.trim().to_string(), value.trim().to_string()))
        .collect();
    let length = headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.parse::<usize>().ok())
        .unwrap_or(0);
    while buffer.len() < head_end + length {
        let read = stream.read(&mut chunk).await.ok()?;
        if read == 0 {
            break;
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
    let body = String::from_utf8_lossy(&buffer[head_end..]).into_owned();
    Some(SeenRequest {
        method,
        path,
        headers,
        body,
    })
}

pub(crate) fn token_body(token: &str, expires_in: Option<u64>) -> String {
    match expires_in {
        Some(seconds) => {
            format!(r#"{{"access_token":"{token}","token_type":"Bearer","expires_in":{seconds}}}"#)
        }
        None => format!(r#"{{"access_token":"{token}","token_type":"Bearer"}}"#),
    }
}

/// A private secret file and an `oauth2` block aimed at `token_url`.
pub(crate) fn oauth2_config(
    token_url: &str,
    secret: &str,
) -> (tempfile::TempDir, HttpOAuth2Config) {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("client-secret");
    std::fs::write(&path, format!("{secret}\n")).expect("write");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    }
    let config = HttpOAuth2Config {
        token_url: token_url.to_string(),
        client_id: "siphon-node".to_string(),
        client_secret_file: path.to_string_lossy().into_owned(),
        client_auth: OAuth2ClientAuth::Basic,
        scope: None,
        params: BTreeMap::new(),
    };
    (directory, config)
}

fn provider(config: &HttpOAuth2Config) -> TokenProvider {
    TokenProvider::new(config, "gateway.http.oauth2", Duration::from_secs(2)).expect("builds")
}

fn failures(source: &str, reason: &str) -> u64 {
    token_failures()
        .expect("the counter exists")
        .with_label_values(&[source, reason])
        .get()
}

// --- encoding: known-answer vectors -------------------------------------

#[test]
fn form_encoding_matches_the_whatwg_byte_serialiser() {
    assert_eq!(form_urlencode("AZaz09*-._"), "AZaz09*-._");
    assert_eq!(form_urlencode("a b"), "a+b");
    assert_eq!(form_urlencode("a:b/c?d=e&f"), "a%3Ab%2Fc%3Fd%3De%26f");
    assert_eq!(form_urlencode("urn:example"), "urn%3Aexample");
    // U+00E9 is C3 A9 in UTF-8.
    assert_eq!(form_urlencode("caf\u{e9}~+"), "caf%C3%A9%7E%2B");
}

#[test]
fn basic_credentials_encode_both_halves_before_joining() {
    // RFC 6749 §2.3.1: "s3:cr\u{e9}t" form-encodes to "s3%3Acr%C3%A9t", so the
    // decoded pair is "siphon-node:s3%3Acr%C3%A9t".
    assert_eq!(
        basic_credentials("siphon-node", "s3:cr\u{e9}t"),
        "Basic c2lwaG9uLW5vZGU6czMlM0FjciVDMyVBOXQ="
    );
}

#[test]
fn the_expiry_margin_is_a_tenth_capped_at_a_minute() {
    assert_eq!(
        expiry_margin(Duration::from_secs(3600)),
        Duration::from_secs(60)
    );
    assert_eq!(
        expiry_margin(Duration::from_secs(300)),
        Duration::from_secs(30)
    );
    assert_eq!(expiry_margin(Duration::from_secs(0)), Duration::ZERO);
}

#[test]
fn the_failure_counter_can_be_created_and_registered() {
    let registry = Registry::new();
    register(&registry).expect("registers");
}

// --- the token request ----------------------------------------------------

#[tokio::test]
async fn basic_sends_the_credentials_in_the_header_and_not_the_body() {
    let stub = Stub::start(vec![(
        "/token",
        vec![(200, token_body("tok1", Some(3600)))],
    )])
    .await;
    let (_directory, config) = oauth2_config(&format!("{}/token", stub.base), "s3:cr\u{e9}t");
    let header = provider(&config).bearer("gateway").await.expect("token");
    assert_eq!(header.to_str().expect("ascii"), "Bearer tok1");
    assert!(header.is_sensitive());

    let request = &stub.seen("/token")[0];
    assert_eq!(request.method, "POST");
    assert_eq!(
        request.header("authorization"),
        Some("Basic c2lwaG9uLW5vZGU6czMlM0FjciVDMyVBOXQ=")
    );
    assert_eq!(
        request.header("content-type"),
        Some("application/x-www-form-urlencoded")
    );
    assert_eq!(request.body, "grant_type=client_credentials");
}

#[tokio::test]
async fn post_sends_the_credentials_in_the_body_with_scope_and_params() {
    let stub = Stub::start(vec![(
        "/token",
        vec![(200, token_body("tok1", Some(3600)))],
    )])
    .await;
    let (_directory, mut config) = oauth2_config(&format!("{}/token", stub.base), "s3 cret");
    config.client_auth = OAuth2ClientAuth::Post;
    config.scope = Some("gateways.read trunks.read".to_string());
    config
        .params
        .insert("resource".to_string(), "urn:example".to_string());
    provider(&config).bearer("gateway").await.expect("token");

    let request = &stub.seen("/token")[0];
    assert_eq!(request.header("authorization"), None);
    assert_eq!(
        request.body,
        "grant_type=client_credentials&client_id=siphon-node&client_secret=s3+cret\
         &scope=gateways.read+trunks.read&resource=urn%3Aexample"
    );
}

#[tokio::test]
async fn the_token_is_reused_across_reads() {
    let stub = Stub::start(vec![(
        "/token",
        vec![(200, token_body("tok1", Some(3600)))],
    )])
    .await;
    let (_directory, config) = oauth2_config(&format!("{}/token", stub.base), "s3cret");
    let provider = provider(&config);
    for _ in 0..5 {
        provider.bearer("gateway").await.expect("token");
    }
    assert_eq!(stub.seen("/token").len(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_token_is_replaced_before_it_expires() {
    let stub = Stub::start(vec![(
        "/token",
        vec![
            (200, token_body("tok1", Some(100))),
            (200, token_body("tok2", Some(100))),
        ],
    )])
    .await;
    let (_directory, config) = oauth2_config(&format!("{}/token", stub.base), "s3cret");
    let provider = provider(&config);
    assert_eq!(
        provider.bearer("gateway").await.expect("t").to_str().ok(),
        Some("Bearer tok1")
    );
    // Lifetime 100 s, margin 10 s: still tok1 at 89 s, replaced at 91 s.
    tokio::time::advance(Duration::from_secs(89)).await;
    assert_eq!(
        provider.bearer("gateway").await.expect("t").to_str().ok(),
        Some("Bearer tok1")
    );
    tokio::time::advance(Duration::from_secs(2)).await;
    assert_eq!(
        provider.bearer("gateway").await.expect("t").to_str().ok(),
        Some("Bearer tok2")
    );
    assert_eq!(stub.seen("/token").len(), 2);
}

#[tokio::test(start_paused = true)]
async fn a_token_without_expires_in_is_kept_until_invalidated() {
    let stub = Stub::start(vec![(
        "/token",
        vec![
            (200, token_body("tok1", None)),
            (200, token_body("tok2", None)),
        ],
    )])
    .await;
    let (_directory, config) = oauth2_config(&format!("{}/token", stub.base), "s3cret");
    let provider = provider(&config);
    let first = provider.bearer("gateway").await.expect("t");
    tokio::time::advance(Duration::from_secs(86_400)).await;
    assert_eq!(provider.bearer("gateway").await.expect("t"), first);
    provider.invalidate(&first).await;
    assert_eq!(
        provider.bearer("gateway").await.expect("t").to_str().ok(),
        Some("Bearer tok2")
    );
}

#[tokio::test]
async fn invalidating_an_already_replaced_token_keeps_the_new_one() {
    let stub = Stub::start(vec![(
        "/token",
        vec![
            (200, token_body("tok1", None)),
            (200, token_body("tok2", None)),
        ],
    )])
    .await;
    let (_directory, config) = oauth2_config(&format!("{}/token", stub.base), "s3cret");
    let provider = provider(&config);
    let first = provider.bearer("gateway").await.expect("t");
    provider.invalidate(&first).await;
    let second = provider.bearer("gateway").await.expect("t");
    // A slower caller reports the token it held, which is already gone.
    provider.invalidate(&first).await;
    assert_eq!(provider.bearer("gateway").await.expect("t"), second);
    assert_eq!(stub.seen("/token").len(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_callers_share_one_token_request() {
    let stub = Stub::start(vec![(
        "/token",
        vec![(200, token_body("tok1", Some(3600)))],
    )])
    .await;
    let (_directory, config) = oauth2_config(&format!("{}/token", stub.base), "s3cret");
    let provider = Arc::new(provider(&config));
    let callers: Vec<_> = (0..16)
        .map(|_| {
            let provider = Arc::clone(&provider);
            tokio::spawn(async move { provider.bearer("gateway").await })
        })
        .collect();
    for caller in callers {
        caller.await.expect("joins").expect("token");
    }
    assert_eq!(stub.seen("/token").len(), 1);
}

#[tokio::test]
async fn a_token_that_is_not_bearer_is_refused_and_counted() {
    let stub = Stub::start(vec![(
        "/token",
        vec![(
            200,
            r#"{"access_token":"tok1","token_type":"mac"}"#.to_string(),
        )],
    )])
    .await;
    let (_directory, config) = oauth2_config(&format!("{}/token", stub.base), "s3cret");
    let before = failures("registrant", "token_type");
    let error = provider(&config)
        .bearer("registrant")
        .await
        .expect_err("refused");
    assert_eq!(error.failure, TokenFailure::TokenType);
    assert_eq!(failures("registrant", "token_type"), before + 1);
}

#[tokio::test]
async fn a_refusing_or_garbled_endpoint_is_a_typed_failure() {
    let stub = Stub::start(vec![
        (
            "/denied",
            vec![(401, r#"{"error":"invalid_client"}"#.to_string())],
        ),
        ("/garbled", vec![(200, "not json".to_string())]),
        ("/bad-token", vec![(200, token_body("has space", None))]),
    ])
    .await;
    for (path, failure) in [
        ("/denied", TokenFailure::Status),
        ("/garbled", TokenFailure::Body),
        ("/bad-token", TokenFailure::Body),
    ] {
        let (_directory, config) = oauth2_config(&format!("{}{path}", stub.base), "s3cret");
        let error = provider(&config).bearer("gateway").await.expect_err(path);
        assert_eq!(error.failure, failure, "{path}");
    }
}

#[tokio::test]
async fn an_unreachable_endpoint_is_a_connect_failure() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let address = listener.local_addr().expect("addr");
    drop(listener);
    let (_directory, config) = oauth2_config(&format!("http://{address}/token"), "s3cret");
    let before = failures("gateway", "connect");
    let error = provider(&config).bearer("gateway").await.expect_err("down");
    assert_eq!(error.failure, TokenFailure::Connect);
    assert!(failures("gateway", "connect") > before);
}

// --- sharing and the source side -------------------------------------------

#[tokio::test]
async fn sources_with_the_same_credentials_share_one_provider() {
    let stub = Stub::start(vec![(
        "/token",
        vec![(200, token_body("tok1", Some(3600)))],
    )])
    .await;
    let (_directory, config) = oauth2_config(&format!("{}/token", stub.base), "s3cret");
    let timeout = Duration::from_secs(2);
    let gateway =
        SourceAuth::new("gateway", "gateway.http", None, Some(&config), timeout).expect("gateway");
    let registrant = SourceAuth::new(
        "registrant",
        "registrant.http",
        None,
        Some(&config),
        timeout,
    )
    .expect("registrant");
    let (
        SourceAuth::OAuth2 {
            provider: first, ..
        },
        SourceAuth::OAuth2 {
            provider: second, ..
        },
    ) = (&gateway, &registrant)
    else {
        panic!("both are oauth2");
    };
    assert!(Arc::ptr_eq(first, second));

    let mut other = config.clone();
    other.scope = Some("different".to_string());
    let separate =
        SourceAuth::new("gateway", "gateway.http", None, Some(&other), timeout).expect("other");
    let SourceAuth::OAuth2 {
        provider: third, ..
    } = &separate
    else {
        panic!("oauth2");
    };
    assert!(!Arc::ptr_eq(first, third));
}

#[tokio::test]
async fn a_401_fetches_a_new_token_and_retries_once() {
    let stub = Stub::start(vec![
        (
            "/token",
            vec![
                (200, token_body("tok1", Some(3600))),
                (200, token_body("tok2", Some(3600))),
            ],
        ),
        (
            "/source",
            vec![(401, "{}".to_string()), (200, "{}".to_string())],
        ),
    ])
    .await;
    let (_directory, config) = oauth2_config(&format!("{}/token", stub.base), "s3cret-retry");
    let auth = SourceAuth::new(
        "gateway",
        "gateway.http",
        None,
        Some(&config),
        Duration::from_secs(2),
    )
    .expect("auth");
    let client = reqwest::Client::new();
    let url = format!("{}/source", stub.base);
    let response = auth.send(|| client.get(&url)).await.expect("sent");
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let seen: Vec<_> = stub
        .seen("/source")
        .iter()
        .map(|request| {
            request
                .header("authorization")
                .unwrap_or_default()
                .to_string()
        })
        .collect();
    assert_eq!(seen, vec!["Bearer tok1", "Bearer tok2"]);
}

#[tokio::test]
async fn a_second_401_is_returned_rather_than_retried_again() {
    let stub = Stub::start(vec![
        ("/token", vec![(200, token_body("tok1", Some(3600)))]),
        ("/source", vec![(401, "{}".to_string())]),
    ])
    .await;
    let (_directory, config) = oauth2_config(&format!("{}/token", stub.base), "s3cret-twice");
    let auth = SourceAuth::new(
        "gateway",
        "gateway.http",
        None,
        Some(&config),
        Duration::from_secs(2),
    )
    .expect("auth");
    let client = reqwest::Client::new();
    let url = format!("{}/source", stub.base);
    let response = auth.send(|| client.get(&url)).await.expect("sent");
    assert_eq!(response.status(), reqwest::StatusCode::UNAUTHORIZED);
    assert_eq!(stub.seen("/source").len(), 2);
    assert_eq!(stub.seen("/token").len(), 2);
}

#[tokio::test]
async fn a_fixed_header_is_sent_as_configured() {
    let stub = Stub::start(vec![("/source", vec![(200, "{}".to_string())])]).await;
    let auth = SourceAuth::new(
        "gateway",
        "gateway.http",
        Some("Bearer fixed"),
        None,
        Duration::from_secs(2),
    )
    .expect("auth");
    let client = reqwest::Client::new();
    let url = format!("{}/source", stub.base);
    auth.send(|| client.get(&url)).await.expect("sent");
    assert_eq!(
        stub.seen("/source")[0].header("authorization"),
        Some("Bearer fixed")
    );
    assert!(!format!("{auth:?}").contains("fixed"));
}

#[tokio::test]
async fn neither_the_secret_nor_a_token_is_logged_or_shown() {
    let log = crate::log_capture::LogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .with_writer(log.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let stub = Stub::start(vec![
        (
            "/token",
            vec![
                (200, token_body("leakedtoken1", Some(3600))),
                (500, "{}".to_string()),
            ],
        ),
        ("/source", vec![(401, "{}".to_string())]),
    ])
    .await;
    let (_directory, config) = oauth2_config(&format!("{}/token", stub.base), "leakedsecret");
    let auth = SourceAuth::new(
        "gateway",
        "gateway.http",
        None,
        Some(&config),
        Duration::from_secs(2),
    )
    .expect("auth");
    let client = reqwest::Client::new();
    let url = format!("{}/source", stub.base);
    let error = auth
        .send(|| client.get(&url))
        .await
        .expect_err("the refetch fails");
    tracing::warn!(%error, auth = ?auth, "source read failed");

    let rendered = log.rendered();
    assert!(rendered.contains("source read failed"), "{rendered}");
    for secret in [
        "leakedtoken1",
        "leakedsecret",
        "c2lwaG9uLW5vZGU6bGVha2Vkc2VjcmV0",
    ] {
        assert!(!rendered.contains(secret), "{secret} in {rendered}");
        assert!(!error.to_string().contains(secret));
    }
}
