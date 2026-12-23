use super::*;

/// A secret file under a fresh temporary directory, with `mode`.
fn secret_file(contents: &str, mode: u32) -> (tempfile::TempDir, String) {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("client-secret");
    std::fs::write(&path, contents).expect("write the secret");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
            .expect("chmod the secret");
    }
    let path = path.to_string_lossy().into_owned();
    (directory, path)
}

fn parse(yaml: &str) -> HttpOAuth2Config {
    crate::config::yaml::from_str(yaml).expect("the block parses")
}

fn block(secret_path: &str) -> String {
    format!(
        "token_url: https://auth.example.com/oauth2/token\n\
         client_id: siphon-node\n\
         client_secret_file: {secret_path}\n"
    )
}

#[test]
fn the_block_parses_with_basic_as_the_default() {
    let config = parse(&block("/run/secret"));
    assert_eq!(config.token_url, "https://auth.example.com/oauth2/token");
    assert_eq!(config.client_id, "siphon-node");
    assert_eq!(config.client_auth, OAuth2ClientAuth::Basic);
    assert_eq!(config.scope, None);
    assert!(config.params.is_empty());
}

#[test]
fn post_scope_and_params_parse() {
    let config = parse(&format!(
        "{}client_auth: post\nscope: gateways.read\nparams: {{resource: \"urn:example\", audience: provisioning}}\n",
        block("/run/secret")
    ));
    assert_eq!(config.client_auth, OAuth2ClientAuth::Post);
    assert_eq!(config.scope.as_deref(), Some("gateways.read"));
    assert_eq!(
        config.params.get("resource").map(String::as_str),
        Some("urn:example")
    );
    assert_eq!(
        config.params.get("audience").map(String::as_str),
        Some("provisioning")
    );
}

#[test]
fn an_unknown_client_auth_is_refused_at_parse() {
    let parsed: Result<HttpOAuth2Config, _> =
        crate::config::yaml::from_str(&format!("{}client_auth: jwt\n", block("/run/secret")));
    assert!(parsed.is_err());
}

#[test]
fn a_readable_secret_passes_the_check() {
    let (_directory, path) = secret_file("s3cret\n", 0o600);
    parse(&block(&path))
        .check("gateway.http.oauth2")
        .expect("a private, non-empty secret over https is accepted");
}

#[test]
fn the_secret_loses_only_its_trailing_newline() {
    let (_directory, path) = secret_file("  s3:cr et \r\n", 0o600);
    assert_eq!(
        read_client_secret(&path, "gateway.http.oauth2").expect("reads"),
        "  s3:cr et "
    );
}

#[test]
fn a_plain_http_token_url_is_refused_unless_loopback() {
    let (_directory, path) = secret_file("s3cret", 0o600);
    let mut config = parse(&block(&path));
    config.token_url = "http://auth.example.com/oauth2/token".to_string();
    let error = config.check("gateway.http.oauth2").expect_err("refused");
    assert!(error.contains("gateway.http.oauth2.token_url"), "{error}");

    config.token_url = "http://127.0.0.1:8080/oauth2/token".to_string();
    config
        .check("gateway.http.oauth2")
        .expect("loopback http is allowed");
}

#[test]
fn a_missing_secret_file_is_refused() {
    let config = parse(&block("/nonexistent/siphon/client-secret"));
    let error = config.check("registrant.http.oauth2").expect_err("refused");
    assert!(
        error.contains("registrant.http.oauth2.client_secret_file"),
        "{error}"
    );
}

#[test]
fn an_empty_secret_file_is_refused() {
    let (_directory, path) = secret_file("\n", 0o600);
    let error = parse(&block(&path))
        .check("gateway.http.oauth2")
        .expect_err("refused");
    assert!(error.contains("is empty"), "{error}");
}

#[cfg(unix)]
#[test]
fn a_world_readable_secret_file_is_refused() {
    let (_directory, path) = secret_file("s3cret", 0o644);
    let error = parse(&block(&path))
        .check("gateway.http.oauth2")
        .expect_err("refused");
    assert!(error.contains("readable by every user"), "{error}");
}

#[test]
fn an_empty_client_id_is_refused() {
    let (_directory, path) = secret_file("s3cret", 0o600);
    let mut config = parse(&block(&path));
    config.client_id = " ".to_string();
    assert!(config.check("gateway.http.oauth2").is_err());
}

#[test]
fn params_cannot_override_the_fields_siphon_sets() {
    let (_directory, path) = secret_file("s3cret", 0o600);
    for key in ["grant_type", "client_id", "client_secret", "scope"] {
        let mut config = parse(&block(&path));
        config.params.insert(key.to_string(), "x".to_string());
        let error = config.check("gateway.http.oauth2").expect_err(key);
        assert!(error.contains(key), "{error}");
    }
}

#[test]
fn auth_header_and_oauth2_are_mutually_exclusive() {
    let (_directory, path) = secret_file("s3cret", 0o600);
    let config = parse(&block(&path));
    let error = check_source_auth("gateway.http", Some("Bearer fixed"), Some(&config))
        .expect_err("both is refused");
    assert!(
        error.contains("auth_header") && error.contains("oauth2"),
        "{error}"
    );
    check_source_auth("gateway.http", Some("Bearer fixed"), None).expect("header alone");
    check_source_auth("gateway.http", None, Some(&config)).expect("oauth2 alone");
    check_source_auth("gateway.http", None, None).expect("neither");
}

#[test]
fn the_secret_never_reaches_debug() {
    let (_directory, path) = secret_file("very-private-secret", 0o600);
    let config = parse(&block(&path));
    let rendered = format!("{config:?}");
    assert!(!rendered.contains("very-private-secret"), "{rendered}");
}
