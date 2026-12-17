//! `auth.database.identity_column` on the digest path: a credential whose row
//! names an identity verifies as that identity (`request.auth_user`) while the
//! username the device sent stays `request.auth_username`, so several
//! credentials register one AoR under `registrar.enforce_auth_aor_match`.
//!
//! Driven through the credential cache, as the other database tests are: the
//! cache is the seam that lets the verify half run without a database, and the
//! identity has to survive it.

use std::sync::{Arc, Mutex};

use pyo3::prelude::*;

use super::{md5_hex, now_unix_secs, PyAuth};
use crate::auth::credential_cache::{CredentialKey, StoredCredential};
use crate::config::{AuthBackendType, DatabaseAuthConfig};
use crate::script::api::request::PyRequest;
use crate::sip::builder::SipMessageBuilder;
use crate::sip::message::Method;
use crate::sip::uri::SipUri;

const REALM: &str = "example.com";

/// A database backend whose rows name an identity, with `credentials` already
/// cached as `(username, password, identity)`. The database itself is
/// unreachable, so a lookup that misses the cache cannot answer.
fn auth_with(credentials: &[(&str, &str, Option<&str>)]) -> PyAuth {
    let mut auth = PyAuth::empty();
    auth.set_backend_type(AuthBackendType::Database);
    auth.set_database_config(DatabaseAuthConfig {
        url: "postgresql://127.0.0.1:9/siphon".to_string(),
        query: "SELECT password, extension FROM credentials WHERE username = $1".to_string(),
        ha1: false,
        cache_ttl_secs: 300,
        timeout_ms: 2000,
        identity_column: Some("extension".to_string()),
    });
    let cache = auth
        .credential_cache
        .as_ref()
        .expect("a non-zero cache_ttl_secs enables the cache");
    for (username, password, identity) in credentials {
        cache.store_credential(
            &CredentialKey::new(REALM, username, None),
            &StoredCredential {
                secret: password.to_string(),
                identity: identity.map(str::to_string),
            },
        );
    }
    auth
}

/// A REGISTER for `sip:1001@example.com` signed as `username`/`password`.
fn register_as(username: &str, password: &str) -> PyRequest {
    let nonce = format!("{:016x}.test", now_unix_secs());
    let digest_uri = "sip:example.com";
    let ha1 = md5_hex(&format!("{username}:{REALM}:{password}"));
    let ha2 = md5_hex(&format!("REGISTER:{digest_uri}"));
    let response = md5_hex(&format!("{ha1}:{nonce}:{ha2}"));
    let message = SipMessageBuilder::new()
        .request(Method::Register, SipUri::new(REALM.to_string()))
        .via("SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-identity".to_string())
        .to(format!("<sip:1001@{REALM}>"))
        .from(format!("<sip:1001@{REALM}>;tag=identity"))
        .call_id("identity@host".to_string())
        .cseq("1 REGISTER".to_string())
        .header(
            "Authorization",
            format!(
                "Digest username=\"{username}\", realm=\"{REALM}\", nonce=\"{nonce}\", \
                 uri=\"{digest_uri}\", response=\"{response}\""
            ),
        )
        .content_length(0)
        .build()
        .expect("a well-formed REGISTER");
    PyRequest::new(
        Arc::new(Mutex::new(message)),
        "udp".to_string(),
        "192.0.2.10".to_string(),
        5060,
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_verified_credential_becomes_the_identity_its_row_names() {
    Python::initialize();
    let auth = auth_with(&[("alice-desk", "desk-secret", Some("1001"))]);
    let mut request = register_as("alice-desk", "desk-secret");

    assert!(auth
        .challenge_www(&mut request, Some(REALM))
        .expect("challenge runs"));
    assert_eq!(request.get_auth_user(), Some("1001"));
    assert_eq!(
        request.auth_credential(),
        Some(("alice-desk", Some(REALM))),
        "the binding keeps the username the device sent"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_null_identity_keeps_the_digest_username() {
    Python::initialize();
    let auth = auth_with(&[("alice-app", "app-secret", None)]);
    let mut request = register_as("alice-app", "app-secret");

    assert!(auth
        .challenge_www(&mut request, Some(REALM))
        .expect("challenge runs"));
    assert_eq!(request.get_auth_user(), Some("alice-app"));
    assert_eq!(request.auth_credential(), Some(("alice-app", Some(REALM))));
}

/// A wrong password must not lend the row's identity to the request.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_credential_takes_no_identity() {
    Python::initialize();
    let auth = auth_with(&[("alice-desk", "desk-secret", Some("1001"))]);
    let mut request = register_as("alice-desk", "not-the-secret");

    assert!(!auth
        .challenge_www(&mut request, Some(REALM))
        .expect("challenge runs"));
    assert_eq!(request.get_auth_user(), None);
    assert_eq!(request.auth_credential(), None);
}

/// The awaitable driver the script APIs take carries the identity too.
#[test]
fn the_awaitable_driver_takes_the_identity_too() {
    const HELPER: &str = "import asyncio\n\
        def call(auth, target, realm):\n    \
            async def run():\n        \
                return await auth.require_www_digest(target, realm)\n    \
            return asyncio.run(run())\n";
    let auth = auth_with(&[("alice-desk", "desk-secret", Some("1001"))]);
    let request = register_as("alice-desk", "desk-secret");

    Python::initialize();
    Python::attach(|python| {
        let helper = pyo3::types::PyModule::from_code(
            python,
            &std::ffi::CString::new(HELPER).expect("helper source"),
            &std::ffi::CString::new("_identity_helper.py").expect("file"),
            &std::ffi::CString::new("_identity_helper").expect("module"),
        )
        .expect("helper compiles");
        let object = Py::new(python, request).expect("request into Python");
        let auth_object = Py::new(python, auth).expect("auth into Python");
        let accepted: bool = helper
            .getattr("call")
            .and_then(|call| call.call1((auth_object, object.bind(python), REALM)))
            .and_then(|accepted| accepted.extract())
            .expect("require_www_digest runs");
        assert!(accepted);
        let request = object.borrow(python);
        assert_eq!(request.get_auth_user(), Some("1001"));
        assert_eq!(request.auth_credential(), Some(("alice-desk", Some(REALM))));
    });
}

/// The identity survives the cache: read from the database once, then served
/// from the cache with the table gone, it is still the identity.
#[cfg(feature = "postgres-backend")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_identity_survives_the_cache() {
    use crate::auth::server::server_tests::against_postgres::{test_url, Credentials};
    let Some(url) = test_url() else { return };
    Python::initialize();
    let table = Credentials::create(
        &url,
        "identity_cache",
        &[("alice-desk", "desk-secret", Some("1001"))],
    )
    .await;
    let mut auth = PyAuth::empty();
    auth.set_backend_type(AuthBackendType::Database);
    auth.set_database_config(DatabaseAuthConfig {
        url: url.clone(),
        query: format!(
            "SELECT password, extension FROM {} WHERE username = $1",
            table.table
        ),
        ha1: false,
        cache_ttl_secs: 300,
        timeout_ms: 5000,
        identity_column: Some("extension".to_string()),
    });

    let mut first = register_as("alice-desk", "desk-secret");
    assert!(auth
        .challenge_www(&mut first, Some(REALM))
        .expect("challenge runs"));
    assert_eq!(first.get_auth_user(), Some("1001"));

    table.drop_table().await;
    let mut second = register_as("alice-desk", "desk-secret");
    assert!(
        auth.challenge_www(&mut second, Some(REALM))
            .expect("challenge runs"),
        "the second registration is answered from the cache"
    );
    assert_eq!(second.get_auth_user(), Some("1001"));
    assert_eq!(second.auth_credential(), Some(("alice-desk", Some(REALM))));
}
