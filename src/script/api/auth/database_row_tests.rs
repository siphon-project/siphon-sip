//! What a credential row names beside the credential, on the digest path.
//!
//! `auth.database.identity_column`: a credential whose row names an identity
//! verifies as that identity (`request.auth_user`) while the username the
//! device sent stays `request.auth_username`, so several credentials register
//! one AoR under `registrar.enforce_auth_aor_match`.
//!
//! `auth.database.expires_column`: at or after the row's expiry the digest is
//! refused, whether the credential came from the cache or the database.
//!
//! Driven through the credential cache where it can be, as the other database
//! tests are: the cache is the seam that lets the verify half run without a
//! database. The tests that need the row itself run against a real server
//! only when `SIPHON_TEST_POSTGRES_URL` names one.

use std::sync::{Arc, Mutex};

use pyo3::prelude::*;

use super::{md5_hex, now_unix_secs, CredentialCheck, PyAuth};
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
        expires_column: None,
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
                expires_at: None,
            },
        );
    }
    auth
}

/// An Authorization header value correct for `username`/`password`.
fn authorization(username: &str, password: &str) -> String {
    let nonce = format!("{:016x}.test", now_unix_secs());
    let digest_uri = "sip:example.com";
    let ha1 = md5_hex(&format!("{username}:{REALM}:{password}"));
    let ha2 = md5_hex(&format!("REGISTER:{digest_uri}"));
    let response = md5_hex(&format!("{ha1}:{nonce}:{ha2}"));
    format!(
        "Digest username=\"{username}\", realm=\"{REALM}\", nonce=\"{nonce}\", \
         uri=\"{digest_uri}\", response=\"{response}\""
    )
}

/// A REGISTER for `sip:1001@example.com` signed as `username`/`password`.
fn register_as(username: &str, password: &str) -> PyRequest {
    let message = SipMessageBuilder::new()
        .request(Method::Register, SipUri::new(REALM.to_string()))
        .via("SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-identity".to_string())
        .to(format!("<sip:1001@{REALM}>"))
        .from(format!("<sip:1001@{REALM}>;tag=identity"))
        .call_id("identity@host".to_string())
        .cseq("1 REGISTER".to_string())
        .header("Authorization", authorization(username, password))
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
        expires_column: None,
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

/// The half after the lookup refuses an expired credential whatever the
/// digest, and drops it from the cache so the next attempt reads the row.
#[test]
fn an_expired_credential_is_refused_and_not_kept() {
    let auth = auth_with(&[]);
    let header = authorization("alice-desk", "desk-secret");
    let prelude = auth
        .database_prelude(&header, REALM)
        .unwrap_or_else(|_| panic!("a well-formed digest reaches the lookup"));
    let cache = auth.credential_cache.as_ref().expect("cache on");
    let expired = StoredCredential {
        expires_at: Some(std::time::SystemTime::now() - std::time::Duration::from_secs(1)),
        ..StoredCredential::secret("desk-secret")
    };
    cache.store_credential(&prelude.cache_key, &expired);

    let verdict = auth.database_finish(&prelude, expired, REALM, "REGISTER");
    assert_eq!(
        verdict.check,
        CredentialCheck::Expired,
        "the right password on an expired credential is refused as expired"
    );
    assert_eq!(verdict.identity, None);
    assert!(cache.is_empty(), "an expired credential is not kept");

    let live = StoredCredential {
        expires_at: Some(std::time::SystemTime::now() + std::time::Duration::from_secs(3600)),
        ..StoredCredential::secret("desk-secret")
    };
    assert_eq!(
        auth.database_finish(&prelude, live, REALM, "REGISTER")
            .check,
        CredentialCheck::Valid
    );
}

/// A wrong password on an expired credential is still a wrong password: only
/// a digest that verifies is told apart as expired, so guessing at an expired
/// account scores towards the ban as any other guess does.
#[test]
fn a_wrong_password_on_an_expired_credential_is_rejected() {
    let auth = auth_with(&[]);
    let header = authorization("alice-desk", "not-the-secret");
    let prelude = auth
        .database_prelude(&header, REALM)
        .unwrap_or_else(|_| panic!("a well-formed digest reaches the lookup"));
    let expired = StoredCredential {
        expires_at: Some(std::time::SystemTime::now() - std::time::Duration::from_secs(1)),
        ..StoredCredential::secret("desk-secret")
    };
    let verdict = auth.database_finish(&prelude, expired, REALM, "REGISTER");
    assert_eq!(verdict.check, CredentialCheck::Rejected);
    assert_eq!(verdict.identity, None);
}

/// Against the row: a credential past its expiry is refused, one before it
/// verifies, and one that expires while cached is refused once it has, the
/// cache notwithstanding; extending it lets it verify again at once.
#[cfg(feature = "postgres-backend")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_credential_is_refused_from_its_expiry_cached_or_not() {
    use crate::auth::server::server_tests::against_postgres::{test_url, Credentials};
    let Some(url) = test_url() else { return };
    Python::initialize();
    let table = Credentials::create(
        &url,
        "expiry_digest",
        &[
            ("alice-desk", "desk-secret", None),
            ("alice-app", "app-secret", None),
        ],
    )
    .await;
    table
        .expire("alice-app", "now() - interval '1 second'")
        .await;
    table
        .expire("alice-desk", "now() + interval '2 seconds'")
        .await;
    let mut auth = PyAuth::empty();
    auth.set_backend_type(AuthBackendType::Database);
    auth.set_database_config(DatabaseAuthConfig {
        url: url.clone(),
        query: format!(
            "SELECT password, valid_until FROM {} WHERE username = $1",
            table.table
        ),
        ha1: false,
        cache_ttl_secs: 300,
        timeout_ms: 5000,
        identity_column: None,
        expires_column: Some("valid_until".to_string()),
    });
    let check = |username: &str, password: &str| {
        auth.validate_credentials(&authorization(username, password), REALM, "REGISTER")
    };

    assert_eq!(check("alice-app", "app-secret"), CredentialCheck::Expired);
    assert_eq!(check("alice-desk", "desk-secret"), CredentialCheck::Valid);
    assert_eq!(
        check("alice-desk", "desk-secret"),
        CredentialCheck::Valid,
        "served from the cache before its expiry"
    );

    tokio::time::sleep(std::time::Duration::from_millis(2500)).await;
    assert_eq!(
        check("alice-desk", "desk-secret"),
        CredentialCheck::Expired,
        "cached for 300 s, but expired after 2"
    );

    table
        .expire("alice-desk", "now() + interval '1 hour'")
        .await;
    assert_eq!(check("alice-desk", "desk-secret"), CredentialCheck::Valid);
    table.drop_table().await;
}

/// What each challenge outcome scores towards the failed-auth ban, with a
/// threshold of one so a single scored failure bans. An expired credential
/// whose password was right is no attack: it gets its 401 and scores nothing,
/// so a device left running on a lapsed account does not get its address
/// banned. A wrong password, expired or not, still scores.
#[test]
fn an_expired_credential_scores_nothing_towards_the_ban() {
    use crate::security::AutoBanStore;
    use std::net::{IpAddr, Ipv4Addr};
    let source = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
    for source_validated in [false, true] {
        let ban = AutoBanStore::new(1, 600, 60, &[], 1, 0, 180);
        assert!(!super::score_challenge(
            &ban,
            CredentialCheck::Expired,
            source_validated,
            source
        ));
        assert!(!ban.is_banned(source), "expired never bans");
        assert!(super::score_challenge(
            &ban,
            CredentialCheck::Rejected,
            source_validated,
            source
        ));
        assert!(ban.is_banned(source), "a wrong password still does");
    }
}
