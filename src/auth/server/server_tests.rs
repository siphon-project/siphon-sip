//! Reading a credential row: which column is the credential, and the identity
//! `auth.database.identity_column` names beside it.
//!
//! The column choice is pure and tested here without a database. The row
//! reading runs against a real server only when `SIPHON_TEST_POSTGRES_URL`
//! names one (CI starts a service container); without it each such test says
//! it was skipped and passes. Every one uses a table of its own and drops it.

use super::*;

#[test]
fn one_column_is_the_credential_whatever_it_is_called() {
    assert_eq!(
        credential_column(&["secret"], false, "ha1_md5", &[]),
        Ok("secret")
    );
    assert_eq!(
        credential_column(&["hash"], true, "ha1_sha256", &[]),
        Ok("hash")
    );
}

#[test]
fn several_hash_columns_pick_the_clients_algorithm() {
    let columns = ["ha1_md5", "ha1_sha256"];
    assert_eq!(
        credential_column(&columns, true, "ha1_sha256", &[]),
        Ok("ha1_sha256")
    );
    assert_eq!(
        credential_column(&columns, true, "ha1_sha512_256", &[]),
        Err(ColumnProblem::MissingHashColumn)
    );
}

/// The identity column is not a credential: beside one password it leaves
/// that password the credential, and beside one hash it does not turn the row
/// into a several-hash row the client's algorithm has to be found in.
#[test]
fn the_identity_column_is_never_the_credential() {
    assert_eq!(
        credential_column(&["extension", "password"], false, "ha1_md5", &["extension"]),
        Ok("password")
    );
    assert_eq!(
        credential_column(&["ha1", "extension"], true, "ha1_sha256", &["extension"]),
        Ok("ha1")
    );
    assert_eq!(
        credential_column(
            &["ha1_md5", "extension", "ha1_sha256"],
            true,
            "ha1_sha256",
            &["extension"]
        ),
        Ok("ha1_sha256")
    );
}

#[test]
fn a_row_with_only_the_identity_has_no_credential() {
    assert_eq!(
        credential_column(&["extension"], false, "ha1_md5", &["extension"]),
        Err(ColumnProblem::NoCredentialColumn)
    );
    assert_eq!(
        credential_column(&[], false, "ha1_md5", &[]),
        Err(ColumnProblem::NoCredentialColumn)
    );
}

#[cfg(feature = "postgres-backend")]
pub(crate) mod against_postgres {
    use super::*;
    use crate::auth::credential_cache::StoredCredential;

    pub(crate) fn test_url() -> Option<String> {
        match std::env::var("SIPHON_TEST_POSTGRES_URL") {
            Ok(url) if !url.is_empty() => Some(url),
            _ => {
                eprintln!("skipped: SIPHON_TEST_POSTGRES_URL is not set");
                None
            }
        }
    }

    /// A table of credentials only this test reads: one row per
    /// `(username, password, extension)`, a `None` extension stored as NULL.
    pub(crate) struct Credentials {
        client: tokio_postgres::Client,
        pub(crate) table: String,
    }

    impl Credentials {
        pub(crate) async fn create(
            url: &str,
            test: &str,
            rows: &[(&str, &str, Option<&str>)],
        ) -> Self {
            let (client, connection) = tokio_postgres::connect(url, tokio_postgres::NoTls)
                .await
                .expect("connect to the test database");
            tokio::spawn(connection);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let table = format!("auth_test_{test}_{}_{nanos}", std::process::id());
            client
                .batch_execute(&format!(
                    "CREATE TABLE {table} (username text PRIMARY KEY, password text NOT NULL, \
                     extension text, ha1 bytea)"
                ))
                .await
                .expect("create the credentials table");
            for (username, password, extension) in rows {
                client
                    .execute(
                        &format!(
                            "INSERT INTO {table} (username, password, extension) \
                             VALUES ($1, $2, $3)"
                        ),
                        &[username, password, extension],
                    )
                    .await
                    .expect("insert a credential");
            }
            Self { client, table }
        }

        fn source(
            &self,
            url: &str,
            columns: &str,
            identity_column: Option<&str>,
        ) -> DatabaseCredentials {
            DatabaseCredentials::new(DatabaseAuthConfig {
                url: url.to_string(),
                query: format!("SELECT {columns} FROM {} WHERE username = $1", self.table),
                ha1: false,
                cache_ttl_secs: 0,
                timeout_ms: 5000,
                identity_column: identity_column.map(str::to_string),
            })
        }

        pub(crate) async fn drop_table(self) {
            self.client
                .batch_execute(&format!("DROP TABLE {}", self.table))
                .await
                .expect("drop the credentials table");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_row_names_the_identity_beside_the_password() {
        let Some(url) = test_url() else { return };
        let table = Credentials::create(
            &url,
            "identity",
            &[
                ("alice-desk", "desk-secret", Some("1001")),
                ("alice-app", "app-secret", None),
            ],
        )
        .await;
        let source = table.source(&url, "password, extension", Some("extension"));

        assert_eq!(
            source
                .lookup_async("alice-desk", "example.com", "ha1_md5")
                .await,
            CredentialLookup::Found(StoredCredential {
                secret: "desk-secret".to_string(),
                identity: Some("1001".to_string()),
            })
        );
        assert_eq!(
            source
                .lookup_async("alice-app", "example.com", "ha1_md5")
                .await,
            CredentialLookup::Found(StoredCredential::secret("app-secret")),
            "a NULL identity keeps the digest username"
        );
        assert_eq!(
            source
                .lookup_async("nobody", "example.com", "ha1_md5")
                .await,
            CredentialLookup::NotFound
        );
        table.drop_table().await;
    }

    /// Without `identity_column` a second column is not read as one, so a
    /// query that already selects more than the password keeps its meaning.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn without_the_setting_no_identity_is_read() {
        let Some(url) = test_url() else { return };
        let table = Credentials::create(
            &url,
            "no_identity",
            &[("alice-desk", "desk-secret", Some("1001"))],
        )
        .await;
        let source = table.source(&url, "password, extension", None);

        assert_eq!(
            source
                .lookup_async("alice-desk", "example.com", "ha1_md5")
                .await,
            CredentialLookup::Found(StoredCredential::secret("desk-secret"))
        );
        table.drop_table().await;
    }

    /// A configured identity column the query does not select, or one that is
    /// not text, is a schema mistake: the source cannot answer, which says
    /// nothing about the device and so never feeds the auto-ban.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_missing_or_non_text_identity_column_is_unavailable() {
        let Some(url) = test_url() else { return };
        let table = Credentials::create(
            &url,
            "bad_identity",
            &[("alice-desk", "desk-secret", Some("1001"))],
        )
        .await;

        let missing = table.source(&url, "password", Some("extension"));
        assert_eq!(
            missing
                .lookup_async("alice-desk", "example.com", "ha1_md5")
                .await,
            CredentialLookup::Unavailable
        );
        let not_text = table.source(&url, "password, ha1", Some("ha1"));
        assert_eq!(
            not_text
                .lookup_async("alice-desk", "example.com", "ha1_md5")
                .await,
            CredentialLookup::Unavailable
        );
        table.drop_table().await;
    }
}
