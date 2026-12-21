//! `Credentials`: a digest account an app gives one leg.

use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyDict;

/// A digest account one leg answers its 401/407 challenges with, ahead of the
/// credentials of the gateway it goes to and any a script set, and for the
/// challenges of its dialog too.
///
/// ``Credentials("+15550100", password, realm="carrier.example")``. With a
/// ``realm`` they answer only a challenge naming it: a leg challenged for
/// another does not answer and ends ``unauthorized``. ``repr()`` never shows
/// the password, and neither does any error raised about one. A plain dict
/// ``{"username", "password", "realm"?}`` is accepted wherever these are.
#[pyclass(name = "Credentials", module = "siphon_control", frozen)]
pub(crate) struct Credentials {
    pub(crate) inner: siphon_control_client::Credentials,
}

#[pymethods]
impl Credentials {
    #[new]
    #[pyo3(signature = (username, password, realm=None))]
    fn new(username: String, password: String, realm: Option<String>) -> PyResult<Self> {
        Ok(Self {
            inner: build(username, password, realm)?,
        })
    }

    /// The digest username.
    #[getter]
    fn username(&self) -> &str {
        self.inner.username()
    }

    /// The realm these are limited to, or ``None`` for any.
    #[getter]
    fn realm(&self) -> Option<&str> {
        self.inner.realm_name()
    }

    fn __repr__(&self) -> String {
        format!(
            "Credentials(username={:?}, password='***', realm={})",
            self.inner.username(),
            self.inner
                .realm_name()
                .map_or_else(|| "None".to_string(), |realm| format!("{realm:?}"))
        )
    }
}

/// Validate one account: every refusal names the field, never its value.
fn build(
    username: String,
    password: String,
    realm: Option<String>,
) -> PyResult<siphon_control_client::Credentials> {
    for (name, value) in [
        ("username", Some(&username)),
        ("password", Some(&password)),
        ("realm", realm.as_ref()),
    ] {
        if value.is_some_and(|value| value.trim().is_empty()) {
            return Err(PyValueError::new_err(format!(
                "credentials {name} must be a non-empty string"
            )));
        }
    }
    let credentials = siphon_control_client::Credentials::new(username, password);
    Ok(match realm {
        Some(realm) => credentials.realm(realm),
        None => credentials,
    })
}

/// Read a ``credentials=`` argument or a target's ``"credentials"``: a
/// [`Credentials`], a dict ``{"username", "password", "realm"?}``, or ``None``.
pub(crate) fn extract_credentials(
    value: Option<&Bound<'_, PyAny>>,
) -> PyResult<Option<siphon_control_client::Credentials>> {
    let Some(value) = value.filter(|value| !value.is_none()) else {
        return Ok(None);
    };
    if let Ok(given) = value.cast::<Credentials>() {
        return Ok(Some(given.get().inner.clone()));
    }
    let Ok(fields) = value.cast::<PyDict>() else {
        return Err(PyTypeError::new_err(
            "credentials must be a siphon_control.Credentials or a dict {username, password, realm?}",
        ));
    };
    let text = |name: &str| -> PyResult<Option<String>> {
        match fields.get_item(name)? {
            Some(value) if !value.is_none() => value
                .extract::<String>()
                .map(Some)
                .map_err(|_| PyTypeError::new_err(format!("credentials {name} must be a string"))),
            _ => Ok(None),
        }
    };
    let (Some(username), Some(password)) = (text("username")?, text("password")?) else {
        return Err(PyValueError::new_err(
            "credentials needs a username and a password",
        ));
    };
    build(username, password, text("realm")?).map(Some)
}
