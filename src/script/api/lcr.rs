//! PyO3 wrapper for the `lcr` namespace — B2BUA-only Least-Cost Routing.
//!
//! Scripts call `await lcr.route(call)` from `@b2bua.on_invite` to ask the
//! external LCR API for an ordered carrier decision, then hand the routes to
//! `call.route(...)` for sequential failover. See
//! `docs/cookbook/least-cost-routing.md`.

use std::collections::HashMap;
use std::sync::Arc;

use pyo3::prelude::*;
use pyo3::types::PyDict;

use crate::lcr::{LcrClient, LcrOutcome, LcrReject, LcrRequest, LcrResponse, Route};

use super::call::PyCall;

/// One carrier attempt in an LCR decision (read-only view of [`Route`]).
#[pyclass(name = "Route", skip_from_py_object)]
#[derive(Debug, Clone)]
pub struct PyRoute {
    inner: Route,
}

impl PyRoute {
    /// Wrap a contract [`Route`].
    pub fn from_route(route: Route) -> Self {
        Self { inner: route }
    }

    /// The underlying contract route (consumed by `call.route(...)`).
    pub fn inner(&self) -> &Route {
        &self.inner
    }
}

#[pymethods]
impl PyRoute {
    /// Opaque carrier identifier — carry into CDR / charging, never route on it.
    #[getter]
    fn carrier_id(&self) -> &str {
        &self.inner.carrier_id
    }

    /// Configured `gateway:` group siphon resolves to a healthy member at dial
    /// time (skips the carrier if the group is entirely down).
    #[getter]
    fn gateway_group(&self) -> Option<&str> {
        self.inner.gateway_group.as_deref()
    }

    /// Explicit next-hop URI, if the decision pinned one.
    #[getter]
    fn next_hop(&self) -> Option<&str> {
        self.inner.next_hop.as_deref()
    }

    /// R-URI override for this carrier (e.g. a tech-prefixed number).
    #[getter]
    fn ruri(&self) -> Option<&str> {
        self.inner.ruri.as_deref()
    }

    /// Tech-prefix / dial-prefix prepended to the B-leg R-URI userpart.
    ///
    /// Prepended after `number_policy` has shaped the dialled number, and never
    /// applied to `To`.
    #[getter]
    fn tech_prefix(&self) -> Option<&str> {
        self.inner.tech_prefix.as_deref()
    }

    /// Destination number this carrier's attempt is retargeted at
    /// (RFC 3261 §16.5), or `None` to keep the dialled number.
    ///
    /// Replaces the number *before* the ordinary dial path runs, so
    /// `tech_prefix`, `number_policy` and gateway-group member selection all
    /// still apply on top — unlike `ruri`, which replaces the whole
    /// Request-URI including the host and so bypasses member selection and
    /// health checking.
    ///
    /// An answer-level `destination` is already resolved onto routes that do
    /// not carry their own, so this reads the effective value.
    #[getter]
    fn destination(&self) -> Option<&str> {
        self.inner.destination.as_deref()
    }

    /// Calling number this carrier is presented (the CLI), or `None` to keep
    /// the caller's own.
    #[getter]
    fn caller_id(&self) -> Option<&str> {
        self.inner.caller_id.as_deref()
    }

    /// `"allowed"` | `"restricted"` — whether the calling identity may be
    /// presented to this carrier (CLIR, RFC 3323 / TS 24.607).
    #[getter]
    fn caller_id_presentation(&self) -> Option<&str> {
        self.inner.caller_id_presentation.as_deref()
    }

    /// Named number policy shaping this carrier's dialled number and identity headers.
    ///
    /// The dialled number in the R-URI and the From / To / P-Asserted-Identity /
    /// P-Preferred-Identity get the same shape, and `tech_prefix` is prepended
    /// to the shaped number. `None` means `b2bua.default_number_policy` applies.
    #[getter]
    fn number_policy(&self) -> Option<&str> {
        self.inner.number_policy.as_deref()
    }

    /// Extra headers injected on this carrier's B-leg INVITE.
    #[getter]
    fn headers(&self) -> HashMap<String, String> {
        self.inner.headers.clone()
    }

    /// Fields auto-stamped onto the CDR when this carrier wins.
    #[getter]
    fn cdr_fields(&self) -> HashMap<String, String> {
        self.inner.cdr_fields.clone()
    }

    /// Per-carrier reroute causes (SIP codes that fail over to the next carrier).
    #[getter]
    fn reroute_causes(&self) -> Vec<u16> {
        self.inner.reroute_causes.clone()
    }

    /// Whether this carrier fails over at `timeout_secs` even after it has shown progress.
    ///
    /// Progress is a 101-199. By default a carrier that has shown it keeps the
    /// call until the later of its `timeout_secs` and the `call.route(timeout=…)`
    /// ring bound, and the call then fails with 408 rather than going to the next
    /// carrier. `True` is for a carrier that plays its own ringback before it has
    /// reached anyone.
    #[getter]
    fn reroute_after_progress(&self) -> bool {
        self.inner.reroute_after_progress
    }

    /// Whether the routing answer asked for this call to be recorded.
    ///
    /// siphon starts nothing on its own; read it off ``call.active_route`` in
    /// ``@b2bua.on_answer`` and start the recording there
    /// (``rtpengine.start_recording``).
    #[getter]
    fn record(&self) -> bool {
        self.inner.record
    }

    /// Per-minute rate (for CDR / charging).
    #[getter]
    fn rate(&self) -> Option<f64> {
        self.inner.rate
    }

    /// Rate currency (ISO 4217).
    #[getter]
    fn currency(&self) -> Option<&str> {
        self.inner.currency.as_deref()
    }

    /// Billing increment in seconds (60 = per-minute, 1 = per-second).
    #[getter]
    fn billing_increment(&self) -> Option<u32> {
        self.inner.billing_increment
    }

    /// Minimum billable duration in seconds.
    #[getter]
    fn min_duration(&self) -> Option<u32> {
        self.inner.min_duration
    }

    /// Per-attempt ring timeout in seconds (else the call-level default).
    #[getter]
    fn timeout_secs(&self) -> Option<u32> {
        self.inner.timeout_secs
    }

    /// Whether this route names a gateway group, next-hop, or R-URI.
    fn is_routable(&self) -> bool {
        self.inner.is_routable()
    }

    fn __repr__(&self) -> String {
        format!(
            "Route(carrier_id={:?}, gateway_group={:?}, next_hop={:?}, rate={:?})",
            self.inner.carrier_id, self.inner.gateway_group, self.inner.next_hop, self.inner.rate
        )
    }
}

/// The ordered decision returned by `await lcr.route(call)`.
#[pyclass(name = "LcrDecision", skip_from_py_object)]
#[derive(Debug, Clone)]
pub struct PyLcrDecision {
    inner: LcrResponse,
}

impl PyLcrDecision {
    pub fn from_response(response: LcrResponse) -> Self {
        Self { inner: response }
    }
}

#[pymethods]
impl PyLcrDecision {
    /// Ordered carriers, cheapest/most-preferred first. Hand to `call.route()`.
    ///
    /// An answer-level `destination` is resolved onto every route that does not
    /// carry its own, so a script passing these to `call.route()` gets the
    /// retarget without having to merge the two levels itself.
    #[getter]
    fn routes(&self) -> Vec<PyRoute> {
        self.inner
            .resolved_routes()
            .into_iter()
            .map(PyRoute::from_route)
            .collect()
    }

    /// The API-side reject, as a dict `{"code": int, "reason": str}` or `None`.
    /// When set, answer the call with this code instead of routing.
    #[getter]
    fn reject(&self, python: Python<'_>) -> PyResult<Option<Py<PyAny>>> {
        match &self.inner.reject {
            Some(LcrReject { code, reason }) => {
                let dict = PyDict::new(python);
                dict.set_item("code", code)?;
                dict.set_item("reason", reason)?;
                Ok(Some(dict.into_any().unbind()))
            }
            None => Ok(None),
        }
    }

    fn __repr__(&self) -> String {
        format!(
            "LcrDecision(routes={}, reject={})",
            self.inner.routes.len(),
            self.inner.reject.is_some()
        )
    }
}

/// The `lcr` namespace object injected as `siphon.lcr`.
#[pyclass(name = "LcrNamespace")]
pub struct PyLcr {
    client: Arc<LcrClient>,
}

impl PyLcr {
    pub fn new(client: Arc<LcrClient>) -> Self {
        Self { client }
    }
}

#[pymethods]
impl PyLcr {
    /// Query the external LCR API for a routing decision — **B2BUA-only**.
    ///
    /// ```python
    /// @b2bua.on_invite
    /// async def route(call):
    ///     decision = await lcr.route(call, trunk_group="cust-trunks")
    ///     if decision is None:            # API unreachable, no fallback
    ///         call.reject(503, "Route Unavailable")
    ///         return
    ///     if decision.reject:
    ///         call.reject(decision.reject["code"], decision.reject["reason"])
    ///         return
    ///     call.route(decision.routes)      # sequential failover
    /// ```
    ///
    /// Returns an `LcrDecision`, or `None` when the API is unreachable and no
    /// `fallback_gateway_group` is configured (answer a 5xx). `trunk_group`
    /// tags the ingress trunk (part of the cache key); `attributes` are
    /// free-form hints forwarded to the API.
    ///
    /// `dialed_number` is the number the API rates and part of the cache key.
    /// It defaults to the Request-URI user part, else the To user part; pass
    /// the normalized `+E.164` here instead of rewriting the Request-URI:
    ///
    /// ```python
    /// decision = await lcr.route(call, dialed_number="+31201234567")
    /// ```
    #[pyo3(signature = (call, trunk_group=None, attributes=None, dialed_number=None))]
    fn route<'py>(
        &self,
        python: Python<'py>,
        call: PyRef<'_, PyCall>,
        trunk_group: Option<String>,
        attributes: Option<&Bound<'_, PyDict>>,
        dialed_number: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let mut attribute_map: HashMap<String, String> = HashMap::new();
        if let Some(dict) = attributes {
            for (key, value) in dict.iter() {
                attribute_map.insert(key.extract::<String>()?, value.extract::<String>()?);
            }
        }
        let mut request = call.lcr_request(trunk_group, attribute_map)?;
        override_dialed_number(&mut request, dialed_number)?;
        let client = Arc::clone(&self.client);
        crate::script::awaitable(python, async move {
            match client.route(&request).await {
                LcrOutcome::Decision(response) => Ok(Some(PyLcrDecision::from_response(response))),
                LcrOutcome::Unavailable => Ok(None),
            }
        })
    }
}

/// Replace the derived `dialed_number` with the script's own, when it passed
/// one. An empty number would rate nothing and is refused.
fn override_dialed_number(request: &mut LcrRequest, dialed_number: Option<String>) -> PyResult<()> {
    let Some(number) = dialed_number else {
        return Ok(());
    };
    if number.trim().is_empty() {
        return Err(pyo3::exceptions::PyValueError::new_err(
            "lcr.route(dialed_number=...) is empty",
        ));
    }
    request.dialed_number = number;
    Ok(())
}

#[cfg(test)]
#[path = "lcr_tests.rs"]
mod tests;
