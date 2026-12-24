//! PyO3 wrapper for the gateway dispatcher — exposed to Python as `gateway`.
//!
//! Scripts use:
//! ```python
//! from siphon import gateway
//!
//! # Simple select (uses group's default algorithm)
//! gw = gateway.select("carriers")
//! if gw:
//!     request.relay(gw.uri)
//!
//! # Hash-based sticky sessions
//! gw = gateway.select("sbc-pool", key=request.call_id)
//!
//! # Filter by attrs
//! gw = gateway.select("carriers", attrs={"region": "us-east"})
//!
//! # List all destinations
//! for dest in gateway.list("carriers"):
//!     log.info(f"{dest.uri}: state={dest.state}")
//!
//! # Destinations that could not be built (an unresolvable host, ...)
//! for row in gateway.rejected():
//!     log.warn(f"{row.group} {row.uri}: {row.reason}")
//!
//! # Dynamic group creation
//! gateway.add_group("overflow", [
//!     {"uri": "sip:gw3.carrier.com", "weight": 2},
//!     {"uri": "sip:gw4.carrier.com"},
//! ], algorithm="weighted")
//! ```

use std::collections::HashMap;
use std::sync::Arc;

use pyo3::prelude::*;
use pyo3::types::PyDict;

use crate::gateway::{
    extract_address_from_uri, resolve_address, Algorithm, Destination, DispatcherGroup,
    DispatcherManager,
};
use crate::transport::Transport;

/// Python-visible gateway namespace.
#[pyclass(name = "GatewayNamespace", skip_from_py_object)]
pub struct PyGateway {
    inner: Arc<DispatcherManager>,
}

impl PyGateway {
    pub fn new(manager: Arc<DispatcherManager>) -> Self {
        Self { inner: manager }
    }
}

#[pymethods]
impl PyGateway {
    /// Select a destination from a named group.
    ///
    /// Args:
    ///     group_name: Name of the dispatcher group (e.g. "carriers").
    ///     key: Optional hash key for sticky sessions (e.g. call_id). Used by hash algorithm.
    ///     attrs: Optional dict of attribute filters (e.g. {"region": "us-east"}).
    ///
    /// Returns a `Destination` object or `None` if no healthy destination matches.
    #[pyo3(signature = (group_name, /, key=None, attrs=None))]
    fn select(
        &self,
        group_name: &str,
        key: Option<&str>,
        attrs: Option<&Bound<'_, PyDict>>,
    ) -> PyResult<Option<PyDestination>> {
        let attr_filter = match attrs {
            Some(dict) => {
                let mut map = HashMap::new();
                for (k, v) in dict.iter() {
                    map.insert(k.extract::<String>()?, v.extract::<String>()?);
                }
                Some(map)
            }
            None => None,
        };

        Ok(self
            .inner
            .select(group_name, key, attr_filter.as_ref())
            .map(|dest| PyDestination::from_destination(&dest)))
    }

    /// List all destinations in a group.
    ///
    /// Returns a list of `Destination` objects with current health status.
    fn list(&self, group_name: &str) -> Vec<PyDestination> {
        match self.inner.get_group(group_name) {
            Some(group) => group
                .list_destinations()
                .into_iter()
                .map(|dest| PyDestination::from_destination(&dest))
                .collect(),
            None => Vec::new(),
        }
    }

    /// Get status of all destinations in a group.
    ///
    /// Returns a list of (uri, is_healthy) tuples.
    fn status(&self, group_name: &str) -> Vec<(String, bool)> {
        match self.inner.get_group(group_name) {
            Some(group) => group.status(),
            None => Vec::new(),
        }
    }

    /// List all group names.
    fn groups(&self) -> Vec<String> {
        self.inner.group_names()
    }

    /// Destinations that were configured or provisioned but could not be
    /// built, and why: a host that does not resolve, a transport siphon
    /// cannot dial, a secret without a username. They are in no group, so
    /// `list()` never shows them.
    ///
    /// Configuration (`gateway.groups`) is recorded once at start-up; the
    /// gateway source's rows are replaced on every poll, so a row drops off
    /// this list on the first poll it builds.
    ///
    /// Returns a list of `RejectedDestination` (`group`, `uri`, `reason`;
    /// unpacks as a 3-tuple).
    fn rejected(&self) -> Vec<PyRejectedDestination> {
        self.inner
            .rejected()
            .into_iter()
            .map(|row| PyRejectedDestination {
                group: row.group,
                uri: row.uri,
                reason: row.reason,
            })
            .collect()
    }

    /// Dynamically add a new dispatcher group from Python.
    ///
    /// Args:
    ///     name: Group name.
    ///     destinations: List of dicts with keys: uri (required), address,
    ///         proxy, weight, priority, transport, attrs.  ``proxy`` is a SIP
    ///         URI (``sip:host[:port][;transport=udp|tcp|tls]``, ``sips:`` is
    ///         TLS) that requests to the destination are sent to instead of
    ///         the host of ``uri``, which stays the Request-URI and is never
    ///         resolved; it wins over ``address``.  ``transport`` is "udp"
    ///         (default), "tcp" or "tls", case-insensitive; anything else raises
    ///         ``ValueError`` because siphon dials no outbound SCTP association
    ///         and no WebSocket.  An unrecognised value used to fall through to
    ///         udp, so a destination asked for over TLS was dialled in the clear.
    ///     algorithm: Load-balancing algorithm ("round_robin", "weighted", "hash"). Default: "weighted".
    ///     probe: Enable health probing. Default: false for dynamic groups.
    ///
    /// Example:
    ///     gateway.add_group("overflow", [
    ///         {"uri": "sip:gw3.carrier.com", "address": "10.0.0.3:5060", "weight": 2},
    ///         {"uri": "sip:gw4.carrier.com", "address": "10.0.0.4:5060"},
    ///     ], algorithm="weighted")
    #[pyo3(signature = (name, destinations, /, algorithm="weighted", probe=false))]
    fn add_group(
        &self,
        name: &str,
        destinations: Vec<Bound<'_, PyDict>>,
        algorithm: &str,
        probe: bool,
    ) -> PyResult<()> {
        let algo = Algorithm::from_str(algorithm).unwrap_or(Algorithm::Weighted);

        let mut dests = Vec::new();
        for dict in &destinations {
            let uri: String = dict
                .get_item("uri")?
                .ok_or_else(|| {
                    pyo3::exceptions::PyValueError::new_err("destination dict must have 'uri' key")
                })?
                .extract()?;

            let explicit_address: Option<String> = dict
                .get_item("address")?
                .map(|v| v.extract::<String>())
                .transpose()?;
            let proxy_str: Option<String> = dict
                .get_item("proxy")?
                .filter(|v| !v.is_none())
                .map(|v| v.extract::<String>())
                .transpose()?;

            let weight: u32 = dict
                .get_item("weight")?
                .map(|v| v.extract())
                .transpose()?
                .unwrap_or(1);

            let priority: u32 = dict
                .get_item("priority")?
                .map(|v| v.extract())
                .transpose()?
                .unwrap_or(1);

            let transport_str: String = dict
                .get_item("transport")?
                .map(|v| v.extract())
                .transpose()?
                .unwrap_or_else(|| "udp".to_string());

            // Same set, from the same function, as the YAML validator — refused
            // rather than quietly downgraded to plaintext UDP.
            let transport =
                crate::config::parse_outbound_transport(&transport_str).ok_or_else(|| {
                    pyo3::exceptions::PyValueError::new_err(
                        crate::config::outbound_transport_error(
                            &format!("gateway.add_group({name:?}) destination {uri:?} transport"),
                            &transport_str,
                        ),
                    )
                })?;

            let attrs: HashMap<String, String> = dict
                .get_item("attrs")?
                .map(|v| v.extract())
                .transpose()?
                .unwrap_or_default();

            let proxy = crate::config::OutboundProxy::parse_optional(
                &format!("gateway.add_group({name:?}) destination {uri:?} proxy"),
                proxy_str.as_deref(),
                transport,
            )
            .map_err(pyo3::exceptions::PyValueError::new_err)?;

            let destination = if proxy.is_some() {
                // The proxy is where requests go; the URI's host is never
                // resolved (it may have no DNS record), and a proxy wins over
                // `address`.
                let route = crate::gateway::outbound_proxy::resolve_destination_route(
                    &uri,
                    explicit_address.as_deref(),
                    proxy,
                )
                .map_err(pyo3::exceptions::PyValueError::new_err)?;
                let destination = Destination::new(uri, route.address, transport, weight, priority)
                    .with_attrs(attrs);
                match route.proxy {
                    Some(proxy) => destination.with_proxy(proxy),
                    None => destination,
                }
            } else {
                let address_str =
                    explicit_address.unwrap_or_else(|| extract_address_from_uri(&uri));
                let address = resolve_address(&address_str).map_err(|e| {
                    pyo3::exceptions::PyValueError::new_err(format!(
                        "cannot resolve address '{address_str}': {e}"
                    ))
                })?;
                Destination::new(uri, address, transport, weight, priority).with_attrs(attrs)
            };
            dests.push(destination);
        }

        let probe_config = crate::gateway::ProbeConfig {
            enabled: probe,
            ..Default::default()
        };

        self.inner.add_group(
            DispatcherGroup::new(name.to_string(), algo, dests).with_probe_config(probe_config),
        );

        Ok(())
    }

    /// Remove a group by name.
    fn remove_group(&self, name: &str) -> bool {
        self.inner.remove_group(name)
    }

    /// Manually mark a destination as down.
    fn mark_down(&self, group_name: &str, uri: &str) -> bool {
        match self.inner.get_group(group_name) {
            Some(group) => group.mark_down(uri),
            None => false,
        }
    }

    /// Manually mark a destination as up.
    fn mark_up(&self, group_name: &str, uri: &str) -> bool {
        match self.inner.get_group(group_name) {
            Some(group) => group.mark_up(uri),
            None => false,
        }
    }
}

/// Python-visible destination returned from gateway.select() and gateway.list().
#[pyclass(name = "Destination", skip_from_py_object)]
#[derive(Debug, Clone)]
pub struct PyDestination {
    /// The SIP URI to route to.
    #[pyo3(get)]
    uri: String,
    /// The socket address as a string.
    #[pyo3(get)]
    address: String,
    /// Whether the destination is healthy: up, or in a group that is not
    /// health-checked. False for one still unknown (no probe answered yet).
    #[pyo3(get)]
    healthy: bool,
    /// `"unknown"` (probed, no probe has answered yet), `"up"`, `"down"`, or
    /// `"unprobed"` (its group is not health-checked). An unknown destination
    /// is a last resort: `select()` returns one only when nothing in the group
    /// is up.
    #[pyo3(get)]
    state: &'static str,
    /// The last health probe's outcome, or `None` before the first.
    #[pyo3(get)]
    last_probe: Option<PyProbeResult>,
    /// Weight for load balancing.
    #[pyo3(get)]
    weight: u32,
    /// Priority tier (lower = higher priority).
    #[pyo3(get)]
    priority: u32,
    /// User-defined attributes.
    #[pyo3(get)]
    attrs: HashMap<String, String>,
    /// The destination's outbound proxy as a URI with its transport
    /// (`sip:host:port;transport=tcp`), or `None` without one. Pass it as
    /// `call.dial(dest.uri, next_hop=dest.next_hop)` to send to exactly this
    /// destination's edge host.
    #[pyo3(get)]
    next_hop: Option<String>,
}

impl PyDestination {
    fn from_destination(dest: &Destination) -> Self {
        // Bake transport into the URI so call.dial(gw.uri) uses the right
        // protocol.  Only needed when transport != UDP (the SIP default)
        // and the URI doesn't already carry a ;transport= parameter.
        let uri = if dest.transport != Transport::Udp
            && !dest.uri.to_lowercase().contains(";transport=")
        {
            let param = match dest.transport {
                Transport::Tcp => ";transport=tcp",
                Transport::Tls => ";transport=tls",
                Transport::WebSocket => ";transport=ws",
                Transport::WebSocketSecure => ";transport=wss",
                Transport::Sctp => ";transport=sctp",
                Transport::App => ";transport=app",
                Transport::Udp => unreachable!(),
            };
            format!("{}{}", dest.uri, param)
        } else {
            dest.uri.clone()
        };

        Self {
            uri,
            address: dest.address().to_string(),
            healthy: dest.is_healthy(),
            state: dest.state().as_str(),
            last_probe: dest.last_probe().map(PyProbeResult::from_record),
            weight: dest.weight,
            priority: dest.priority,
            attrs: dest.attrs.clone(),
            next_hop: dest
                .proxy
                .as_ref()
                .map(crate::config::OutboundProxy::to_uri),
        }
    }
}

#[pymethods]
impl PyDestination {
    fn __str__(&self) -> &str {
        &self.uri
    }

    fn __repr__(&self) -> String {
        format!(
            "Destination(uri={}, state={}, weight={}, priority={})",
            self.uri, self.state, self.weight, self.priority
        )
    }

    /// True unless the destination is down, so `if gw:` after `select()`
    /// still holds for a last-resort destination that is not yet probed.
    fn __bool__(&self) -> bool {
        self.state != crate::gateway::HealthState::Down.as_str()
    }
}

/// The outcome of a destination's last health probe (`Destination.last_probe`).
#[pyclass(name = "ProbeResult", frozen, skip_from_py_object)]
#[derive(Debug, Clone)]
pub struct PyProbeResult {
    /// The response's status code, or `None` when nothing answered (a timeout
    /// or a connect / transport failure).
    #[pyo3(get)]
    status: Option<u16>,
    /// When the probe completed, as Unix time in seconds.
    #[pyo3(get)]
    time: f64,
}

impl PyProbeResult {
    fn from_record(record: crate::gateway::ProbeRecord) -> Self {
        Self {
            status: record.status,
            time: record
                .at
                .duration_since(std::time::UNIX_EPOCH)
                .map(|elapsed| elapsed.as_secs_f64())
                .unwrap_or(0.0),
        }
    }
}

#[pymethods]
impl PyProbeResult {
    /// `status, time = dest.last_probe`.
    fn __iter__<'py>(&self, python: Python<'py>) -> PyResult<Bound<'py, pyo3::types::PyIterator>> {
        (self.status, self.time).into_pyobject(python)?.try_iter()
    }

    fn __repr__(&self) -> String {
        match self.status {
            Some(status) => format!("ProbeResult(status={status}, time={})", self.time),
            None => format!("ProbeResult(status=None, time={})", self.time),
        }
    }
}

/// A configured or provisioned destination that could not be built
/// (`gateway.rejected()`).
#[pyclass(name = "RejectedDestination", frozen, skip_from_py_object)]
#[derive(Debug, Clone)]
pub struct PyRejectedDestination {
    /// The group it was meant for.
    #[pyo3(get)]
    group: String,
    /// Its SIP URI as configured or provisioned.
    #[pyo3(get)]
    uri: String,
    /// Why it was left out.
    #[pyo3(get)]
    reason: String,
}

#[pymethods]
impl PyRejectedDestination {
    /// `group, uri, reason = row`.
    fn __iter__<'py>(&self, python: Python<'py>) -> PyResult<Bound<'py, pyo3::types::PyIterator>> {
        (self.group.as_str(), self.uri.as_str(), self.reason.as_str())
            .into_pyobject(python)?
            .try_iter()
    }

    fn __repr__(&self) -> String {
        format!(
            "RejectedDestination(group={:?}, uri={:?}, reason={:?})",
            self.group, self.uri, self.reason
        )
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gateway::{Algorithm, Destination, DispatcherGroup};
    use crate::transport::Transport;

    #[test]
    fn next_hop_is_the_proxy_uri_with_its_transport_or_none() {
        let plain = Destination::new(
            "sip:gw.example.com".to_string(),
            "198.51.100.5:5060".parse().unwrap(),
            Transport::Udp,
            1,
            1,
        );
        assert_eq!(PyDestination::from_destination(&plain).next_hop, None);
        let proxy = crate::config::OutboundProxy::parse(
            "proxy",
            "sip:127.0.0.1:5090;transport=tcp",
            Transport::Udp,
        )
        .unwrap();
        let proxied = Destination::new(
            "sip:carrier.invalid".to_string(),
            "127.0.0.1:5090".parse().unwrap(),
            Transport::Udp,
            1,
            1,
        )
        .with_proxy(proxy);
        let view = PyDestination::from_destination(&proxied);
        assert_eq!(
            view.next_hop.as_deref(),
            Some("sip:127.0.0.1:5090;transport=tcp")
        );
        assert_eq!(view.uri, "sip:carrier.invalid");
    }

    fn make_gateway() -> PyGateway {
        let manager = Arc::new(DispatcherManager::new());

        let attrs_east = HashMap::from([("region".to_string(), "us-east".to_string())]);

        manager.add_group(DispatcherGroup::new(
            "carriers".to_string(),
            Algorithm::Weighted,
            vec![
                Destination::new(
                    "sip:gw1.carrier.com".to_string(),
                    "10.0.0.1:5060".parse().unwrap(),
                    Transport::Udp,
                    3,
                    1,
                )
                .with_attrs(attrs_east),
                Destination::new(
                    "sip:gw2.carrier.com".to_string(),
                    "10.0.0.2:5060".parse().unwrap(),
                    Transport::Udp,
                    1,
                    1,
                ),
            ],
        ));

        manager.add_group(DispatcherGroup::new(
            "sbc-pool".to_string(),
            Algorithm::Hash,
            vec![
                Destination::new(
                    "sip:sbc1.example.com".to_string(),
                    "10.1.0.1:5060".parse().unwrap(),
                    Transport::Udp,
                    1,
                    1,
                ),
                Destination::new(
                    "sip:sbc2.example.com".to_string(),
                    "10.1.0.2:5060".parse().unwrap(),
                    Transport::Udp,
                    1,
                    1,
                ),
            ],
        ));

        PyGateway::new(manager)
    }

    #[test]
    fn select_returns_destination() {
        let gw = make_gateway();
        let result = gw.select("carriers", None, None).unwrap();
        assert!(result.is_some());
        let dest = result.unwrap();
        assert!(!dest.uri.is_empty());
        assert!(dest.healthy);
    }

    #[test]
    fn select_nonexistent_group() {
        let gw = make_gateway();
        let result = gw.select("nonexistent", None, None).unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn select_with_key_is_sticky() {
        let gw = make_gateway();
        let first = gw
            .select("sbc-pool", Some("call-id-123"), None)
            .unwrap()
            .unwrap();

        for _ in 0..10 {
            let result = gw
                .select("sbc-pool", Some("call-id-123"), None)
                .unwrap()
                .unwrap();
            assert_eq!(result.uri, first.uri);
        }
    }

    #[test]
    fn list_returns_all_destinations() {
        let gw = make_gateway();
        let dests = gw.list("carriers");
        assert_eq!(dests.len(), 2);
        assert_eq!(dests[0].weight, 3);
        assert_eq!(dests[1].weight, 1);
    }

    #[test]
    fn list_nonexistent_group_returns_empty() {
        let gw = make_gateway();
        assert!(gw.list("nonexistent").is_empty());
    }

    #[test]
    fn status_returns_all() {
        let gw = make_gateway();
        let status = gw.status("carriers");
        assert_eq!(status.len(), 2);
        assert!(status[0].1);
    }

    #[test]
    fn groups_returns_names() {
        let gw = make_gateway();
        let mut names = gw.groups();
        names.sort();
        assert_eq!(names, vec!["carriers", "sbc-pool"]);
    }

    #[test]
    fn mark_down_and_up() {
        let gw = make_gateway();
        assert!(gw.mark_down("carriers", "sip:gw1.carrier.com"));

        let status = gw.status("carriers");
        let gw1 = status
            .iter()
            .find(|(uri, _)| uri == "sip:gw1.carrier.com")
            .unwrap();
        assert!(!gw1.1);

        assert!(gw.mark_up("carriers", "sip:gw1.carrier.com"));
        let status = gw.status("carriers");
        let gw1 = status
            .iter()
            .find(|(uri, _)| uri == "sip:gw1.carrier.com")
            .unwrap();
        assert!(gw1.1);
    }

    #[test]
    fn remove_group_works() {
        let gw = make_gateway();
        assert!(gw.remove_group("carriers"));
        assert!(!gw.remove_group("carriers"));
        assert!(gw.list("carriers").is_empty());
    }

    #[test]
    fn destination_str_and_repr() {
        let dest = PyDestination {
            uri: "sip:gw1.carrier.com".to_string(),
            address: "10.0.0.1:5060".to_string(),
            healthy: true,
            state: "up",
            last_probe: None,
            weight: 3,
            priority: 1,
            attrs: HashMap::new(),
            next_hop: None,
        };
        assert_eq!(dest.__str__(), "sip:gw1.carrier.com");
        assert!(dest.__repr__().contains("weight=3"));
        assert!(dest.__bool__());
    }

    #[test]
    fn destination_bool_reflects_health() {
        let healthy = PyDestination {
            uri: "sip:up.example.com".to_string(),
            address: "10.0.0.1:5060".to_string(),
            healthy: true,
            state: "up",
            last_probe: None,
            weight: 1,
            priority: 1,
            attrs: HashMap::new(),
            next_hop: None,
        };
        assert!(healthy.__bool__());

        let unhealthy = PyDestination {
            uri: "sip:down.example.com".to_string(),
            address: "10.0.0.2:5060".to_string(),
            healthy: false,
            state: "down",
            last_probe: None,
            weight: 1,
            priority: 1,
            attrs: HashMap::new(),
            next_hop: None,
        };
        assert!(!unhealthy.__bool__());
    }

    #[test]
    fn a_destination_reports_its_state_and_last_probe() {
        let dest = Destination::new(
            "sip:gw1.example.com".to_string(),
            "198.51.100.1:5060".parse().unwrap(),
            Transport::Udp,
            1,
            1,
        );
        let view = PyDestination::from_destination(&dest);
        assert_eq!(view.state, "unprobed");
        assert!(view.healthy);
        assert!(view.last_probe.is_none());

        dest.begin_probing();
        let view = PyDestination::from_destination(&dest);
        assert_eq!(view.state, "unknown");
        assert!(!view.healthy, "unknown is not healthy");
        assert!(view.__bool__(), "a last-resort pick still reads true");

        dest.mark_down();
        let view = PyDestination::from_destination(&dest);
        assert_eq!(view.state, "down");
        assert!(!view.__bool__());
    }

    #[test]
    fn a_probe_result_carries_status_and_unix_time() {
        let record = crate::gateway::ProbeRecord {
            status: Some(200),
            at: std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000),
        };
        let result = PyProbeResult::from_record(record);
        assert_eq!(result.status, Some(200));
        assert_eq!(result.time, 1_700_000_000.0);
        assert!(result.__repr__().contains("status=200"));

        let timed_out = PyProbeResult::from_record(crate::gateway::ProbeRecord {
            status: None,
            at: std::time::SystemTime::now(),
        });
        assert!(timed_out.__repr__().contains("status=None"));
    }

    #[test]
    fn rejected_lists_what_the_manager_recorded() {
        let manager = Arc::new(DispatcherManager::new());
        manager.set_source_rejected(vec![crate::gateway::RejectedRow {
            group: "trunk".to_string(),
            uri: "sip:gw.unresolvable.invalid".to_string(),
            reason: "cannot resolve".to_string(),
        }]);
        let gw = PyGateway::new(manager);

        let rows = gw.rejected();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].group, "trunk");
        assert_eq!(rows[0].uri, "sip:gw.unresolvable.invalid");
        assert_eq!(rows[0].reason, "cannot resolve");
    }

    #[test]
    fn rejected_rows_and_probe_results_unpack_as_tuples() {
        pyo3::Python::initialize();
        pyo3::Python::attach(|python| {
            let row = Py::new(
                python,
                PyRejectedDestination {
                    group: "trunk".to_string(),
                    uri: "sip:gw.example.com".to_string(),
                    reason: "cannot resolve".to_string(),
                },
            )
            .unwrap();
            let locals = PyDict::new(python);
            locals.set_item("row", row).unwrap();
            let unpacked: (String, String, String) = python
                .eval(c"tuple(row)", None, Some(&locals))
                .unwrap()
                .extract()
                .unwrap();
            assert_eq!(unpacked.0, "trunk");
            assert_eq!(unpacked.2, "cannot resolve");

            let probe = Py::new(
                python,
                PyProbeResult {
                    status: None,
                    time: 1.5,
                },
            )
            .unwrap();
            locals.set_item("probe", probe).unwrap();
            let (status, time): (Option<u16>, f64) = python
                .eval(c"tuple(probe)", None, Some(&locals))
                .unwrap()
                .extract()
                .unwrap();
            assert_eq!(status, None);
            assert_eq!(time, 1.5);
        });
    }

    #[test]
    fn destination_attrs_exposed() {
        let gw = make_gateway();
        let dests = gw.list("carriers");
        let gw1 = &dests[0];
        assert_eq!(gw1.attrs.get("region").unwrap(), "us-east");
    }

    #[test]
    fn from_destination_bakes_transport_into_uri() {
        let dest = Destination::new(
            "sip:trunk.example.com".to_string(),
            "10.0.0.1:5061".parse().unwrap(),
            Transport::Tls,
            1,
            1,
        );
        let py = PyDestination::from_destination(&dest);
        assert_eq!(py.uri, "sip:trunk.example.com;transport=tls");
    }

    #[test]
    fn from_destination_udp_no_transport_param() {
        let dest = Destination::new(
            "sip:gw.example.com".to_string(),
            "10.0.0.1:5060".parse().unwrap(),
            Transport::Udp,
            1,
            1,
        );
        let py = PyDestination::from_destination(&dest);
        assert_eq!(py.uri, "sip:gw.example.com");
    }

    #[test]
    fn from_destination_preserves_existing_transport() {
        let dest = Destination::new(
            "sip:gw.example.com;transport=tcp".to_string(),
            "10.0.0.1:5060".parse().unwrap(),
            Transport::Tcp,
            1,
            1,
        );
        let py = PyDestination::from_destination(&dest);
        assert_eq!(py.uri, "sip:gw.example.com;transport=tcp");
    }
    // --- add_group(destinations=[{"transport": ...}]) ---
    //
    // The same set, from the same function, as the YAML validator. The wording of
    // the refusal is covered in `config::tests`; these pin that the binding is
    // wired to it and that a refused group is not created.

    fn add_group_with_transport(gateway: &PyGateway, transport: Option<&str>) -> PyResult<()> {
        Python::attach(|python| {
            let destination = pyo3::types::PyDict::new(python);
            destination.set_item("uri", "sip:gw1.carrier.example:5060")?;
            destination.set_item("address", "203.0.113.10:5060")?;
            if let Some(transport) = transport {
                destination.set_item("transport", transport)?;
            }
            gateway.add_group("overflow", vec![destination], "weighted", false)
        })
    }

    /// siphon dials no outbound SCTP association and no WebSocket, so these used
    /// to be dialled over UDP instead — a destination asked for over TLS went out
    /// in the clear.
    #[test]
    fn add_group_refuses_a_transport_siphon_cannot_dial() {
        pyo3::Python::initialize();
        let gateway = make_gateway();
        for token in ["sctp", "ws", "wss", "tpc"] {
            assert!(
                add_group_with_transport(&gateway, Some(token)).is_err(),
                "{token} must be refused"
            );
            assert!(
                gateway.inner.get_group("overflow").is_none(),
                "{token} must not create the group"
            );
        }
    }

    #[test]
    fn add_group_accepts_the_dialable_transports_case_insensitively() {
        pyo3::Python::initialize();
        let gateway = make_gateway();
        for token in [None, Some("udp"), Some("tcp"), Some("TLS")] {
            add_group_with_transport(&gateway, token)
                .unwrap_or_else(|_| panic!("{token:?} must be accepted"));
        }
        let destinations = gateway.inner.destinations_of("overflow");
        assert_eq!(
            destinations[0].transport,
            Transport::Tls,
            "a mixed-case token must not fall through to udp"
        );
    }
}
