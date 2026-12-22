//! PyO3 `sbi` namespace — bridges Python `sbi.create_session()` to the
//! Rust [`NpcfClient`] for 5G N5/Npcf policy authorization.

use std::sync::Arc;

use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList, PyType};
use tracing::{debug, warn};

use indexmap::IndexMap;

use crate::sbi::nbsf::{BindingQuery, BsfClient, PcfBinding, Scheme};
use crate::sbi::npcf::{
    app_session_id_from_location, AppSessionContextReqData, AppSessionContextUpdateData,
    MediaComponent, MediaSubComponent, NpcfClient,
};

pyo3::create_exception!(
    siphon,
    BsfError,
    pyo3::exceptions::PyRuntimeError,
    "Raised by sbi.discover_pcf_binding() when the BSF is unhealthy \
     (5xx / timeout / transport / malformed body). A 204 or a 404 (no \
     binding) is NOT a BsfError: it returns None."
);

/// Python-visible SBI namespace.
#[pyclass(name = "SbiNamespace", skip_from_py_object)]
pub struct PySbi {
    client: Arc<NpcfClient>,
    bsf: Option<Arc<BsfClient>>,
    pcf_scheme: Scheme,
    /// `sbi.notif_uri`: the callback base a create sends when the script
    /// passes none.
    notif_uri: Option<String>,
}

impl PySbi {
    pub fn new(
        client: Arc<NpcfClient>,
        bsf: Option<Arc<BsfClient>>,
        pcf_scheme: Scheme,
        notif_uri: Option<String>,
    ) -> Self {
        Self {
            client,
            bsf,
            pcf_scheme,
            notif_uri,
        }
    }
}

#[pymethods]
impl PySbi {
    /// The `sbi.BsfError` exception type (subclass of `RuntimeError`), raised
    /// by `discover_pcf_binding` when the BSF is unhealthy. Exposed as a class
    /// attribute so scripts can `except sbi.BsfError:`.
    #[classattr]
    #[allow(non_snake_case)]
    fn BsfError(python: Python<'_>) -> Bound<'_, PyType> {
        python.get_type::<BsfError>()
    }

    /// Nbsf_Management discovery — look up the PCF binding for a UE IP.
    ///
    /// The discriminator a P-CSCF uses to pick its policy interface per
    /// session (TS 29.521 §5.2.2.2.2):
    ///
    /// Returns:
    ///   * a dict (the PcfBinding, incl. a ready-to-use ``pcf_uri``) when the
    ///     BSF has a binding → caller treats as 5G;
    ///   * ``None`` when the BSF has no binding (204, or 404 from a server
    ///     that answers that way) → caller treats as 4G;
    ///   * raises ``sbi.BsfError`` on 5xx / timeout / transport / malformed body.
    ///
    /// Raises ``RuntimeError`` (NOT ``BsfError``) when ``sbi.bsf_url`` is unset,
    /// so a misconfiguration is loud rather than a silent always-4G.
    ///
    /// Exactly one of ``ue_ipv4`` / ``ue_ipv6`` must be supplied. ``ue_ipv6``
    /// is the UE's address: it is sent as the ``ipv6Prefix`` query parameter
    /// with ``/128`` appended, as TS 29.521 requires. A value that already
    /// carries a prefix length is sent as written.
    ///
    /// ``sip_call_id`` names the SIP call the lookup is for. It is not sent to
    /// the BSF; when that call is captured (``capture.pcap``), the exchange is
    /// written into its pcap.
    ///
    /// **Awaitable** — returns a coroutine, so `await` it. The request runs on
    /// tokio rather than on the calling thread, which for an `async def` handler
    /// is the asyncio driver its whole loop shares.
    #[pyo3(signature = (ue_ipv4=None, ue_ipv6=None, sip_call_id=None))]
    fn discover_pcf_binding<'py>(
        &self,
        python: Python<'py>,
        ue_ipv4: Option<&str>,
        ue_ipv6: Option<&str>,
        sip_call_id: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let query = binding_query(ue_ipv4, ue_ipv6)
            .map_err(|error| pyo3::exceptions::PyValueError::new_err(error.to_string()))?;

        let bsf = match &self.bsf {
            Some(bsf) => Arc::clone(bsf),
            None => {
                // Deliberately a plain RuntimeError, not BsfError: a script's
                // `except sbi.BsfError` retry loop must NOT swallow a misconfig
                // into a silent default-access fallback.
                return Err(pyo3::exceptions::PyRuntimeError::new_err(
                    "discover_pcf_binding: BSF not configured (set sbi.bsf_url)",
                ));
            }
        };

        let scheme = self.pcf_scheme;
        let sip_call_id = sip_call_id.map(String::from);

        crate::script::awaitable(python, async move {
            match bsf
                .discover_binding_for_call(&query, sip_call_id.as_deref())
                .await
            {
                Ok(Some(binding)) => Ok(crate::script::Deferred::build(move |python| {
                    binding_to_pydict(python, &binding, scheme).map(|dict| Some(dict.unbind()))
                })),
                Ok(None) => Ok(crate::script::Deferred::none()),
                Err(error) => Err(BsfError::new_err(format!(
                    "sbi.discover_pcf_binding failed: {error}"
                ))),
            }
        })
    }

    /// Create an N5 app session for QoS policy authorization.
    ///
    /// Args:
    ///     af_app_id: AF-Application identifier (default ``"IMS Services"``).
    ///     sip_call_id: SIP Call-ID of the call, for correlation in siphon's
    ///         own log and its pcap. It is not sent to the PCF: TS 29.514 has
    ///         no such attribute. When the call is captured (``capture.pcap``),
    ///         this exchange, the session's update and delete, and the PCF's
    ///         notifications for it are written into the call's pcap.
    ///     supi: Subscription Permanent Identifier.
    ///     ue_ipv4: UE IPv4 address.
    ///     ue_ipv6: UE IPv6 address.
    ///     dnn: Data Network Name.
    ///     notif_uri: callback base URI the PCF reaches this node at. Sent as
    ///         ``notifUri``, which TS 29.514 requires on a create. Defaults
    ///         to ``sbi.notif_uri`` from the configuration; one of the two
    ///         must be set.
    ///     media_components: list of media-component dicts (same shape as
    ///         :func:`diameter.rx_aar`'s ``media_components``).  Each dict
    ///         carries ``number``, ``media_type``, optional ``flow_status``,
    ///         ``codec_data``, and a ``flows`` list whose entries carry
    ///         ``number``, ``descriptions`` (IPFilterRules), and optional
    ///         ``status`` / ``usage``.
    ///     pcf_uri: per-call N5 target — the discovered PCF (e.g. a
    ///         BSF-returned ``pcf_uri``).  In ``direct`` communication mode it
    ///         is the POST base (instead of ``npcf_url``); in ``indirect`` mode
    ///         it becomes the ``3gpp-Sbi-Target-apiRoot`` header while the POST
    ///         goes to the SCP (``npcf_url``).  ``None`` ⇒ ``npcf_url``.
    ///     events: PCF events to subscribe to, by ``AfEvent`` name (e.g.
    ///         ``"FAILED_RESOURCES_ALLOCATION"``).  Each goes out under
    ///         ``evSubsc`` with ``notifMethod`` ``EVENT_DETECTION`` and
    ///         ``notif_uri`` as its ``notifUri``.  Requires ``notif_uri``.
    ///     mcptt_id: ``mcpttId``, marking an MCPTT session: the
    ///         Resource-Priority namespace of the call (``"mcpttp"`` or
    ///         ``"mcpttq"``, RFC 8101), optionally with the service provider's
    ///         name (TS 29.514 §B.13.2).  ``None`` or ``""`` sends none.
    ///     mc_video_id: ``mcVideoId``, the same for an MCVideo session.
    ///     res_prio: ``resPrio``, the reservation priority of the session.
    ///         Either an int from 0 (lowest) to 15 (highest), the value
    ///         :func:`diameter.rx_aar` takes as ``reservation_priority``, sent
    ///         as ``"PRIO_1"`` to ``"PRIO_16"`` (priority n is ``PRIO_<n+1>``,
    ///         TS 29.514 §5.6.3.4 and §B.13.2); or one of those sixteen strings.
    ///         ``None`` sends none, which the PCF reads as ``PRIO_1``.
    ///
    /// With ``mcptt_id`` / ``mc_video_id`` the ``suppFeat`` of the request names
    /// the MCPTT / MCVideo feature (TS 29.514 §5.8).
    ///
    /// Returns a dict with ``app_session_id``, ``authorized``, and
    /// ``app_session_uri`` (the absolute resource URI — persist it and pass it
    /// back to ``update_session`` / ``delete_session`` so teardown reaches the
    /// same PCF from any replica), or ``None`` on failure.
    ///
    /// Raises ``ValueError`` when neither ``notif_uri`` nor ``sbi.notif_uri``
    /// is set, when ``events`` is empty, or when ``res_prio`` is outside its
    /// range; ``TypeError`` when ``res_prio`` is neither an int nor a str.
    ///
    /// **Awaitable** — returns a coroutine, so `await` it. The request runs on
    /// tokio rather than on the calling thread, which for an `async def` handler
    /// is the asyncio driver its whole loop shares.
    #[pyo3(signature = (
        af_app_id="IMS Services",
        sip_call_id=None,
        supi=None,
        ue_ipv4=None,
        ue_ipv6=None,
        dnn=None,
        notif_uri=None,
        media_components=None,
        pcf_uri=None,
        events=None,
        mcptt_id=None,
        mc_video_id=None,
        res_prio=None,
    ))]
    #[allow(clippy::too_many_arguments)]
    fn create_session<'py>(
        &self,
        python: Python<'py>,
        af_app_id: &str,
        sip_call_id: Option<&str>,
        supi: Option<&str>,
        ue_ipv4: Option<&str>,
        ue_ipv6: Option<&str>,
        dnn: Option<&str>,
        notif_uri: Option<&str>,
        media_components: Option<&Bound<'py, PyAny>>,
        pcf_uri: Option<&str>,
        events: Option<Vec<String>>,
        mcptt_id: Option<&str>,
        mc_video_id: Option<&str>,
        res_prio: Option<&Bound<'py, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let components = match media_components {
            Some(obj) => parse_sbi_media_components(obj)?,
            None => Vec::new(),
        };

        let request_data = create_request_data(CreateSessionArguments {
            af_app_id,
            supi,
            ue_ipv4,
            ue_ipv6,
            dnn,
            notif_uri: notif_uri.or(self.notif_uri.as_deref()),
            media_components: components,
            events,
            mission_critical: MissionCritical::from_arguments(mcptt_id, mc_video_id, res_prio)?,
        })
        .map_err(|error| {
            pyo3::exceptions::PyValueError::new_err(format!("sbi.create_session: {error}"))
        })?;

        let client = Arc::clone(&self.client);
        let target = pcf_uri.map(String::from);
        // Local correlation only: the Call-ID names the call in the log lines
        // of this session's creation and ties the session to the call's pcap;
        // it never reaches the PCF.
        let sip_call_id = sip_call_id.map(String::from);

        crate::script::awaitable(python, async move {
            let result = client
                .create_app_session_for_call(
                    target.as_deref(),
                    &request_data,
                    sip_call_id.as_deref(),
                )
                .await;

            match result {
                Ok(created) => {
                    debug!(
                        app_session_id = %created.app_session_id,
                        sip_call_id = sip_call_id.as_deref(),
                        "sbi.create_session: app session created"
                    );
                    Ok(crate::script::Deferred::build(move |python| {
                        let dict = PyDict::new(python);
                        dict.set_item("app_session_id", &created.app_session_id)?;
                        dict.set_item("authorized", created.authorized)?;
                        dict.set_item("app_session_uri", created.location)?;
                        Ok(Some(dict.unbind()))
                    }))
                }
                Err(error) => {
                    warn!(
                        error = %error,
                        sip_call_id = sip_call_id.as_deref(),
                        "sbi.create_session failed"
                    );
                    Ok(crate::script::Deferred::none())
                }
            }
        })
    }

    /// Delete an N5 app session.
    ///
    /// ``session_id`` is either the bare app-session id (resolved against
    /// ``npcf_url``) or the absolute ``app_session_uri`` returned by
    /// :func:`create_session` (sent verbatim — reaches the originating PCF from
    /// any replica).
    ///
    /// Returns True when the session no longer exists: the PCF deleted it (2xx)
    /// or it was already gone (404, the usual answer after a PCF termination).
    /// Either way siphon stops tracking it. Returns False when the delete
    /// failed (transport error or any other non-2xx); the session stays tracked.
    ///
    /// **Awaitable** — returns a coroutine, so `await` it. The request runs on
    /// tokio rather than on the calling thread, which for an `async def` handler
    /// is the asyncio driver its whole loop shares.
    fn delete_session<'py>(
        &self,
        python: Python<'py>,
        session_id: &str,
    ) -> PyResult<Bound<'py, PyAny>> {
        let client = Arc::clone(&self.client);
        let sid = session_id.to_string();

        crate::script::awaitable(python, async move {
            match client.delete_app_session(&sid).await {
                Ok(()) => Ok(true),
                Err(error) => {
                    warn!(error = %error, "sbi.delete_session failed");
                    Ok(false)
                }
            }
        })
    }

    /// Ask the PCF to restore the PDU session (PDN connection) of a UE this
    /// P-CSCF can no longer reach: the P-CSCF restoration custom operation
    /// (TS 29.514 clause 4.2.2.27). The PCF tells the SMF (TS 29.512 clause
    /// 4.2.3.18), which has the UE re-establish the session and so register
    /// again (TS 23.380 clause 5). No app session is created.
    ///
    /// Exactly one of ``ue_ipv4`` / ``ue_ipv6`` (``ValueError`` otherwise).
    /// ``dnn``, ``supi`` and ``ip_domain`` narrow the UE address; ``pcf_uri``
    /// is the PCF to ask (else the configured one).
    ///
    /// Returns ``"requested"`` (204) or ``"no_session"`` (500
    /// ``PDU_SESSION_NOT_AVAILABLE``: nothing to restore). Raises
    /// ``RuntimeError`` on any other answer or a transport failure, so a
    /// caller can retry.
    ///
    /// **Awaitable** — returns a coroutine, so `await` it.
    #[pyo3(signature = (ue_ipv4=None, ue_ipv6=None, dnn=None, supi=None, ip_domain=None, pcf_uri=None))]
    #[allow(clippy::too_many_arguments)]
    fn pcscf_restoration<'py>(
        &self,
        python: Python<'py>,
        ue_ipv4: Option<&str>,
        ue_ipv6: Option<&str>,
        dnn: Option<&str>,
        supi: Option<&str>,
        ip_domain: Option<&str>,
        pcf_uri: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        if ue_ipv4.is_some() == ue_ipv6.is_some() {
            return Err(pyo3::exceptions::PyValueError::new_err(
                "sbi.pcscf_restoration: exactly one of ue_ipv4 and ue_ipv6 is required",
            ));
        }
        let request = crate::sbi::npcf::PcscfRestorationRequestData {
            ue_ipv4: ue_ipv4.map(String::from),
            ue_ipv6: ue_ipv6.map(String::from),
            dnn: dnn.map(String::from),
            supi: supi.map(String::from),
            ip_domain: ip_domain.map(String::from),
        };
        let client = Arc::clone(&self.client);
        let target = pcf_uri.map(String::from);
        crate::script::awaitable(python, async move {
            match client.pcscf_restoration(target.as_deref(), &request).await {
                Ok(crate::sbi::npcf::PcscfRestorationOutcome::Requested) => Ok("requested"),
                Ok(crate::sbi::npcf::PcscfRestorationOutcome::NoSession) => Ok("no_session"),
                Err(error) => Err(pyo3::exceptions::PyRuntimeError::new_err(format!(
                    "sbi.pcscf_restoration failed: {error}"
                ))),
            }
        })
    }

    /// Update an N5 app session — media renegotiation (re-INVITE / UPDATE).
    ///
    /// Same kwarg shape as :func:`create_session` minus the addressing
    /// fields the PCF already holds from the original create. ``session_id``
    /// accepts a bare id or the absolute ``app_session_uri`` from
    /// :func:`create_session` (same id-or-URI rule as :func:`delete_session`).
    ///
    /// ``events`` replaces the subscribed PCF events; ``None`` leaves the
    /// subscription the PCF holds alone (the member is left out of the merge
    /// patch, never sent as ``null``, which would remove it).  ``notif_uri``
    /// changes where the PCF posts them and is only sent with ``events``.
    /// Raises ``ValueError`` when ``events`` is empty or ``notif_uri`` comes
    /// without ``events``.
    ///
    /// ``mcptt_id``, ``mc_video_id`` and ``res_prio`` are those of
    /// :func:`create_session` and signal the priority adjustment of a mission
    /// critical session (TS 29.514 §4.2.3.19, §4.2.3.20).  ``None`` leaves the
    /// member out of the merge patch, so the PCF keeps what it holds.
    ///
    /// **Awaitable** — returns a coroutine, so `await` it. The request runs on
    /// tokio rather than on the calling thread, which for an `async def` handler
    /// is the asyncio driver its whole loop shares.
    #[pyo3(signature = (
        session_id,
        media_components=None,
        events=None,
        notif_uri=None,
        mcptt_id=None,
        mc_video_id=None,
        res_prio=None,
    ))]
    fn update_session<'py>(
        &self,
        python: Python<'py>,
        session_id: &str,
        media_components: Option<&Bound<'py, PyAny>>,
        events: Option<Vec<String>>,
        notif_uri: Option<&str>,
        mcptt_id: Option<&str>,
        mc_video_id: Option<&str>,
        res_prio: Option<&Bound<'py, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let components = match media_components {
            Some(obj) => parse_sbi_media_components(obj)?,
            None => Vec::new(),
        };

        let mission_critical = MissionCritical::from_arguments(mcptt_id, mc_video_id, res_prio)?;
        let update_data = update_request_data(components, events, notif_uri, mission_critical)
            .map_err(|error| {
                pyo3::exceptions::PyValueError::new_err(format!("sbi.update_session: {error}"))
            })?;

        let client = Arc::clone(&self.client);
        let sid = session_id.to_string();

        crate::script::awaitable(python, async move {
            match client.update_app_session(&sid, &update_data).await {
                Ok(()) => Ok(crate::script::Deferred::build(move |python| {
                    // The modify response (the updated AppSessionContext)
                    // carries no flat id; echo the bare id from the ref the
                    // caller passed.
                    let dict = PyDict::new(python);
                    dict.set_item("app_session_id", app_session_id_from_location(&sid))?;
                    dict.set_item("authorized", true)?;
                    Ok(Some(dict.unbind()))
                })),
                Err(error) => {
                    warn!(error = %error, "sbi.update_session failed");
                    Ok(crate::script::Deferred::none())
                }
            }
        })
    }
}

/// Convert a discovered [`PcfBinding`] into a Python dict with snake_case keys
/// (matching repo Python conventions), plus a ready-to-use ``pcf_uri`` derived
/// via [`PcfBinding::pcf_base_url`] so the script never has to know the
/// fqdn-vs-endpoint preference rules.
fn binding_to_pydict<'py>(
    python: Python<'py>,
    binding: &PcfBinding,
    scheme: Scheme,
) -> PyResult<Bound<'py, PyDict>> {
    let dict = PyDict::new(python);

    if let Some(ref supi) = binding.supi {
        dict.set_item("supi", supi)?;
    }
    if let Some(ref gpsi) = binding.gpsi {
        dict.set_item("gpsi", gpsi)?;
    }
    if let Some(ref ipv4_addr) = binding.ipv4_addr {
        dict.set_item("ipv4_addr", ipv4_addr)?;
    }
    if let Some(ref ipv6_prefix) = binding.ipv6_prefix {
        dict.set_item("ipv6_prefix", ipv6_prefix)?;
    }
    if let Some(ref dnn) = binding.dnn {
        dict.set_item("dnn", dnn)?;
    }
    if let Some(ref pcf_fqdn) = binding.pcf_fqdn {
        dict.set_item("pcf_fqdn", pcf_fqdn)?;
    }
    if let Some(ref endpoints) = binding.pcf_ip_end_points {
        let list = PyList::empty(python);
        for endpoint in endpoints {
            let endpoint_dict = PyDict::new(python);
            if let Some(ref ipv4) = endpoint.ipv4_address {
                endpoint_dict.set_item("ipv4_address", ipv4)?;
            }
            if let Some(ref ipv6) = endpoint.ipv6_address {
                endpoint_dict.set_item("ipv6_address", ipv6)?;
            }
            if let Some(ref transport) = endpoint.transport {
                endpoint_dict.set_item("transport", transport)?;
            }
            if let Some(port) = endpoint.port {
                endpoint_dict.set_item("port", port)?;
            }
            list.append(endpoint_dict)?;
        }
        dict.set_item("pcf_ip_end_points", list)?;
    }
    if let Some(ref pcf_diam_host) = binding.pcf_diam_host {
        dict.set_item("pcf_diam_host", pcf_diam_host)?;
    }
    if let Some(ref pcf_diam_realm) = binding.pcf_diam_realm {
        dict.set_item("pcf_diam_realm", pcf_diam_realm)?;
    }
    if let Some(ref snssai) = binding.snssai {
        let snssai_dict = PyDict::new(python);
        snssai_dict.set_item("sst", snssai.sst)?;
        if let Some(ref sd) = snssai.sd {
            snssai_dict.set_item("sd", sd)?;
        }
        dict.set_item("snssai", snssai_dict)?;
    }
    if let Some(ref pcf_id) = binding.pcf_id {
        dict.set_item("pcf_id", pcf_id)?;
    }
    if let Some(ref bind_level) = binding.bind_level {
        dict.set_item("bind_level", bind_level)?;
    }
    if let Some(ref supp_feat) = binding.supp_feat {
        dict.set_item("supp_feat", supp_feat)?;
    }

    // The convenience field the script feeds straight into
    // create_session(pcf_uri=...). None when the binding is degenerate.
    dict.set_item("pcf_uri", binding.pcf_base_url(scheme))?;

    Ok(dict)
}

/// Normalize a media-type alias into the upper-cased string the 5G SBI
/// schema expects (TS 29.514 §5.6.3.2).
fn media_type_to_sbi(s: &str) -> PyResult<String> {
    Ok(match s.to_ascii_lowercase().as_str() {
        "audio" => "AUDIO",
        "video" => "VIDEO",
        "data" => "DATA",
        "application" => "APPLICATION",
        "control" => "CONTROL",
        "text" => "TEXT",
        "message" => "MESSAGE",
        "other" => "OTHER",
        other => {
            return Err(pyo3::exceptions::PyValueError::new_err(format!(
                "unknown media_type {other:?} (expected audio|video|data|application|control|text|message|other)"
            )));
        }
    }
    .to_string())
}

fn flow_status_to_sbi(s: &str) -> PyResult<String> {
    Ok(match s.to_ascii_lowercase().as_str() {
        // TS 29.514 FlowStatus enum: the directional variants use hyphens
        // ("ENABLED-UPLINK" / "ENABLED-DOWNLINK"), not underscores — an
        // underscore value fails the PCF's enum parse and drops the status.
        "enabled" => "ENABLED",
        "disabled" => "DISABLED",
        "removed" => "REMOVED",
        "enabled-up" | "enabled_uplink" | "enabled-uplink" => "ENABLED-UPLINK",
        "enabled-down" | "enabled_downlink" | "enabled-downlink" => "ENABLED-DOWNLINK",
        other => {
            return Err(pyo3::exceptions::PyValueError::new_err(format!(
                "unknown flow_status {other:?} (expected enabled|disabled|removed|enabled-up|enabled-down)"
            )));
        }
    }
    .to_string())
}

fn flow_usage_to_sbi(s: &str) -> PyResult<String> {
    Ok(match s.to_ascii_lowercase().as_str() {
        "no_information" | "no-information" | "none" => "NO_INFO",
        "rtcp" => "RTCP",
        "af_signalling" | "af-signalling" | "signalling" => "AF_SIGNALLING",
        other => {
            return Err(pyo3::exceptions::PyValueError::new_err(format!(
                "unknown flow usage {other:?} (expected no_information|rtcp|af_signalling)"
            )));
        }
    }
    .to_string())
}

/// Why the address arguments of `sbi.discover_pcf_binding` were refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
enum BindingQueryError {
    #[error("discover_pcf_binding: supply exactly one of ue_ipv4 / ue_ipv6, not both")]
    BothAddresses,
    #[error("discover_pcf_binding: one of ue_ipv4 / ue_ipv6 is required")]
    NoAddress,
}

/// The `pcfBindings` query for `sbi.discover_pcf_binding`'s arguments.
fn binding_query(
    ue_ipv4: Option<&str>,
    ue_ipv6: Option<&str>,
) -> Result<BindingQuery, BindingQueryError> {
    match (ue_ipv4, ue_ipv6) {
        (Some(ipv4), None) => Ok(BindingQuery::Ipv4(ipv4.to_string())),
        (None, Some(ipv6)) => {
            // TS 29.521 `ipv6Prefix`: "The IPv6 Address of the served UE. The
            // NF service consumer shall append '/128' to the IPv6 address in
            // the attribute value." A prefix length the caller wrote stays.
            let prefix = if ipv6.contains('/') {
                ipv6.to_string()
            } else {
                format!("{ipv6}/128")
            };
            Ok(BindingQuery::Ipv6Prefix(prefix))
        }
        (Some(_), Some(_)) => Err(BindingQueryError::BothAddresses),
        (None, None) => Err(BindingQueryError::NoAddress),
    }
}

/// Why an `events` / `notif_uri` combination was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
enum EventsArgumentError {
    /// `events=[]`: a subscription needs at least one event.
    #[error("events must name at least one event")]
    Empty,
    /// A create without a callback URI: `notifUri` is a required attribute
    /// of AppSessionContextReqData (TS 29.514), and it is where the PCF posts
    /// the termination and any subscribed event.
    #[error(
        "notif_uri is required: pass notif_uri= or set sbi.notif_uri \
         (TS 29.514 requires notifUri on a create)"
    )]
    MissingNotifUri,
    /// `notif_uri` on update without `events`: on modify `notifUri` only exists
    /// inside the subscription, so it would be sent nowhere.
    #[error("notif_uri is only sent inside the event subscription; pass events with it")]
    NotifUriWithoutEvents,
}

/// The mission critical arguments of `sbi.create_session` and
/// `sbi.update_session`, checked: `mcpttId`, `mcVideoId` and `resPrio` as they
/// go out.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct MissionCritical {
    mcptt_id: Option<String>,
    mc_video_id: Option<String>,
    res_prio: Option<String>,
}

impl MissionCritical {
    /// An empty string is an absent argument. `res_prio` is an int from 0 to 15
    /// (the Rx Reservation-Priority value, sent as `PRIO_<n+1>`) or one of the
    /// `ReservPriority` strings: `ValueError` outside either range, `TypeError`
    /// for any other type.
    fn from_arguments(
        mcptt_id: Option<&str>,
        mc_video_id: Option<&str>,
        res_prio: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Self> {
        let present =
            |identifier: Option<&str>| identifier.filter(|id| !id.is_empty()).map(String::from);
        let res_prio = match res_prio {
            None => None,
            Some(value) => match value.cast::<pyo3::types::PyString>() {
                Ok(text) if text.is_empty()? => None,
                Ok(text) => {
                    let text = text.to_str()?;
                    if !crate::sbi::npcf::is_reserv_priority(text) {
                        return Err(pyo3::exceptions::PyValueError::new_err(format!(
                            "res_prio must be \"PRIO_1\" to \"PRIO_16\" or an int from 0 to 15, \
                             got {text:?}"
                        )));
                    }
                    Some(text.to_string())
                }
                Err(_) => Some(crate::sbi::npcf::reserv_priority(
                    super::diameter_rx::reservation_priority_argument("res_prio", value)?,
                )),
            },
        };
        Ok(Self {
            mcptt_id: present(mcptt_id),
            mc_video_id: present(mc_video_id),
            res_prio,
        })
    }
}

/// `sbi.create_session` keyword arguments, after Python extraction.
struct CreateSessionArguments<'a> {
    af_app_id: &'a str,
    supi: Option<&'a str>,
    ue_ipv4: Option<&'a str>,
    ue_ipv6: Option<&'a str>,
    dnn: Option<&'a str>,
    notif_uri: Option<&'a str>,
    media_components: Vec<MediaComponent>,
    events: Option<Vec<String>>,
    mission_critical: MissionCritical,
}

/// The create request data for `sbi.create_session`'s arguments.
///
/// `notif_uri` is the callback base for both callbacks: it goes out as
/// `notifUri` (the PCF appends `/terminate`) and, when `events` are given, as
/// the subscription's `notifUri` (the PCF appends `/notify`).
fn create_request_data(
    arguments: CreateSessionArguments<'_>,
) -> Result<AppSessionContextReqData, EventsArgumentError> {
    let notif_uri = arguments
        .notif_uri
        .ok_or(EventsArgumentError::MissingNotifUri)?;
    let ev_subsc = match arguments.events {
        None => None,
        Some(events) if events.is_empty() => return Err(EventsArgumentError::Empty),
        Some(events) => Some(crate::sbi::npcf::EventsSubscReqData::event_detection(
            events,
            Some(notif_uri.to_string()),
        )),
    };
    Ok(AppSessionContextReqData {
        af_app_id: Some(arguments.af_app_id.to_string()),
        med_components: components_to_map(arguments.media_components),
        supi: arguments.supi.map(String::from),
        ue_ipv4: arguments.ue_ipv4.map(String::from),
        ue_ipv6: arguments.ue_ipv6.map(String::from),
        dnn: arguments.dnn.map(String::from),
        ev_subsc,
        notif_uri: Some(notif_uri.to_string()),
        // Required by TS 29.514. Of the optional features of clause 5.8 only
        // MCPTT and MCVideo are implemented, and named when their member is
        // sent; none serialises as "0".
        supp_feat: crate::sbi::npcf::supp_feat_for(
            arguments.mission_critical.mcptt_id.is_some(),
            arguments.mission_critical.mc_video_id.is_some(),
        ),
        mcptt_id: arguments.mission_critical.mcptt_id,
        mc_video_id: arguments.mission_critical.mc_video_id,
        res_prio: arguments.mission_critical.res_prio,
    })
}

/// The modify update data for `sbi.update_session`'s arguments. Without
/// `events` there is no `evSubsc` member at all.
fn update_request_data(
    media_components: Vec<MediaComponent>,
    events: Option<Vec<String>>,
    notif_uri: Option<&str>,
    mission_critical: MissionCritical,
) -> Result<AppSessionContextUpdateData, EventsArgumentError> {
    let ev_subsc = match events {
        None if notif_uri.is_some() => return Err(EventsArgumentError::NotifUriWithoutEvents),
        None => None,
        Some(events) if events.is_empty() => return Err(EventsArgumentError::Empty),
        Some(events) => Some(crate::sbi::npcf::EventsSubscReqData::event_detection(
            events,
            notif_uri.map(String::from),
        )),
    };
    Ok(AppSessionContextUpdateData {
        med_components: components_to_map(media_components),
        ev_subsc,
        mcptt_id: mission_critical.mcptt_id,
        mc_video_id: mission_critical.mc_video_id,
        res_prio: mission_critical.res_prio,
    })
}

/// Collect parsed media components into the `medComponents` map keyed by each
/// component's `medCompN` (TS 29.514 §5.6.2.3). Returns `None` for an empty
/// list so the field is omitted from the request body entirely.
fn components_to_map(components: Vec<MediaComponent>) -> Option<IndexMap<String, MediaComponent>> {
    if components.is_empty() {
        return None;
    }
    Some(
        components
            .into_iter()
            .map(|component| (component.med_comp_n.to_string(), component))
            .collect(),
    )
}

/// Parse a Python list of dicts into a `Vec<sbi::npcf::MediaComponent>`.
/// Mirrors the dict shape consumed by ``diameter.rx_aar`` but emits the
/// camelCase / UPPER_SNAKE strings the Npcf API requires.
pub(super) fn parse_sbi_media_components(obj: &Bound<'_, PyAny>) -> PyResult<Vec<MediaComponent>> {
    let list = obj.cast::<PyList>().map_err(|_| {
        pyo3::exceptions::PyTypeError::new_err("media_components must be a list of dicts")
    })?;

    let mut out = Vec::with_capacity(list.len());
    for (idx, item) in list.iter().enumerate() {
        let component_dict = item.cast::<PyDict>().map_err(|_| {
            pyo3::exceptions::PyTypeError::new_err(format!(
                "media_components[{idx}] must be a dict"
            ))
        })?;

        let number: u32 = component_dict
            .get_item("number")?
            .ok_or_else(|| {
                pyo3::exceptions::PyKeyError::new_err(format!(
                    "media_components[{idx}] missing 'number'"
                ))
            })?
            .extract()?;

        let media_type_str: String = component_dict
            .get_item("media_type")?
            .ok_or_else(|| {
                pyo3::exceptions::PyKeyError::new_err(format!(
                    "media_components[{idx}] missing 'media_type'"
                ))
            })?
            .extract()?;
        let media_type = media_type_to_sbi(&media_type_str)?;

        let flow_status = match component_dict.get_item("flow_status")? {
            Some(value) => {
                let s: String = value.extract()?;
                flow_status_to_sbi(&s)?
            }
            None => "ENABLED".to_string(),
        };

        // TS 29.514 MediaComponent.codecs is an array (1–2 entries); the Python
        // API still takes a single `codec_data`, so wrap it.
        let codecs: Option<Vec<String>> = match component_dict.get_item("codec_data")? {
            Some(value) => {
                // The Rx side stores codec data as raw bytes per RFC 4566 SDP
                // octets; the SBI schema requires a string.  Decode lossily
                // so call sites can pass bytes uniformly.
                let codec = if let Ok(text) = value.extract::<String>() {
                    text
                } else {
                    let raw: Vec<u8> = value.extract()?;
                    String::from_utf8_lossy(&raw).into_owned()
                };
                Some(vec![codec])
            }
            None => None,
        };

        // medSubComps is a map keyed by the sub-component's fNum (TS 29.514
        // §5.6.2.7), not an array.
        let mut med_sub_comps: IndexMap<String, MediaSubComponent> = IndexMap::new();
        if let Some(flows_obj) = component_dict.get_item("flows")? {
            let flows_list = flows_obj.cast::<PyList>().map_err(|_| {
                pyo3::exceptions::PyTypeError::new_err(format!(
                    "media_components[{idx}].flows must be a list"
                ))
            })?;
            for (fidx, flow_item) in flows_list.iter().enumerate() {
                let flow_dict = flow_item.cast::<PyDict>().map_err(|_| {
                    pyo3::exceptions::PyTypeError::new_err(format!(
                        "media_components[{idx}].flows[{fidx}] must be a dict"
                    ))
                })?;

                let flow_number: u32 = flow_dict
                    .get_item("number")?
                    .ok_or_else(|| {
                        pyo3::exceptions::PyKeyError::new_err(format!(
                            "media_components[{idx}].flows[{fidx}] missing 'number'"
                        ))
                    })?
                    .extract()?;

                let descriptions = match flow_dict.get_item("descriptions")? {
                    Some(value) => {
                        let descs: Vec<String> = value.extract()?;
                        if descs.is_empty() {
                            None
                        } else {
                            Some(descs)
                        }
                    }
                    None => None,
                };

                let flow_status_inner = match flow_dict.get_item("status")? {
                    Some(value) => {
                        let s: String = value.extract()?;
                        Some(flow_status_to_sbi(&s)?)
                    }
                    None => None,
                };

                let flow_usage = match flow_dict.get_item("usage")? {
                    Some(value) => {
                        let s: String = value.extract()?;
                        Some(flow_usage_to_sbi(&s)?)
                    }
                    None => None,
                };

                med_sub_comps.insert(
                    flow_number.to_string(),
                    MediaSubComponent {
                        f_num: flow_number,
                        f_descs: descriptions,
                        f_status: flow_status_inner,
                        flow_usage,
                    },
                );
            }
        }

        out.push(MediaComponent {
            med_comp_n: number,
            med_type: media_type,
            f_status: flow_status,
            codecs,
            med_sub_comps: if med_sub_comps.is_empty() {
                None
            } else {
                Some(med_sub_comps)
            },
        });
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pyo3::types::PyDict;

    fn make_component_dict<'py>(python: Python<'py>) -> Bound<'py, PyDict> {
        let dict = PyDict::new(python);
        dict.set_item("number", 1u32).unwrap();
        dict.set_item("media_type", "audio").unwrap();

        let flows = PyList::empty(python);
        let flow = PyDict::new(python);
        flow.set_item("number", 1u32).unwrap();
        flow.set_item("usage", "rtcp").unwrap();
        flow.set_item(
            "descriptions",
            vec![
                "permit in 17 from 192.0.2.2 50001 to 198.51.100.10 30001",
                "permit out 17 from 198.51.100.10 30001 to 192.0.2.2 50001",
            ],
        )
        .unwrap();
        flows.append(flow).unwrap();
        dict.set_item("flows", flows).unwrap();
        dict
    }

    #[test]
    fn parse_sbi_media_components_basic() {
        pyo3::Python::initialize();
        pyo3::Python::attach(|python| {
            let list = PyList::empty(python);
            list.append(make_component_dict(python)).unwrap();

            let parsed = parse_sbi_media_components(list.as_any()).unwrap();
            assert_eq!(parsed.len(), 1);
            let component = &parsed[0];
            assert_eq!(component.med_comp_n, 1);
            assert_eq!(component.med_type, "AUDIO");
            assert_eq!(component.f_status, "ENABLED");
            let subs = component.med_sub_comps.as_ref().unwrap();
            assert_eq!(subs.len(), 1);
            // Keyed by fNum.
            let sub = &subs["1"];
            assert_eq!(sub.f_num, 1);
            assert_eq!(sub.flow_usage.as_deref(), Some("RTCP"));
            let descs = sub.f_descs.as_ref().unwrap();
            assert_eq!(descs.len(), 2);
            assert_eq!(
                descs,
                &[
                    "permit in 17 from 192.0.2.2 50001 to 198.51.100.10 30001",
                    "permit out 17 from 198.51.100.10 30001 to 192.0.2.2 50001",
                ]
            );
        });
    }

    #[test]
    fn parse_sbi_rejects_missing_number() {
        pyo3::Python::initialize();
        pyo3::Python::attach(|python| {
            let component = PyDict::new(python);
            component.set_item("media_type", "audio").unwrap();
            let list = PyList::empty(python);
            list.append(component).unwrap();
            let error = parse_sbi_media_components(list.as_any()).unwrap_err();
            assert!(error.to_string().contains("number"));
        });
    }

    #[test]
    fn parsed_component_serializes_to_med_sub_comps_json() {
        // End-to-end check: the parsed component MUST serialize into the
        // ``medSubComps`` envelope (TS 29.514 §5.6.2.4).  Pre-spec, the
        // Python binding hardcoded ``med_sub_comps: None`` so the
        // serialized JSON never contained ``medSubComps`` — defeating PCF
        // gating on any non-trivial UPF.
        pyo3::Python::initialize();
        pyo3::Python::attach(|python| {
            let list = PyList::empty(python);
            list.append(make_component_dict(python)).unwrap();
            let parsed = parse_sbi_media_components(list.as_any()).unwrap();
            let json = serde_json::to_string(&parsed[0]).unwrap();
            assert!(
                json.contains("medSubComps"),
                "MediaComponent JSON must include medSubComps: {json}"
            );
            assert!(
                json.contains("fDescs"),
                "med_sub_comps[*].fDescs must reach the wire: {json}"
            );
            // medCompN / fNum are the keys the PCF parses — a camelCase of the
            // Rust field names would be ignored.
            assert!(
                json.contains("medCompN"),
                "medCompN must be present: {json}"
            );
            assert!(json.contains("fNum"), "fNum must be present: {json}");
            assert!(
                json.contains("RTCP"),
                "Flow-Usage RTCP must survive: {json}"
            );
            assert!(
                json.contains(
                    r#""fDescs":["permit in 17 from 192.0.2.2 50001 to 198.51.100.10 30001","permit out 17 from 198.51.100.10 30001 to 192.0.2.2 50001"]"#
                ),
                "5-tuple Flow-Description must survive: {json}"
            );
        });
    }

    #[test]
    fn flow_status_directional_variants_use_hyphens() {
        // TS 29.514 FlowStatus enum uses hyphens for the directional variants.
        assert_eq!(flow_status_to_sbi("enabled-up").unwrap(), "ENABLED-UPLINK");
        assert_eq!(
            flow_status_to_sbi("enabled_downlink").unwrap(),
            "ENABLED-DOWNLINK"
        );
        assert_eq!(flow_status_to_sbi("enabled").unwrap(), "ENABLED");
        assert_eq!(flow_status_to_sbi("disabled").unwrap(), "DISABLED");
    }

    #[test]
    fn components_to_map_keys_by_med_comp_n_and_omits_empty() {
        assert!(components_to_map(vec![]).is_none());
        let map = components_to_map(vec![
            MediaComponent {
                med_comp_n: 1,
                med_type: "AUDIO".to_string(),
                f_status: "ENABLED".to_string(),
                codecs: None,
                med_sub_comps: None,
            },
            MediaComponent {
                med_comp_n: 2,
                med_type: "VIDEO".to_string(),
                f_status: "ENABLED".to_string(),
                codecs: None,
                med_sub_comps: None,
            },
        ])
        .unwrap();
        assert_eq!(map.len(), 2);
        assert_eq!(map["1"].med_type, "AUDIO");
        assert_eq!(map["2"].med_type, "VIDEO");
    }

    #[test]
    fn parse_wraps_codec_data_into_codecs_array() {
        pyo3::Python::initialize();
        pyo3::Python::attach(|python| {
            let component = PyDict::new(python);
            component.set_item("number", 1u32).unwrap();
            component.set_item("media_type", "audio").unwrap();
            component.set_item("codec_data", "PCMU").unwrap();
            let list = PyList::empty(python);
            list.append(component).unwrap();
            let parsed = parse_sbi_media_components(list.as_any()).unwrap();
            assert_eq!(parsed[0].codecs.as_deref(), Some(&["PCMU".to_string()][..]));
            let json = serde_json::to_string(&parsed[0]).unwrap();
            assert!(json.contains("\"codecs\":[\"PCMU\"]"), "{json}");
        });
    }

    #[test]
    fn parse_sbi_rejects_unknown_media_type() {
        pyo3::Python::initialize();
        pyo3::Python::attach(|python| {
            let component = PyDict::new(python);
            component.set_item("number", 1u32).unwrap();
            component.set_item("media_type", "hologram").unwrap();
            let list = PyList::empty(python);
            list.append(component).unwrap();
            let error = parse_sbi_media_components(list.as_any()).unwrap_err();
            assert!(error.to_string().contains("hologram"));
        });
    }

    #[test]
    fn binding_to_pydict_snake_case_keys_plus_pcf_uri() {
        pyo3::Python::initialize();
        pyo3::Python::attach(|python| {
            let binding: PcfBinding = serde_json::from_str(
                r#"{
                    "supi": "imsi-001010000000001",
                    "ipv4Addr": "10.45.0.7",
                    "dnn": "ims",
                    "snssai": {"sst": 1, "sd": "000001"},
                    "pcfFqdn": "pcf01.5gc.example.org",
                    "pcfIpEndPoints": [{"ipv4Address": "10.10.0.20", "transport": "TCP", "port": 8080}]
                }"#,
            )
            .unwrap();

            let dict = binding_to_pydict(python, &binding, Scheme::Http).unwrap();

            let supi: String = dict.get_item("supi").unwrap().unwrap().extract().unwrap();
            assert_eq!(supi, "imsi-001010000000001");
            let dnn: String = dict.get_item("dnn").unwrap().unwrap().extract().unwrap();
            assert_eq!(dnn, "ims");

            // pcf_uri derived from pcfFqdn — the field the script hands straight
            // to create_session(pcf_uri=...).
            let pcf_uri: String = dict
                .get_item("pcf_uri")
                .unwrap()
                .unwrap()
                .extract()
                .unwrap();
            assert_eq!(pcf_uri, "http://pcf01.5gc.example.org");

            // Nested snssai dict.
            let snssai = dict.get_item("snssai").unwrap().unwrap();
            let sst: u8 = snssai.get_item("sst").unwrap().extract().unwrap();
            assert_eq!(sst, 1);

            // Endpoints list.
            let endpoints = dict.get_item("pcf_ip_end_points").unwrap().unwrap();
            assert_eq!(endpoints.len().unwrap(), 1);
        });
    }

    #[test]
    fn binding_to_pydict_pcf_uri_none_when_degenerate() {
        pyo3::Python::initialize();
        pyo3::Python::attach(|python| {
            let binding: PcfBinding = serde_json::from_str(r#"{"supi": "imsi-1"}"#).unwrap();
            let dict = binding_to_pydict(python, &binding, Scheme::Http).unwrap();
            // pcf_uri key is present but None for a binding with no PCF address.
            let pcf_uri = dict.get_item("pcf_uri").unwrap().unwrap();
            assert!(pcf_uri.is_none());
        });
    }

    // --- kwargs -> request data (events / notif_uri) ---

    const NOTIF_URI: &str = "http://pcscf.example.com:8080/sbi/events";

    fn create_arguments(
        events: Option<Vec<&str>>,
        notif_uri: Option<&'static str>,
    ) -> CreateSessionArguments<'static> {
        CreateSessionArguments {
            af_app_id: "IMS Services",
            supi: Some("imsi-001010000000001"),
            ue_ipv4: Some("192.0.2.7"),
            ue_ipv6: None,
            dnn: Some("ims"),
            notif_uri,
            media_components: Vec::new(),
            events: events.map(|events| events.into_iter().map(String::from).collect()),
            mission_critical: MissionCritical::default(),
        }
    }

    fn event_names(events: &[&str]) -> Option<Vec<String>> {
        Some(events.iter().map(|event| event.to_string()).collect())
    }

    #[test]
    fn create_request_data_subscribes_every_event_at_notif_uri() {
        let request_data = create_request_data(create_arguments(
            Some(vec!["FAILED_RESOURCES_ALLOCATION"]),
            Some(NOTIF_URI),
        ))
        .expect("events with notif_uri are accepted");

        let value = serde_json::to_value(&request_data).unwrap();
        assert_eq!(
            value["evSubsc"],
            serde_json::json!({
                "events": [
                    {"event": "FAILED_RESOURCES_ALLOCATION", "notifMethod": "EVENT_DETECTION"}
                ],
                "notifUri": NOTIF_URI
            }),
            "{value}"
        );
        // The termination callback base stays where it was.
        assert_eq!(value["notifUri"], NOTIF_URI, "{value}");
        assert_eq!(value["afAppId"], "IMS Services", "{value}");
        assert_eq!(value["ueIpv4"], "192.0.2.7", "{value}");
    }

    /// `suppFeat` is required (TS 29.514 `AppSessionContextReqData`); none of
    /// the optional features is implemented, so the value is "0".
    #[test]
    fn create_request_data_sends_supp_feat_zero() {
        let request_data = create_request_data(create_arguments(None, Some(NOTIF_URI)))
            .expect("no events is accepted");
        let value = serde_json::to_value(&request_data).unwrap();
        assert_eq!(value["suppFeat"], "0", "{value}");
    }

    /// TS 29.514 defines no `sipCallId`. The `sip_call_id` argument stays on
    /// this side, so the request data has nowhere to carry it: every member
    /// it sends is one the specification names.
    #[test]
    fn create_request_data_has_no_sip_call_id_member() {
        let request_data = create_request_data(create_arguments(None, Some(NOTIF_URI)))
            .expect("no events is accepted");
        let value = serde_json::to_value(&request_data).unwrap();
        let mut members: Vec<&str> = value
            .as_object()
            .expect("JSON object")
            .keys()
            .map(String::as_str)
            .collect();
        members.sort_unstable();
        assert_eq!(
            members,
            ["afAppId", "dnn", "notifUri", "supi", "suppFeat", "ueIpv4"],
            "{value}"
        );
    }

    /// TS 29.521 `ipv6Prefix` query parameter: "The IPv6 Address of the served
    /// UE. The NF service consumer shall append '/128' to the IPv6 address in
    /// the attribute value."
    #[test]
    fn a_bare_ipv6_address_is_queried_as_a_128_prefix() {
        assert_eq!(
            binding_query(None, Some("2001:db8:85a3::8a2e:370:7334")).unwrap(),
            BindingQuery::Ipv6Prefix("2001:db8:85a3::8a2e:370:7334/128".into())
        );
    }

    #[test]
    fn an_ipv6_prefix_length_is_left_as_the_caller_wrote_it() {
        for prefix in ["2001:db8:abcd:12::/64", "2001:db8::1/128", "2001:db8::/56"] {
            assert_eq!(
                binding_query(None, Some(prefix)).unwrap(),
                BindingQuery::Ipv6Prefix(prefix.into())
            );
        }
    }

    #[test]
    fn binding_query_takes_exactly_one_address() {
        assert_eq!(
            binding_query(Some("192.0.2.7"), None).unwrap(),
            BindingQuery::Ipv4("192.0.2.7".into())
        );
        assert!(binding_query(None, None).is_err());
        assert!(binding_query(Some("192.0.2.7"), Some("2001:db8::1")).is_err());
    }

    #[test]
    fn create_request_data_without_events_has_no_subscription() {
        let request_data = create_request_data(create_arguments(None, Some(NOTIF_URI)))
            .expect("no events is accepted");

        let value = serde_json::to_value(&request_data).unwrap();
        assert!(value.get("evSubsc").is_none(), "{value}");
        assert_eq!(value["notifUri"], NOTIF_URI, "{value}");
    }

    #[test]
    fn create_request_data_requires_a_callback_uri_even_without_events() {
        // notifUri is required in AppSessionContextReqData whether or not
        // any event is subscribed: the PCF posts the termination there.
        let error = create_request_data(create_arguments(None, None))
            .expect_err("a create without notifUri is not a valid request");
        assert_eq!(error, EventsArgumentError::MissingNotifUri);
        assert!(error.to_string().contains("sbi.notif_uri"), "{error}");
    }

    #[test]
    fn create_request_data_rejects_empty_events() {
        let error = create_request_data(create_arguments(Some(vec![]), Some(NOTIF_URI)))
            .expect_err("an empty events list subscribes to nothing");
        assert_eq!(error, EventsArgumentError::Empty);
    }

    #[test]
    fn create_request_data_rejects_events_without_notif_uri() {
        let error = create_request_data(create_arguments(
            Some(vec!["FAILED_RESOURCES_ALLOCATION"]),
            None,
        ))
        .expect_err("the PCF would have nowhere to post the events");
        assert_eq!(error, EventsArgumentError::MissingNotifUri);
        assert!(error.to_string().contains("notif_uri"), "{error}");
    }

    #[test]
    fn update_request_data_carries_events_and_optional_notif_uri() {
        let update_data = update_request_data(
            Vec::new(),
            event_names(&["QOS_NOTIF"]),
            None,
            MissionCritical::default(),
        )
        .expect("events without notif_uri are accepted on update");
        let value = serde_json::to_value(&update_data).unwrap();
        assert_eq!(
            value["evSubsc"],
            serde_json::json!({
                "events": [{"event": "QOS_NOTIF", "notifMethod": "EVENT_DETECTION"}]
            }),
            "{value}"
        );

        let update_data = update_request_data(
            Vec::new(),
            event_names(&["QOS_NOTIF"]),
            Some(NOTIF_URI),
            MissionCritical::default(),
        )
        .expect("events with notif_uri are accepted on update");
        let value = serde_json::to_value(&update_data).unwrap();
        assert_eq!(value["evSubsc"]["notifUri"], NOTIF_URI, "{value}");
    }

    #[test]
    fn update_request_data_without_events_has_no_subscription() {
        let update_data = update_request_data(Vec::new(), None, None, MissionCritical::default())
            .expect("no events is accepted");
        let value = serde_json::to_value(&update_data).unwrap();
        // Absent, not null: a null evSubsc in a merge patch removes it.
        assert!(value.get("evSubsc").is_none(), "{value}");
    }

    #[test]
    fn update_request_data_rejects_empty_events() {
        let error = update_request_data(
            Vec::new(),
            Some(Vec::new()),
            None,
            MissionCritical::default(),
        )
        .expect_err("an empty events list is refused");
        assert_eq!(error, EventsArgumentError::Empty);
    }

    #[test]
    fn update_request_data_rejects_notif_uri_without_events() {
        let error = update_request_data(
            Vec::new(),
            None,
            Some(NOTIF_URI),
            MissionCritical::default(),
        )
        .expect_err("notif_uri alone would be sent nowhere");
        assert_eq!(error, EventsArgumentError::NotifUriWithoutEvents);
    }

    fn mission_critical(
        python: Python<'_>,
        mcptt_id: Option<&str>,
        mc_video_id: Option<&str>,
        res_prio: Option<Bound<'_, PyAny>>,
    ) -> PyResult<MissionCritical> {
        let _ = python;
        MissionCritical::from_arguments(mcptt_id, mc_video_id, res_prio.as_ref())
    }

    /// `res_prio` as the int `diameter.rx_aar` takes: priority n goes out as
    /// PRIO_(n+1) (TS 29.514 clauses 5.6.3.4 and B.13.2).
    #[test]
    fn res_prio_int_is_the_rx_value_one_below_the_prio_number() {
        pyo3::Python::initialize();
        pyo3::Python::attach(|python| {
            for (value, want) in [(0i64, "PRIO_1"), (7, "PRIO_8"), (15, "PRIO_16")] {
                let object = value.into_pyobject(python).unwrap().into_any();
                let parsed = mission_critical(python, None, None, Some(object)).unwrap();
                assert_eq!(parsed.res_prio.as_deref(), Some(want));
            }
        });
    }

    #[test]
    fn res_prio_string_is_sent_as_written_when_it_is_a_reserv_priority() {
        pyo3::Python::initialize();
        pyo3::Python::attach(|python| {
            for value in ["PRIO_1", "PRIO_16"] {
                let object = value.into_pyobject(python).unwrap().into_any();
                let parsed = mission_critical(python, None, None, Some(object)).unwrap();
                assert_eq!(parsed.res_prio.as_deref(), Some(value));
            }
        });
    }

    #[test]
    fn res_prio_out_of_range_is_a_value_error_and_another_type_a_type_error() {
        pyo3::Python::initialize();
        pyo3::Python::attach(|python| {
            let out_of_range = [
                (-1i64).into_pyobject(python).unwrap().into_any(),
                16i64.into_pyobject(python).unwrap().into_any(),
                "PRIO_0".into_pyobject(python).unwrap().into_any(),
                "PRIO_17".into_pyobject(python).unwrap().into_any(),
                "15".into_pyobject(python).unwrap().into_any(),
            ];
            for object in out_of_range {
                let shown = object.to_string();
                let error = mission_critical(python, None, None, Some(object))
                    .expect_err("outside the range");
                assert!(
                    error.is_instance_of::<pyo3::exceptions::PyValueError>(python),
                    "{shown}: {error}"
                );
                assert!(error.to_string().contains("res_prio"), "{error}");
            }
            let wrong_type = [
                1.5f64.into_pyobject(python).unwrap().into_any(),
                pyo3::types::PyBool::new(python, true).to_owned().into_any(),
                pyo3::types::PyList::empty(python).into_any(),
            ];
            for object in wrong_type {
                let error =
                    mission_critical(python, None, None, Some(object)).expect_err("not int or str");
                assert!(
                    error.is_instance_of::<pyo3::exceptions::PyTypeError>(python),
                    "{error}"
                );
                assert!(error.to_string().contains("res_prio"), "{error}");
            }
        });
    }

    /// The create request data carries the three members by their TS 29.514
    /// names, and `suppFeat` names MCPTT (feature 9) and MCVideo (feature 10).
    #[test]
    fn create_request_data_carries_the_mission_critical_members() {
        pyo3::Python::initialize();
        pyo3::Python::attach(|python| {
            let priority = 15i64.into_pyobject(python).unwrap().into_any();
            let mut arguments = create_arguments(None, Some(NOTIF_URI));
            arguments.mission_critical =
                mission_critical(python, Some("mcpttp"), Some("mcpttq"), Some(priority)).unwrap();
            let value = serde_json::to_value(create_request_data(arguments).unwrap()).unwrap();
            assert_eq!(value["mcpttId"], "mcpttp", "{value}");
            assert_eq!(value["mcVideoId"], "mcpttq", "{value}");
            assert_eq!(value["resPrio"], "PRIO_16", "{value}");
            assert_eq!(value["suppFeat"], "300", "{value}");

            let mut arguments = create_arguments(None, Some(NOTIF_URI));
            arguments.mission_critical =
                mission_critical(python, Some("mcpttp"), None, None).unwrap();
            let value = serde_json::to_value(create_request_data(arguments).unwrap()).unwrap();
            assert_eq!(value["suppFeat"], "100", "{value}");
            assert!(value.get("mcVideoId").is_none(), "{value}");
            assert!(value.get("resPrio").is_none(), "{value}");
        });
    }

    /// An empty identifier is an absent one, and without the arguments the
    /// request data is what it was: no member, `suppFeat` "0".
    #[test]
    fn empty_mission_critical_arguments_send_nothing() {
        pyo3::Python::initialize();
        pyo3::Python::attach(|python| {
            let no_priority = "".into_pyobject(python).unwrap().into_any();
            let empty = mission_critical(python, Some(""), Some(""), Some(no_priority)).unwrap();
            assert_eq!(empty, MissionCritical::default());

            let mut arguments = create_arguments(None, Some(NOTIF_URI));
            arguments.mission_critical = empty.clone();
            let value = serde_json::to_value(create_request_data(arguments).unwrap()).unwrap();
            for member in ["mcpttId", "mcVideoId", "resPrio"] {
                assert!(value.get(member).is_none(), "{value}");
            }
            assert_eq!(value["suppFeat"], "0", "{value}");

            let update = update_request_data(Vec::new(), None, None, empty).unwrap();
            assert_eq!(
                serde_json::to_value(&update).unwrap(),
                serde_json::json!({})
            );
        });
    }

    /// The update data carries them for the merge patch, and only them.
    #[test]
    fn update_request_data_carries_the_mission_critical_members() {
        pyo3::Python::initialize();
        pyo3::Python::attach(|python| {
            let priority = "PRIO_12".into_pyobject(python).unwrap().into_any();
            let arguments =
                mission_critical(python, Some("mcpttp"), Some("mcpttq"), Some(priority)).unwrap();
            let update = update_request_data(Vec::new(), None, None, arguments).unwrap();
            assert_eq!(
                serde_json::to_value(&update).unwrap(),
                serde_json::json!({
                    "mcpttId": "mcpttp",
                    "mcVideoId": "mcpttq",
                    "resPrio": "PRIO_12"
                })
            );
        });
    }

    /// Façade-drift regression (the live blocker): the embedded `_SbiNamespace`
    /// stub in siphon_package.py must expose every method/attr the Rust `PySbi`
    /// does — pre-injection (`hasattr`) — and, once a singleton is injected as
    /// `_inner`, forward to it (so `sbi.discover_pcf_binding` / `sbi.BsfError`
    /// can never AttributeError again). Evaluated from source against an
    /// isolated globals dict, independent of the global SBI_SINGLETON OnceLock.
    #[test]
    fn sbi_facade_exposes_full_surface_and_forwards() {
        pyo3::Python::initialize();
        pyo3::Python::attach(|python| {
            // The package source does `import _siphon_registry` at top level.
            crate::script::api::ensure_registry(python).expect("ensure_registry");

            let source = include_str!("siphon_package.py");
            let module_globals = PyDict::new(python);
            python
                .run(
                    &std::ffi::CString::new(source).expect("CString"),
                    Some(&module_globals),
                    Some(&module_globals),
                )
                .expect("evaluate siphon_package.py");

            let script = r#"
# 1. Pre-injection surface parity with the Rust PySbi.
expected = ('create_session', 'delete_session', 'update_session',
            'discover_pcf_binding', 'on_event', 'on_terminate', 'BsfError')
for name in expected:
    assert hasattr(sbi, name), f"sbi facade missing {name!r}"
assert issubclass(sbi.BsfError, RuntimeError), "sbi.BsfError must be a RuntimeError"

# 2. Pre-injection, data methods raise the helpful NotImplementedError.
try:
    sbi.discover_pcf_binding(ue_ipv4="10.0.0.1")
except NotImplementedError as e:
    assert "bsf_url" in str(e), str(e)
else:
    raise AssertionError("discover_pcf_binding did not raise pre-injection")

# 3. Inject a fake _inner and assert every call forwards to it, and that
#    BsfError now forwards to the inner's exception type (so a script that
#    holds the stub catches the type the Rust impl actually raises).
class _FakeInner:
    class BsfError(RuntimeError):
        pass
    def discover_pcf_binding(self, **kw):
        return {"pcf_uri": "http://pcf01", "_seen": kw}
    def create_session(self, **kw):
        return {"app_session_id": "s1", "ok": True}
    def delete_session(self, ref):
        return ref
    def update_session(self, ref, **kw):
        return ref

fake = _FakeInner()
sbi._inner = fake
assert sbi.discover_pcf_binding(ue_ipv4="10.0.0.1")["pcf_uri"] == "http://pcf01"
assert sbi.create_session(supi="imsi-1")["app_session_id"] == "s1"
assert sbi.delete_session("http://pcf01/x") == "http://pcf01/x"
assert sbi.BsfError is _FakeInner.BsfError, "BsfError must forward to the inner type"
"#;
            python
                .run(
                    &std::ffi::CString::new(script).expect("CString"),
                    Some(&module_globals),
                    Some(&module_globals),
                )
                .expect("sbi facade surface + forwarding assertions");
        });
    }
}
