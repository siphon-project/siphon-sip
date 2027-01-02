//! PyO3 wrapper for Diameter peer management — exposed to Python as `diameter`.
//!
//! Scripts use:
//! ```python
//! from siphon import diameter
//!
//! # Check if a peer is connected
//! if diameter.is_connected("hss1"):
//!     log.info("HSS peer is up")
//!
//! # Cx: query HSS for S-CSCF assignment (I-CSCF)
//! result = diameter.cx_uar("sip:alice@ims.example.com", "ims.example.com")
//! if result:
//!     scscf = result["server_name"]
//!
//! # Cx: confirm server assignment after REGISTER auth (S-CSCF)
//! result = diameter.cx_sar("sip:alice@ims.example.com", "sip:scscf.ims.example.com:6060")
//! if result:
//!     ifc_xml = result.get("user_data")
//!
//! # Cx: locate serving S-CSCF for non-REGISTER requests (I-CSCF)
//! result = diameter.cx_lir("sip:alice@ims.example.com")
//!
//! # Rx: request QoS resources from PCRF (P-CSCF).  A minimal one-component
//! # example: "in" is the uplink flow, from the UE (TS 29.214 clause 5.3.8).
//! result = diameter.rx_aar(
//!     framed_ip="192.0.2.2",
//!     media_components=[{
//!         "number": 1,
//!         "media_type": "audio",
//!         "flows": [{
//!             "number": 1,
//!             "descriptions": [
//!                 "permit in 17 from 192.0.2.2 50000 to 198.51.100.10 30000",
//!                 "permit out 17 from 198.51.100.10 30000 to 192.0.2.2 50000",
//!             ],
//!         }],
//!     }],
//! )
//! if result:
//!     log.info(f"Rx AAR result: {result['result_code']}")
//!
//! # Rx: release QoS resources (P-CSCF)
//! diameter.rx_str("rx-sess-1")
//! ```

// The Rf charging builders (`build_ims_data`, `build_sms_data`, `rf_acr_*`)
// carry the full TS 32.299 IMS/SMS-Information envelope — 20-40+ optional
// protocol fields each — so `too_many_arguments` fires module-wide here even
// at the raised threshold. Allow it for the whole module rather than scatter
// per-function attributes; a params-struct refactor is the proper long-term
// fix but is out of scope for lint hygiene.
#![allow(clippy::too_many_arguments)]

use std::sync::Arc;

use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict};
use tracing::warn;

use super::diameter_kwargs::encode_kwarg_avps;
use super::diameter_rx::RxAarRequest;
use crate::config::DiameterApplication;
use crate::diameter::codec::{
    encode_application_identity, encode_avp_utf8, encode_diameter_message, FLAG_PROXIABLE,
    FLAG_REQUEST,
};
use crate::diameter::cx::octet_string_as_utf8;
use crate::diameter::dictionary::{self, avp};
use crate::diameter::rf::{self, AccountingAnswer, AccountingParams, AccountingRecordType};
use crate::diameter::ro::{
    self, CcRequestType, CreditControlAnswer, CreditControlParams, ImsChargingData,
    NodeFunctionality, NodeRole, ServiceUnit, SmsChargingData, SubscriberId,
    REQUESTED_ACTION_DIRECT_DEBITING, SERVICE_CONTEXT_ID_IMS,
};
use crate::diameter::rx::extract_result_code;
use crate::diameter::{DiameterClient, DiameterManager};

/// Extract Sh Data-Reference(s) from a Python object that may be ``int`` or ``list[int]``.
fn extract_references(obj: &Bound<'_, PyAny>) -> PyResult<Vec<u32>> {
    if let Ok(single) = obj.extract::<u32>() {
        return Ok(vec![single]);
    }
    obj.extract::<Vec<u32>>()
}

fn media_type_from_str(s: &str) -> PyResult<crate::diameter::rx::MediaType> {
    use crate::diameter::rx::MediaType;
    Ok(match s.to_ascii_lowercase().as_str() {
        "audio" => MediaType::Audio,
        "video" => MediaType::Video,
        "data" => MediaType::Data,
        "application" => MediaType::Application,
        "control" => MediaType::Control,
        "text" => MediaType::Text,
        "message" => MediaType::Message,
        "other" => MediaType::Other,
        other => {
            return Err(pyo3::exceptions::PyValueError::new_err(format!(
                "unknown media_type {other:?} (expected audio|video|data|application|control|text|message|other)"
            )));
        }
    })
}

fn flow_status_from_str(s: &str) -> PyResult<crate::diameter::rx::FlowStatus> {
    use crate::diameter::rx::FlowStatus;
    Ok(match s.to_ascii_lowercase().as_str() {
        "enabled" => FlowStatus::Enabled,
        "disabled" => FlowStatus::Disabled,
        "removed" => FlowStatus::Removed,
        "enabled-up" | "enabled_uplink" | "enabled-uplink" => FlowStatus::EnabledUplink,
        "enabled-down" | "enabled_downlink" | "enabled-downlink" => FlowStatus::EnabledDownlink,
        other => {
            return Err(pyo3::exceptions::PyValueError::new_err(format!(
                "unknown flow_status {other:?} (expected enabled|disabled|removed|enabled-up|enabled-down)"
            )));
        }
    })
}

fn flow_usage_from_str(s: &str) -> PyResult<crate::diameter::rx::FlowUsage> {
    use crate::diameter::rx::FlowUsage;
    Ok(match s.to_ascii_lowercase().as_str() {
        "no_information" | "no-information" | "none" => FlowUsage::NoInformation,
        "rtcp" => FlowUsage::Rtcp,
        "af_signalling" | "af-signalling" | "signalling" => FlowUsage::AfSignalling,
        other => {
            return Err(pyo3::exceptions::PyValueError::new_err(format!(
                "unknown flow usage {other:?} (expected no_information|rtcp|af_signalling)"
            )));
        }
    })
}

/// Parse a Python list of dicts into a `Vec<MediaComponent>`.  Shape:
///
/// ```text
/// {
///   "number":              int       (required)
///   "media_type":          str       (required)
///   "max_bandwidth_ul":    int       (optional)
///   "max_bandwidth_dl":    int       (optional)
///   "flow_status":         str       (optional)
///   "codec_data":          bytes     (optional)
///   "flows":               [ ... ]   (optional, default [])
/// }
/// ```
pub(super) fn parse_media_components(
    obj: &Bound<'_, PyAny>,
) -> PyResult<Vec<crate::diameter::rx::MediaComponent>> {
    use crate::diameter::rx::{MediaComponent, MediaFlow};
    use pyo3::types::{PyDict, PyList};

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
        let media_type = media_type_from_str(&media_type_str)?;

        let max_bandwidth_ul: Option<u32> = component_dict
            .get_item("max_bandwidth_ul")?
            .map(|v| v.extract())
            .transpose()?;
        let max_bandwidth_dl: Option<u32> = component_dict
            .get_item("max_bandwidth_dl")?
            .map(|v| v.extract())
            .transpose()?;

        let flow_status = match component_dict.get_item("flow_status")? {
            Some(v) => {
                let s: String = v.extract()?;
                Some(flow_status_from_str(&s)?)
            }
            None => None,
        };

        let codec_data: Option<Vec<u8>> = component_dict
            .get_item("codec_data")?
            .map(|v| v.extract())
            .transpose()?;

        let mut flows: Vec<MediaFlow> = Vec::new();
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

                let descriptions: Vec<String> = match flow_dict.get_item("descriptions")? {
                    Some(v) => v.extract()?,
                    None => Vec::new(),
                };

                let status = match flow_dict.get_item("status")? {
                    Some(v) => {
                        let s: String = v.extract()?;
                        Some(flow_status_from_str(&s)?)
                    }
                    None => None,
                };

                let usage = match flow_dict.get_item("usage")? {
                    Some(v) => {
                        let s: String = v.extract()?;
                        Some(flow_usage_from_str(&s)?)
                    }
                    None => None,
                };

                flows.push(MediaFlow {
                    flow_number,
                    descriptions,
                    status,
                    usage,
                });
            }
        }

        out.push(MediaComponent {
            number,
            media_type,
            flows,
            max_bandwidth_ul,
            max_bandwidth_dl,
            flow_status,
            codec_data,
        });
    }

    Ok(out)
}

/// Accepts an IPv6 string ("2001:db8::1") or raw bytes (the
/// Framed-IPv6-Prefix AVP carries a length-prefixed octet string per
/// RFC 3162 §2.3; if the caller passes raw bytes, trust them verbatim).
pub(super) fn extract_ipv6_prefix(obj: &Bound<'_, PyAny>) -> PyResult<Vec<u8>> {
    if let Ok(raw) = obj.extract::<Vec<u8>>() {
        return Ok(raw);
    }
    let text: String = obj
        .extract()
        .map_err(|_| pyo3::exceptions::PyTypeError::new_err("framed_ipv6 must be str or bytes"))?;
    let addr: std::net::Ipv6Addr = text.parse().map_err(|_| {
        pyo3::exceptions::PyValueError::new_err(format!(
            "framed_ipv6 is not a valid IPv6 address: {text}"
        ))
    })?;
    // RFC 3162 §2.3 — Framed-IPv6-Prefix is reserved + prefix-length + bytes.
    // For a /128 host address, prefix_len = 128 and all 16 bytes follow.
    let mut bytes = Vec::with_capacity(18);
    bytes.push(0); // reserved
    bytes.push(128); // prefix length
    bytes.extend_from_slice(&addr.octets());
    Ok(bytes)
}

/// Accepts ``(data, type)`` where ``type`` is an int (RFC 4006 §8.47) or
/// a string alias.
pub(super) fn extract_subscription_id(obj: &Bound<'_, PyAny>) -> PyResult<(String, u32)> {
    let tuple: (String, Bound<'_, PyAny>) = obj.extract().map_err(|_| {
        pyo3::exceptions::PyTypeError::new_err("subscription_id must be (data: str, type: int|str)")
    })?;
    let (data, type_obj) = tuple;
    let type_num: u32 = if let Ok(int_value) = type_obj.extract::<u32>() {
        int_value
    } else {
        let alias: String = type_obj.extract().map_err(|_| {
            pyo3::exceptions::PyTypeError::new_err("subscription_id[1] must be int or str alias")
        })?;
        match alias.to_ascii_lowercase().as_str() {
            "e164" | "e.164" => 0,
            "imsi" => 1,
            "sip_uri" | "sip-uri" | "sip" => 2,
            "nai" => 3,
            "private" => 4,
            other => {
                return Err(pyo3::exceptions::PyValueError::new_err(format!(
                    "unknown subscription_id type alias {other:?}"
                )));
            }
        }
    };
    Ok((data, type_num))
}

/// Shell-style glob matcher supporting `*` (any run) and `?` (one char).
/// Iterative with backtracking — no allocation, no regex dependency.
fn glob_match(pattern: &[u8], text: &[u8]) -> bool {
    let (mut p, mut t) = (0usize, 0usize);
    let (mut star_p, mut star_t): (Option<usize>, usize) = (None, 0);
    while t < text.len() {
        if p < pattern.len() && (pattern[p] == b'?' || pattern[p] == text[t]) {
            p += 1;
            t += 1;
        } else if p < pattern.len() && pattern[p] == b'*' {
            star_p = Some(p);
            star_t = t;
            p += 1;
        } else if let Some(sp) = star_p {
            // Backtrack: let the last `*` swallow one more char.
            p = sp + 1;
            star_t += 1;
            t = star_t;
        } else {
            return false;
        }
    }
    while p < pattern.len() && pattern[p] == b'*' {
        p += 1;
    }
    p == pattern.len()
}

/// Register a `@diameter.on_request` handler with an optional command filter
/// (stored as the registry's filter field, mirroring `@proxy.on_request`).
fn register_on_request(
    python: Python<'_>,
    func: &Bound<'_, PyAny>,
    filter: Option<&str>,
) -> PyResult<()> {
    let asyncio = python.import("asyncio")?;
    let is_async = asyncio
        .call_method1("iscoroutinefunction", (func,))?
        .is_truthy()?;
    let registry = python.import("_siphon_registry")?;
    let filter_obj: Bound<'_, PyAny> = match filter {
        Some(value) => value.into_pyobject(python)?.into_any(),
        None => python.None().into_bound(python),
    };
    registry.call_method1(
        "register",
        ("diameter.on_request", filter_obj, func, is_async),
    )?;
    Ok(())
}

/// Build a decorator closure that registers its argument as a
/// `@diameter.on_request` handler scoped by `filter`.
fn make_on_request_decorator(
    python: Python<'_>,
    filter: Option<String>,
) -> PyResult<Bound<'_, PyAny>> {
    let closure = pyo3::types::PyCFunction::new_closure(
        python,
        None,
        None,
        move |args: &Bound<'_, pyo3::types::PyTuple>,
              _kwargs: Option<&Bound<'_, PyDict>>|
              -> PyResult<Py<PyAny>> {
            let py = args.py();
            let func = args.get_item(0)?;
            register_on_request(py, &func, filter.as_deref())?;
            Ok(func.unbind())
        },
    )?;
    Ok(closure.into_any())
}

/// Validate a `@diameter.on_request` filter (`"App:CMD[|CMD…]"` or
/// `"CMD[|CMD…]"`) at decoration time — unknown app/command names raise, so a
/// typo fails loudly instead of registering a handler that never fires. Uses
/// the same vocabulary (`command_code_by_name` / `app_id_by_name`) the dispatch
/// resolves against.
fn validate_request_filter(filter: &str) -> PyResult<()> {
    let (app, commands) = match filter.split_once(':') {
        Some((app, commands)) => (Some(app.trim()), commands),
        None => (None, filter),
    };
    // The application a command abbreviation is read in: SNR is Sh's on its
    // own and Sy's behind "Sy:".
    let mut application_id = 0;
    if let Some(app) = app {
        match dictionary::app_id_by_name(app) {
            Some((_, id)) => application_id = id,
            None => {
                return Err(pyo3::exceptions::PyValueError::new_err(format!(
                    "unknown Diameter application in on_request filter: {app:?}"
                )))
            }
        }
    }
    let mut saw_command = false;
    for command in commands.split('|') {
        let command = command.trim();
        if command.is_empty() {
            continue;
        }
        saw_command = true;
        if dictionary::command_code_in_application(application_id, command).is_none() {
            return Err(pyo3::exceptions::PyValueError::new_err(format!(
                "unknown Diameter command in on_request filter: {command:?}"
            )));
        }
    }
    if !saw_command {
        return Err(pyo3::exceptions::PyValueError::new_err(
            "empty on_request filter",
        ));
    }
    Ok(())
}

/// Python-visible event sink (`diameter.event_sink`). `emit(row: dict)`
/// serializes via `json.dumps` and forwards to the Rust batch writer.
#[pyclass(name = "DiameterEventSink", skip_from_py_object)]
#[derive(Clone, Default)]
pub struct PyEventSink {
    sink: Option<Arc<crate::diameter::event_sink::EventSink>>,
}

#[pymethods]
impl PyEventSink {
    /// Emit a JSON-serializable row. No-op when no sink is configured.
    fn emit(&self, python: Python<'_>, row: &Bound<'_, PyAny>) -> PyResult<()> {
        let Some(sink) = &self.sink else {
            return Ok(());
        };
        let json_module = python.import("json")?;
        let serialized: String = json_module.call_method1("dumps", (row,))?.extract()?;
        sink.emit(serialized);
        Ok(())
    }
}

/// Python-visible Diameter namespace.
#[pyclass(name = "DiameterNamespace", skip_from_py_object)]
pub struct PyDiameter {
    manager: Arc<DiameterManager>,
    /// JSON snapshot of `diameter.{tenants,listen}` for `diameter.config`
    /// (loaded once at startup — siphon has no YAML hot-reload).
    config_json: Option<Arc<String>>,
    event_sink: PyEventSink,
}

impl PyDiameter {
    pub fn new(manager: Arc<DiameterManager>) -> Self {
        Self {
            manager,
            config_json: None,
            event_sink: PyEventSink::default(),
        }
    }

    /// Attach server mode runtime: the config snapshot exposed as
    /// `diameter.config`, and the event sink behind `diameter.event_sink`.
    pub fn with_server_runtime(
        mut self,
        config_json: String,
        event_sink: Option<Arc<crate::diameter::event_sink::EventSink>>,
    ) -> Self {
        self.config_json = Some(Arc::new(config_json));
        self.event_sink = PyEventSink { sink: event_sink };
        self
    }

    /// Pick the peer for a call that takes `peer=`: the peer the script named
    /// (e.g. ``peer="cdf1"``), otherwise the one `diameter.routes` names for
    /// `application`. A table is authoritative, so an application it does not
    /// cover gets no peer rather than whichever one is connected.
    pub(crate) fn pick_peer(
        &self,
        application: &DiameterApplication,
        peer: Option<&str>,
    ) -> Option<Arc<DiameterClient>> {
        match peer {
            Some(name) => self.manager.client(name),
            None => self.manager.route_client(application, None),
        }
    }
}

/// Build an `ImsChargingData` from the kwargs accepted by every `rf_acr_*`
/// binding.  Returns `Ok(None)` when no IMS-Information kwarg was passed —
/// the call site then skips the `Service-Information → IMS-Information`
/// emission entirely (callers that want a pure SMS-Information record
/// shouldn't also drop an empty IMS-Information envelope on the wire).
/// Returns a `PyValueError` on unrecognized role / functionality strings
/// so script errors fail loudly rather than silently dropping the AVP.
fn build_ims_data(
    calling_party: Option<&str>,
    called_party: Option<&str>,
    sip_method: Option<&str>,
    role_of_node: Option<&str>,
    node_functionality: Option<&str>,
    ims_charging_identifier: Option<&str>,
    user_session_id: Option<&str>,
    originating_ioi: Option<&str>,
    terminating_ioi: Option<&str>,
    application_server: Option<&str>,
    application_provided_called_party_address: Option<&str>,
    incoming_trunk_group_id: Option<&str>,
    outgoing_trunk_group_id: Option<&str>,
    visited_network_id: Option<&str>,
    cause_code: Option<i32>,
    access_network_information: Option<&str>,
) -> PyResult<Option<ImsChargingData>> {
    let nothing_set = calling_party.is_none()
        && called_party.is_none()
        && sip_method.is_none()
        && role_of_node.is_none()
        && node_functionality.is_none()
        && ims_charging_identifier.is_none()
        && user_session_id.is_none()
        && originating_ioi.is_none()
        && terminating_ioi.is_none()
        && application_server.is_none()
        && application_provided_called_party_address.is_none()
        && incoming_trunk_group_id.is_none()
        && outgoing_trunk_group_id.is_none()
        && visited_network_id.is_none()
        && cause_code.is_none()
        && access_network_information.is_none();
    if nothing_set {
        return Ok(None);
    }

    let role = match role_of_node {
        Some(value) => Some(NodeRole::from_str_ci(value).ok_or_else(|| {
            pyo3::exceptions::PyValueError::new_err(format!(
                "unknown role_of_node {value:?}; expected one of \
                 'originating'/'terminating'/'forwarding'"
            ))
        })?),
        None => None,
    };
    let func = match node_functionality {
        Some(value) => Some(NodeFunctionality::from_str_ci(value).ok_or_else(|| {
            pyo3::exceptions::PyValueError::new_err(format!(
                "unknown node_functionality {value:?}; expected one of \
                 'scscf'/'pcscf'/'icscf'/'mrfc'/'mgcf'/'bgcf'/'as'/'mmtel'/'ibcf'/\
                 'sgw'/'pgw'/'hsgw'/'ecscf'/'mme'/'trf'/'tf'/'atcf'/'proxy'/'epdg'"
            ))
        })?),
        None => None,
    };
    Ok(Some(ImsChargingData {
        // Calling-Party-Address is 0..n; a script passing a single identity
        // gets a single AVP, and one passing a comma-separated
        // P-Asserted-Identity value gets one AVP per identity rather than the
        // whole header line concatenated into one.
        calling_party: calling_party
            .map(crate::diameter::rf_service::asserted_identities)
            .unwrap_or_default(),
        called_party: called_party.map(str::to_owned),
        sip_method: sip_method.map(str::to_owned),
        event: None,
        role_of_node: role,
        node_functionality: func,
        ims_charging_identifier: ims_charging_identifier.map(str::to_owned),
        cause_code,
        user_session_id: user_session_id.map(str::to_owned),
        request_timestamp: None,
        response_timestamp: None,
        originating_ioi: originating_ioi.map(str::to_owned),
        terminating_ioi: terminating_ioi.map(str::to_owned),
        application_server: application_server.map(str::to_owned),
        application_provided_called_party_address: application_provided_called_party_address
            .map(str::to_owned),
        incoming_trunk_group_id: incoming_trunk_group_id.map(str::to_owned),
        outgoing_trunk_group_id: outgoing_trunk_group_id.map(str::to_owned),
        visited_network_id: visited_network_id.map(str::to_owned),
        // Access-Network-Information is 0..n: a P-Access-Network-Info value
        // listing several access-net-specs gets one AVP per spec.
        access_network_information: access_network_information
            .map(crate::sip::headers::charging::access_network_specs)
            .unwrap_or_default(),
    }))
}

/// Parse an IP address kwarg passed in to one of the SMS Address-typed
/// AVPs (SCCP / client / MTC-IWF).  Returns `Ok(None)` for `None` input.
fn parse_optional_ip(label: &str, value: Option<&str>) -> PyResult<Option<std::net::IpAddr>> {
    match value {
        None => Ok(None),
        Some(text) => text.parse::<std::net::IpAddr>().map(Some).map_err(|_| {
            pyo3::exceptions::PyValueError::new_err(format!(
                "{label} expects an IPv4/IPv6 literal, got {text:?}"
            ))
        }),
    }
}

/// Build a `SmsChargingData` from the SMS-specific kwargs accepted by
/// every `rf_acr_*` binding.  Returns `Ok(None)` when no SMS-Information
/// kwarg was passed — keeps the wire free of an empty SMS-Information
/// envelope on IMS-only call records.
///
/// `originating_ioi`, `terminating_ioi`, and `user_session_id` are
/// *shared* with [`build_ims_data`] — they flow into whichever envelope
/// is emitted but do not, on their own, trigger SMS-Information.  A
/// script that only passes IOIs gets IMS-Information (current behavior);
/// a script that passes any SMS-specific kwarg gets SMS-Information with
/// the shared fields propagated.
fn build_sms_data(
    originator_address: Option<&str>,
    recipient_address: Option<&str>,
    originator_sccp_address: Option<&str>,
    recipient_sccp_address: Option<&str>,
    sm_message_type: Option<u32>,
    reply_path_requested: Option<u32>,
    sm_user_data_header: Option<Vec<u8>>,
    sm_service_type: Option<u32>,
    sms_node: Option<u32>,
    sm_discharge_time: Option<f64>,
    number_of_messages_sent: Option<u32>,
    client_address: Option<&str>,
    data_coding_scheme: Option<i32>,
    sms_result: Option<u32>,
    sm_protocol_id: Option<Vec<u8>>,
    sm_status: Option<Vec<u8>>,
    application_port_identifier: Option<u32>,
    external_identifier: Option<&str>,
    sm_device_trigger_indicator: Option<u32>,
    mtc_iwf_address: Option<&str>,
    originating_ioi: Option<&str>,
    terminating_ioi: Option<&str>,
    user_session_id: Option<&str>,
    message_id: Option<&str>,
    message_size: Option<u32>,
    delivery_report_requested: Option<bool>,
) -> PyResult<Option<SmsChargingData>> {
    // Trigger condition: at least one SMS-specific kwarg.  Shared
    // kwargs (IOIs, user-session-id) do not count — they're propagated
    // into whichever envelope is emitted.
    let sms_specific_set = originator_address.is_some()
        || recipient_address.is_some()
        || originator_sccp_address.is_some()
        || recipient_sccp_address.is_some()
        || sm_message_type.is_some()
        || reply_path_requested.is_some()
        || sm_user_data_header.is_some()
        || sm_service_type.is_some()
        || sms_node.is_some()
        || sm_discharge_time.is_some()
        || number_of_messages_sent.is_some()
        || client_address.is_some()
        || data_coding_scheme.is_some()
        || sms_result.is_some()
        || sm_protocol_id.is_some()
        || sm_status.is_some()
        || application_port_identifier.is_some()
        || external_identifier.is_some()
        || sm_device_trigger_indicator.is_some()
        || mtc_iwf_address.is_some()
        || message_id.is_some()
        || message_size.is_some()
        || delivery_report_requested.is_some();
    if !sms_specific_set {
        return Ok(None);
    }

    let discharge_time = sm_discharge_time
        .map(|secs| std::time::UNIX_EPOCH + std::time::Duration::from_secs_f64(secs.max(0.0)));

    Ok(Some(SmsChargingData {
        originator_address: originator_address.map(str::to_owned),
        recipient_address: recipient_address.map(str::to_owned),
        originator_sccp_address: parse_optional_ip(
            "originator_sccp_address",
            originator_sccp_address,
        )?,
        recipient_sccp_address: parse_optional_ip(
            "recipient_sccp_address",
            recipient_sccp_address,
        )?,
        sm_message_type,
        reply_path_requested,
        sm_user_data_header,
        sm_service_type,
        sms_node,
        sm_discharge_time: discharge_time,
        number_of_messages_sent,
        client_address: parse_optional_ip("client_address", client_address)?,
        data_coding_scheme,
        sms_result,
        sm_protocol_id,
        sm_status,
        application_port_identifier,
        external_identifier: external_identifier.map(str::to_owned),
        sm_device_trigger_indicator,
        mtc_iwf_address: parse_optional_ip("mtc_iwf_address", mtc_iwf_address)?,
        originating_ioi: originating_ioi.map(str::to_owned),
        terminating_ioi: terminating_ioi.map(str::to_owned),
        user_session_id: user_session_id.map(str::to_owned),
        message_id: message_id.map(str::to_owned),
        message_size,
        delivery_report_requested,
    }))
}

/// Convert an `AccountingAnswer` to the dict shape every `rf_acr_*` binding
/// returns to Python.
fn accounting_answer_to_dict<'py>(
    python: Python<'py>,
    answer: AccountingAnswer,
    fallback_session_id: Option<&str>,
) -> PyResult<Bound<'py, PyDict>> {
    let dict = PyDict::new(python);
    dict.set_item("result_code", answer.result_code)?;
    let session_id = answer
        .session_id
        .or_else(|| fallback_session_id.map(str::to_owned));
    dict.set_item("session_id", session_id)?;
    dict.set_item("record_number", answer.record_number)?;
    dict.set_item("interim_interval", answer.interim_interval)?;
    Ok(dict)
}

/// A kwarg that accepts either one value or a list of them, so
/// `subscription_id="+31612345678"` and
/// `subscription_id=["+31612345678", "001010000000001"]` both work.
#[derive(FromPyObject)]
pub enum StringOrList {
    One(String),
    Many(Vec<String>),
}

impl StringOrList {
    fn into_vec(self) -> Vec<String> {
        match self {
            StringOrList::One(value) => vec![value],
            StringOrList::Many(values) => values,
        }
    }
}

/// Build the `Subscription-Id` AVPs for an Rf record (RFC 4006 §8.46, 0..n).
///
/// `types` is positional against `ids`. An id with no matching type is
/// classified exactly as the Rf auto-emit path classifies the identities it
/// lifts off a SIP message — `tel:` and bare `+E.164` become END_USER_E164
/// (scheme stripped, since a CDR bills on the number), anything else
/// END_USER_SIP_URI — so a hand-written record and an auto-emitted one
/// describe the same subscriber the same way. Ro keeps its own inference
/// ([`build_subscriber`]), whose untyped mapping is part of an existing OCS
/// contract.
///
/// Nothing can recognise a bare IMSI from its digits alone; pass
/// `subscription_id_type="imsi"` for those.
fn build_subscribers(
    ids: Option<StringOrList>,
    types: Option<StringOrList>,
) -> PyResult<Vec<SubscriberId>> {
    let Some(ids) = ids.map(StringOrList::into_vec) else {
        return Ok(Vec::new());
    };
    let types = types.map(StringOrList::into_vec).unwrap_or_default();
    if types.len() > ids.len() {
        return Err(pyo3::exceptions::PyValueError::new_err(format!(
            "subscription_id_type has {} entries but subscription_id has {}",
            types.len(),
            ids.len()
        )));
    }
    ids.iter()
        .enumerate()
        .map(|(index, id)| match types.get(index) {
            Some(id_type) => build_subscriber(id, Some(id_type.as_str())),
            None => Ok(SubscriberId::from_identity(id)),
        })
        .collect()
}

/// Build a `SubscriberId` from a Python `(id, type)` pair. `id_type` accepts
/// ``"e164"``/``"msisdn"``, ``"imsi"``, or ``"sip"``/``"sipuri"``
/// (case-insensitive). When omitted, the type is inferred from the data — a
/// ``sip:``/``sips:``/``tel:`` URI becomes SIP-URI, everything else E.164 — so a
/// SIP URI is never mislabeled as (and TBCD-mangled into) a phone number.
fn build_subscriber(id: &str, id_type: Option<&str>) -> PyResult<SubscriberId> {
    match id_type.map(str::to_ascii_lowercase).as_deref() {
        Some("e164") | Some("msisdn") => Ok(SubscriberId::msisdn(id)),
        Some("imsi") => Ok(SubscriberId::imsi(id)),
        Some("sip") | Some("sipuri") | Some("sip_uri") => Ok(SubscriberId::sip_uri(id)),
        None => {
            let lower = id.to_ascii_lowercase();
            if lower.starts_with("sip:") || lower.starts_with("sips:") || lower.starts_with("tel:")
            {
                Ok(SubscriberId::sip_uri(id))
            } else {
                Ok(SubscriberId::msisdn(id))
            }
        }
        Some(other) => Err(pyo3::exceptions::PyValueError::new_err(format!(
            "unknown subscription_id_type {other:?}; expected 'e164'/'imsi'/'sip'"
        ))),
    }
}

/// Optional `ServiceUnit` carrying `CC-Time` seconds (`None` when `secs` is
/// `None` or 0).
fn time_service_unit(secs: Option<u32>) -> Option<ServiceUnit> {
    secs.filter(|s| *s > 0).map(|s| ServiceUnit {
        time_seconds: Some(s),
        ..Default::default()
    })
}

fn credit_control_answer_to_dict<'py>(
    python: Python<'py>,
    answer: CreditControlAnswer,
) -> PyResult<Bound<'py, PyDict>> {
    let dict = PyDict::new(python);
    dict.set_item("result_code", answer.result_code)?;
    dict.set_item("session_id", answer.session_id)?;
    dict.set_item("request_number", answer.request_number)?;
    dict.set_item("granted_time", answer.granted_time)?;
    dict.set_item("validity_time", answer.validity_time)?;
    dict.set_item("final_unit_action", answer.final_unit_action)?;
    Ok(dict)
}

/// Clamp a script-supplied per-request timeout.
///
/// `forward_to` already floors its timeout, and for the same reason: a zero
/// would otherwise mean "give up before the request can be answered", which is
/// never what a script passing `timeout_ms=0` intends. The floor matches
/// `forward_to`'s 100 ms.
fn request_timeout(timeout_ms: u64) -> std::time::Duration {
    std::time::Duration::from_millis(timeout_ms.max(100))
}

#[pymethods]
impl PyDiameter {
    /// The `diameter.UnableToDeliver` exception type (a `LookupError`),
    /// raised by `originate` when `destination_host` has no connection and
    /// no agent relays for its realm. A class attribute so scripts can
    /// `except diameter.UnableToDeliver:`.
    #[classattr]
    #[allow(non_snake_case)]
    fn UnableToDeliver(python: Python<'_>) -> Bound<'_, pyo3::types::PyType> {
        python.get_type::<super::diameter_originate::UnableToDeliver>()
    }

    /// Check if a peer is connected.
    ///
    /// Args:
    ///     peer_name: Name of the Diameter peer (e.g. "hss1").
    ///
    /// Returns:
    ///     ``True`` if the peer has a registered client connection.
    fn is_connected(&self, peer_name: &str) -> bool {
        self.manager.client(peer_name).is_some()
    }

    /// Get the number of connected peers.
    ///
    /// Returns:
    ///     The number of peers currently registered in the manager.
    fn peer_count(&self) -> usize {
        self.manager.peer_count()
    }

    /// Decode an ISDN-AddressString (3GPP TS 29.002 §17.7.8) to its E.164
    /// digit string.
    ///
    /// Accepts the raw bytes (``0x91`` ToN/NPI + TBCD digits) **or** an
    /// already-decoded ``str``, which is returned unchanged. This is the MAP
    /// type. The Diameter AVPs MSISDN, SC-Address, SGSN-Number,
    /// MME-Number-for-MT-SMS and MSC-Number are bare TBCD with no ToN/NPI
    /// octet and ``get_avp`` already returns them as digits. Bare TBCD is
    /// only recognised here when its second digit is 0 to 7.
    ///
    /// Args:
    ///     value: ``bytes`` (raw ISDN-AddressString) or ``str`` (digits).
    ///
    /// Returns:
    ///     The E.164 digit string (no leading ``+``).
    ///
    /// Example:
    ///     >>> diameter.decode_isdn_address(req.get_avp("MSISDN"))
    ///     '31612345678'
    fn decode_isdn_address(&self, value: &Bound<'_, PyAny>) -> PyResult<String> {
        // Already-decoded str (e.g. a dictionary-typed MSISDN read) →
        // idempotent passthrough.
        if let Ok(text) = value.extract::<String>() {
            return Ok(text);
        }
        let bytes: Vec<u8> = value.extract().map_err(|_| {
            pyo3::exceptions::PyTypeError::new_err("decode_isdn_address expects bytes or str")
        })?;
        Ok(crate::diameter::codec::decode_isdn_address_string(&bytes))
    }

    /// Encode an E.164 digit string as an ISDN-AddressString (TS 29.002
    /// §17.7.8) — one ToN/NPI octet followed by the TBCD digit string.
    ///
    /// Use when building a raw OctetString AVP by hand (``set_avp`` /
    /// ``send_request`` for an unknown code). The Diameter AVPs MSISDN,
    /// SC-Address, SGSN-Number, MME-Number-for-MT-SMS and MSC-Number take a
    /// digit string and send it as bare TBCD, without the ToN/NPI octet
    /// this adds. A leading ``+`` is stripped.
    ///
    /// Args:
    ///     digits: The E.164 number as a digit string.
    ///     ton_npi: ToN/NPI byte (default ``0x91`` = international E.164).
    ///
    /// Returns:
    ///     The encoded ISDN-AddressString ``bytes``.
    ///
    /// Example:
    ///     >>> diameter.encode_isdn_address("31612345678")
    ///     b'\\x91\\x13\\x16\\x32\\x54\\x76\\xf8'
    #[pyo3(signature = (digits, ton_npi=None))]
    fn encode_isdn_address<'py>(
        &self,
        py: Python<'py>,
        digits: &str,
        ton_npi: Option<u8>,
    ) -> Bound<'py, PyBytes> {
        let ton_npi = ton_npi.unwrap_or(crate::diameter::codec::TON_NPI_INTERNATIONAL_E164);
        let bytes = crate::diameter::codec::encode_isdn_address_string(digits, ton_npi);
        PyBytes::new(py, &bytes)
    }

    /// Send a Cx User-Authorization-Request to the HSS.
    ///
    /// Used by the I-CSCF to discover which S-CSCF should handle a REGISTER.
    /// The HSS returns the assigned S-CSCF in the Server-Name AVP.
    ///
    /// Args:
    ///     public_identity: The user's public identity (e.g. ``"sip:alice@ims.example.com"``).
    ///     visited_network_id: Visited network identifier (defaults to ``""``).
    ///     user_auth_type: User-Authorization-Type AVP value (3GPP TS 29.229).
    ///         ``0`` = REGISTRATION, ``1`` = DE_REGISTRATION,
    ///         ``2`` = REGISTRATION_AND_CAPABILITIES.  Omit to not send the AVP.
    ///     user_name: The private user identity, sent as User-Name, which the
    ///         UAR requires (TS 29.229 clause 6.1.1): the ``username`` of the
    ///         REGISTER's Authorization header. Omit it for a REGISTER without
    ///         that header, and the identity is derived from ``public_identity``
    ///         by removing the scheme, port and parameters (TS 24.229 clause
    ///         5.3.1.2).
    ///
    /// Returns:
    ///     Dict with ``result_code`` (int), ``server_name`` (str or None) and
    ///     ``server_capabilities``: ``None``, or the Server-Capabilities AVP
    ///     (TS 29.229 clause 6.3.4) as a dict of ``mandatory`` and
    ///     ``optional`` (lists of int) and ``server_names`` (list of str), the
    ///     S-CSCFs the HSS lets the I-CSCF choose from. ``None`` if no
    ///     Diameter peer is connected.
    ///
    /// **Awaitable** — returns a coroutine, so `await` it. The request runs on
    /// tokio rather than on the calling thread, which for an `async def` handler
    /// is the asyncio driver its whole loop shares.
    #[pyo3(signature = (public_identity, visited_network_id=None, user_auth_type=None, user_name=None))]
    fn cx_uar<'py>(
        &self,
        python: Python<'py>,
        public_identity: &str,
        visited_network_id: Option<&str>,
        user_auth_type: Option<u32>,
        user_name: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let client = match self
            .manager
            .route_client(&crate::config::DiameterApplication::Cx, None)
        {
            Some(client) => client,
            None => {
                warn!("cx_uar: no Diameter peer connected");
                return crate::script::ready(python, None::<Py<PyDict>>);
            }
        };

        let user_name = super::diameter_cx::uar_user_name(user_name, public_identity);
        let public_identity = public_identity.to_string();
        let visited = visited_network_id.unwrap_or("").to_string();

        crate::script::awaitable(python, async move {
            let answer = client
                .send_uar(&crate::diameter::cx::UserAuthorization {
                    public_identity: &public_identity,
                    user_name: &user_name,
                    visited_network_id: &visited,
                    user_auth_type,
                })
                .await;

            match answer {
                Ok(message) => Ok(crate::script::Deferred::build(move |python| {
                    super::diameter_cx::server_answer_dict(python, &message).map(Some)
                })),
                Err(error) => {
                    warn!(error = %error, "cx_uar failed");
                    Ok(crate::script::Deferred::none())
                }
            }
        })
    }

    /// Send a Cx Multimedia-Auth-Request to the HSS.
    ///
    /// Used by the S-CSCF to fetch authentication vectors.
    /// `auth.require_ims_digest` sends this request itself for an IMS AKA
    /// registration; call this for another scheme or to hold the vector.
    ///
    /// Args:
    ///     public_identity: The user's public identity.
    ///     user_name: The private user identity (User-Name).
    ///     server_name: This S-CSCF's SIP URI (Server-Name), which the HSS
    ///         stores as the S-CSCF serving the user.
    ///     scheme: SIP-Authentication-Scheme (TS 29.229 clause 6.3.9):
    ///         ``"Digest-AKAv1-MD5"`` (the default), ``"SIP Digest"``,
    ///         ``"NASS-Bundled"``, ``"EarlyIMSSecurity"`` or ``"Unknown"``.
    ///     number_auth_items: How many vectors to ask for (default 1).
    ///     authorization: ``bytes`` for SIP-Authorization: RAND then AUTS,
    ///         after an IMS AKA synchronisation failure only.
    ///
    /// Returns:
    ///     Dict with ``result_code`` (int) and ``auth_items``, a list with one
    ///     dict per SIP-Auth-Data-Item in the order the HSS sent them. Each
    ///     has the keys the HSS filled in: ``item_number`` (int), ``scheme``
    ///     (str), ``authenticate``, ``authorization``, ``confidentiality_key``
    ///     and ``integrity_key`` (bytes), and for SIP Digest ``digest_realm``,
    ///     ``digest_algorithm``, ``digest_qop``, ``digest_ha1`` and ``alternate_digest_*`` (str).
    ///     ``None`` if no Diameter peer is connected or the request failed.
    ///
    /// Raises:
    ///     ValueError: an identity or ``server_name`` is empty, or
    ///         ``number_auth_items`` is 0.
    ///
    /// **Awaitable**: returns a coroutine, so `await` it. The request runs on
    /// tokio rather than on the calling thread, which for an `async def` handler
    /// is the asyncio driver its whole loop shares.
    #[pyo3(signature = (public_identity, user_name, server_name, scheme=None, number_auth_items=1, authorization=None))]
    fn cx_mar<'py>(
        &self,
        python: Python<'py>,
        public_identity: &str,
        user_name: &str,
        server_name: &str,
        scheme: Option<&str>,
        number_auth_items: u32,
        authorization: Option<Vec<u8>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let arguments = super::diameter_cx::MarArguments::new(
            public_identity,
            user_name,
            server_name,
            scheme,
            number_auth_items,
            authorization,
        )?;
        let client = match self
            .manager
            .route_client(&crate::config::DiameterApplication::Cx, None)
        {
            Some(client) => client,
            None => {
                warn!("cx_mar: no Diameter peer connected");
                return crate::script::ready(python, None::<Py<PyDict>>);
            }
        };

        crate::script::awaitable(python, async move {
            match client.send_mar(&arguments.request()).await {
                Ok(message) => Ok(crate::script::Deferred::build(move |python| {
                    super::diameter_cx::mar_answer_dict(python, &message).map(Some)
                })),
                Err(error) => {
                    warn!(error = %error, "cx_mar failed");
                    Ok(crate::script::Deferred::none())
                }
            }
        })
    }

    /// Send a Zh Multimedia-Auth-Request to the HSS (GBA, TS 29.109).
    ///
    /// What a Bootstrapping Server Function asks for one authentication
    /// vector and the user's GBA security settings (clause 4.2).
    ///
    /// It is the Cx command on the Zh application (16777221), without
    /// Server-Name or SIP-Number-Auth-Items, so the HSS does not run its Cx
    /// procedure. It goes to the peer the ``zh`` route names.
    ///
    /// Args:
    ///     user_name: The private identity (IMPI), sent as User-Name.
    ///     authorization: After a synchronisation failure, RAND as sent to
    ///         the terminal followed by the AUTS it answered with: 30 octets
    ///         (TS 29.229 clause 6.3.11), sent as SIP-Authorization inside a
    ///         SIP-Auth-Data-Item.
    ///     scheme: SIP-Authentication-Scheme. Leave it out for IMS AKA: the
    ///         request then carries no SIP-Auth-Data-Item, which TS 29.109
    ///         defines as ``Digest-AKAv1-MD5``.
    ///     public_identity: The public identity, sent as Public-Identity.
    ///         Only bootstrapping push uses it.
    ///     guss_timestamp: The timestamp of the GUSS already held, in Unix
    ///         seconds, sent as GUSS-Timestamp. The HSS then answers ``guss``
    ///         ``"GUSS TIMESTAMP EQUAL"`` when its copy is the same.
    ///
    /// Returns:
    ///     Dict with ``result_code`` (int: the Result-Code, or without one
    ///     the Experimental-Result-Code), ``experimental_result_code`` (int
    ///     or None; 5401 is DIAMETER_ERROR_IDENTITY_UNKNOWN), ``user_name``
    ///     (str or None), ``auth_items`` (a list of dicts as ``cx_mar``
    ///     returns them; the HSS sends one) and ``guss`` (str or None, the
    ///     GBA-UserSecSettings XML). ``None`` if no Diameter peer is
    ///     connected or the request failed.
    ///
    /// Raises:
    ///     ValueError: neither ``user_name`` nor ``public_identity`` is
    ///         given, ``authorization`` is not 30 octets, or ``scheme`` is
    ///         empty.
    ///
    /// **Awaitable**: returns a coroutine, so `await` it. The request runs on
    /// tokio rather than on the calling thread, which for an `async def` handler
    /// is the asyncio driver its whole loop shares.
    #[pyo3(signature = (user_name=None, authorization=None, scheme=None, public_identity=None, guss_timestamp=None))]
    fn zh_mar<'py>(
        &self,
        python: Python<'py>,
        user_name: Option<&str>,
        authorization: Option<Vec<u8>>,
        scheme: Option<&str>,
        public_identity: Option<&str>,
        guss_timestamp: Option<u64>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let arguments = super::diameter_gba::ZhMarArguments::new(
            user_name,
            authorization,
            scheme,
            public_identity,
            guss_timestamp,
        )?;
        let client = match self
            .manager
            .route_client(&crate::config::DiameterApplication::Zh, None)
        {
            Some(client) => client,
            None => {
                warn!("zh_mar: no Diameter peer connected");
                return crate::script::ready(python, None::<Py<PyDict>>);
            }
        };

        crate::script::awaitable(python, async move {
            match client.send_zh_mar(&arguments.request()).await {
                Ok(message) => Ok(crate::script::Deferred::build(move |python| {
                    super::diameter_gba::zh_mar_answer_dict(python, &message).map(Some)
                })),
                Err(error) => {
                    warn!(error = %error, "zh_mar failed");
                    Ok(crate::script::Deferred::none())
                }
            }
        })
    }

    /// Send a Zn Bootstrapping-Info-Request to the BSF (GBA, TS 29.109).
    ///
    /// What a Network Application Function asks for the key material of a
    /// bootstrapping transaction (clause 5.2). It goes to the peer the ``zn``
    /// route names.
    ///
    /// Args:
    ///     transaction_identifier: The B-TID the terminal presented (str or
    ///         bytes), sent as Transaction-Identifier.
    ///     naf_id: The NAF-Id (bytes): the FQDN of the NAF as the terminal
    ///         used it, followed by the five octets of the Ua security
    ///         protocol identifier (TS 33.220 annex H).
    ///     gaa_service_identifiers: The services the settings are asked for
    ///         (a list of str or bytes), one GAA-Service-Identifier each.
    ///     gba_u_aware: GBA_U-Awareness-Indicator. Leave it out and the AVP
    ///         is not sent, which means not aware.
    ///     destination_realm: The realm of the subscriber's BSF, which is
    ///         the part of the B-TID after the ``@``. Defaults to the peer's.
    ///     destination_host: Destination-Host. Defaults to the peer's.
    ///
    /// Returns:
    ///     Dict with ``result_code`` and ``experimental_result_code`` as
    ///     ``zh_mar`` gives them (5403 is
    ///     DIAMETER_ERROR_TRANSACTION_IDENTIFIER_INVALID, 5402
    ///     DIAMETER_ERROR_NOT_AUTHORIZED), ``user_name`` (str),
    ///     ``me_key_material`` and ``uicc_key_material`` (bytes),
    ///     ``key_expiry_time`` and ``bootstrap_info_creation_time`` (int,
    ///     Unix seconds), ``user_sec_settings`` (str, the selected USSs as
    ///     XML) and ``gba_type`` (int; without it the type is 0, 3G GBA).
    ///     A key whose AVP the BSF did not send is None. ``None`` if no
    ///     Diameter peer is connected or the request failed.
    ///
    /// Raises:
    ///     ValueError: ``transaction_identifier`` or ``naf_id`` is empty.
    ///
    /// **Awaitable**: returns a coroutine, so `await` it. The request runs on
    /// tokio rather than on the calling thread, which for an `async def` handler
    /// is the asyncio driver its whole loop shares.
    #[pyo3(signature = (transaction_identifier, naf_id, gaa_service_identifiers=None, gba_u_aware=None, destination_realm=None, destination_host=None))]
    fn zn_bir<'py>(
        &self,
        python: Python<'py>,
        transaction_identifier: &Bound<'py, PyAny>,
        naf_id: &Bound<'py, PyAny>,
        gaa_service_identifiers: Option<Vec<Bound<'py, PyAny>>>,
        gba_u_aware: Option<bool>,
        destination_realm: Option<&str>,
        destination_host: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        use super::diameter_gba::octets;
        let services = gaa_service_identifiers
            .unwrap_or_default()
            .iter()
            .map(|service| octets("gaa_service_identifiers", service))
            .collect::<PyResult<Vec<_>>>()?;
        let arguments = super::diameter_gba::ZnBirArguments::new(
            octets("transaction_identifier", transaction_identifier)?,
            octets("naf_id", naf_id)?,
            services,
            gba_u_aware,
            destination_realm,
            destination_host,
        )?;
        let client = match self
            .manager
            .route_client(&crate::config::DiameterApplication::Zn, None)
        {
            Some(client) => client,
            None => {
                warn!("zn_bir: no Diameter peer connected");
                return crate::script::ready(python, None::<Py<PyDict>>);
            }
        };

        crate::script::awaitable(python, async move {
            match client.send_zn_bir(&arguments.request()).await {
                Ok(message) => Ok(crate::script::Deferred::build(move |python| {
                    super::diameter_gba::zn_bir_answer_dict(python, &message).map(Some)
                })),
                Err(error) => {
                    warn!(error = %error, "zn_bir failed");
                    Ok(crate::script::Deferred::none())
                }
            }
        })
    }

    /// Send a Cx Server-Assignment-Request to the HSS.
    ///
    /// Used by the S-CSCF after successful REGISTER authentication to confirm
    /// server assignment and download the user profile (iFC XML), and for the
    /// IMS restoration procedures of TS 23.380 clause 4.
    ///
    /// Args:
    ///     public_identity: The user's public identity.
    ///     server_name: This S-CSCF's SIP URI (defaults to ``""``).
    ///     assignment_type: Server-Assignment-Type (default 1 = REGISTRATION).
    ///     user_name: The private user identity, sent as User-Name:
    ///         ``request.auth_user`` after a successful authentication. TS
    ///         29.228 Table 6.1.2.1 requires it whenever the S-CSCF has it;
    ///         omit it and the AVP is not sent.
    ///     user_data_already_available: ``True`` sends
    ///         User-Data-Already-Available USER_DATA_ALREADY_AVAILABLE (1), as
    ///         a refresh of the restoration information does (TS 23.380
    ///         clause 4.6.2). Default ``False`` (0).
    ///     ims_restoration: ``True`` advertises IMSRestorationInd (feature
    ///         bit 2 of Feature-List-ID 1, TS 29.229 clause 7.1.1): this
    ///         S-CSCF supports IMS restoration, so the HSS may return the
    ///         restoration information.
    ///     restoration_info: The SCSCF-Restoration-Info to back up (TS 29.229
    ///         clause 6.3.46), as a dict with ``user_name`` (str),
    ///         ``restoration_info`` (a non-empty list of dicts with ``path``
    ///         and ``contact`` (str) and optionally
    ///         ``initial_cseq_sequence_number`` (int), ``call_id`` (str),
    ///         ``subscription_info`` (dict of ``call_id``, ``from``, ``to``,
    ///         ``record_route``, ``contact``) and ``pcscf_subscription_info``
    ///         (dict of ``call_id``, ``from``, ``to``, ``contact``)), and
    ///         optionally ``registration_time_out`` (int, Unix seconds) and
    ///         ``sip_authentication_scheme`` (str). The same shape as the
    ///         answer's ``scscf_restoration_info`` entries.
    ///     multiple_registration: Multiple-Registration-Indication (TS 29.229
    ///         clause 6.3.51): ``True`` MULTIPLE_REGISTRATION, ``False``
    ///         NOT_MULTIPLE_REGISTRATION, ``None`` (default) not sent.
    ///     pcscf_restoration_mechanism: ``True`` advertises
    ///         P-CSCF-Restoration-mechanism (feature bit 3).
    ///     pcscf_restoration_indication: ``True`` sets the P-CSCF Restoration
    ///         Indication, bit 0 of SAR-Flags (TS 29.229 clause 6.3.63), for an
    ///         UNREGISTERED_USER or ADMINISTRATIVE_DEREGISTRATION.
    ///     failed_pcscf: Failed-PCSCF (TS 29.229 clause 6.3.74), with the
    ///         indication only: a dict with ``fqdn`` (str) and/or
    ///         ``ip_addresses`` (list of str).
    ///
    /// Returns:
    ///     Dict with ``result_code`` (int, the Result-Code or else the
    ///     Experimental-Result-Code), ``experimental_result_code`` (int, or
    ///     ``None`` when the answer carried a Result-Code), ``user_data`` (str
    ///     or None, iFC XML), ``scscf_restoration_info`` (list of dicts in the
    ///     shape described for ``restoration_info``, one per private
    ///     identity, empty when none), ``associated_registered_identities``
    ///     (list of str) and ``supported_features`` (int, the Feature-List of
    ///     Feature-List-ID 1 the HSS returned, 0 without). ``None`` if no
    ///     Diameter peer is connected.
    ///
    /// Raises:
    ///     ValueError: ``restoration_info`` or ``failed_pcscf`` is malformed.
    ///
    /// **Awaitable** — returns a coroutine, so `await` it. The request runs on
    /// tokio rather than on the calling thread, which for an `async def` handler
    /// is the asyncio driver its whole loop shares.
    #[pyo3(signature = (
        public_identity,
        server_name=None,
        assignment_type=1,
        user_name=None,
        *,
        user_data_already_available=false,
        ims_restoration=false,
        restoration_info=None,
        multiple_registration=None,
        pcscf_restoration_mechanism=false,
        pcscf_restoration_indication=false,
        failed_pcscf=None,
    ))]
    #[allow(clippy::too_many_arguments)]
    fn cx_sar<'py>(
        &self,
        python: Python<'py>,
        public_identity: &str,
        server_name: Option<&str>,
        assignment_type: u32,
        user_name: Option<&str>,
        user_data_already_available: bool,
        ims_restoration: bool,
        restoration_info: Option<&Bound<'py, PyAny>>,
        multiple_registration: Option<bool>,
        pcscf_restoration_mechanism: bool,
        pcscf_restoration_indication: bool,
        failed_pcscf: Option<&Bound<'py, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        // Malformed arguments are the caller's error whether or not a peer
        // is up, so they are read first.
        let restoration = restoration_info
            .filter(|value| !value.is_none())
            .map(super::diameter_cx::scscf_restoration_info_from_py)
            .transpose()?;
        let failed = failed_pcscf
            .filter(|value| !value.is_none())
            .map(super::diameter_cx::failed_pcscf_from_py)
            .transpose()?;

        let client = match self
            .manager
            .route_client(&crate::config::DiameterApplication::Cx, None)
        {
            Some(client) => client,
            None => {
                warn!("cx_sar: no Diameter peer connected");
                return crate::script::ready(python, None::<Py<PyDict>>);
            }
        };

        let public_identity = public_identity.to_string();
        let name = server_name.unwrap_or("").to_string();
        let user_name = user_name.filter(|name| !name.is_empty()).map(String::from);
        let mut supported_features = super::diameter_cx::sar_supported_features();
        if ims_restoration {
            supported_features |= crate::diameter::cx::FEATURE_IMS_RESTORATION;
        }
        if pcscf_restoration_mechanism {
            supported_features |= crate::diameter::cx::FEATURE_PCSCF_RESTORATION;
        }
        let sar_flags =
            pcscf_restoration_indication.then_some(crate::diameter::cx::SAR_FLAG_PCSCF_RESTORATION);

        crate::script::awaitable(python, async move {
            let request = crate::diameter::cx::ServerAssignment {
                public_identity: &public_identity,
                user_name: user_name.as_deref(),
                server_name: &name,
                server_assignment_type: assignment_type,
                user_data_already_available: u32::from(user_data_already_available),
                supported_features,
                restoration: restoration.as_ref(),
                multiple_registration_indication: multiple_registration.map(u32::from),
                sar_flags,
                failed_pcscf: failed.as_ref(),
            };
            match client.send_sar(&request).await {
                Ok(message) => Ok(crate::script::Deferred::build(move |python| {
                    super::diameter_cx::sar_answer_dict(python, &message).map(Some)
                })),
                Err(error) => {
                    warn!(error = %error, "cx_sar failed");
                    Ok(crate::script::Deferred::none())
                }
            }
        })
    }

    /// Send a Cx Location-Info-Request to the HSS.
    ///
    /// Used by the I-CSCF to find the serving S-CSCF for non-REGISTER requests
    /// (INVITE, SUBSCRIBE, etc.).
    ///
    /// Args:
    ///     public_identity: The target user's public identity.
    ///     user_authorization_type: User-Authorization-Type (TS 29.229
    ///         clause 6.1.5), not sent when ``None`` (the default). ``2``
    ///         (REGISTRATION_AND_CAPABILITIES) asks for the S-CSCF
    ///         capabilities when the assigned S-CSCF cannot be contacted (TS
    ///         23.380 clause 4.3.3, TS 29.228 clause 6.1.4.1 step 2a).
    ///
    /// Returns:
    ///     Dict with ``result_code`` (int), ``server_name`` (str or None) and
    ///     ``server_capabilities``: ``None``, or the Server-Capabilities AVP
    ///     (TS 29.229 clause 6.3.4) as a dict of ``mandatory`` and
    ///     ``optional`` (lists of int) and ``server_names`` (list of str), the
    ///     S-CSCFs the HSS lets the I-CSCF choose from. ``None`` if no
    ///     Diameter peer is connected.
    ///
    /// **Awaitable** — returns a coroutine, so `await` it. The request runs on
    /// tokio rather than on the calling thread, which for an `async def` handler
    /// is the asyncio driver its whole loop shares.
    #[pyo3(signature = (public_identity, user_authorization_type=None))]
    fn cx_lir<'py>(
        &self,
        python: Python<'py>,
        public_identity: &str,
        user_authorization_type: Option<u32>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let client = match self
            .manager
            .route_client(&crate::config::DiameterApplication::Cx, None)
        {
            Some(client) => client,
            None => {
                warn!("cx_lir: no Diameter peer connected");
                return crate::script::ready(python, None::<Py<PyDict>>);
            }
        };

        let public_identity = public_identity.to_string();

        crate::script::awaitable(python, async move {
            let answer = client
                .send_lir(&public_identity, user_authorization_type)
                .await;

            match answer {
                Ok(message) => Ok(crate::script::Deferred::build(move |python| {
                    super::diameter_cx::server_answer_dict(python, &message).map(Some)
                })),
                Err(error) => {
                    warn!(error = %error, "cx_lir failed");
                    Ok(crate::script::Deferred::none())
                }
            }
        })
    }

    /// Send an S6a Authentication-Information-Request to the HSS (MME role).
    ///
    /// Args:
    ///     imsi: Subscriber IMSI (User-Name).
    ///     visited_plmn_id: 3-octet MCC/MNC (TS 23.003 §12.1), as ``bytes``.
    ///     num_vectors: Number of E-UTRAN vectors to request (default 1).
    ///     immediate_response_preferred: TS 29.272 §7.3.10 (default True).
    ///     resync_info: Optional RAND‖AUTS ``bytes`` for SQN resync.
    ///     peer: Optional peer name (defaults to the peer the ``s6a`` route names).
    ///
    /// Returns:
    ///     Dict ``{"result_code": int, "vectors": [{"rand","xres","autn","kasme"}]}``
    ///     (vector fields are ``bytes``), or ``None`` if no peer is connected.
    ///
    /// **Awaitable** — returns a coroutine, so `await` it. The request runs on
    /// tokio rather than on the calling thread, which for an `async def` handler
    /// is the asyncio driver its whole loop shares.
    #[pyo3(signature = (imsi, visited_plmn_id, num_vectors=1, immediate_response_preferred=true, resync_info=None, peer=None))]
    #[allow(clippy::too_many_arguments)]
    fn s6a_air<'py>(
        &self,
        python: Python<'py>,
        imsi: &str,
        visited_plmn_id: Vec<u8>,
        num_vectors: u32,
        immediate_response_preferred: bool,
        resync_info: Option<Vec<u8>>,
        peer: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let client = match self.pick_peer(&DiameterApplication::S6a, peer) {
            Some(client) => client,
            None => {
                warn!("s6a_air: no Diameter peer connected");
                return crate::script::ready(python, None::<Py<PyDict>>);
            }
        };
        let imsi = imsi.to_string();

        crate::script::awaitable(python, async move {
            let answer = client
                .send_air(
                    &imsi,
                    &visited_plmn_id,
                    num_vectors,
                    immediate_response_preferred,
                    resync_info.as_deref(),
                )
                .await;

            match answer {
                Ok(message) => {
                    let Some(parsed) = crate::diameter::s6a::parse_aia(&message) else {
                        return Ok(crate::script::Deferred::none());
                    };
                    Ok(crate::script::Deferred::build(move |python| {
                        let dict = PyDict::new(python);
                        dict.set_item("result_code", parsed.result_code)?;
                        let vectors = pyo3::types::PyList::empty(python);
                        for vector in &parsed.vectors {
                            let item = PyDict::new(python);
                            item.set_item("rand", pyo3::types::PyBytes::new(python, &vector.rand))?;
                            item.set_item("xres", pyo3::types::PyBytes::new(python, &vector.xres))?;
                            item.set_item("autn", pyo3::types::PyBytes::new(python, &vector.autn))?;
                            item.set_item(
                                "kasme",
                                pyo3::types::PyBytes::new(python, &vector.kasme),
                            )?;
                            vectors.append(item)?;
                        }
                        dict.set_item("vectors", vectors)?;
                        Ok(Some(dict.unbind()))
                    }))
                }
                Err(error) => {
                    warn!(error = %error, "s6a_air failed");
                    Ok(crate::script::Deferred::none())
                }
            }
        })
    }

    /// Send an S6a Update-Location-Request to the HSS (MME role).
    ///
    /// Args:
    ///     imsi: Subscriber IMSI.
    ///     rat_type: TS 29.272 §7.3.13 (default 1004 = EUTRAN).
    ///     ulr_flags: TS 29.272 §7.3.7 (default 0).
    ///     visited_plmn_id: 3-octet MCC/MNC, as ``bytes``.
    ///     peer: Optional peer name.
    ///
    /// Returns:
    ///     Dict ``{"result_code": int, "ula_flags": int|None,
    ///     "has_subscription_data": bool}`` or ``None``.
    ///
    /// **Awaitable** — returns a coroutine, so `await` it. The request runs on
    /// tokio rather than on the calling thread, which for an `async def` handler
    /// is the asyncio driver its whole loop shares.
    #[pyo3(signature = (imsi, visited_plmn_id, rat_type=1004, ulr_flags=0, peer=None))]
    fn s6a_ulr<'py>(
        &self,
        python: Python<'py>,
        imsi: &str,
        visited_plmn_id: Vec<u8>,
        rat_type: u32,
        ulr_flags: u32,
        peer: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let client = match self.pick_peer(&DiameterApplication::S6a, peer) {
            Some(client) => client,
            None => {
                warn!("s6a_ulr: no Diameter peer connected");
                return crate::script::ready(python, None::<Py<PyDict>>);
            }
        };
        let imsi = imsi.to_string();

        crate::script::awaitable(python, async move {
            let answer = client
                .send_ulr(&imsi, rat_type, ulr_flags, &visited_plmn_id)
                .await;

            match answer {
                Ok(message) => {
                    let Some(parsed) = crate::diameter::s6a::parse_ula(&message) else {
                        return Ok(crate::script::Deferred::none());
                    };
                    Ok(crate::script::Deferred::build(move |python| {
                        let dict = PyDict::new(python);
                        dict.set_item("result_code", parsed.result_code)?;
                        dict.set_item("ula_flags", parsed.ula_flags)?;
                        dict.set_item("has_subscription_data", parsed.has_subscription_data)?;
                        Ok(Some(dict.unbind()))
                    }))
                }
                Err(error) => {
                    warn!(error = %error, "s6a_ulr failed");
                    Ok(crate::script::Deferred::none())
                }
            }
        })
    }

    /// Send an S6a Purge-UE-Request to the HSS (MME role).
    ///
    /// Returns ``{"result_code": int}`` or ``None`` if no peer is connected.
    ///
    /// **Awaitable** — returns a coroutine, so `await` it. The request runs on
    /// tokio rather than on the calling thread, which for an `async def` handler
    /// is the asyncio driver its whole loop shares.
    #[pyo3(signature = (imsi, pur_flags=None, peer=None))]
    fn s6a_purge_ue<'py>(
        &self,
        python: Python<'py>,
        imsi: &str,
        pur_flags: Option<u32>,
        peer: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let client = match self.pick_peer(&DiameterApplication::S6a, peer) {
            Some(client) => client,
            None => {
                warn!("s6a_purge_ue: no Diameter peer connected");
                return crate::script::ready(python, None::<Py<PyDict>>);
            }
        };
        let imsi = imsi.to_string();

        crate::script::awaitable(python, async move {
            match client.send_purge_ue(&imsi, pur_flags).await {
                Ok(message) => Ok(crate::script::Deferred::build(move |python| {
                    let dict = PyDict::new(python);
                    dict.set_item("result_code", extract_result_code(&message.avps))?;
                    Ok(Some(dict.unbind()))
                })),
                Err(error) => {
                    warn!(error = %error, "s6a_purge_ue failed");
                    Ok(crate::script::Deferred::none())
                }
            }
        })
    }

    /// Send an Rx AA-Request to authorize an IMS media session.
    ///
    /// Used by the P-CSCF when SDP is negotiated during session setup
    /// (INVITE / 200 OK / UPDATE) to request dedicated bearer resources.
    /// Without ``session_id`` the AAR carries Rx-Request-Type
    /// INITIAL_REQUEST, with one UPDATE_REQUEST (TS 29.214 §4.4.1 / §4.4.2);
    /// the peer's configured ``destination_host`` goes out as
    /// Destination-Host.
    ///
    /// Args:
    ///     session_id: Reuse an existing Rx session ID (modification AAR per
    ///         TS 29.214 §4.4.5).  ``None`` allocates a new session.
    ///     framed_ip: UE IPv4 address (Framed-IP-Address AVP).
    ///     framed_ipv6: UE IPv6 address (Framed-IPv6-Prefix AVP, raw bytes).
    ///     media_components: List of media-component dicts.  Each dict
    ///         mirrors :class:`MediaComponent` (TS 29.214 §5.3.7) — see
    ///         the project docs for the full shape.
    ///     af_application_id: AF-Application-Identifier (default
    ///         ``"IMS Services"``).
    ///     subscription_id: Optional ``(data, type)`` tuple. ``type`` is an
    ///         int per RFC 4006 §8.47 — 0=E.164, 1=IMSI, 2=SIP_URI, 3=NAI,
    ///         4=PRIVATE — or a string alias (``"sip_uri"`` / ``"e164"`` /
    ///         ``"imsi"`` / ``"nai"`` / ``"private"``).
    ///     specific_actions: List of Specific-Action values (TS 29.214
    ///         §5.3.13), the events the PCRF should report in an RAR, e.g.
    ///         ``[2, 9]`` for INDICATION_OF_LOSS_OF_BEARER and
    ///         INDICATION_OF_FAILED_RESOURCES_ALLOCATION. One AVP per entry;
    ///         ``None`` sends none. A value TS 29.214 does not define (0 and
    ///         5 are void) raises ``ValueError`` naming it.
    ///     service_urn: The service URN of an emergency session, e.g.
    ///         ``"urn:service:sos"`` or ``"urn:service:sos.police"``, sent as
    ///         Service-URN so the PCRF applies its emergency policy (TS
    ///         29.214 §4.4.1). The AVP holds the URN without its
    ///         ``urn:service:`` (§5.3.23), so ``"sos"`` is accepted too. A URN
    ///         with nothing after the prefix raises ``ValueError``.
    ///     mcptt_identifier: MCPTT-Identifier (TS 29.214 §5.3.45), marking
    ///         an MCPTT session: the Resource-Priority namespace of the call
    ///         (``"mcpttp"`` or ``"mcpttq"``, RFC 8101), optionally with the
    ///         service provider's name (§A.13.2). ``None`` or ``""`` sends none.
    ///     mcvideo_identifier: MCVideo-Identifier (§5.3.45A), the same for an
    ///         MCVideo session (§A.15.2).
    ///     reservation_priority: Reservation-Priority of the AF session, an
    ///         int from 0 (DEFAULT, lowest) to 15 (highest): the priority
    ///         value of the Resource-Priority header (ETSI TS 183 017 §7.3.9).
    ///         ``None`` sends none, which the PCRF reads as 0. ``ValueError``
    ///         outside 0..15, ``TypeError`` for anything but an int.
    ///     call_id: The SIP Call-ID of the call the session is for. Not sent:
    ///         when that call is captured (``capture.pcap``), the session's
    ///         messages from this AAR on (the AAA, the PCRF's RAR and ASR, the
    ///         STR) are written into the call's pcap.
    ///
    /// The three are accepted on a modification too (``session_id`` set), which
    /// is how a priority change reaches the PCRF (§4.4.2). An initial AAR with
    /// an identifier also names the MCPTT / MCVideo feature in
    /// Supported-Features (§5.4.1).
    ///
    /// Returns:
    ///     Dict with ``result_code`` (int) and ``session_id`` (str),
    ///     or ``None`` if no Rx peer is connected.
    ///
    /// **Awaitable** — returns a coroutine, so `await` it. The request runs on
    /// tokio rather than on the calling thread, which for an `async def` handler
    /// is the asyncio driver its whole loop shares.
    #[pyo3(signature = (
        session_id=None,
        framed_ip=None,
        framed_ipv6=None,
        media_components=None,
        af_application_id="IMS Services",
        subscription_id=None,
        specific_actions=None,
        service_urn=None,
        mcptt_identifier=None,
        mcvideo_identifier=None,
        reservation_priority=None,
        call_id=None,
    ))]
    fn rx_aar<'py>(
        &self,
        python: Python<'py>,
        session_id: Option<&str>,
        framed_ip: Option<&str>,
        framed_ipv6: Option<&Bound<'py, PyAny>>,
        media_components: Option<&Bound<'py, PyAny>>,
        af_application_id: &str,
        subscription_id: Option<&Bound<'py, PyAny>>,
        specific_actions: Option<&Bound<'py, PyAny>>,
        service_urn: Option<&str>,
        mcptt_identifier: Option<&str>,
        mcvideo_identifier: Option<&str>,
        reservation_priority: Option<&Bound<'py, PyAny>>,
        call_id: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let client = match self
            .manager
            .route_client(&crate::config::DiameterApplication::Rx, None)
        {
            Some(client) => client,
            None => {
                warn!("rx_aar: no Diameter peer connected");
                return crate::script::ready(python, None::<Py<PyDict>>);
            }
        };

        // Parsed here, not in the future: these are `Bound` values that cannot
        // cross into it, and a malformed media component should raise at the
        // call rather than on `await`.
        let request = RxAarRequest::parse(
            session_id,
            framed_ip,
            framed_ipv6,
            media_components,
            af_application_id,
            subscription_id,
            specific_actions,
            service_urn,
        )?
        .with_mission_critical(mcptt_identifier, mcvideo_identifier, reservation_priority)?
        .for_call(call_id);

        crate::script::awaitable(python, async move {
            let answer = crate::diameter::rx::send_aar(client.peer(), &request.params()).await;

            match answer {
                Ok(answer) => Ok(crate::script::Deferred::build(move |python| {
                    let dict = PyDict::new(python);
                    dict.set_item("result_code", answer.result_code)?;
                    dict.set_item("session_id", answer.session_id)?;
                    Ok(Some(dict.unbind()))
                })),
                Err(error) => {
                    warn!(error = %error, "rx_aar failed");
                    Ok(crate::script::Deferred::none())
                }
            }
        })
    }

    /// Register the server mode CER identity callback.
    ///
    /// Called for an already-authenticated peer (both Rust auth gates have
    /// passed) to decide which identity to advertise in the CEA. Return
    /// ``(origin_host, origin_realm)`` to accept, or ``None`` to reject the CER.
    ///
    /// ```python,ignore
    /// @diameter.on_inbound_cer
    /// def cer_received(peer_addr, peer_name, asserted_origin_host):
    ///     identity = diameter.config["tenants"][_tenant(peer_addr)]["identity"]
    ///     return identity["origin_host"], identity["origin_realm"]
    /// ```
    #[staticmethod]
    fn on_inbound_cer(python: Python<'_>, func: Py<PyAny>) -> PyResult<Py<PyAny>> {
        let asyncio = python.import("asyncio")?;
        let is_async = asyncio
            .call_method1("iscoroutinefunction", (func.bind(python),))?
            .is_truthy()?;
        let registry = python.import("_siphon_registry")?;
        registry.call_method1(
            "register",
            (
                "diameter.on_inbound_cer",
                python.None(),
                func.bind(python),
                is_async,
            ),
        )?;
        Ok(func)
    }

    /// Register the server mode inbound-request dispatcher.
    ///
    /// Called for inbound requests (R-bit set) from an authenticated peer.
    /// Return ``req.reject(code)``, ``await req.forward_to(peer, …)``,
    /// ``req.answer(code)``, or ``None`` (→ DIAMETER_UNABLE_TO_DELIVER, 3002).
    ///
    /// An optional filter scopes the handler to specific commands, mirroring
    /// ``@proxy.on_request("INVITE")``:
    ///   - bare ``@diameter.on_request`` — every command (the Diameter server relay catch-all)
    ///   - ``@diameter.on_request("ULR")`` — that command, any application
    ///   - ``@diameter.on_request("ULR|AIR")`` — several commands
    ///   - ``@diameter.on_request("S6a:ULR")`` — app-qualified. The most specific
    ///     matching handler wins (``App:CMD`` > ``CMD`` > catch-all).
    /// App/command names are validated at decoration time (typos raise).
    ///
    /// ```python,ignore
    /// @diameter.on_request("S6a:ULR")
    /// async def update_location(req):
    ///     return req.answer(2001)
    /// ```
    #[staticmethod]
    #[pyo3(signature = (arg=None))]
    fn on_request<'py>(
        python: Python<'py>,
        arg: Option<Bound<'py, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        match arg {
            // Bare decorator: @diameter.on_request  (arg is the handler).
            Some(value) if value.is_callable() => {
                register_on_request(python, &value, None)?;
                Ok(value)
            }
            // Filtered: @diameter.on_request("S6a:ULR") → returns a decorator.
            Some(value) => {
                let filter: String = value.extract().map_err(|_| {
                    pyo3::exceptions::PyTypeError::new_err(
                        "diameter.on_request expects a handler function or a filter string",
                    )
                })?;
                validate_request_filter(&filter)?;
                make_on_request_decorator(python, Some(filter))
            }
            // @diameter.on_request() with empty parens → catch-all decorator.
            None => make_on_request_decorator(python, None),
        }
    }

    /// Register the server mode answer-rewrite hook.
    ///
    /// Called with ``fn(req, answer)`` on the answer an ``on_request`` handler
    /// produced — whether relayed via ``forward_to`` or built by
    /// ``answer``/``reject`` — just before it goes back upstream. A central
    /// place to rewrite answer AVPs for every reply (topology hiding,
    /// Origin-Host/Result-Code mapping) instead of repeating it in each
    /// ``on_request`` handler. Mutate ``answer`` in place; the return value is
    /// ignored. Both sync and async handlers are supported.
    ///
    /// ```python,ignore
    /// @diameter.on_reply
    /// def hide_topology(req, answer):
    ///     answer.set_avp("Origin-Host", b"diam.example.net")
    /// ```
    #[staticmethod]
    fn on_reply(python: Python<'_>, func: Py<PyAny>) -> PyResult<Py<PyAny>> {
        let asyncio = python.import("asyncio")?;
        let is_async = asyncio
            .call_method1("iscoroutinefunction", (func.bind(python),))?
            .is_truthy()?;
        let registry = python.import("_siphon_registry")?;
        registry.call_method1(
            "register",
            (
                "diameter.on_reply",
                python.None(),
                func.bind(python),
                is_async,
            ),
        )?;
        Ok(func)
    }

    /// Register the server mode post-answer hook.
    ///
    /// Called after the answer has been sent upstream with
    /// ``fn(req, answer, latency_us)`` — typically to emit an event.
    #[staticmethod]
    fn on_request_completed(python: Python<'_>, func: Py<PyAny>) -> PyResult<Py<PyAny>> {
        let asyncio = python.import("asyncio")?;
        let is_async = asyncio
            .call_method1("iscoroutinefunction", (func.bind(python),))?
            .is_truthy()?;
        let registry = python.import("_siphon_registry")?;
        registry.call_method1(
            "register",
            (
                "diameter.on_request_completed",
                python.None(),
                func.bind(python),
                is_async,
            ),
        )?;
        Ok(func)
    }

    /// Send a Re-Auth-Request for `application` on the session's serving connection.
    /// Returns its RAA result code; missing/disconnected peers and timeouts raise.
    #[pyo3(signature = (
        peer,
        session_id,
        destination_host,
        destination_realm,
        application,
        tenant="default",
        timeout_ms=5000,
        **avps,
    ))]
    #[allow(clippy::too_many_arguments)]
    fn reauthorize<'py>(
        &self,
        python: Python<'py>,
        peer: &str,
        session_id: &str,
        destination_host: &str,
        destination_realm: &str,
        application: &str,
        tenant: &str,
        timeout_ms: u64,
        avps: Option<&Bound<'py, PyDict>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        if [
            peer,
            session_id,
            destination_host,
            destination_realm,
            tenant,
        ]
        .iter()
        .any(|value| value.is_empty())
        {
            return Err(pyo3::exceptions::PyValueError::new_err(
                "nonempty reauthorization identity required",
            ));
        }
        let (_, application_id) = dictionary::app_id_by_name(application).ok_or_else(|| {
            pyo3::exceptions::PyValueError::new_err(format!(
                "unknown Diameter application name: {application}"
            ))
        })?;
        let extra = encode_kwarg_avps(avps, &[], &crate::diameter::reauthorize::FIXED_AVPS)?;
        let connection = crate::diameter::reauthorize::connection(tenant, peer, destination_host)
            .ok_or_else(|| {
            pyo3::exceptions::PyRuntimeError::new_err("serving Diameter peer unavailable")
        })?;
        let wire = crate::diameter::reauthorize::wire(
            &connection,
            session_id,
            destination_host,
            destination_realm,
            application_id,
            &extra,
        );
        crate::script::awaitable(python, async move {
            let answer = connection
                .send_request_timeout(wire, request_timeout(timeout_ms))
                .await
                .map_err(pyo3::exceptions::PyRuntimeError::new_err)?;
            Ok(extract_result_code(&answer.avps))
        })
    }

    /// Send an SWx RTR (TS 29.273). Returns a DiameterAnswer.
    /// `avps` adds `(name, value)` tuples; groups use lists of such tuples.
    /// Routing and errors follow `originate`; `session_id` preserves a session.
    /// **Awaitable** — returns a coroutine, so `await` it.
    #[pyo3(signature = (user_name, destination_realm, destination_host, *, reason_code=0, session_id=None, peer=None, tenant="default", avps=None, timeout_ms=10_000))]
    #[allow(clippy::too_many_arguments)]
    fn swx_rtr<'py>(
        &self,
        python: Python<'py>,
        user_name: &str,
        destination_realm: &str,
        destination_host: &str,
        reason_code: u32,
        session_id: Option<&str>,
        peer: Option<&str>,
        tenant: &str,
        avps: Option<&Bound<'py, pyo3::types::PyList>>,
        timeout_ms: u64,
    ) -> PyResult<Bound<'py, PyAny>> {
        use crate::diameter::codec::Avp;
        use crate::diameter::codec::AvpData;
        if reason_code > 3 {
            return Err(pyo3::exceptions::PyValueError::new_err(
                "reason_code must be 0 through 3",
            ));
        }
        let required = Avp {
            code: avp::DEREGISTRATION_REASON,
            vendor: 10415,
            flags: 0xc0,
            value: AvpData::Grouped(vec![Avp::u32(avp::REASON_CODE, 10415, reason_code)]),
        };
        super::diameter_non3gpp::request(
            python,
            &self.manager,
            304,
            dictionary::SWX_APP_ID,
            user_name,
            super::diameter_originate::Destination {
                peer,
                tenant,
                host: Some(destination_host),
                realm: destination_realm,
            },
            session_id,
            required,
            avps,
            timeout_ms,
        )
    }

    /// Send an SWx PPR (TS 29.273). Returns a DiameterAnswer.
    /// `avps` adds `(name, value)` tuples; groups use lists of such tuples.
    /// Routing and errors follow `originate`; `session_id` preserves a session.
    /// **Awaitable** — returns a coroutine, so `await` it.
    #[pyo3(signature = (user_name, user_data, destination_realm, destination_host, *, session_id=None, peer=None, tenant="default", avps=None, timeout_ms=10_000))]
    #[allow(clippy::too_many_arguments)]
    fn swx_ppr<'py>(
        &self,
        python: Python<'py>,
        user_name: &str,
        user_data: &Bound<'py, pyo3::types::PyList>,
        destination_realm: &str,
        destination_host: &str,
        session_id: Option<&str>,
        peer: Option<&str>,
        tenant: &str,
        avps: Option<&Bound<'py, pyo3::types::PyList>>,
        timeout_ms: u64,
    ) -> PyResult<Bound<'py, PyAny>> {
        let required = super::diameter_server::build_child_spec(
            &("Non-3GPP-User-Data", user_data)
                .into_pyobject(python)?
                .into_any(),
        )?;
        super::diameter_non3gpp::request(
            python,
            &self.manager,
            305,
            dictionary::SWX_APP_ID,
            user_name,
            super::diameter_originate::Destination {
                peer,
                tenant,
                host: Some(destination_host),
                realm: destination_realm,
            },
            session_id,
            required,
            avps,
            timeout_ms,
        )
    }

    /// Send an S6b AAR (TS 29.273). Returns a DiameterAnswer.
    /// `avps` adds `(name, value)` tuples; groups use lists of such tuples.
    /// Routing and errors follow `originate`; `session_id` preserves a session.
    /// **Awaitable** — returns a coroutine, so `await` it.
    #[pyo3(signature = (user_name, destination_realm, *, auth_request_type=2, destination_host=None, session_id=None, peer=None, tenant="default", avps=None, timeout_ms=10_000))]
    #[allow(clippy::too_many_arguments)]
    fn s6b_aar<'py>(
        &self,
        python: Python<'py>,
        user_name: &str,
        destination_realm: &str,
        auth_request_type: u32,
        destination_host: Option<&str>,
        session_id: Option<&str>,
        peer: Option<&str>,
        tenant: &str,
        avps: Option<&Bound<'py, pyo3::types::PyList>>,
        timeout_ms: u64,
    ) -> PyResult<Bound<'py, PyAny>> {
        use crate::diameter::codec::Avp;
        if !matches!(auth_request_type, 1..=3) {
            return Err(pyo3::exceptions::PyValueError::new_err(
                "auth_request_type must be 1, 2 or 3",
            ));
        }
        let required = Avp::u32(avp::AUTH_REQUEST_TYPE, 0, auth_request_type);
        super::diameter_non3gpp::request(
            python,
            &self.manager,
            265,
            dictionary::S6B_APP_ID,
            user_name,
            super::diameter_originate::Destination {
                peer,
                tenant,
                host: destination_host,
                realm: destination_realm,
            },
            session_id,
            required,
            avps,
            timeout_ms,
        )
    }

    /// Send an S6b STR (TS 29.273). Returns a DiameterAnswer.
    /// `avps` adds `(name, value)` tuples; groups use lists of such tuples.
    /// Routing and errors follow `originate`; `session_id` preserves a session.
    /// **Awaitable** — returns a coroutine, so `await` it.
    #[pyo3(signature = (session_id, user_name, destination_realm, *, termination_cause=1, destination_host=None, peer=None, tenant="default", avps=None, timeout_ms=10_000))]
    #[allow(clippy::too_many_arguments)]
    fn s6b_str<'py>(
        &self,
        python: Python<'py>,
        session_id: &str,
        user_name: &str,
        destination_realm: &str,
        termination_cause: u32,
        destination_host: Option<&str>,
        peer: Option<&str>,
        tenant: &str,
        avps: Option<&Bound<'py, pyo3::types::PyList>>,
        timeout_ms: u64,
    ) -> PyResult<Bound<'py, PyAny>> {
        use crate::diameter::codec::Avp;
        if !(1..=8).contains(&termination_cause) {
            return Err(pyo3::exceptions::PyValueError::new_err(
                "termination_cause must be 1 through 8",
            ));
        }
        let required = Avp::u32(avp::TERMINATION_CAUSE, 0, termination_cause);
        super::diameter_non3gpp::request(
            python,
            &self.manager,
            275,
            dictionary::S6B_APP_ID,
            user_name,
            super::diameter_originate::Destination {
                peer,
                tenant,
                host: destination_host,
                realm: destination_realm,
            },
            Some(session_id),
            required,
            avps,
            timeout_ms,
        )
    }

    /// Originate a request on a connection this node has, e.g. an HSS's
    /// Cancel-Location towards the MME that sent the Update Location.
    /// `avps` are `(code_or_name, value[, vendor[, mandatory]])` tuples after
    /// the envelope; awaits the answer as a `DiameterAnswer`. A
    /// `destination_host` with no connection and no agent relaying for its
    /// realm raises UnableToDeliver (a LookupError; another peer of the realm
    /// is not tried), no connection otherwise LookupError, a timeout
    /// TimeoutError, a lost connection ConnectionError.
    ///
    /// **Awaitable** — returns a coroutine, so `await` it.
    #[pyo3(signature = (
        command,
        application,
        avps,
        destination_realm,
        destination_host=None,
        peer=None,
        session_id=None,
        tenant="default",
        proxiable=true,
        timeout_ms=10_000,
    ))]
    #[allow(clippy::too_many_arguments)]
    fn originate<'py>(
        &self,
        python: Python<'py>,
        command: &Bound<'py, PyAny>,
        application: &str,
        avps: &Bound<'py, PyAny>,
        destination_realm: &str,
        destination_host: Option<&str>,
        peer: Option<&str>,
        session_id: Option<&str>,
        tenant: &str,
        proxiable: bool,
        timeout_ms: u64,
    ) -> PyResult<Bound<'py, PyAny>> {
        let destination = super::diameter_originate::Destination {
            peer,
            tenant,
            host: destination_host,
            realm: destination_realm,
        };
        super::diameter_originate::originate(
            python,
            &self.manager,
            command,
            application,
            avps,
            destination,
            session_id,
            proxiable,
            request_timeout(timeout_ms),
        )
    }

    /// Build a backend peer pool for `target` (a peer name or list of names)
    /// resolved through the connected peers (state-as-truth liveness).
    ///
    /// ```python,ignore
    /// pool = diameter.peer_pool(["hss-a", "hss-b"])
    /// peer = pool.pick_sticky(req.session_id, ttl_secs=300)
    /// ```
    ///
    /// `tenant` is an optional label used only to scope the pool; it defaults
    /// to `"default"` and can be left unset for single-domain servers.
    #[pyo3(signature = (target, tenant=None))]
    fn peer_pool(
        &self,
        target: &Bound<'_, PyAny>,
        tenant: Option<String>,
    ) -> PyResult<crate::script::api::diameter_server::PyPeerPool> {
        let names: Vec<String> = if let Ok(single) = target.extract::<String>() {
            vec![single]
        } else {
            target.extract::<Vec<String>>().map_err(|_| {
                pyo3::exceptions::PyTypeError::new_err(
                    "peer_pool target must be a peer name or list of names",
                )
            })?
        };
        let pool = std::sync::Arc::new(crate::diameter::pool::PeerPool::new(
            tenant.unwrap_or_else(|| "default".to_string()),
            std::sync::Arc::clone(&self.manager),
            names,
        ));
        Ok(crate::script::api::diameter_server::PyPeerPool::new(pool))
    }

    /// The directly connected peer whose Origin-Host is `host`, for
    /// `request.forward_to`, or None when no open connection has it.
    ///
    /// Covers every connection of a Diameter server, whichever side opened
    /// it: backends in `servers`, upstreams in `connect_to` and clients that
    /// dialled in. A peer is known by the Origin-Host it gave in its CER or
    /// CEA, compared without regard to case, from the moment the connection
    /// opens. A relay sends a request whose Destination-Host is a directly
    /// connected peer to that peer (RFC 6733 section 6.1.6):
    ///
    /// ```python,ignore
    /// peer = diameter.peer_for_host(req.dest_host, tenant=req.peer.tenant)
    /// if peer is not None:
    ///     return await req.forward_to(peer)
    /// ```
    ///
    /// `tenant` defaults to `"default"`, the tenant of a single-domain server.
    #[pyo3(signature = (host, tenant=None))]
    fn peer_for_host(
        &self,
        host: &str,
        tenant: Option<String>,
    ) -> Option<crate::script::api::diameter_server::PyPeer> {
        let tenant = tenant.unwrap_or_else(|| "default".to_string());
        let (name, peer) = crate::diameter::directory::find(&tenant, host)?;
        Some(crate::script::api::diameter_server::PyPeer::for_connection(
            peer, name, tenant,
        ))
    }

    /// Report overload (RFC 7683): ask the nodes that send this one requests
    /// to abate `reduction_percentage` percent of them (0 to 100), for
    /// `validity_secs` seconds, or until it is set again when that is not
    /// given. 0 ends the overload. The report goes in the answers to
    /// requests that advertised DOIC; the pending-request depth, when
    /// `diameter.overload.reporting.pending_requests` is configured, counts
    /// too and the larger of the two is reported.
    ///
    /// Returns False, and does nothing, when `diameter.overload.reporting` is
    /// not configured.
    ///
    /// ```python,ignore
    /// if queue_depth() > LIMIT:
    ///     diameter.set_overload(40, validity_secs=30)
    /// else:
    ///     diameter.set_overload(0)
    /// ```
    #[pyo3(signature = (reduction_percentage, validity_secs=None))]
    fn set_overload(
        &self,
        reduction_percentage: u32,
        validity_secs: Option<f64>,
    ) -> PyResult<bool> {
        if reduction_percentage > 100 {
            return Err(pyo3::exceptions::PyValueError::new_err(
                "reduction_percentage is 0 to 100",
            ));
        }
        let overload = crate::diameter::overload::current();
        let Some(reporting) = overload.reporting.as_ref() else {
            return Ok(false);
        };
        let lasts = validity_secs
            .filter(|secs| *secs > 0.0)
            .map(std::time::Duration::from_secs_f64);
        reporting.set(reduction_percentage, lasts, std::time::Instant::now());
        Ok(true)
    }

    /// Whether `addr` falls within `cidr` (helper for routing scripts).
    #[staticmethod]
    fn ip_in_cidr(addr: &str, cidr: &str) -> PyResult<bool> {
        let ip: std::net::IpAddr = addr
            .parse()
            .map_err(|_| pyo3::exceptions::PyValueError::new_err(format!("bad IP: {addr}")))?;
        let net = crate::diameter::auth::parse_cidr(cidr)
            .map_err(|error| pyo3::exceptions::PyValueError::new_err(error.to_string()))?;
        Ok(net.contains(&ip))
    }

    /// Shell-style glob match (`*`, `?`) — for route-table matching in scripts.
    #[staticmethod]
    fn fnmatch(value: &str, pattern: &str) -> bool {
        glob_match(pattern.as_bytes(), value.as_bytes())
    }

    /// Monotonic-ish wall-clock microseconds since the Unix epoch.
    #[staticmethod]
    fn now_us() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_micros() as u64)
            .unwrap_or(0)
    }

    /// Read-only view of the parsed `diameter` config (`tenants`, `listen`),
    /// loaded once at startup. Returns an empty dict when no Diameter server config is set.
    ///
    /// Note: siphon has no YAML hot-reload — a route-table change needs a
    /// restart in v1.
    #[getter]
    fn config<'py>(&self, python: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let json_module = python.import("json")?;
        match &self.config_json {
            Some(snapshot) => Ok(json_module.call_method1("loads", (snapshot.as_str(),))?),
            None => Ok(python.import("builtins")?.call_method0("dict")?),
        }
    }

    /// The generic event sink (`diameter.event_sink.emit(row)`).
    #[getter]
    fn event_sink(&self) -> PyEventSink {
        self.event_sink.clone()
    }

    /// Send a Sh User-Data-Request to the HSS (AS role).
    ///
    /// Used by an Application Server (e.g. MMTEL-AS) to fetch user profile
    /// data (simservs XML, iFC, public identities, etc.).
    ///
    /// Args:
    ///     public_identity: Target user's public identity.
    ///     data_reference: One of the TS 29.328 §7.6 Data-Reference values
    ///         (e.g. ``0`` = Repository-Data, ``11`` = IMS-User-State,
    ///         ``13`` = Initial-Filter-Criteria).  Accepts an ``int`` or a
    ///         ``list[int]`` for multiple references.
    ///     service_indication: Service indication (e.g. ``"simservs"``),
    ///         required when Data-Reference is Repository-Data.
    ///
    /// Returns:
    ///     Dict with ``result_code`` (int) and ``user_data`` (str or None,
    ///     the Sh-Data XML payload), or ``None`` if no Diameter peer is connected.
    ///
    /// **Awaitable** — returns a coroutine, so `await` it. The request runs on
    /// tokio rather than on the calling thread, which for an `async def` handler
    /// is the asyncio driver its whole loop shares.
    #[pyo3(signature = (public_identity, data_reference, service_indication=None))]
    fn sh_udr<'py>(
        &self,
        python: Python<'py>,
        public_identity: &str,
        data_reference: &Bound<'_, PyAny>,
        service_indication: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let client = match self
            .manager
            .route_client(&crate::config::DiameterApplication::Sh, None)
        {
            Some(client) => client,
            None => {
                warn!("sh_udr: no Diameter peer connected");
                return crate::script::ready(python, None::<Py<PyDict>>);
            }
        };

        // Read off the Python object before the future: a `Bound` cannot cross
        // into it, and a bad `data_reference` should raise here rather than
        // resolve to an exception the caller only sees on `await`.
        let references = extract_references(data_reference)?;
        let public_identity = public_identity.to_string();
        let service_indication = service_indication.map(str::to_string);

        crate::script::awaitable(python, async move {
            let answer = client
                .send_udr(&public_identity, &references, service_indication.as_deref())
                .await;

            match answer {
                Ok(message) => {
                    let result_code = extract_result_code(&message.avps);
                    let user_data = octet_string_as_utf8(&message.avps, "User-Data-Sh");

                    Ok(crate::script::Deferred::build(move |python| {
                        let dict = PyDict::new(python);
                        dict.set_item("result_code", result_code)?;
                        dict.set_item("user_data", user_data)?;
                        Ok(Some(dict.unbind()))
                    }))
                }
                Err(error) => {
                    warn!(error = %error, "sh_udr failed");
                    Ok(crate::script::Deferred::none())
                }
            }
        })
    }

    /// Send a Sh Profile-Update-Request to the HSS (AS role).
    ///
    /// Used by an Application Server to upload updated user profile data
    /// (e.g. simservs XML after XCAP PUT).
    ///
    /// Args:
    ///     public_identity: Target user's public identity.
    ///     data_reference: Data-Reference value (usually ``0`` for Repository-Data).
    ///     xml: UTF-8 XML payload for the User-Data-Sh AVP.
    ///     service_indication: Service indication (e.g. ``"simservs"``),
    ///         required by the HSS when Data-Reference is Repository-Data
    ///         (TS 29.328 §6.1.3 — Repository-Data is keyed on
    ///         ``(Public-Identity, Service-Indication)``).
    ///
    /// Returns:
    ///     Dict with ``result_code`` (int), or ``None`` if no peer is connected.
    ///
    /// **Awaitable** — returns a coroutine, so `await` it. The request runs on
    /// tokio rather than on the calling thread, which for an `async def` handler
    /// is the asyncio driver its whole loop shares.
    #[pyo3(signature = (public_identity, data_reference, xml, service_indication=None))]
    fn sh_pur<'py>(
        &self,
        python: Python<'py>,
        public_identity: &str,
        data_reference: u32,
        xml: &str,
        service_indication: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let client = match self
            .manager
            .route_client(&crate::config::DiameterApplication::Sh, None)
        {
            Some(client) => client,
            None => {
                warn!("sh_pur: no Diameter peer connected");
                return crate::script::ready(python, None::<Py<PyDict>>);
            }
        };

        let public_identity = public_identity.to_string();
        let xml = xml.to_string();
        let service_indication = service_indication.map(str::to_string);

        crate::script::awaitable(python, async move {
            let answer = client
                .send_pur(
                    &public_identity,
                    data_reference,
                    &xml,
                    service_indication.as_deref(),
                )
                .await;

            match answer {
                Ok(message) => {
                    let result_code = extract_result_code(&message.avps);
                    Ok(crate::script::Deferred::build(move |python| {
                        let dict = PyDict::new(python);
                        dict.set_item("result_code", result_code)?;
                        Ok(Some(dict.unbind()))
                    }))
                }
                Err(error) => {
                    warn!(error = %error, "sh_pur failed");
                    Ok(crate::script::Deferred::none())
                }
            }
        })
    }

    /// Send a Sh Subscribe-Notifications-Request to the HSS (AS role).
    ///
    /// Used by an Application Server to subscribe (or unsubscribe) for
    /// notifications about a user's profile changes. The HSS will later push
    /// updates via PNR — handle them with ``@diameter.on_request`` and match
    /// on ``req.command_name == "PNR"``.
    ///
    /// Args:
    ///     public_identity: Target user's public identity.
    ///     data_reference: Data-Reference (int) or list of references to subscribe to.
    ///     subs_req_type: ``0`` = SUBSCRIBE, ``1`` = UNSUBSCRIBE.
    ///     service_indication: Service indication (e.g. ``"simservs"``),
    ///         required by the HSS when Data-Reference is Repository-Data
    ///         (TS 29.328 §6.1.4 — Repository-Data is keyed on
    ///         ``(Public-Identity, Service-Indication)``).
    ///
    /// Returns:
    ///     Dict with ``result_code`` (int), or ``None`` if no peer is connected.
    ///
    /// **Awaitable** — returns a coroutine, so `await` it. The request runs on
    /// tokio rather than on the calling thread, which for an `async def` handler
    /// is the asyncio driver its whole loop shares.
    #[pyo3(signature = (public_identity, data_reference, subs_req_type, service_indication=None))]
    fn sh_snr<'py>(
        &self,
        python: Python<'py>,
        public_identity: &str,
        data_reference: &Bound<'_, PyAny>,
        subs_req_type: u32,
        service_indication: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let client = match self
            .manager
            .route_client(&crate::config::DiameterApplication::Sh, None)
        {
            Some(client) => client,
            None => {
                warn!("sh_snr: no Diameter peer connected");
                return crate::script::ready(python, None::<Py<PyDict>>);
            }
        };

        let references = extract_references(data_reference)?;
        let public_identity = public_identity.to_string();
        let service_indication = service_indication.map(str::to_string);

        crate::script::awaitable(python, async move {
            let answer = client
                .send_snr(
                    &public_identity,
                    &references,
                    subs_req_type,
                    service_indication.as_deref(),
                )
                .await;

            match answer {
                Ok(message) => {
                    let result_code = extract_result_code(&message.avps);
                    Ok(crate::script::Deferred::build(move |python| {
                        let dict = PyDict::new(python);
                        dict.set_item("result_code", result_code)?;
                        Ok(Some(dict.unbind()))
                    }))
                }
                Err(error) => {
                    warn!(error = %error, "sh_snr failed");
                    Ok(crate::script::Deferred::none())
                }
            }
        })
    }

    #[pyo3(signature = (session_id,))]
    fn rx_str<'py>(&self, python: Python<'py>, session_id: &str) -> PyResult<Bound<'py, PyAny>> {
        let client = match self
            .manager
            .route_client(&crate::config::DiameterApplication::Rx, None)
        {
            Some(client) => client,
            None => {
                warn!("rx_str: no Diameter peer connected");
                return crate::script::ready(python, None::<u32>);
            }
        };

        let session_id = session_id.to_string();

        crate::script::awaitable(python, async move {
            let answer = crate::diameter::rx::send_str(
                client.peer(),
                &session_id,
                crate::diameter::rx::TERMINATION_CAUSE_LOGOUT,
            )
            .await;

            match answer {
                Ok(result_code) => Ok(Some(result_code)),
                Err(error) => {
                    warn!(error = %error, "rx_str failed");
                    Ok(None)
                }
            }
        })
    }

    /// Send an S6c Send-Routing-Info-for-SM request to the HSS.
    ///
    /// Used by the SMSC role (e.g. ip-sm-gw) to discover the served-node
    /// (MME or SGSN) for an MT-SMS delivery. The HSS answer carries the
    /// served-node identity which the SMSC then uses on SGd as the
    /// destination for the actual MT-Forward-Short-Message (TFR).
    ///
    /// Args:
    ///     msisdn: E.164 number of the called party (no leading ``+``).
    ///     sc_address: GT of the originating SMSC.
    ///     sm_rp_mti: SM-RP Message Type Indicator —
    ///         0 = SMS Deliver (typical MT delivery),
    ///         1 = SMS Status Report.
    ///
    /// Returns:
    ///     Dict with ``result_code`` (int), ``user_name`` (IMSI, optional),
    ///     ``sgsn_number`` (str, set when 2G/3G delivery),
    ///     ``mme_number_for_mt_sms`` (str, set when LTE delivery), and the
    ///     located node from the grouped ``Serving-Node``: ``mme_name`` /
    ///     ``mme_realm``, ``sgsn_name`` / ``sgsn_realm``, ``msc_number``.
    ///     ``mme_name`` is the SMSF identity for a UE registered for SMS over
    ///     NAS on 5G (TS 29.338 §6.3.2.4), so it names whichever node
    ///     terminates SMS. Pass it and its realm to :meth:`sgd_tfr` as
    ///     ``destination_host`` / ``destination_realm``.
    ///     ``None`` when no Diameter peer is connected.
    ///
    /// **Awaitable** — returns a coroutine, so `await` it. The request runs on
    /// tokio rather than on the calling thread, which for an `async def` handler
    /// is the asyncio driver its whole loop shares.
    #[pyo3(signature = (msisdn, sc_address, sm_rp_mti=None))]
    fn s6c_srr<'py>(
        &self,
        python: Python<'py>,
        msisdn: &str,
        sc_address: &str,
        sm_rp_mti: Option<u32>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let client = match self
            .manager
            .route_client(&crate::config::DiameterApplication::S6c, None)
        {
            Some(client) => client,
            None => {
                warn!("s6c_srr: no Diameter peer connected");
                return crate::script::ready(python, None::<Py<PyDict>>);
            }
        };
        let msisdn = msisdn.to_string();
        let sc_address = sc_address.to_string();

        crate::script::awaitable(python, async move {
            match client.send_srr(&msisdn, &sc_address, sm_rp_mti).await {
                Ok(message) => match crate::diameter::s6c::parse_sra(&message) {
                    Some(sra) => Ok(crate::script::Deferred::build(move |python| {
                        let dict = PyDict::new(python);
                        dict.set_item("result_code", sra.result_code)?;
                        dict.set_item("experimental_result_code", sra.experimental_result_code)?;
                        dict.set_item("user_name", sra.user_name)?;
                        dict.set_item("sgsn_number", sra.sgsn_number)?;
                        dict.set_item("mme_number_for_mt_sms", sra.mme_number_for_mt_sms)?;
                        dict.set_item("mme_name", sra.mme_name)?;
                        dict.set_item("mme_realm", sra.mme_realm)?;
                        dict.set_item("sgsn_name", sra.sgsn_name)?;
                        dict.set_item("sgsn_realm", sra.sgsn_realm)?;
                        dict.set_item("msc_number", sra.msc_number)?;
                        Ok(Some(dict.unbind()))
                    })),
                    None => {
                        warn!("s6c_srr: HSS answer was not parseable as SRA");
                        Ok(crate::script::Deferred::none())
                    }
                },
                Err(error) => {
                    warn!(error = %error, "s6c_srr failed");
                    Ok(crate::script::Deferred::none())
                }
            }
        })
    }

    /// Send an S6c Report-SM-Delivery-Status request to the HSS.
    ///
    /// Used after delivery to inform the HSS of the final outcome so it
    /// can release any held queueing state.
    ///
    /// Args:
    ///     user_name: IMSI of the served subscriber.
    ///     sc_address: GT of the originating SMSC.
    ///     delivery_outcome: outcome of the delivery —
    ///         0 = successful transfer,
    ///         1 = absent user,
    ///         2 = UE memory capacity exceeded.
    ///         Sent as the SM-Delivery-Cause of TS 29.338 clause 5.3.3.19
    ///         (which numbers them 2, 1 and 0). Any other number raises
    ///         ``ValueError``: the interface defines no further cause.
    ///     node: the node the delivery was attempted through, ``"mme"``
    ///         (default), ``"sgsn"``, ``"msc"`` or ``"ip_sm_gw"``. The HSS
    ///         keeps its message waiting flags per node, so name the one the
    ///         message went to: ``"sgsn"`` when the preceding
    ///         :meth:`s6c_srr` located no MME and the forward went to
    ///         ``sgsn_name``. Selects the group inside SM-Delivery-Outcome.
    ///     absent_user_diagnostic: optional Absent-User-Diagnostic-SM, why
    ///         the node found the user absent (TS 23.040 clause 3.3.2, e.g.
    ///         ``1`` IMSI detached, ``6`` GPRS detached). With
    ///         ``delivery_outcome=1`` only; ``ValueError`` otherwise.
    ///
    /// ```python
    /// await diameter.s6c_rsr(imsi, sc_address, 1, node="sgsn",
    ///                        absent_user_diagnostic=6)
    /// ```
    ///
    /// **Awaitable** — returns a coroutine, so `await` it. The request runs on
    /// tokio rather than on the calling thread, which for an `async def` handler
    /// is the asyncio driver its whole loop shares.
    #[pyo3(signature = (user_name, sc_address, delivery_outcome, node="mme", absent_user_diagnostic=None))]
    fn s6c_rsr<'py>(
        &self,
        python: Python<'py>,
        user_name: &str,
        sc_address: &str,
        delivery_outcome: u32,
        node: &str,
        absent_user_diagnostic: Option<u32>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let delivery_outcome = crate::diameter::s6c::SmDeliveryOutcome::from_script(
            delivery_outcome,
            node,
            absent_user_diagnostic,
        )
        .map_err(pyo3::exceptions::PyValueError::new_err)?;
        let client = match self
            .manager
            .route_client(&crate::config::DiameterApplication::S6c, None)
        {
            Some(client) => client,
            None => {
                warn!("s6c_rsr: no Diameter peer connected");
                return crate::script::ready(python, None::<Py<PyDict>>);
            }
        };
        let user_name = user_name.to_string();
        let sc_address = sc_address.to_string();

        crate::script::awaitable(python, async move {
            match client
                .send_rsr(&user_name, &sc_address, &delivery_outcome)
                .await
            {
                Ok(message) => match crate::diameter::s6c::parse_rsa(&message) {
                    Some(rsa) => Ok(crate::script::Deferred::build(move |python| {
                        let dict = PyDict::new(python);
                        dict.set_item("result_code", rsa.result_code)?;
                        dict.set_item("experimental_result_code", rsa.experimental_result_code)?;
                        dict.set_item("user_name", rsa.user_name)?;
                        Ok(Some(dict.unbind()))
                    })),
                    None => {
                        warn!("s6c_rsr: HSS answer was not parseable as RSA");
                        Ok(crate::script::Deferred::none())
                    }
                },
                Err(error) => {
                    warn!(error = %error, "s6c_rsr failed");
                    Ok(crate::script::Deferred::none())
                }
            }
        })
    }

    /// Send an SGd MT-Forward-Short-Message request to the served node
    /// (MME for LTE, SGSN for 2G/3G). Carries the SMS-DELIVER TPDU in
    /// the SM-RP-UI AVP.
    ///
    /// Args:
    ///     user_name: IMSI of the recipient UE.
    ///     sc_address: GT of the originating SMSC.
    ///     sm_rp_ui: SMS-DELIVER TPDU bytes (TS 23.040).
    ///     smsmi_correlation_id: Optional opaque correlation reference
    ///         the SMSC uses to bind the TFR to its own queueing state.
    ///     sm_rp_mti: SM-RP MTI — 0 = SMS Deliver, 1 = Status Report.
    ///     destination_host: Diameter identity of the node to address the
    ///         TFR to — ``mme_name`` from the preceding :meth:`s6c_srr`.
    ///         Omitting it falls back to static peer config, which in a
    ///         deployed core matches the relay's catch-all route and delivers
    ///         the message to the HSS instead of the serving node.
    ///     destination_realm: Realm of ``destination_host``. Defaults to the
    ///         peer's configured realm.
    ///
    /// Returns:
    ///     Dict with ``result_code`` (int) and ``absent_user_diagnostic``
    ///     (int or None — set when the UE was unreachable).
    ///
    /// **Awaitable** — returns a coroutine, so `await` it. The request runs on
    /// tokio rather than on the calling thread, which for an `async def` handler
    /// is the asyncio driver its whole loop shares.
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (user_name, sc_address, sm_rp_ui, smsmi_correlation_id=None, sm_rp_mti=None, destination_host=None, destination_realm=None))]
    fn sgd_tfr<'py>(
        &self,
        python: Python<'py>,
        user_name: &str,
        sc_address: &str,
        sm_rp_ui: &[u8],
        smsmi_correlation_id: Option<&str>,
        sm_rp_mti: Option<u32>,
        destination_host: Option<&str>,
        destination_realm: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let client = match self
            .manager
            .route_client(&crate::config::DiameterApplication::Sgd, None)
        {
            Some(client) => client,
            None => {
                warn!("sgd_tfr: no Diameter peer connected");
                return crate::script::ready(python, None::<Py<PyDict>>);
            }
        };
        let user_name = user_name.to_string();
        let sc_address = sc_address.to_string();
        let sm_rp_ui = sm_rp_ui.to_vec();
        let smsmi_correlation_id = smsmi_correlation_id.map(str::to_string);
        let destination_host = destination_host.map(str::to_string);
        let destination_realm = destination_realm.map(str::to_string);

        crate::script::awaitable(python, async move {
            let destination = destination_host
                .as_deref()
                .map(|host| (host, destination_realm.as_deref()));
            let answer = client
                .send_tfr(
                    &user_name,
                    &sc_address,
                    &sm_rp_ui,
                    smsmi_correlation_id.as_deref(),
                    sm_rp_mti,
                    destination,
                )
                .await;

            match answer {
                Ok(message) => match crate::diameter::sgd::parse_tfa(&message) {
                    Some(tfa) => Ok(crate::script::Deferred::build(move |python| {
                        let dict = PyDict::new(python);
                        dict.set_item("result_code", tfa.result_code)?;
                        dict.set_item("experimental_result_code", tfa.experimental_result_code)?;
                        dict.set_item("absent_user_diagnostic", tfa.absent_user_diagnostic)?;
                        Ok(Some(dict.unbind()))
                    })),
                    None => {
                        warn!("sgd_tfr: peer answer was not parseable as TFA");
                        Ok(crate::script::Deferred::none())
                    }
                },
                Err(error) => {
                    warn!(error = %error, "sgd_tfr failed");
                    Ok(crate::script::Deferred::none())
                }
            }
        })
    }

    /// Originate a Diameter request by spec name + application name +
    /// AVP kwargs. Generic counterpart of the typed helpers (`cx_uar`,
    /// `s6c_srr`, etc.) — useful for addons that need to drive
    /// applications whose full helper coverage isn't in siphon-core, or
    /// for scripts that prefer working in the spec's vocabulary.
    ///
    /// Args:
    ///     command: Diameter command name. Accepts the long form
    ///         (e.g. ``"Send-Routing-Info-for-SM-Request"``), the long
    ///         form without the ``-Request`` suffix, or the 3-letter
    ///         acronym (``"SRR"``). Case-insensitive.
    ///     application: Application short name (``"Cx"``, ``"S6c"``,
    ///         ``"SGd"``, …). Case-insensitive.
    ///     avps: Per-AVP keyword arguments. Keys are ``snake_case``
    ///         translations of the dictionary's Title-Kebab-Case names
    ///         (``msisdn`` → ``MSISDN``, ``sc_address`` → ``SC-Address``,
    ///         ``sm_rp_ui`` → ``SM-RP-UI``, …). Values are encoded by
    ///         the AVP's declared type:
    ///           UTF8String / DiameterIdentity → ``str``
    ///           OctetString                   → ``bytes`` or ``str``
    ///           Unsigned32 / Enumerated       → ``int``
    ///           Unsigned64                    → ``int``
    ///           Address (IPv4)                → ``str`` (dotted-quad)
    ///           Time                          → ``int`` (Unix seconds)
    ///           Grouped                       → ``dict`` of its members,
    ///             keyed and typed by these same rules and sent in the
    ///             dict's order; a member may itself be a ``dict``.
    ///             ``None`` sends the group empty.
    ///         An AVP can be given once: a command that repeats one at the
    ///         top level needs its typed helper.
    ///     peer: Optional peer name override (defaults to any
    ///         connected peer for the application).
    ///     timeout_ms: Per-request timeout (default 10000ms — the same
    ///         default the underlying peer applies).
    ///     call_id: The SIP Call-ID of the call the request is for. Not sent:
    ///         when that call is captured (``capture.pcap``), the request, its
    ///         answer and anything else of its Session-Id are written into the
    ///         call's pcap.
    ///
    /// Returns:
    ///     Dict with all answer AVPs (snake_case keys) plus
    ///     ``result_code``, or ``None`` when no peer is connected /
    ///     the peer rejected the message / the answer was malformed.
    ///
    /// Raises ``ValueError`` for unknown command/application names or
    /// unrecognised AVP kwargs.
    ///
    /// **Awaitable** — returns a coroutine, so `await` it. The request runs on
    /// tokio rather than on the calling thread, which for an `async def` handler
    /// is the asyncio driver its whole loop shares.
    #[pyo3(signature = (
        command,
        application,
        peer=None,
        timeout_ms=10_000,
        call_id=None,
        **avps,
    ))]
    fn send_request<'py>(
        &self,
        python: Python<'py>,
        command: &str,
        application: &str,
        peer: Option<&str>,
        timeout_ms: u64,
        call_id: Option<&str>,
        avps: Option<&Bound<'py, PyDict>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let (app_vendor, app_id) = dictionary::app_id_by_name(application).ok_or_else(|| {
            pyo3::exceptions::PyValueError::new_err(format!(
                "unknown Diameter application name: {application}"
            ))
        })?;
        let command_code =
            dictionary::command_code_in_application(app_id, command).ok_or_else(|| {
                pyo3::exceptions::PyValueError::new_err(format!(
                    "unknown Diameter command name: {command}"
                ))
            })?;

        let client = match peer {
            Some(name) => self.manager.client(name),
            None => self.manager.any_client(),
        };
        let client = match client {
            Some(client) => client,
            None => {
                warn!(
                    command = command,
                    application = application,
                    "diameter.send_request: no peer connected"
                );
                return crate::script::ready(python, None::<Py<PyDict>>);
            }
        };

        let session_id = client.peer().new_session_id();
        if let Some(sip_call_id) = call_id {
            crate::diameter::wire::bind_call(&session_id, sip_call_id);
        }
        let hbh = client.peer().next_hbh();
        let e2e = client.peer().next_e2e();
        let config = client.peer().config().clone();

        let mut avp_bytes = Vec::with_capacity(256);
        avp_bytes.extend_from_slice(&encode_avp_utf8(avp::SESSION_ID, &session_id));
        avp_bytes.extend_from_slice(&encode_avp_utf8(avp::ORIGIN_HOST, &config.origin_host));
        avp_bytes.extend_from_slice(&encode_avp_utf8(avp::ORIGIN_REALM, &config.origin_realm));
        avp_bytes.extend_from_slice(&encode_avp_utf8(
            avp::DESTINATION_REALM,
            &config.destination_realm,
        ));
        if let Some(dest_host) = &config.destination_host {
            avp_bytes.extend_from_slice(&encode_avp_utf8(avp::DESTINATION_HOST, dest_host));
        }
        avp_bytes.extend_from_slice(&encode_application_identity(app_vendor, app_id));

        // Reserved kwargs siphon consumes itself never travel on the wire.
        avp_bytes.extend_from_slice(&encode_kwarg_avps(
            avps,
            &["peer", "timeout_ms", "command", "application", "call_id"],
            &[],
        )?);

        let wire = encode_diameter_message(
            FLAG_REQUEST | FLAG_PROXIABLE,
            command_code,
            app_id,
            hbh,
            e2e,
            &avp_bytes,
        );

        let wire = crate::diameter::non3gpp::request_wire(wire, app_id);
        let command = command.to_string();
        let timeout = request_timeout(timeout_ms);
        // Another peer takes it only when the script did not name one and the
        // request is not addressed to a host.
        let alternates = if peer.is_none() && config.destination_host.is_none() {
            self.manager.alternates_to(&client)
        } else {
            Vec::new()
        };

        crate::script::awaitable(python, async move {
            let policy = crate::diameter::retry::current();
            let answer = crate::diameter::retry::send_routed(
                &policy,
                &client,
                &alternates,
                wire,
                timeout,
                crate::diameter::overload::Origin::Local,
            )
            .await;
            let message = match answer {
                Ok(message) => message,
                Err(error) => {
                    warn!(error = %error, command = command, "diameter.send_request failed");
                    return Ok(crate::script::Deferred::none());
                }
            };

            Ok(crate::script::Deferred::build(move |python| {
                let dict = decode_avps_to_pydict(python, &message.avps)?;
                Ok(Some(dict.unbind()))
            }))
        })
    }

    // ── Rf ACR/ACA — IMS offline charging (TS 32.299) ────────────────────

    /// Send an Rf ACR-START to the CDF.
    ///
    /// Begins an offline-charging accounting session.  Returns a dict with
    /// ``result_code`` (int, 2001 on success), ``session_id`` (str — use
    /// for subsequent ``rf_acr_interim`` / ``rf_acr_stop``),
    /// ``record_number`` (int — always 0 for START per RFC 6733 §9.8.3),
    /// and ``interim_interval`` (int or None — when set by the CDF in
    /// ACA-START, the CTF MUST honor this cadence per RFC 6733 §8.19).
    ///
    /// ``role_of_node`` accepts ``"originating"``, ``"terminating"``,
    /// ``"forwarding"`` (TS 32.299 V18 clause 7.2.177).
    ///
    /// ``node_functionality`` accepts ``"scscf"``, ``"pcscf"``, ``"icscf"``,
    /// ``"mrfc"``, ``"mgcf"``, ``"bgcf"``, ``"as"``, ``"ibcf"``, ``"ecscf"``,
    /// ``"sgw"``, ``"pgw"``, ``"hsgw"``, ``"mme"``, ``"trf"``, ``"tf"``,
    /// ``"atcf"``, ``"proxy"`` (Proxy Function, TS 32.276), ``"epdg"``;
    /// ``"mmtel"`` is ``"as"`` (TS 32.299 §7.2.113).
    ///
    /// ``access_network_information`` takes the value of the request's
    /// ``P-Access-Network-Info`` header as received. It is sent inside
    /// IMS-Information as Access-Network-Information (TS 32.299, AVP 1263),
    /// one AVP per comma-separated access-net-spec. Accepted by every
    /// ``rf_acr_*`` call.
    ///
    /// **Awaitable** — returns a coroutine, so `await` it. The request runs on
    /// tokio rather than on the calling thread, which for an `async def` handler
    /// is the asyncio driver its whole loop shares.
    #[pyo3(signature = (
        *,
        calling_party=None, called_party=None, sip_method=None,
        role_of_node=None, node_functionality=None,
        ims_charging_identifier=None, user_session_id=None,
        originating_ioi=None, terminating_ioi=None,
        application_server=None, application_provided_called_party_address=None,
        incoming_trunk_group_id=None, outgoing_trunk_group_id=None,
        visited_network_id=None, access_network_information=None,
        originator_address=None, recipient_address=None,
        originator_sccp_address=None, recipient_sccp_address=None,
        sm_message_type=None, reply_path_requested=None,
        sm_user_data_header=None, sm_service_type=None,
        sms_node=None, sm_discharge_time=None,
        number_of_messages_sent=None, client_address=None,
        data_coding_scheme=None, sms_result=None,
        sm_protocol_id=None, sm_status=None,
        application_port_identifier=None, external_identifier=None,
        sm_device_trigger_indicator=None, mtc_iwf_address=None,
        message_id=None, message_size=None, delivery_report_requested=None,
        user_name=None, subscription_id=None, subscription_id_type=None,
        cause_code=None,
        service_context_id=None, peer=None,
    ))]
    fn rf_acr_start<'py>(
        &self,
        python: Python<'py>,
        calling_party: Option<&str>,
        called_party: Option<&str>,
        sip_method: Option<&str>,
        role_of_node: Option<&str>,
        node_functionality: Option<&str>,
        ims_charging_identifier: Option<&str>,
        user_session_id: Option<&str>,
        originating_ioi: Option<&str>,
        terminating_ioi: Option<&str>,
        application_server: Option<&str>,
        application_provided_called_party_address: Option<&str>,
        incoming_trunk_group_id: Option<&str>,
        outgoing_trunk_group_id: Option<&str>,
        visited_network_id: Option<&str>,
        access_network_information: Option<&str>,
        originator_address: Option<&str>,
        recipient_address: Option<&str>,
        originator_sccp_address: Option<&str>,
        recipient_sccp_address: Option<&str>,
        sm_message_type: Option<u32>,
        reply_path_requested: Option<u32>,
        sm_user_data_header: Option<Vec<u8>>,
        sm_service_type: Option<u32>,
        sms_node: Option<u32>,
        sm_discharge_time: Option<f64>,
        number_of_messages_sent: Option<u32>,
        client_address: Option<&str>,
        data_coding_scheme: Option<i32>,
        sms_result: Option<u32>,
        sm_protocol_id: Option<Vec<u8>>,
        sm_status: Option<Vec<u8>>,
        application_port_identifier: Option<u32>,
        external_identifier: Option<&str>,
        sm_device_trigger_indicator: Option<u32>,
        mtc_iwf_address: Option<&str>,
        message_id: Option<&str>,
        message_size: Option<u32>,
        delivery_report_requested: Option<bool>,
        user_name: Option<&str>,
        subscription_id: Option<StringOrList>,
        subscription_id_type: Option<StringOrList>,
        cause_code: Option<i32>,
        service_context_id: Option<&str>,
        peer: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let client = match self.pick_peer(&DiameterApplication::Rf, peer) {
            Some(client) => client,
            None => {
                warn!("rf_acr_start: no Diameter peer connected");
                return crate::script::ready(python, None::<Py<PyDict>>);
            }
        };
        let ims_data = build_ims_data(
            calling_party,
            called_party,
            sip_method,
            role_of_node,
            node_functionality,
            ims_charging_identifier,
            user_session_id,
            originating_ioi,
            terminating_ioi,
            application_server,
            application_provided_called_party_address,
            incoming_trunk_group_id,
            outgoing_trunk_group_id,
            visited_network_id,
            cause_code,
            access_network_information,
        )?;
        let sms_data = build_sms_data(
            originator_address,
            recipient_address,
            originator_sccp_address,
            recipient_sccp_address,
            sm_message_type,
            reply_path_requested,
            sm_user_data_header,
            sm_service_type,
            sms_node,
            sm_discharge_time,
            number_of_messages_sent,
            client_address,
            data_coding_scheme,
            sms_result,
            sm_protocol_id,
            sm_status,
            application_port_identifier,
            external_identifier,
            sm_device_trigger_indicator,
            mtc_iwf_address,
            originating_ioi,
            terminating_ioi,
            user_session_id,
            message_id,
            message_size,
            delivery_report_requested,
        )?;

        // The charging data is owned, so it moves into the future; only
        // `AccountingParams` borrows, so it is assembled in there from these.
        let subscription_ids = build_subscribers(subscription_id, subscription_id_type)?;
        let user_name = user_name.map(str::to_string);
        let service_context_id = service_context_id.map(str::to_string);
        let peer_handle = client.peer().clone();

        crate::script::awaitable(python, async move {
            let mut params = AccountingParams::new(AccountingRecordType::StartRecord);
            params.user_name = user_name.as_deref();
            params.subscription_ids = &subscription_ids;
            params.ims_data = ims_data.as_ref();
            params.sms_data = sms_data.as_ref();
            params.service_context_id = service_context_id.as_deref();

            match rf::send_acr(&peer_handle, &params).await {
                Ok(answer) => Ok(crate::script::Deferred::build(move |python| {
                    accounting_answer_to_dict(python, answer, None).map(|dict| Some(dict.unbind()))
                })),
                Err(error) => {
                    warn!(error = %error, "rf_acr_start failed");
                    Ok(crate::script::Deferred::none())
                }
            }
        })
    }

    /// Send an Rf ACR-INTERIM to the CDF.
    ///
    /// `record_number` MUST be a strictly increasing non-zero integer
    /// scoped to the same `session_id` per RFC 6733 §9.8.3.
    ///
    /// **Awaitable** — returns a coroutine, so `await` it. The request runs on
    /// tokio rather than on the calling thread, which for an `async def` handler
    /// is the asyncio driver its whole loop shares.
    #[pyo3(signature = (
        session_id, record_number,
        *,
        calling_party=None, called_party=None, sip_method=None,
        role_of_node=None, node_functionality=None,
        ims_charging_identifier=None, user_session_id=None,
        originating_ioi=None, terminating_ioi=None,
        application_server=None, application_provided_called_party_address=None,
        incoming_trunk_group_id=None, outgoing_trunk_group_id=None,
        visited_network_id=None, access_network_information=None,
        originator_address=None, recipient_address=None,
        originator_sccp_address=None, recipient_sccp_address=None,
        sm_message_type=None, reply_path_requested=None,
        sm_user_data_header=None, sm_service_type=None,
        sms_node=None, sm_discharge_time=None,
        number_of_messages_sent=None, client_address=None,
        data_coding_scheme=None, sms_result=None,
        sm_protocol_id=None, sm_status=None,
        application_port_identifier=None, external_identifier=None,
        sm_device_trigger_indicator=None, mtc_iwf_address=None,
        message_id=None, message_size=None, delivery_report_requested=None,
        user_name=None, subscription_id=None, subscription_id_type=None,
        cause_code=None,
        service_context_id=None, peer=None,
    ))]
    fn rf_acr_interim<'py>(
        &self,
        python: Python<'py>,
        session_id: &str,
        record_number: u32,
        calling_party: Option<&str>,
        called_party: Option<&str>,
        sip_method: Option<&str>,
        role_of_node: Option<&str>,
        node_functionality: Option<&str>,
        ims_charging_identifier: Option<&str>,
        user_session_id: Option<&str>,
        originating_ioi: Option<&str>,
        terminating_ioi: Option<&str>,
        application_server: Option<&str>,
        application_provided_called_party_address: Option<&str>,
        incoming_trunk_group_id: Option<&str>,
        outgoing_trunk_group_id: Option<&str>,
        visited_network_id: Option<&str>,
        access_network_information: Option<&str>,
        originator_address: Option<&str>,
        recipient_address: Option<&str>,
        originator_sccp_address: Option<&str>,
        recipient_sccp_address: Option<&str>,
        sm_message_type: Option<u32>,
        reply_path_requested: Option<u32>,
        sm_user_data_header: Option<Vec<u8>>,
        sm_service_type: Option<u32>,
        sms_node: Option<u32>,
        sm_discharge_time: Option<f64>,
        number_of_messages_sent: Option<u32>,
        client_address: Option<&str>,
        data_coding_scheme: Option<i32>,
        sms_result: Option<u32>,
        sm_protocol_id: Option<Vec<u8>>,
        sm_status: Option<Vec<u8>>,
        application_port_identifier: Option<u32>,
        external_identifier: Option<&str>,
        sm_device_trigger_indicator: Option<u32>,
        mtc_iwf_address: Option<&str>,
        message_id: Option<&str>,
        message_size: Option<u32>,
        delivery_report_requested: Option<bool>,
        user_name: Option<&str>,
        subscription_id: Option<StringOrList>,
        subscription_id_type: Option<StringOrList>,
        cause_code: Option<i32>,
        service_context_id: Option<&str>,
        peer: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let client = match self.pick_peer(&DiameterApplication::Rf, peer) {
            Some(client) => client,
            None => {
                warn!("rf_acr_interim: no Diameter peer connected");
                return crate::script::ready(python, None::<Py<PyDict>>);
            }
        };
        let ims_data = build_ims_data(
            calling_party,
            called_party,
            sip_method,
            role_of_node,
            node_functionality,
            ims_charging_identifier,
            user_session_id,
            originating_ioi,
            terminating_ioi,
            application_server,
            application_provided_called_party_address,
            incoming_trunk_group_id,
            outgoing_trunk_group_id,
            visited_network_id,
            cause_code,
            access_network_information,
        )?;
        let sms_data = build_sms_data(
            originator_address,
            recipient_address,
            originator_sccp_address,
            recipient_sccp_address,
            sm_message_type,
            reply_path_requested,
            sm_user_data_header,
            sm_service_type,
            sms_node,
            sm_discharge_time,
            number_of_messages_sent,
            client_address,
            data_coding_scheme,
            sms_result,
            sm_protocol_id,
            sm_status,
            application_port_identifier,
            external_identifier,
            sm_device_trigger_indicator,
            mtc_iwf_address,
            originating_ioi,
            terminating_ioi,
            user_session_id,
            message_id,
            message_size,
            delivery_report_requested,
        )?;

        let subscription_ids = build_subscribers(subscription_id, subscription_id_type)?;
        let session_id = session_id.to_string();
        let user_name = user_name.map(str::to_string);
        let service_context_id = service_context_id.map(str::to_string);
        let peer_handle = client.peer().clone();

        crate::script::awaitable(python, async move {
            let mut params = AccountingParams::new(AccountingRecordType::InterimRecord);
            params.record_number = record_number;
            params.session_id = Some(session_id.as_str());
            params.user_name = user_name.as_deref();
            params.subscription_ids = &subscription_ids;
            params.ims_data = ims_data.as_ref();
            params.sms_data = sms_data.as_ref();
            params.service_context_id = service_context_id.as_deref();

            match rf::send_acr(&peer_handle, &params).await {
                Ok(answer) => Ok(crate::script::Deferred::build(move |python| {
                    accounting_answer_to_dict(python, answer, Some(session_id.as_str()))
                        .map(|dict| Some(dict.unbind()))
                })),
                Err(error) => {
                    warn!(error = %error, "rf_acr_interim failed");
                    Ok(crate::script::Deferred::none())
                }
            }
        })
    }

    /// Send an Rf ACR-STOP to the CDF.
    ///
    /// `termination_cause` should match the actual termination reason
    /// per RFC 6733 §8.15.  Defaults to 1 (DIAMETER_LOGOUT) for normal
    /// session teardown.  Use 8 (DIAMETER_SESSION_TIMEOUT) for
    /// session-timer expiry, 4 (DIAMETER_ADMINISTRATIVE) for forced
    /// teardown.
    ///
    /// **Awaitable** — returns a coroutine, so `await` it. The request runs on
    /// tokio rather than on the calling thread, which for an `async def` handler
    /// is the asyncio driver its whole loop shares.
    #[pyo3(signature = (
        session_id, record_number,
        *,
        termination_cause=1,
        calling_party=None, called_party=None, sip_method=None,
        role_of_node=None, node_functionality=None,
        ims_charging_identifier=None, user_session_id=None,
        originating_ioi=None, terminating_ioi=None,
        application_server=None, application_provided_called_party_address=None,
        incoming_trunk_group_id=None, outgoing_trunk_group_id=None,
        visited_network_id=None, access_network_information=None,
        originator_address=None, recipient_address=None,
        originator_sccp_address=None, recipient_sccp_address=None,
        sm_message_type=None, reply_path_requested=None,
        sm_user_data_header=None, sm_service_type=None,
        sms_node=None, sm_discharge_time=None,
        number_of_messages_sent=None, client_address=None,
        data_coding_scheme=None, sms_result=None,
        sm_protocol_id=None, sm_status=None,
        application_port_identifier=None, external_identifier=None,
        sm_device_trigger_indicator=None, mtc_iwf_address=None,
        message_id=None, message_size=None, delivery_report_requested=None,
        user_name=None, subscription_id=None, subscription_id_type=None,
        cause_code=None,
        service_context_id=None, peer=None,
    ))]
    fn rf_acr_stop<'py>(
        &self,
        python: Python<'py>,
        session_id: &str,
        record_number: u32,
        termination_cause: u32,
        calling_party: Option<&str>,
        called_party: Option<&str>,
        sip_method: Option<&str>,
        role_of_node: Option<&str>,
        node_functionality: Option<&str>,
        ims_charging_identifier: Option<&str>,
        user_session_id: Option<&str>,
        originating_ioi: Option<&str>,
        terminating_ioi: Option<&str>,
        application_server: Option<&str>,
        application_provided_called_party_address: Option<&str>,
        incoming_trunk_group_id: Option<&str>,
        outgoing_trunk_group_id: Option<&str>,
        visited_network_id: Option<&str>,
        access_network_information: Option<&str>,
        originator_address: Option<&str>,
        recipient_address: Option<&str>,
        originator_sccp_address: Option<&str>,
        recipient_sccp_address: Option<&str>,
        sm_message_type: Option<u32>,
        reply_path_requested: Option<u32>,
        sm_user_data_header: Option<Vec<u8>>,
        sm_service_type: Option<u32>,
        sms_node: Option<u32>,
        sm_discharge_time: Option<f64>,
        number_of_messages_sent: Option<u32>,
        client_address: Option<&str>,
        data_coding_scheme: Option<i32>,
        sms_result: Option<u32>,
        sm_protocol_id: Option<Vec<u8>>,
        sm_status: Option<Vec<u8>>,
        application_port_identifier: Option<u32>,
        external_identifier: Option<&str>,
        sm_device_trigger_indicator: Option<u32>,
        mtc_iwf_address: Option<&str>,
        message_id: Option<&str>,
        message_size: Option<u32>,
        delivery_report_requested: Option<bool>,
        user_name: Option<&str>,
        subscription_id: Option<StringOrList>,
        subscription_id_type: Option<StringOrList>,
        cause_code: Option<i32>,
        service_context_id: Option<&str>,
        peer: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let client = match self.pick_peer(&DiameterApplication::Rf, peer) {
            Some(client) => client,
            None => {
                warn!("rf_acr_stop: no Diameter peer connected");
                return crate::script::ready(python, None::<Py<PyDict>>);
            }
        };
        let ims_data = build_ims_data(
            calling_party,
            called_party,
            sip_method,
            role_of_node,
            node_functionality,
            ims_charging_identifier,
            user_session_id,
            originating_ioi,
            terminating_ioi,
            application_server,
            application_provided_called_party_address,
            incoming_trunk_group_id,
            outgoing_trunk_group_id,
            visited_network_id,
            cause_code,
            access_network_information,
        )?;
        let sms_data = build_sms_data(
            originator_address,
            recipient_address,
            originator_sccp_address,
            recipient_sccp_address,
            sm_message_type,
            reply_path_requested,
            sm_user_data_header,
            sm_service_type,
            sms_node,
            sm_discharge_time,
            number_of_messages_sent,
            client_address,
            data_coding_scheme,
            sms_result,
            sm_protocol_id,
            sm_status,
            application_port_identifier,
            external_identifier,
            sm_device_trigger_indicator,
            mtc_iwf_address,
            originating_ioi,
            terminating_ioi,
            user_session_id,
            message_id,
            message_size,
            delivery_report_requested,
        )?;

        let subscription_ids = build_subscribers(subscription_id, subscription_id_type)?;
        let session_id = session_id.to_string();
        let user_name = user_name.map(str::to_string);
        let service_context_id = service_context_id.map(str::to_string);
        let peer_handle = client.peer().clone();

        crate::script::awaitable(python, async move {
            let mut params = AccountingParams::new(AccountingRecordType::StopRecord);
            params.record_number = record_number;
            params.session_id = Some(session_id.as_str());
            params.user_name = user_name.as_deref();
            params.subscription_ids = &subscription_ids;
            params.ims_data = ims_data.as_ref();
            params.sms_data = sms_data.as_ref();
            params.service_context_id = service_context_id.as_deref();
            params.termination_cause = Some(termination_cause);

            match rf::send_acr(&peer_handle, &params).await {
                Ok(answer) => Ok(crate::script::Deferred::build(move |python| {
                    accounting_answer_to_dict(python, answer, Some(session_id.as_str()))
                        .map(|dict| Some(dict.unbind()))
                })),
                Err(error) => {
                    warn!(error = %error, "rf_acr_stop failed");
                    Ok(crate::script::Deferred::none())
                }
            }
        })
    }

    /// Send an Rf ACR-EVENT to the CDF.
    ///
    /// Used for one-shot accounting (REGISTER, MESSAGE, SUBSCRIBE, …).
    /// Record-Number is fixed at 0 per RFC 6733 §9.8.3.
    ///
    /// **Awaitable** — returns a coroutine, so `await` it. The request runs on
    /// tokio rather than on the calling thread, which for an `async def` handler
    /// is the asyncio driver its whole loop shares.
    #[pyo3(signature = (
        *,
        calling_party=None, called_party=None, sip_method=None,
        role_of_node=None, node_functionality=None,
        ims_charging_identifier=None, user_session_id=None,
        originating_ioi=None, terminating_ioi=None,
        application_server=None, application_provided_called_party_address=None,
        incoming_trunk_group_id=None, outgoing_trunk_group_id=None,
        visited_network_id=None, access_network_information=None,
        originator_address=None, recipient_address=None,
        originator_sccp_address=None, recipient_sccp_address=None,
        sm_message_type=None, reply_path_requested=None,
        sm_user_data_header=None, sm_service_type=None,
        sms_node=None, sm_discharge_time=None,
        number_of_messages_sent=None, client_address=None,
        data_coding_scheme=None, sms_result=None,
        sm_protocol_id=None, sm_status=None,
        application_port_identifier=None, external_identifier=None,
        sm_device_trigger_indicator=None, mtc_iwf_address=None,
        message_id=None, message_size=None, delivery_report_requested=None,
        user_name=None, subscription_id=None, subscription_id_type=None,
        cause_code=None,
        service_context_id=None, peer=None,
    ))]
    fn rf_acr_event<'py>(
        &self,
        python: Python<'py>,
        calling_party: Option<&str>,
        called_party: Option<&str>,
        sip_method: Option<&str>,
        role_of_node: Option<&str>,
        node_functionality: Option<&str>,
        ims_charging_identifier: Option<&str>,
        user_session_id: Option<&str>,
        originating_ioi: Option<&str>,
        terminating_ioi: Option<&str>,
        application_server: Option<&str>,
        application_provided_called_party_address: Option<&str>,
        incoming_trunk_group_id: Option<&str>,
        outgoing_trunk_group_id: Option<&str>,
        visited_network_id: Option<&str>,
        access_network_information: Option<&str>,
        originator_address: Option<&str>,
        recipient_address: Option<&str>,
        originator_sccp_address: Option<&str>,
        recipient_sccp_address: Option<&str>,
        sm_message_type: Option<u32>,
        reply_path_requested: Option<u32>,
        sm_user_data_header: Option<Vec<u8>>,
        sm_service_type: Option<u32>,
        sms_node: Option<u32>,
        sm_discharge_time: Option<f64>,
        number_of_messages_sent: Option<u32>,
        client_address: Option<&str>,
        data_coding_scheme: Option<i32>,
        sms_result: Option<u32>,
        sm_protocol_id: Option<Vec<u8>>,
        sm_status: Option<Vec<u8>>,
        application_port_identifier: Option<u32>,
        external_identifier: Option<&str>,
        sm_device_trigger_indicator: Option<u32>,
        mtc_iwf_address: Option<&str>,
        message_id: Option<&str>,
        message_size: Option<u32>,
        delivery_report_requested: Option<bool>,
        user_name: Option<&str>,
        subscription_id: Option<StringOrList>,
        subscription_id_type: Option<StringOrList>,
        cause_code: Option<i32>,
        service_context_id: Option<&str>,
        peer: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let client = match self.pick_peer(&DiameterApplication::Rf, peer) {
            Some(client) => client,
            None => {
                warn!("rf_acr_event: no Diameter peer connected");
                return crate::script::ready(python, None::<Py<PyDict>>);
            }
        };
        let ims_data = build_ims_data(
            calling_party,
            called_party,
            sip_method,
            role_of_node,
            node_functionality,
            ims_charging_identifier,
            user_session_id,
            originating_ioi,
            terminating_ioi,
            application_server,
            application_provided_called_party_address,
            incoming_trunk_group_id,
            outgoing_trunk_group_id,
            visited_network_id,
            cause_code,
            access_network_information,
        )?;
        let sms_data = build_sms_data(
            originator_address,
            recipient_address,
            originator_sccp_address,
            recipient_sccp_address,
            sm_message_type,
            reply_path_requested,
            sm_user_data_header,
            sm_service_type,
            sms_node,
            sm_discharge_time,
            number_of_messages_sent,
            client_address,
            data_coding_scheme,
            sms_result,
            sm_protocol_id,
            sm_status,
            application_port_identifier,
            external_identifier,
            sm_device_trigger_indicator,
            mtc_iwf_address,
            originating_ioi,
            terminating_ioi,
            user_session_id,
            message_id,
            message_size,
            delivery_report_requested,
        )?;

        let subscription_ids = build_subscribers(subscription_id, subscription_id_type)?;
        let user_name = user_name.map(str::to_string);
        let service_context_id = service_context_id.map(str::to_string);
        let peer_handle = client.peer().clone();

        crate::script::awaitable(python, async move {
            let mut params = AccountingParams::new(AccountingRecordType::EventRecord);
            params.user_name = user_name.as_deref();
            params.subscription_ids = &subscription_ids;
            params.ims_data = ims_data.as_ref();
            params.sms_data = sms_data.as_ref();
            params.service_context_id = service_context_id.as_deref();

            match rf::send_acr(&peer_handle, &params).await {
                Ok(answer) => Ok(crate::script::Deferred::build(move |python| {
                    accounting_answer_to_dict(python, answer, None).map(|dict| Some(dict.unbind()))
                })),
                Err(error) => {
                    warn!(error = %error, "rf_acr_event failed");
                    Ok(crate::script::Deferred::none())
                }
            }
        })
    }

    /// Open a Ro credit-control session held by siphon (RFC 8506, TS 32.299)
    /// and return a ``RoSession`` handle. Any number may be open at once — one
    /// per conference leg, per forwarded leg, per CAMEL dialogue — each with
    /// its own Session-Id, Subscription-Id, Service-Context-Id and
    /// IMS-Information. siphon runs the session: re-authorization at the grant
    /// less its Time-Quota-Threshold or at its Validity-Time, the OCS's RAR and
    /// ASR, Final-Unit-Indication, Tx timer and Credit-Control-Failure-Handling
    /// with failover to another ``ro`` peer (RFC 8506 §5.7).
    ///
    /// ``call_id`` binds it to a live B2BUA call (SIP Call-ID): it ends with
    /// the call and credit exhaustion disconnects the call. ``RoSession.bind``
    /// does the same later (reserve, then ``b2bua.originate``, then bind).
    /// ``metering="external"`` is for an owner whose network element counts
    /// the time (an SCP): no timer, ``RoSession.report(used_total)`` sends the
    /// difference to the last report. ``additional_subscription_ids`` is a
    /// list of ``(id, type)`` pairs sent as further Subscription-Id AVPs (the
    /// IMSI next to the MSISDN). ``vcs_information`` is a dict of
    /// VCS-Information members (TS 32.276, a Proxy Function's record):
    /// ``bearer_capability``, ``network_call_reference_number``,
    /// ``msc_address``, ``bearer_service``, ``teleservice``,
    /// ``isup_location_number``, ``vlr_number`` (bytes, or a hex string),
    /// ``forwarding_pending`` (0/1), ``isup_cause_location``,
    /// ``isup_cause_value``, ``isup_cause_diagnostics``, ``start_time``,
    /// ``start_of_charging``, ``stop_time`` (Unix seconds),
    /// ``ps_free_format_data``. ``key`` files the session for
    /// ``diameter.ro_find(key)``. ``on_event(session, event)`` is called when
    /// siphon ends the session or the OCS aborts it or asks an external one to
    /// report (``event["event"]`` is ``released`` / ``aborted`` /
    /// ``reauthorize``). Defaults come from the ``ro:`` block; with Ro not
    /// enabled the handle is ``authorized`` with no session.
    #[pyo3(signature = (
        subscription_id, *, subscription_id_type=None,
        additional_subscription_ids=None, key=None, call_id=None,
        metering="local", charge_from=None, on_event=None, vcs_information=None,
        service_context_id=None, requested_seconds=None,
        rating_group=None, service_identifier=None,
        calling_party=None, called_party=None,
        role_of_node=None, node_functionality=None,
        ims_charging_identifier=None, user_session_id=None,
        originating_ioi=None, terminating_ioi=None,
        application_server=None, application_provided_called_party_address=None,
        incoming_trunk_group_id=None, outgoing_trunk_group_id=None,
        visited_network_id=None, access_network_information=None,
    ))]
    #[allow(clippy::too_many_arguments)]
    fn ro_session<'py>(
        &self,
        python: Python<'py>,
        subscription_id: &str,
        subscription_id_type: Option<&str>,
        additional_subscription_ids: Option<Vec<(String, Option<String>)>>,
        key: Option<String>,
        call_id: Option<String>,
        metering: &str,
        charge_from: Option<&str>,
        on_event: Option<Py<PyAny>>,
        vcs_information: Option<&Bound<'_, pyo3::types::PyDict>>,
        service_context_id: Option<String>,
        requested_seconds: Option<u32>,
        rating_group: Option<u32>,
        service_identifier: Option<u32>,
        calling_party: Option<&str>,
        called_party: Option<&str>,
        role_of_node: Option<&str>,
        node_functionality: Option<&str>,
        ims_charging_identifier: Option<&str>,
        user_session_id: Option<&str>,
        originating_ioi: Option<&str>,
        terminating_ioi: Option<&str>,
        application_server: Option<&str>,
        application_provided_called_party_address: Option<&str>,
        incoming_trunk_group_id: Option<&str>,
        outgoing_trunk_group_id: Option<&str>,
        visited_network_id: Option<&str>,
        access_network_information: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        use crate::diameter::ro_service::{ChargeFrom, Metering};
        let subscriber = build_subscriber(subscription_id, subscription_id_type)?;
        let ims_data = build_ims_data(
            calling_party,
            called_party,
            None,
            role_of_node,
            node_functionality,
            ims_charging_identifier,
            user_session_id,
            originating_ioi,
            terminating_ioi,
            application_server,
            application_provided_called_party_address,
            incoming_trunk_group_id,
            outgoing_trunk_group_id,
            visited_network_id,
            None,
            access_network_information,
        )?;
        let additional_subscribers = additional_subscription_ids
            .unwrap_or_default()
            .iter()
            .map(|(id, id_type)| build_subscriber(id, id_type.as_deref()))
            .collect::<PyResult<Vec<_>>>()?;
        let vcs_data = vcs_information
            .map(super::ro_session::vcs_from_dict)
            .transpose()?;
        let metering = match metering.trim().to_ascii_lowercase().as_str() {
            "local" => Metering::Local,
            "external" => Metering::External,
            other => {
                return Err(pyo3::exceptions::PyValueError::new_err(format!(
                    "diameter.ro_session: metering must be \"local\" or \"external\", not {other:?}"
                )))
            }
        };
        let charge_from = match charge_from.map(|value| value.trim().to_ascii_lowercase()) {
            None => None,
            Some(value) if value == "answer" => Some(ChargeFrom::Answer),
            Some(value) if value == "invite" => Some(ChargeFrom::Invite),
            Some(other) => {
                return Err(pyo3::exceptions::PyValueError::new_err(format!(
                "diameter.ro_session: charge_from must be \"answer\" or \"invite\", not {other:?}"
            )))
            }
        };
        let event_hook = match on_event {
            Some(handler) => {
                let is_async = python
                    .import("asyncio")?
                    .call_method1("iscoroutinefunction", (handler.bind(python),))?
                    .is_truthy()?;
                Some(super::ro_session::event_hook(handler, is_async))
            }
            None => None,
        };
        let request = super::ro_session::OpenRequest {
            subscriber,
            additional_subscribers,
            vcs_data,
            ims_data,
            service_context_id,
            requested_seconds,
            rating_group,
            service_identifier,
            metering,
            charge_from,
            key,
            call_id,
            event_hook,
        };
        crate::script::awaitable(
            python,
            async move { super::ro_session::open(request).await },
        )
    }

    /// The open ``RoSession`` filed under ``key`` by ``diameter.ro_session``,
    /// or None.
    fn ro_find(&self, key: &str) -> Option<super::ro_session::PyRoSession> {
        super::ro_session::find(key)
    }

    /// Send a Ro CCR-INITIAL (open a Credit-Control session, RFC 8506 / TS
    /// 32.299). Returns ``{result_code, session_id, request_number,
    /// granted_time, validity_time, final_unit_action}`` or ``None`` when no
    /// OCS peer is connected. For SCUR the script threads the returned
    /// ``session_id`` through :meth:`ro_ccr_update` / :meth:`ro_ccr_terminate`.
    #[pyo3(signature = (
        subscription_id, *, subscription_id_type=None,
        service_context_id=None, requested_seconds=None,
        rating_group=None, service_identifier=None,
        calling_party=None, called_party=None, sip_method=None,
        role_of_node=None, node_functionality=None,
        ims_charging_identifier=None, user_session_id=None,
        originating_ioi=None, terminating_ioi=None,
        application_server=None, application_provided_called_party_address=None,
        incoming_trunk_group_id=None, outgoing_trunk_group_id=None,
        visited_network_id=None, cause_code=None, peer=None,
    ))]
    #[allow(clippy::too_many_arguments)]
    fn ro_ccr_initial<'py>(
        &self,
        python: Python<'py>,
        subscription_id: &str,
        subscription_id_type: Option<&str>,
        service_context_id: Option<&str>,
        requested_seconds: Option<u32>,
        rating_group: Option<u32>,
        service_identifier: Option<u32>,
        calling_party: Option<&str>,
        called_party: Option<&str>,
        sip_method: Option<&str>,
        role_of_node: Option<&str>,
        node_functionality: Option<&str>,
        ims_charging_identifier: Option<&str>,
        user_session_id: Option<&str>,
        originating_ioi: Option<&str>,
        terminating_ioi: Option<&str>,
        application_server: Option<&str>,
        application_provided_called_party_address: Option<&str>,
        incoming_trunk_group_id: Option<&str>,
        outgoing_trunk_group_id: Option<&str>,
        visited_network_id: Option<&str>,
        cause_code: Option<i32>,
        peer: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        // Build owned inputs up front, then `await` the OCS round-trip off the
        // Python worker thread (a slow OCS must not pin the driver): the script
        // does `await diameter.ro_ccr_initial(...)`.
        let subscriber = build_subscriber(subscription_id, subscription_id_type)?;
        let ims_data = build_ims_data(
            calling_party,
            called_party,
            sip_method,
            role_of_node,
            node_functionality,
            ims_charging_identifier,
            user_session_id,
            originating_ioi,
            terminating_ioi,
            application_server,
            application_provided_called_party_address,
            incoming_trunk_group_id,
            outgoing_trunk_group_id,
            visited_network_id,
            cause_code,
            None,
        )?;
        let requested = time_service_unit(requested_seconds);
        let service_context_id = service_context_id
            .unwrap_or(SERVICE_CONTEXT_ID_IMS)
            .to_string();
        let client = self.pick_peer(&DiameterApplication::Ro, peer);
        crate::script::awaitable(python, async move {
            let Some(client) = client else {
                warn!("ro_ccr_initial: no Diameter peer connected");
                return Ok(crate::script::Deferred::none());
            };
            let params = CreditControlParams {
                request_type: CcRequestType::Initial,
                request_number: 0,
                subscriber: &subscriber,
                service_context_id: &service_context_id,
                session_id: None,
                ims_data: ims_data.as_ref(),
                sms_data: None,
                requested_units: requested.as_ref(),
                used_units: None,
                rating_group,
                service_identifier,
                requested_action: None,
                multiple_services_indicator: true,
                additional_subscribers: &[],
                vcs_data: None,
            };
            match ro::send_ccr(client.peer(), &params).await {
                Ok(answer) => Ok(crate::script::Deferred::build(move |py| {
                    Ok(credit_control_answer_to_dict(py, answer)?
                        .into_any()
                        .unbind())
                })),
                Err(error) => {
                    warn!(error = %error, "ro_ccr_initial failed");
                    Ok(crate::script::Deferred::none())
                }
            }
        })
    }

    /// Send a Ro CCR-UPDATE for an existing session. `request_number` MUST be a
    /// strictly increasing integer scoped to `session_id` (RFC 8506 §8.2).
    #[pyo3(signature = (
        subscription_id, session_id, request_number, *,
        subscription_id_type=None, service_context_id=None,
        used_seconds=None, requested_seconds=None,
        rating_group=None, service_identifier=None, peer=None,
    ))]
    #[allow(clippy::too_many_arguments)]
    fn ro_ccr_update<'py>(
        &self,
        python: Python<'py>,
        subscription_id: &str,
        session_id: &str,
        request_number: u32,
        subscription_id_type: Option<&str>,
        service_context_id: Option<&str>,
        used_seconds: Option<u32>,
        requested_seconds: Option<u32>,
        rating_group: Option<u32>,
        service_identifier: Option<u32>,
        peer: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        self.ro_ccr_continuation(
            python,
            CcRequestType::Update,
            subscription_id,
            subscription_id_type,
            session_id,
            request_number,
            service_context_id,
            used_seconds,
            requested_seconds,
            rating_group,
            service_identifier,
            peer,
        )
    }

    /// Send a Ro CCR-TERMINATION closing a session and reporting final usage.
    #[pyo3(signature = (
        subscription_id, session_id, request_number, *,
        subscription_id_type=None, service_context_id=None,
        used_seconds=None, rating_group=None, service_identifier=None, peer=None,
    ))]
    #[allow(clippy::too_many_arguments)]
    fn ro_ccr_terminate<'py>(
        &self,
        python: Python<'py>,
        subscription_id: &str,
        session_id: &str,
        request_number: u32,
        subscription_id_type: Option<&str>,
        service_context_id: Option<&str>,
        used_seconds: Option<u32>,
        rating_group: Option<u32>,
        service_identifier: Option<u32>,
        peer: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        self.ro_ccr_continuation(
            python,
            CcRequestType::Termination,
            subscription_id,
            subscription_id_type,
            session_id,
            request_number,
            service_context_id,
            used_seconds,
            None,
            rating_group,
            service_identifier,
            peer,
        )
    }

    /// Send a one-shot Ro CCR-EVENT (IEC — SMS/RCS DIRECT_DEBITING). No session
    /// is opened; the answer's ``result_code`` is 2001 when debited.
    #[pyo3(signature = (
        subscription_id, *, subscription_id_type=None,
        service_context_id=None, requested_action=None,
        calling_party=None, called_party=None, node_functionality=None,
        user_session_id=None,
        originator_address=None, recipient_address=None,
        sm_message_type=None, sm_service_type=None,
        sms_node=None, data_coding_scheme=None, peer=None,
    ))]
    #[allow(clippy::too_many_arguments)]
    fn ro_ccr_event<'py>(
        &self,
        python: Python<'py>,
        subscription_id: &str,
        subscription_id_type: Option<&str>,
        service_context_id: Option<&str>,
        requested_action: Option<u32>,
        calling_party: Option<&str>,
        called_party: Option<&str>,
        node_functionality: Option<&str>,
        user_session_id: Option<&str>,
        originator_address: Option<&str>,
        recipient_address: Option<&str>,
        sm_message_type: Option<u32>,
        sm_service_type: Option<u32>,
        sms_node: Option<u32>,
        data_coding_scheme: Option<i32>,
        peer: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        // Build owned inputs up front, then `await` the OCS round-trip
        // (`await diameter.ro_ccr_event(...)`).
        let subscriber = build_subscriber(subscription_id, subscription_id_type)?;
        let ims_data = build_ims_data(
            calling_party,
            called_party,
            None,
            None,
            node_functionality,
            None,
            user_session_id,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        )?;
        let sms_data = build_sms_data(
            originator_address,
            recipient_address,
            None,
            None,
            sm_message_type,
            None,
            None,
            sm_service_type,
            sms_node,
            None,
            None,
            None,
            data_coding_scheme,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            user_session_id,
            None,
            None,
            None,
        )?;
        let service_context_id = service_context_id
            .unwrap_or(SERVICE_CONTEXT_ID_IMS)
            .to_string();
        let requested_action = requested_action.unwrap_or(REQUESTED_ACTION_DIRECT_DEBITING);
        let client = self.pick_peer(&DiameterApplication::Ro, peer);
        crate::script::awaitable(python, async move {
            let Some(client) = client else {
                warn!("ro_ccr_event: no Diameter peer connected");
                return Ok(crate::script::Deferred::none());
            };
            let params = CreditControlParams {
                request_type: CcRequestType::Event,
                request_number: 0,
                subscriber: &subscriber,
                service_context_id: &service_context_id,
                session_id: None,
                ims_data: ims_data.as_ref(),
                sms_data: sms_data.as_ref(),
                requested_units: None,
                used_units: None,
                rating_group: None,
                service_identifier: None,
                requested_action: Some(requested_action),
                multiple_services_indicator: false,
                additional_subscribers: &[],
                vcs_data: None,
            };
            match ro::send_ccr(client.peer(), &params).await {
                Ok(answer) => Ok(crate::script::Deferred::build(move |py| {
                    Ok(credit_control_answer_to_dict(py, answer)?
                        .into_any()
                        .unbind())
                })),
                Err(error) => {
                    warn!(error = %error, "ro_ccr_event failed");
                    Ok(crate::script::Deferred::none())
                }
            }
        })
    }
}

impl PyDiameter {
    /// Shared body for CCR-UPDATE / CCR-TERMINATION (both continue an existing
    /// session with the same Session-Id and an increasing request number).
    #[allow(clippy::too_many_arguments)]
    fn ro_ccr_continuation<'py>(
        &self,
        python: Python<'py>,
        request_type: CcRequestType,
        subscription_id: &str,
        subscription_id_type: Option<&str>,
        session_id: &str,
        request_number: u32,
        service_context_id: Option<&str>,
        used_seconds: Option<u32>,
        requested_seconds: Option<u32>,
        rating_group: Option<u32>,
        service_identifier: Option<u32>,
        peer: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        // Build owned inputs up front, then `await` the OCS round-trip off the
        // Python worker thread (`await diameter.ro_ccr_update(...)`).
        let subscriber = build_subscriber(subscription_id, subscription_id_type)?;
        let session_id = session_id.to_string();
        let service_context_id = service_context_id
            .unwrap_or(SERVICE_CONTEXT_ID_IMS)
            .to_string();
        let used = time_service_unit(used_seconds);
        let requested = time_service_unit(requested_seconds);
        let client = self.pick_peer(&DiameterApplication::Ro, peer);
        crate::script::awaitable(python, async move {
            let Some(client) = client else {
                warn!("ro_ccr: no Diameter peer connected");
                return Ok(crate::script::Deferred::none());
            };
            let params = CreditControlParams {
                request_type,
                request_number,
                subscriber: &subscriber,
                service_context_id: &service_context_id,
                session_id: Some(&session_id),
                ims_data: None,
                sms_data: None,
                requested_units: requested.as_ref(),
                used_units: used.as_ref(),
                rating_group,
                service_identifier,
                requested_action: None,
                multiple_services_indicator: false,
                additional_subscribers: &[],
                vcs_data: None,
            };
            match ro::send_ccr(client.peer(), &params).await {
                Ok(answer) => Ok(crate::script::Deferred::build(move |py| {
                    Ok(credit_control_answer_to_dict(py, answer)?
                        .into_any()
                        .unbind())
                })),
                Err(error) => {
                    warn!(error = %error, "ro_ccr continuation failed");
                    Ok(crate::script::Deferred::none())
                }
            }
        })
    }
}

fn decode_avps_to_pydict<'py>(
    python: Python<'py>,
    value: &serde_json::Value,
) -> PyResult<Bound<'py, PyDict>> {
    let dict = PyDict::new(python);
    if let Some(map) = value.as_object() {
        for (name, child) in map {
            let key = avp_name_to_snake(name);
            let py_value = json_to_py(python, child)?;
            dict.set_item(key, py_value)?;
        }
    }
    Ok(dict)
}

/// Translate a Title-Kebab AVP name to snake_case for Python.
fn avp_name_to_snake(name: &str) -> String {
    name.chars()
        .map(|c| match c {
            '-' => '_',
            ch => ch.to_ascii_lowercase(),
        })
        .collect()
}

pub(crate) fn json_to_py<'py>(
    python: Python<'py>,
    value: &serde_json::Value,
) -> PyResult<Py<PyAny>> {
    Ok(match value {
        serde_json::Value::Null => python.None(),
        serde_json::Value::Bool(b) => b
            .into_pyobject(python)
            .map(|v| v.to_owned().into_any().unbind())
            .unwrap_or_else(|_| python.None()),
        serde_json::Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                u.into_pyobject(python)
                    .map(|v| v.into_any().unbind())
                    .unwrap_or_else(|_| python.None())
            } else if let Some(i) = n.as_i64() {
                i.into_pyobject(python)
                    .map(|v| v.into_any().unbind())
                    .unwrap_or_else(|_| python.None())
            } else if let Some(f) = n.as_f64() {
                f.into_pyobject(python)
                    .map(|v| v.into_any().unbind())
                    .unwrap_or_else(|_| python.None())
            } else {
                python.None()
            }
        }
        serde_json::Value::String(s) => s
            .as_str()
            .into_pyobject(python)
            .map(|v| v.into_any().unbind())
            .unwrap_or_else(|_| python.None()),
        serde_json::Value::Array(items) => {
            let list = pyo3::types::PyList::empty(python);
            for item in items {
                list.append(json_to_py(python, item)?)?;
            }
            list.into_any().unbind()
        }
        serde_json::Value::Object(_) => decode_avps_to_pydict(python, value)?.into_any().unbind(),
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::super::diameter_kwargs::encode_kwarg_avp;
    use super::*;
    use crate::diameter::DiameterManager;

    #[test]
    fn empty_manager_no_peers() {
        let manager = Arc::new(DiameterManager::new());
        let py_diameter = PyDiameter::new(manager);
        assert_eq!(py_diameter.peer_count(), 0);
        assert!(!py_diameter.is_connected("hss1"));
    }

    #[test]
    fn connected_after_register() {
        let manager = Arc::new(DiameterManager::new());

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        runtime.block_on(async {
            let config = crate::diameter::peer::PeerConfig {
                host: "hss1.example.com".to_string(),
                port: 3868,
                origin_host: "siphon.example.com".to_string(),
                origin_realm: "example.com".to_string(),
                destination_host: None,
                destination_realm: "example.com".to_string(),
                local_ip: "10.0.0.1".parse().unwrap(),
                application_ids: vec![],
                watchdog_interval: 30,
                reconnect_delay: 5,
                source_address: None,
                lifecycle: Default::default(),
                product_name: "SIPhon".to_string(),
                firmware_revision: 100,
            };

            let (write_tx, _write_rx) = tokio::sync::mpsc::channel(1);
            let peer = Arc::new(crate::diameter::peer::DiameterPeer::new_for_test(
                config, write_tx,
            ));
            let client = Arc::new(crate::diameter::DiameterClient::new(peer));
            manager.register("hss1".to_string(), client);
        });

        let py_diameter = PyDiameter::new(manager);
        assert_eq!(py_diameter.peer_count(), 1);
        assert!(py_diameter.is_connected("hss1"));
        assert!(!py_diameter.is_connected("hss2"));
    }

    /// Drive one of the namespace's coroutines to its result.
    ///
    /// Every method here now hands back an awaitable, so "returns None with no
    /// peer" is only true once the coroutine has run — which is a stronger
    /// assertion than the old direct return, and the reason these tests await
    /// rather than inspect the object.
    fn resolve<'py>(python: Python<'py>, coroutine: Bound<'py, PyAny>) -> Bound<'py, PyAny> {
        python
            .import("asyncio")
            .expect("asyncio")
            .call_method1("run", (coroutine,))
            .expect("coroutine resolves")
    }

    #[test]
    fn cx_uar_returns_none_without_peer() {
        pyo3::Python::initialize();
        let manager = Arc::new(DiameterManager::new());
        let py_diameter = PyDiameter::new(manager);
        pyo3::Python::attach(|python| {
            let result = py_diameter
                .cx_uar(python, "sip:alice@example.com", None, None, None)
                .unwrap();
            assert!(resolve(python, result).is_none());
        });
    }

    #[test]
    fn cx_uar_with_user_auth_type_returns_none_without_peer() {
        pyo3::Python::initialize();
        let manager = Arc::new(DiameterManager::new());
        let py_diameter = PyDiameter::new(manager);
        pyo3::Python::attach(|python| {
            let result = py_diameter
                .cx_uar(python, "sip:alice@example.com", None, Some(0), None)
                .unwrap();
            assert!(resolve(python, result).is_none());
        });
    }

    /// `s6c_rsr` from Python: the two keywords are optional, and arguments
    /// that name nothing the interface defines raise before a peer is looked
    /// for, so a script learns of them with no HSS connected.
    #[test]
    fn s6c_rsr_takes_a_node_and_a_diagnostic_and_refuses_what_it_cannot_send() {
        pyo3::Python::initialize();
        let manager = Arc::new(DiameterManager::new());
        pyo3::Python::attach(|python| {
            let diameter = Py::new(python, PyDiameter::new(manager)).unwrap();
            let diameter = diameter.bind(python);
            let call = |outcome: u32, keywords: &[(&str, Py<PyAny>)]| {
                let dict = PyDict::new(python);
                for (name, value) in keywords {
                    dict.set_item(name, value).unwrap();
                }
                diameter.call_method(
                    "s6c_rsr",
                    ("001010000000001", "441632960000", outcome),
                    Some(&dict),
                )
            };
            let text = |value: &str| value.into_pyobject(python).unwrap().into_any().unbind();
            let number = |value: u32| value.into_pyobject(python).unwrap().into_any().unbind();

            // No HSS connected: accepted arguments resolve to None.
            assert!(resolve(python, call(0, &[]).unwrap()).is_none());
            assert!(resolve(
                python,
                call(
                    1,
                    &[
                        ("node", text("sgsn")),
                        ("absent_user_diagnostic", number(6))
                    ]
                )
                .unwrap()
            )
            .is_none());

            for (outcome, keywords, expected) in [
                (3, vec![], "invalid delivery_outcome: 3"),
                (0, vec![("node", text("smsf"))], "invalid node: \"smsf\""),
                (
                    0,
                    vec![("absent_user_diagnostic", number(1))],
                    "absent_user_diagnostic is only sent with delivery_outcome 1",
                ),
            ] {
                let error = call(outcome, &keywords).expect_err(expected);
                assert!(error.is_instance_of::<pyo3::exceptions::PyValueError>(python));
                assert!(error.to_string().contains(expected), "{error}");
            }
        });
    }

    #[test]
    fn cx_sar_returns_none_without_peer() {
        pyo3::Python::initialize();
        let manager = Arc::new(DiameterManager::new());
        let py_diameter = PyDiameter::new(manager);
        pyo3::Python::attach(|python| {
            let result = py_diameter
                .cx_sar(
                    python,
                    "sip:alice@example.com",
                    None,
                    1,
                    None,
                    false,
                    false,
                    None,
                    None,
                    false,
                    false,
                    None,
                )
                .unwrap();
            assert!(resolve(python, result).is_none());
        });
    }

    #[test]
    fn cx_sar_rejects_malformed_restoration_arguments_without_peer() {
        use pyo3::types::{PyDict, PyList};
        pyo3::Python::initialize();
        let manager = Arc::new(DiameterManager::new());
        let py_diameter = PyDiameter::new(manager);
        pyo3::Python::attach(|python| {
            // No Restoration-Info entry: 1*{ Restoration-Info } is required.
            let restoration = PyDict::new(python);
            restoration
                .set_item("user_name", "alice@example.com")
                .unwrap();
            restoration
                .set_item("restoration_info", PyList::empty(python))
                .unwrap();
            let error = py_diameter
                .cx_sar(
                    python,
                    "sip:alice@example.com",
                    Some("sip:scscf.example.com"),
                    1,
                    None,
                    false,
                    true,
                    Some(restoration.as_any()),
                    None,
                    false,
                    false,
                    None,
                )
                .err()
                .unwrap();
            assert!(error.is_instance_of::<pyo3::exceptions::PyValueError>(python));

            // Failed-PCSCF with neither an FQDN nor an address.
            let failed = PyDict::new(python);
            let error = py_diameter
                .cx_sar(
                    python,
                    "sip:alice@example.com",
                    None,
                    1,
                    None,
                    false,
                    false,
                    None,
                    None,
                    true,
                    true,
                    Some(failed.as_any()),
                )
                .err()
                .unwrap();
            assert!(error.is_instance_of::<pyo3::exceptions::PyValueError>(python));
        });
    }

    #[test]
    fn cx_lir_returns_none_without_peer() {
        pyo3::Python::initialize();
        let manager = Arc::new(DiameterManager::new());
        let py_diameter = PyDiameter::new(manager);
        pyo3::Python::attach(|python| {
            let result = py_diameter
                .cx_lir(python, "sip:alice@example.com", Some(2))
                .unwrap();
            assert!(resolve(python, result).is_none());
        });
    }

    #[test]
    fn parse_media_components_full_shape() {
        use pyo3::types::{PyDict, PyList};

        pyo3::Python::initialize();
        pyo3::Python::attach(|python| {
            let component = PyDict::new(python);
            component.set_item("number", 1u32).unwrap();
            component.set_item("media_type", "audio").unwrap();
            component.set_item("max_bandwidth_ul", 64000u32).unwrap();
            component.set_item("max_bandwidth_dl", 64000u32).unwrap();
            component.set_item("flow_status", "enabled").unwrap();
            component
                .set_item(
                    "codec_data",
                    b"uplink\noffer\nm=audio 50000 RTP/AVP 0".to_vec(),
                )
                .unwrap();

            let flows = PyList::empty(python);

            let rtp = PyDict::new(python);
            rtp.set_item("number", 1u32).unwrap();
            rtp.set_item(
                "descriptions",
                vec![
                    "permit in 17 from 192.0.2.2 50000 to 198.51.100.10 30000",
                    "permit out 17 from 198.51.100.10 30000 to 192.0.2.2 50000",
                ],
            )
            .unwrap();
            flows.append(rtp).unwrap();

            let rtcp = PyDict::new(python);
            rtcp.set_item("number", 2u32).unwrap();
            rtcp.set_item("usage", "rtcp").unwrap();
            rtcp.set_item(
                "descriptions",
                vec![
                    "permit in 17 from 192.0.2.2 50001 to 198.51.100.10 30001",
                    "permit out 17 from 198.51.100.10 30001 to 192.0.2.2 50001",
                ],
            )
            .unwrap();
            flows.append(rtcp).unwrap();

            component.set_item("flows", flows).unwrap();

            let list = PyList::empty(python);
            list.append(component).unwrap();

            let parsed = parse_media_components(list.as_any()).unwrap();
            assert_eq!(parsed.len(), 1);
            let mc = &parsed[0];
            assert_eq!(mc.number, 1);
            assert_eq!(mc.max_bandwidth_ul, Some(64000));
            assert_eq!(mc.max_bandwidth_dl, Some(64000));
            assert_eq!(mc.flows.len(), 2);
            assert_eq!(mc.flows[0].flow_number, 1);
            assert_eq!(mc.flows[0].descriptions.len(), 2);
            assert_eq!(mc.flows[1].flow_number, 2);
            assert!(matches!(
                mc.flows[1].usage,
                Some(crate::diameter::rx::FlowUsage::Rtcp)
            ));

            // Encoded wire form must carry the Flow-Description bytes verbatim
            // plus a Flow-Usage AVP for the RTCP sub-component.  This is what
            // distinguishes the new structured form from the previous
            // wildcard placeholder.
            let encoded = mc.encode();
            let rule = b"permit in 17 from 192.0.2.2 50000 to 198.51.100.10 30000";
            assert!(
                encoded.windows(rule.len()).any(|w| w == rule),
                "encoded MCD must contain the full 5-tuple Flow-Description"
            );
            let flow_usage_code = crate::diameter::dictionary::avp::FLOW_USAGE.to_be_bytes();
            assert!(
                encoded.windows(4).any(|w| w == flow_usage_code),
                "RTCP sub-component must carry a Flow-Usage AVP"
            );
        });
    }

    #[test]
    fn parse_media_components_missing_number_errors() {
        use pyo3::types::{PyDict, PyList};

        pyo3::Python::initialize();
        pyo3::Python::attach(|python| {
            let component = PyDict::new(python);
            component.set_item("media_type", "audio").unwrap();
            let list = PyList::empty(python);
            list.append(component).unwrap();
            let error = parse_media_components(list.as_any()).unwrap_err();
            assert!(error.to_string().contains("number"));
        });
    }

    #[test]
    fn extract_subscription_id_string_alias() {
        pyo3::Python::initialize();
        pyo3::Python::attach(|python| {
            let tuple = pyo3::types::PyTuple::new(
                python,
                [
                    "sip:alice@example.com"
                        .into_pyobject(python)
                        .unwrap()
                        .into_any(),
                    "sip_uri".into_pyobject(python).unwrap().into_any(),
                ],
            )
            .unwrap();
            let (data, type_num) = extract_subscription_id(tuple.as_any()).unwrap();
            assert_eq!(data, "sip:alice@example.com");
            assert_eq!(type_num, 2);
        });
    }

    #[test]
    fn rx_aar_returns_none_without_peer() {
        pyo3::Python::initialize();
        let manager = Arc::new(DiameterManager::new());
        let py_diameter = PyDiameter::new(manager);
        pyo3::Python::attach(|python| {
            let result = py_diameter
                .rx_aar(
                    python,
                    None,
                    None,
                    None,
                    None,
                    "IMS Services",
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                )
                .unwrap();
            assert!(resolve(python, result).is_none());
        });
    }

    fn rx_test_peer_config(destination_host: Option<&str>) -> crate::diameter::peer::PeerConfig {
        crate::diameter::peer::PeerConfig {
            host: "pcrf1.ims.mnc001.mcc001.3gppnetwork.org".to_string(),
            port: 3868,
            origin_host: "pcscf.ims.mnc001.mcc001.3gppnetwork.org".to_string(),
            origin_realm: "ims.mnc001.mcc001.3gppnetwork.org".to_string(),
            destination_host: destination_host.map(String::from),
            destination_realm: "ims.mnc001.mcc001.3gppnetwork.org".to_string(),
            local_ip: "192.0.2.10".parse().unwrap(),
            application_ids: vec![],
            watchdog_interval: 30,
            reconnect_delay: 5,
            source_address: None,
            lifecycle: Default::default(),
            product_name: "SIPhon".to_string(),
            firmware_revision: 1,
        }
    }

    /// The AAR `rx_aar` sends for `request`: the same encoder `rx::send_aar`
    /// calls, with a fixed Session-Id and identifiers instead of the peer's.
    fn rx_aar_wire(request: &RxAarRequest, destination_host: Option<&str>) -> Vec<u8> {
        crate::diameter::rx::encode_aar(
            &rx_test_peer_config(destination_host),
            1,
            1,
            "pcscf.ims.mnc001.mcc001.3gppnetwork.org;1;1",
            &request.params(),
        )
    }

    fn avps_with_code(wire: &[u8], code: u32) -> Vec<Vec<u8>> {
        crate::diameter::rx::raw_top_level_avps(wire)
            .into_iter()
            .filter(|(avp_code, _)| *avp_code == code)
            .map(|(_, bytes)| bytes.to_vec())
            .collect()
    }

    #[test]
    fn rx_aar_rejects_unknown_specific_action() {
        pyo3::Python::initialize();
        // A live peer, so the call gets past peer selection to the arguments.
        let manager = Arc::new(DiameterManager::new());
        let (write_tx, _write_rx) = tokio::sync::mpsc::channel(4);
        let peer = Arc::new(crate::diameter::peer::DiameterPeer::new_for_test(
            rx_test_peer_config(None),
            write_tx,
        ));
        manager.register(
            "pcrf1".to_string(),
            Arc::new(crate::diameter::DiameterClient::new(peer)),
        );
        let py_diameter = PyDiameter::new(manager);

        pyo3::Python::attach(|python| {
            for bad in [5i64, 0, 22, -1, 4_294_967_296] {
                let actions = pyo3::types::PyList::new(python, [6i64, bad]).unwrap();
                let error = py_diameter
                    .rx_aar(
                        python,
                        None,
                        None,
                        None,
                        None,
                        "IMS Services",
                        None,
                        Some(actions.as_any()),
                        None,
                        None,
                        None,
                        None,
                        None,
                    )
                    .unwrap_err();
                assert!(
                    error.is_instance_of::<pyo3::exceptions::PyValueError>(python),
                    "{error}"
                );
                assert!(error.to_string().contains(&format!(" {bad} ")), "{error}");
            }

            // Not a list of int, or an int past 64 bits: each entry is read as
            // an i64 first, which the SDK mock mirrors.
            let strings = pyo3::types::PyList::new(python, ["6"]).unwrap();
            let bare_string = "6".into_pyobject(python).unwrap();
            for bad in [strings.as_any(), bare_string.as_any()] {
                let error = py_diameter
                    .rx_aar(
                        python,
                        None,
                        None,
                        None,
                        None,
                        "IMS Services",
                        None,
                        Some(bad),
                        None,
                        None,
                        None,
                        None,
                        None,
                    )
                    .unwrap_err();
                assert!(
                    error.is_instance_of::<pyo3::exceptions::PyTypeError>(python),
                    "{error}"
                );
            }
            let huge = pyo3::types::PyList::new(python, [1u128 << 70]).unwrap();
            let error = py_diameter
                .rx_aar(
                    python,
                    None,
                    None,
                    None,
                    None,
                    "IMS Services",
                    None,
                    Some(huge.as_any()),
                    None,
                    None,
                    None,
                    None,
                    None,
                )
                .unwrap_err();
            assert!(
                error.is_instance_of::<pyo3::exceptions::PyOverflowError>(python),
                "{error}"
            );
        });
    }

    #[test]
    fn rx_aar_specific_actions_known_answer() {
        // The three AVPs below were fed to tshark 4.6.4 inside a whole AAR
        // (`scripts/validate_rx_aar.sh`), which decoded them as IP-CAN_CHANGE,
        // INDICATION_OF_OUT_OF_CREDIT and
        // INDICATION_OF_FAILED_RESOURCES_ALLOCATION: flags M+V, 3GPP vendor.
        pyo3::Python::initialize();
        pyo3::Python::attach(|python| {
            let actions = pyo3::types::PyList::new(python, [6i64, 7, 9]).unwrap();
            let request = RxAarRequest::parse(
                None,
                None,
                None,
                None,
                "IMS Services",
                None,
                Some(actions.as_any()),
                None,
            )
            .unwrap();
            let wire = rx_aar_wire(&request, None);
            let avp = |value: u8| {
                vec![
                    0x00, 0x00, 0x02, 0x01, 0xC0, 0x00, 0x00, 0x10, 0x00, 0x00, 0x28, 0xAF, 0x00,
                    0x00, 0x00, value,
                ]
            };
            assert_eq!(
                avps_with_code(&wire, avp::SPECIFIC_ACTION),
                [avp(6), avp(7), avp(9)]
            );
        });
    }

    /// The whole AVP by hand: 525 with V and M, vendor 10415, "sos".
    #[test]
    fn rx_aar_service_urn_marks_an_emergency_session() {
        pyo3::Python::initialize();
        pyo3::Python::attach(|_python| {
            let parse = |service_urn: Option<&str>| {
                RxAarRequest::parse(
                    None,
                    None,
                    None,
                    None,
                    "IMS Services",
                    None,
                    None,
                    service_urn,
                )
            };
            let sos = vec![
                0x00, 0x00, 0x02, 0x0d, 0xc0, 0x00, 0x00, 0x0f, 0x00, 0x00, 0x28, 0xaf, b's', b'o',
                b's', 0x00,
            ];
            for urn in ["urn:service:sos", "sos"] {
                let wire = rx_aar_wire(&parse(Some(urn)).unwrap(), None);
                assert_eq!(
                    avps_with_code(&wire, avp::SERVICE_URN),
                    std::slice::from_ref(&sos),
                    "{urn}"
                );
            }
            let wire = rx_aar_wire(&parse(None).unwrap(), None);
            assert!(avps_with_code(&wire, avp::SERVICE_URN).is_empty());

            for empty in ["", "urn:service:"] {
                let error = parse(Some(empty)).err().expect("names no service");
                assert!(error.to_string().contains("service_urn"), "{error}");
            }
        });
    }

    #[test]
    fn rx_aar_without_specific_actions_emits_no_avp_513() {
        pyo3::Python::initialize();
        pyo3::Python::attach(|_python| {
            let request =
                RxAarRequest::parse(None, None, None, None, "IMS Services", None, None, None)
                    .unwrap();
            let wire = rx_aar_wire(&request, None);
            assert!(avps_with_code(&wire, avp::SPECIFIC_ACTION).is_empty());
        });
    }

    /// An audio call of the UE at 192.0.2.1, the address `full_rx_aar_request`
    /// sends as Framed-IP-Address, with the remote end at 198.51.100.7.
    const UE_AUDIO_OFFER: &str = concat!(
        "v=0\r\n",
        "o=- 1 1 IN IP4 192.0.2.1\r\n",
        "s=-\r\n",
        "c=IN IP4 192.0.2.1\r\n",
        "t=0 0\r\n",
        "m=audio 50000 RTP/AVP 0\r\n",
    );
    const REMOTE_AUDIO_ANSWER: &str = concat!(
        "v=0\r\n",
        "o=- 1 1 IN IP4 198.51.100.7\r\n",
        "s=-\r\n",
        "c=IN IP4 198.51.100.7\r\n",
        "t=0 0\r\n",
        "m=audio 30000 RTP/AVP 0\r\n",
    );

    /// The `media_components` a script gets from `qos.media_flows_from_sdp`
    /// for an originating UE, called the way a script calls it.
    fn qos_media_components<'py>(
        python: Python<'py>,
        offer: &str,
        answer: &str,
    ) -> Bound<'py, PyAny> {
        let qos = Bound::new(python, crate::script::api::qos::PyQosNamespace::new()).unwrap();
        let kwargs = PyDict::new(python);
        kwargs.set_item("offer", offer).unwrap();
        kwargs.set_item("answer", answer).unwrap();
        kwargs.set_item("direction", "orig").unwrap();
        qos.call_method("media_flows_from_sdp", (), Some(&kwargs))
            .unwrap()
    }

    /// `rx_aar`'s arguments with every optional one set, the media components
    /// being what `qos.media_flows_from_sdp` builds for an audio call.
    fn full_rx_aar_request(python: Python<'_>, specific_actions: &[i64]) -> RxAarRequest {
        let components = qos_media_components(python, UE_AUDIO_OFFER, REMOTE_AUDIO_ANSWER);
        rx_aar_request_with(python, &components, specific_actions)
    }

    fn rx_aar_request_with(
        python: Python<'_>,
        components: &Bound<'_, PyAny>,
        specific_actions: &[i64],
    ) -> RxAarRequest {
        use pyo3::types::{PyList, PyTuple};

        let subscription = PyTuple::new(
            python,
            [
                "sip:001010000000001@ims.mnc001.mcc001.3gppnetwork.org"
                    .into_pyobject(python)
                    .unwrap()
                    .into_any(),
                "sip_uri".into_pyobject(python).unwrap().into_any(),
            ],
        )
        .unwrap();
        let ipv6 = "2001:db8::1".into_pyobject(python).unwrap();
        let actions = PyList::new(python, specific_actions).unwrap();

        RxAarRequest::parse(
            None,
            Some("192.0.2.1"),
            Some(ipv6.as_any()),
            Some(components),
            "IMS Services",
            Some(subscription.as_any()),
            Some(actions.as_any()),
            Some("urn:service:sos"),
        )
        .unwrap()
    }

    /// The same AAR for a mission critical session: MCPTT-Identifier,
    /// MCVideo-Identifier and a Reservation-Priority of 15.
    fn mission_critical_rx_aar_request(
        python: Python<'_>,
        components: &Bound<'_, PyAny>,
        specific_actions: &[i64],
    ) -> RxAarRequest {
        let priority = 15i64.into_pyobject(python).unwrap();
        rx_aar_request_with(python, components, specific_actions)
            .with_mission_critical(Some("mcpttp"), Some("mcpttq"), Some(priority.as_any()))
            .unwrap()
    }

    /// Emit a full `rx_aar` AAR as hex for [`scripts/validate_rx_aar.sh`] to
    /// feed to tshark.
    ///
    /// The known-answer tests here pin bytes we chose, so they share whatever
    /// we misread of TS 29.214. That is how two wrong Specific-Action values
    /// survived. tshark decodes the same bytes with its own dictionary.
    #[test]
    fn emit_rx_aar_for_external_dissection() {
        let Ok(path) = std::env::var("SIPHON_RX_AAR_HEX_OUT") else {
            // Nothing to do in an ordinary test run.
            return;
        };
        pyo3::Python::initialize();
        // Audio over IPv4 with separate RTCP, video over IPv6 with rtcp-mux:
        // every form of Flow-Description `qos.media_flows_from_sdp` writes.
        let offer = concat!(
            "v=0\r\n",
            "o=- 1 1 IN IP4 192.0.2.1\r\n",
            "s=-\r\n",
            "t=0 0\r\n",
            "m=audio 50000 RTP/AVP 0\r\n",
            "c=IN IP4 192.0.2.1\r\n",
            "m=video 50002 RTP/AVP 96\r\n",
            "c=IN IP6 2001:db8::1\r\n",
            "a=rtcp-mux\r\n",
        );
        let answer = concat!(
            "v=0\r\n",
            "o=- 1 1 IN IP4 198.51.100.7\r\n",
            "s=-\r\n",
            "t=0 0\r\n",
            "m=audio 30000 RTP/AVP 0\r\n",
            "c=IN IP4 198.51.100.7\r\n",
            "m=video 30002 RTP/AVP 96\r\n",
            "c=IN IP6 2001:db8:2::7\r\n",
            "a=rtcp-mux\r\n",
        );
        let wire = pyo3::Python::attach(|python| {
            let components = qos_media_components(python, offer, answer);
            let request = mission_critical_rx_aar_request(python, &components, &[6, 7, 9]);
            rx_aar_wire(&request, Some("pcrf1.ims.mnc001.mcc001.3gppnetwork.org"))
        });

        // `text2pcap`'s hex-dump form: an offset, then the octets.
        let mut dump = String::new();
        for (offset, chunk) in wire.chunks(16).enumerate() {
            dump.push_str(&format!("{:06x}", offset * 16));
            for byte in chunk {
                dump.push_str(&format!(" {byte:02x}"));
            }
            dump.push('\n');
        }
        std::fs::write(&path, dump).expect("hex dump must be writable");
    }

    // ── Rf ACR: Access-Network-Information (TS 32.299, AVP 1263) ────────

    const ACCESS_NETWORK_FROM_TERMINAL: &str =
        "3GPP-E-UTRAN-FDD;utran-cell-id-3gpp=0010100010000101";
    const ACCESS_NETWORK_FROM_NETWORK: &str =
        "3GPP-E-UTRAN-FDD;utran-cell-id-3gpp=0010100010000101;network-provided";

    /// The IMS-Information `rf_acr_event` builds from its kwargs when only
    /// `sip_method` and `access_network_information` are set.
    fn ims_data_with_access_network(access_network_information: Option<&str>) -> ImsChargingData {
        build_ims_data(
            None,
            None,
            Some("REGISTER"),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            access_network_information,
        )
        .expect("the kwargs are valid")
        .expect("IMS-Information is built")
    }

    /// An ACR-EVENT on the wire, framed the way `rf::send_acr` frames one.
    fn rf_acr_event_wire(ims_data: &ImsChargingData) -> Vec<u8> {
        let mut params = AccountingParams::new(AccountingRecordType::EventRecord);
        params.ims_data = Some(ims_data);
        params.user_name = Some("sip:001010000000001@ims.mnc001.mcc001.3gppnetwork.org");
        let payload = rf::encode_acr_payload(
            "pcscf.ims.mnc001.mcc001.3gppnetwork.org",
            "ims.mnc001.mcc001.3gppnetwork.org",
            "ims.mnc001.mcc001.3gppnetwork.org",
            Some("cdf1.ims.mnc001.mcc001.3gppnetwork.org"),
            "pcscf.ims.mnc001.mcc001.3gppnetwork.org;1;1",
            &params,
        );
        crate::diameter::codec::encode_diameter_message(
            crate::diameter::codec::FLAG_REQUEST | crate::diameter::codec::FLAG_PROXIABLE,
            dictionary::CMD_ACCOUNTING,
            dictionary::RF_APP_ID,
            1,
            1,
            &payload,
        )
    }

    #[test]
    fn rf_access_network_information_kwarg_becomes_one_spec() {
        let ims = ims_data_with_access_network(Some(ACCESS_NETWORK_FROM_TERMINAL));
        assert_eq!(
            ims.access_network_information,
            vec![ACCESS_NETWORK_FROM_TERMINAL]
        );
    }

    #[test]
    fn rf_access_network_information_kwarg_splits_a_header_listing_several() {
        let header = format!("{ACCESS_NETWORK_FROM_TERMINAL}, {ACCESS_NETWORK_FROM_NETWORK}");
        let ims = ims_data_with_access_network(Some(&header));
        assert_eq!(
            ims.access_network_information,
            vec![ACCESS_NETWORK_FROM_TERMINAL, ACCESS_NETWORK_FROM_NETWORK]
        );
    }

    #[test]
    fn rf_access_network_information_alone_is_enough_to_build_ims_information() {
        let ims = build_ims_data(
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(ACCESS_NETWORK_FROM_TERMINAL),
        )
        .unwrap()
        .expect("the kwarg alone must not be dropped");
        assert_eq!(
            ims.access_network_information,
            vec![ACCESS_NETWORK_FROM_TERMINAL]
        );
    }

    #[test]
    fn rf_ims_information_without_the_kwarg_has_no_access_network_information() {
        assert!(ims_data_with_access_network(None)
            .access_network_information
            .is_empty());
    }

    fn lower_hex(text: &str) -> String {
        text.bytes().map(|byte| format!("{byte:02x}")).collect()
    }

    /// The whole ACR-EVENT decodes, with our own decoder, to the value the
    /// script passed. Our dictionary types the AVP OctetString, so it reads
    /// back as the hex of the header text.
    #[test]
    fn rf_acr_event_wire_carries_access_network_information() {
        let header = format!("{ACCESS_NETWORK_FROM_TERMINAL}, {ACCESS_NETWORK_FROM_NETWORK}");
        let wire = rf_acr_event_wire(&ims_data_with_access_network(Some(&header)));

        let message = crate::diameter::codec::decode_diameter(&wire).expect("the ACR decodes");
        assert!(message.is_request);
        assert_eq!(message.command_code, dictionary::CMD_ACCOUNTING);
        let ims_information = &message.avps["Service-Information"]["IMS-Information"];
        let decoded = &ims_information["Access-Network-Information"];
        let values: Vec<String> = match decoded {
            serde_json::Value::Array(items) => items
                .iter()
                .filter_map(|item| item.as_str().map(str::to_owned))
                .collect(),
            other => panic!("expected one entry per AVP, got {other}"),
        };
        assert_eq!(
            values,
            vec![
                lower_hex(ACCESS_NETWORK_FROM_TERMINAL),
                lower_hex(ACCESS_NETWORK_FROM_NETWORK),
            ]
        );
    }

    /// `access_network_information` is a keyword every `rf_acr_*` accepts from
    /// Python. With no CDF connected each resolves to `None`, as before.
    #[test]
    fn rf_acr_calls_accept_access_network_information_from_python() {
        pyo3::Python::initialize();
        let manager = Arc::new(DiameterManager::new());
        pyo3::Python::attach(|python| {
            let diameter = Py::new(python, PyDiameter::new(manager)).unwrap();
            let diameter = diameter.bind(python);
            let keywords = || {
                let keywords = PyDict::new(python);
                keywords
                    .set_item("access_network_information", ACCESS_NETWORK_FROM_TERMINAL)
                    .unwrap();
                keywords
            };

            for method in ["rf_acr_start", "rf_acr_event"] {
                let coroutine = diameter
                    .call_method(method, (), Some(&keywords()))
                    .unwrap_or_else(|error| panic!("{method}: {error}"));
                assert!(resolve(python, coroutine).is_none(), "{method}");
            }
            let coroutine = diameter
                .call_method("rf_acr_interim", ("session;1", 1u32), Some(&keywords()))
                .unwrap_or_else(|error| panic!("rf_acr_interim: {error}"));
            assert!(resolve(python, coroutine).is_none());
            let coroutine = diameter
                .call_method("rf_acr_stop", ("session;1", 2u32), Some(&keywords()))
                .unwrap_or_else(|error| panic!("rf_acr_stop: {error}"));
            assert!(resolve(python, coroutine).is_none());
        });
    }

    /// Emit a full Rf ACR-EVENT as hex for [`scripts/validate_rf_acr.sh`] to
    /// feed to tshark.
    ///
    /// The known-answer tests pin bytes we chose, so they share whatever we
    /// misread of TS 32.299. tshark decodes the same bytes with its own
    /// dictionary.
    #[test]
    fn emit_rf_acr_for_external_dissection() {
        let Ok(path) = std::env::var("SIPHON_RF_ACR_HEX_OUT") else {
            // Nothing to do in an ordinary test run.
            return;
        };
        let header = format!("{ACCESS_NETWORK_FROM_TERMINAL}, {ACCESS_NETWORK_FROM_NETWORK}");
        let wire = rf_acr_event_wire(&ims_data_with_access_network(Some(&header)));

        // `text2pcap`'s hex-dump form: an offset, then the octets.
        let mut dump = String::new();
        for (offset, chunk) in wire.chunks(16).enumerate() {
            dump.push_str(&format!("{:06x}", offset * 16));
            for byte in chunk {
                dump.push_str(&format!(" {byte:02x}"));
            }
            dump.push('\n');
        }
        std::fs::write(&path, dump).expect("hex dump must be writable");
    }

    #[test]
    fn rx_aar_request_carries_every_avp() {
        pyo3::Python::initialize();
        pyo3::Python::attach(|python| {
            let request = full_rx_aar_request(python, &[2, 9]);
            let wire = rx_aar_wire(&request, Some("pcrf1.ims.mnc001.mcc001.3gppnetwork.org"));

            // Everything rx_aar put on the wire before, plus the configured
            // Destination-Host and Rx-Request-Type, in TS 29.214 §5.6.1 order.
            let codes: Vec<u32> = crate::diameter::rx::raw_top_level_avps(&wire)
                .iter()
                .map(|(code, _)| *code)
                .collect();
            assert_eq!(
                codes,
                [
                    avp::SESSION_ID,
                    avp::AUTH_APPLICATION_ID,
                    avp::ORIGIN_HOST,
                    avp::ORIGIN_REALM,
                    avp::DESTINATION_REALM,
                    avp::DESTINATION_HOST,
                    avp::AF_APPLICATION_IDENTIFIER,
                    avp::MEDIA_COMPONENT_DESCRIPTION,
                    avp::SPECIFIC_ACTION,
                    avp::SPECIFIC_ACTION,
                    avp::SUBSCRIPTION_ID,
                    avp::FRAMED_IP_ADDRESS,
                    avp::FRAMED_IPV6_PREFIX,
                    avp::SERVICE_URN,
                    avp::RX_REQUEST_TYPE,
                ]
            );

            let decoded = crate::diameter::codec::decode_diameter(&wire).unwrap();
            let text = |name: &str| decoded.avps.get(name).and_then(|v| v.as_str());
            assert_eq!(
                text("Session-Id"),
                Some("pcscf.ims.mnc001.mcc001.3gppnetwork.org;1;1")
            );
            assert_eq!(
                decoded
                    .avps
                    .get("Auth-Application-Id")
                    .and_then(|v| v.as_u64()),
                Some(u64::from(dictionary::RX_APP_ID))
            );
            assert_eq!(
                text("Origin-Host"),
                Some("pcscf.ims.mnc001.mcc001.3gppnetwork.org")
            );
            assert_eq!(
                text("Origin-Realm"),
                Some("ims.mnc001.mcc001.3gppnetwork.org")
            );
            assert_eq!(
                text("Destination-Realm"),
                Some("ims.mnc001.mcc001.3gppnetwork.org")
            );
            assert_eq!(
                text("Destination-Host"),
                Some("pcrf1.ims.mnc001.mcc001.3gppnetwork.org")
            );

            // Raw bytes for the octet-typed AVPs: header, then data.
            let af = &avps_with_code(&wire, avp::AF_APPLICATION_IDENTIFIER)[0];
            assert_eq!(af[4], 0xC0);
            assert_eq!(&af[12..24], b"IMS Services");
            let framed_ip = &avps_with_code(&wire, avp::FRAMED_IP_ADDRESS)[0];
            assert_eq!(
                framed_ip.as_slice(),
                [0x00, 0x00, 0x00, 0x08, 0x40, 0x00, 0x00, 0x0C, 192, 0, 2, 1]
            );
            let framed_ipv6 = &avps_with_code(&wire, avp::FRAMED_IPV6_PREFIX)[0];
            assert_eq!(framed_ipv6[4], 0x40);
            assert_eq!(
                &framed_ipv6[8..26],
                [0, 128, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
            );
            let subscription = decoded.avps.get("Subscription-Id").unwrap();
            assert_eq!(
                subscription
                    .get("Subscription-Id-Type")
                    .and_then(|v| v.as_u64()),
                Some(2)
            );
            assert_eq!(
                subscription
                    .get("Subscription-Id-Data")
                    .and_then(|v| v.as_str()),
                Some("sip:001010000000001@ims.mnc001.mcc001.3gppnetwork.org")
            );
            let component = decoded.avps.get("Media-Component-Description").unwrap();
            assert_eq!(
                component
                    .get("Media-Component-Number")
                    .and_then(|v| v.as_u64()),
                Some(1)
            );
            // The UE (Framed-IP-Address above) is the source of every "in"
            // rule and the destination of every "out" rule, RTP then RTCP.
            for rule in [
                "permit in 17 from 192.0.2.1 50000 to 198.51.100.7 30000",
                "permit out 17 from 198.51.100.7 30000 to 192.0.2.1 50000",
                "permit in 17 from 192.0.2.1 50001 to 198.51.100.7 30001",
                "permit out 17 from 198.51.100.7 30001 to 192.0.2.1 50001",
            ] {
                assert!(
                    wire.windows(rule.len())
                        .any(|window| window == rule.as_bytes()),
                    "missing Flow-Description: {rule}"
                );
            }
            let reversed = b"permit out 17 from 192.0.2.1 ";
            assert!(
                !wire
                    .windows(reversed.len())
                    .any(|window| window == reversed),
                "the UE must never be the source of an \"out\" rule"
            );
            // No Session-Id passed: an initial request, V-bit only.
            assert_eq!(
                avps_with_code(&wire, avp::RX_REQUEST_TYPE)[0],
                [
                    0x00, 0x00, 0x02, 0x15, 0x80, 0x00, 0x00, 0x10, 0x00, 0x00, 0x28, 0xAF, 0, 0,
                    0, 0
                ]
            );
        });
    }

    #[test]
    fn rx_aar_reused_session_is_an_update_request() {
        pyo3::Python::initialize();
        pyo3::Python::attach(|_python| {
            let initial =
                RxAarRequest::parse(None, None, None, None, "IMS Services", None, None, None)
                    .unwrap();
            assert_eq!(
                initial.params().rx_request_type,
                crate::diameter::rx::RxRequestType::InitialRequest
            );
            let update = RxAarRequest::parse(
                Some("pcscf.ims.mnc001.mcc001.3gppnetwork.org;1;7"),
                None,
                None,
                None,
                "IMS Services",
                None,
                None,
                None,
            )
            .unwrap();
            let params = update.params();
            assert_eq!(
                params.rx_request_type,
                crate::diameter::rx::RxRequestType::UpdateRequest
            );
            assert_eq!(
                params.session_id,
                Some("pcscf.ims.mnc001.mcc001.3gppnetwork.org;1;7")
            );
        });
    }

    #[test]
    fn rx_str_returns_none_without_peer() {
        pyo3::Python::initialize();
        let manager = Arc::new(DiameterManager::new());
        let py_diameter = PyDiameter::new(manager);
        pyo3::Python::attach(|python| {
            let result = py_diameter.rx_str(python, "rx-session-1").unwrap();
            assert!(resolve(python, result).is_none());
        });
    }

    #[test]
    fn sh_udr_returns_none_without_peer() {
        pyo3::Python::initialize();
        let manager = Arc::new(DiameterManager::new());
        let py_diameter = PyDiameter::new(manager);
        pyo3::Python::attach(|python| {
            let data_reference = 0u32.into_pyobject(python).unwrap();
            let result = py_diameter
                .sh_udr(
                    python,
                    "sip:alice@ims.example.com",
                    data_reference.as_any(),
                    Some("simservs"),
                )
                .unwrap();
            assert!(resolve(python, result).is_none());
        });
    }

    #[test]
    fn sh_pur_returns_none_without_peer() {
        pyo3::Python::initialize();
        let manager = Arc::new(DiameterManager::new());
        let py_diameter = PyDiameter::new(manager);
        pyo3::Python::attach(|python| {
            let result = py_diameter
                .sh_pur(
                    python,
                    "sip:alice@ims.example.com",
                    0,
                    "<simservs/>",
                    Some("simservs"),
                )
                .unwrap();
            assert!(resolve(python, result).is_none());
        });
    }

    #[test]
    fn sh_snr_returns_none_without_peer() {
        pyo3::Python::initialize();
        let manager = Arc::new(DiameterManager::new());
        let py_diameter = PyDiameter::new(manager);
        pyo3::Python::attach(|python| {
            let data_reference = vec![0u32, 17u32].into_pyobject(python).unwrap();
            let result = py_diameter
                .sh_snr(
                    python,
                    "sip:alice@ims.example.com",
                    data_reference.as_any(),
                    0,
                    Some("simservs"),
                )
                .unwrap();
            assert!(resolve(python, result).is_none());
        });
    }

    #[test]
    fn extract_references_accepts_int_and_list() {
        pyo3::Python::initialize();
        pyo3::Python::attach(|python| {
            let single = 17u32.into_pyobject(python).unwrap();
            assert_eq!(extract_references(single.as_any()).unwrap(), vec![17]);

            let list = vec![0u32, 11u32].into_pyobject(python).unwrap();
            assert_eq!(extract_references(list.as_any()).unwrap(), vec![0, 11]);
        });
    }

    // -----------------------------------------------------------------
    // Generic API surface — send_request / on_command
    // -----------------------------------------------------------------

    #[test]
    fn on_request_accepts_the_sy_qualified_filters() {
        pyo3::Python::initialize();
        pyo3::Python::attach(|python| {
            for filter in [
                "sy:SLR",
                "sy:SNR",
                "sy:STR",
                "Sy:SLR|SNR|STR",
                " SY : Spending-Status-Notification ",
                "Sy:Spending-Limit",
            ] {
                validate_request_filter(filter)
                    .unwrap_or_else(|error| panic!("{filter:?} must validate: {error}"));
                let argument = pyo3::types::PyString::new(python, filter).into_any();
                let decorator = PyDiameter::on_request(python, Some(argument))
                    .unwrap_or_else(|error| panic!("{filter:?} must be accepted: {error}"));
                assert!(decorator.is_callable(), "{filter}");
            }
            // A bare SNR is still Sh's, and "Sy" does not turn a typo into a command.
            validate_request_filter("SNR").unwrap();
            assert!(validate_request_filter("sy:Subscribe-Pizza").is_err());
        });
    }

    /// What `send_request` hands back for an SLA an OCS sends: the dict keyed
    /// by snake_case AVP name, the two reports a list, each report's pending
    /// information a dict, its Time as Unix seconds.
    #[test]
    fn a_send_request_answer_decodes_the_grouped_policy_counters() {
        use crate::diameter::sy_test_vectors::SLA_REPORT;
        let mut wire = vec![
            0x01, 0, 0, 0, 0x40, 0x80, 0x00, 0x1b, 0x01, 0x00, 0x00, 0x56,
        ];
        wire.extend_from_slice(&[0, 0, 0, 5, 0, 0, 0, 6]);
        wire.extend_from_slice(&crate::diameter::codec::hex::decode(SLA_REPORT).unwrap());
        let length = (wire.len() as u32).to_be_bytes();
        wire[1..4].copy_from_slice(&length[1..]);
        let message = crate::diameter::codec::decode_diameter(&wire).unwrap();
        assert_eq!(message.application_id, dictionary::SY_APP_ID);
        pyo3::Python::initialize();
        pyo3::Python::attach(|python| {
            let answer = decode_avps_to_pydict(python, &message.avps).unwrap();
            fn get<'py>(dict: &Bound<'py, PyDict>, key: &str) -> Bound<'py, PyAny> {
                dict.get_item(key)
                    .unwrap()
                    .unwrap_or_else(|| panic!("{key} missing in {dict:?}"))
            }
            assert_eq!(
                get(&answer, "session_id").extract::<String>().unwrap(),
                "pcrf.epc.mnc001.mcc001.3gppnetwork.org;5;5"
            );
            assert_eq!(get(&answer, "result_code").extract::<u32>().unwrap(), 2001);
            let reports = get(&answer, "policy_counter_status_report");
            let reports = reports.cast::<pyo3::types::PyList>().unwrap();
            assert_eq!(reports.len(), 2);
            let gold = reports.get_item(0).unwrap();
            let gold = gold.cast::<PyDict>().unwrap();
            assert_eq!(
                get(gold, "policy_counter_identifier")
                    .extract::<String>()
                    .unwrap(),
                "gold"
            );
            assert_eq!(
                get(gold, "policy_counter_status")
                    .extract::<String>()
                    .unwrap(),
                "EXHAUSTED"
            );
            let pending = get(gold, "pending_policy_counter_information");
            let pending = pending.cast::<PyDict>().unwrap();
            assert_eq!(
                get(pending, "policy_counter_status")
                    .extract::<String>()
                    .unwrap(),
                "VALID"
            );
            assert_eq!(
                get(pending, "pending_policy_counter_change_time")
                    .extract::<u32>()
                    .unwrap(),
                1_700_000_000
            );
            let silver = reports.get_item(1).unwrap();
            let silver = silver.cast::<PyDict>().unwrap();
            assert_eq!(
                get(silver, "policy_counter_identifier")
                    .extract::<String>()
                    .unwrap(),
                "silver"
            );
            assert!(silver
                .get_item("pending_policy_counter_information")
                .unwrap()
                .is_none());
        });
    }

    /// The SLR `send_request` puts on the wire towards a peer: Sy's
    /// application id in the header and `Auth-Application-Id`, and none of the
    /// Auth-Session-State and Vendor-Specific-Application-Id the other
    /// applications are sent with (TS 29.219 clauses 5.2 and 5.6.2).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn send_request_sends_an_sy_slr_with_its_own_envelope() {
        use crate::diameter::cx_test_support::mock_hss_client;
        pyo3::Python::initialize();
        let (client, captured) = mock_hss_client().await;
        let manager = Arc::new(DiameterManager::new());
        manager.register("ocs".to_string(), client);
        let diameter = PyDiameter::new(manager);
        tokio::task::spawn_blocking(move || {
            pyo3::Python::attach(|python| {
                let diameter = Py::new(python, diameter).unwrap();
                let helper = pyo3::types::PyModule::from_code(
                    python,
                    c"import asyncio\ndef call(diameter, command, application):\n    async def run():\n        return await diameter.send_request(command, application, peer='ocs', sl_request_type=0, policy_counter_identifier='gold')\n    return asyncio.run(run())\n",
                    c"_sy_test_helper.py",
                    c"_sy_test_helper",
                )
                .unwrap();
                let answer = helper
                    .getattr("call")
                    .unwrap()
                    .call1((diameter, "SLR", "Sy"))
                    .unwrap();
                let code: u32 = answer.get_item("result_code").unwrap().extract().unwrap();
                assert_eq!(code, 2001);
            });
        })
        .await
        .unwrap();
        let requests = captured.lock().unwrap().clone();
        assert_eq!(requests.len(), 1);
        let slr = &requests[0];
        assert_eq!(slr["Auth-Application-Id"], 16_777_302);
        assert_eq!(slr["SL-Request-Type"], 0);
        assert_eq!(slr["Policy-Counter-Identifier"], "gold");
        assert!(slr.get("Session-Id").is_some());
        assert!(slr.get("Auth-Session-State").is_none(), "{slr}");
        assert!(slr.get("Vendor-Specific-Application-Id").is_none(), "{slr}");
    }

    #[test]
    fn send_request_accepts_the_sy_commands_by_name() {
        // With no peer connected the call resolves to None, which it only
        // reaches once the command and application names have both resolved.
        pyo3::Python::initialize();
        let manager = Arc::new(DiameterManager::new());
        let py_diameter = PyDiameter::new(manager);
        pyo3::Python::attach(|python| {
            for command in ["SLR", "Spending-Limit-Request", "SNR", "STR"] {
                let result = py_diameter
                    .send_request(python, command, "Sy", None, 10_000, None, None)
                    .unwrap();
                assert!(resolve(python, result).is_none(), "{command}");
            }
        });
    }

    #[test]
    fn on_request_accepts_a_gx_qualified_filter() {
        pyo3::Python::initialize();
        pyo3::Python::attach(|python| {
            // Validation alone: nothing is registered until the returned
            // decorator is applied to a function.
            for filter in ["Gx:CCR", "gx:ccr", "GX:CCR|RAR", " Gx : Credit-Control "] {
                validate_request_filter(filter)
                    .unwrap_or_else(|error| panic!("{filter:?} must validate: {error}"));
                let argument = pyo3::types::PyString::new(python, filter).into_any();
                let decorator = PyDiameter::on_request(python, Some(argument))
                    .unwrap_or_else(|error| panic!("{filter:?} must be accepted: {error}"));
                assert!(decorator.is_callable(), "{filter}");
            }
        });
    }

    #[test]
    fn on_request_still_rejects_an_unknown_application() {
        pyo3::Python::initialize();
        pyo3::Python::attach(|python| {
            let argument = pyo3::types::PyString::new(python, "Gz:CCR").into_any();
            let error = PyDiameter::on_request(python, Some(argument))
                .expect_err("an unknown application must not register");
            assert!(error.is_instance_of::<pyo3::exceptions::PyValueError>(python));
            let message = format!("{error}");
            assert!(
                message.contains("unknown Diameter application in on_request filter: \"Gz\""),
                "message: {message}"
            );
        });
    }

    #[test]
    fn send_request_accepts_the_gx_application_name() {
        // With no peer connected the call resolves to None, which it only
        // reaches once the command and application names have both resolved.
        pyo3::Python::initialize();
        let manager = Arc::new(DiameterManager::new());
        let py_diameter = PyDiameter::new(manager);
        pyo3::Python::attach(|python| {
            let result = py_diameter
                .send_request(python, "Re-Auth-Request", "Gx", None, 10_000, None, None)
                .unwrap();
            assert!(resolve(python, result).is_none());
        });
    }

    #[test]
    fn send_request_rejects_unknown_command() {
        pyo3::Python::initialize();
        let manager = Arc::new(DiameterManager::new());
        let py_diameter = PyDiameter::new(manager);
        pyo3::Python::attach(|python| {
            let result = py_diameter.send_request(
                python,
                "Bogus-Command-Request",
                "S6c",
                None,
                10_000,
                None,
                None,
            );
            let error = result.expect_err("unknown command must error");
            let msg = format!("{error}");
            assert!(msg.contains("unknown Diameter command"), "msg: {msg}");
        });
    }

    #[test]
    fn send_request_rejects_unknown_application() {
        pyo3::Python::initialize();
        let manager = Arc::new(DiameterManager::new());
        let py_diameter = PyDiameter::new(manager);
        pyo3::Python::attach(|python| {
            let result = py_diameter.send_request(
                python,
                "Send-Routing-Info-for-SM-Request",
                "BogusApp",
                None,
                10_000,
                None,
                None,
            );
            let error = result.expect_err("unknown app must error");
            let msg = format!("{error}");
            assert!(msg.contains("unknown Diameter application"), "msg: {msg}");
        });
    }

    fn reauthorize_error(
        python: Python<'_>,
        application: &str,
        avps: Option<&Bound<'_, PyDict>>,
    ) -> PyErr {
        let py_diameter = PyDiameter::new(Arc::new(DiameterManager::new()));
        py_diameter
            .reauthorize(
                python,
                "local-pcef",
                "chf.example;1;2",
                "smf.example",
                "example",
                application,
                "reauthorize-errors",
                5000,
                avps,
            )
            .expect_err("must refuse")
    }

    #[test]
    fn reauthorize_refuses_an_unknown_application() {
        pyo3::Python::initialize();
        pyo3::Python::attach(|python| {
            let error = reauthorize_error(python, "Bogus", None);
            assert!(error.is_instance_of::<pyo3::exceptions::PyValueError>(python));
        });
    }

    #[test]
    fn reauthorize_refuses_a_kwarg_for_a_header_avp() {
        pyo3::Python::initialize();
        pyo3::Python::attach(|python| {
            for name in ["origin_host", "auth_application_id", "re_auth_request_type"] {
                let kwargs = PyDict::new(python);
                kwargs.set_item(name, "x").unwrap();
                let error = reauthorize_error(python, "Gx", Some(&kwargs));
                assert!(
                    error.is_instance_of::<pyo3::exceptions::PyValueError>(python),
                    "{name}: {error}"
                );
            }
        });
    }

    #[test]
    fn reauthorize_without_a_serving_connection_raises() {
        pyo3::Python::initialize();
        pyo3::Python::attach(|python| {
            let kwargs = PyDict::new(python);
            kwargs.set_item("event_trigger", 2u32).unwrap();
            let error = reauthorize_error(python, "Gx", Some(&kwargs));
            assert!(error.is_instance_of::<pyo3::exceptions::PyRuntimeError>(python));
        });
    }

    #[test]
    fn send_request_returns_none_without_peer() {
        pyo3::Python::initialize();
        let manager = Arc::new(DiameterManager::new());
        let py_diameter = PyDiameter::new(manager);
        pyo3::Python::attach(|python| {
            let result = py_diameter
                .send_request(
                    python,
                    "Send-Routing-Info-for-SM-Request",
                    "S6c",
                    None,
                    10_000,
                    None,
                    None,
                )
                .unwrap();
            assert!(resolve(python, result).is_none());
        });
    }

    #[test]
    fn encode_kwarg_avp_encodes_string_octet() {
        pyo3::Python::initialize();
        let avp_def = crate::diameter::dictionary::lookup_avp_by_python_name("sc_address")
            .expect("sc_address must resolve");
        pyo3::Python::attach(|python| {
            let value = "31611111111".into_pyobject(python).unwrap();
            let encoded = encode_kwarg_avp(avp_def, value.as_any()).unwrap();
            assert!(!encoded.is_empty(), "OctetString AVP must produce bytes");
        });
    }

    #[test]
    fn encode_kwarg_avp_encodes_bytes_octet() {
        pyo3::Python::initialize();
        let avp_def = crate::diameter::dictionary::lookup_avp_by_python_name("sm_rp_ui")
            .expect("sm_rp_ui must resolve");
        pyo3::Python::attach(|python| {
            let value = pyo3::types::PyBytes::new(python, &[0xDE, 0xAD, 0xBE, 0xEF]);
            let encoded = encode_kwarg_avp(avp_def, value.as_any()).unwrap();
            assert!(!encoded.is_empty());
        });
    }

    #[test]
    fn avp_name_to_snake_handles_acronyms() {
        assert_eq!(avp_name_to_snake("Session-Id"), "session_id");
        assert_eq!(avp_name_to_snake("MSISDN"), "msisdn");
        assert_eq!(avp_name_to_snake("SC-Address"), "sc_address");
        assert_eq!(avp_name_to_snake("SM-RP-UI"), "sm_rp_ui");
        assert_eq!(
            avp_name_to_snake("SMSMI-Correlation-ID"),
            "smsmi_correlation_id"
        );
    }

    /// `send_request(msisdn="...")` sends the digits as a TBCD-string and
    /// nothing else (TS 29.329 clause 6.3.2): no ASCII, no leading indicator.
    #[test]
    fn encode_kwarg_avp_msisdn_is_bare_tbcd() {
        pyo3::Python::initialize();
        let avp_def = crate::diameter::dictionary::lookup_avp_by_python_name("msisdn")
            .expect("msisdn must resolve");
        pyo3::Python::attach(|python| {
            let value = "31612345678".into_pyobject(python).unwrap();
            let encoded = encode_kwarg_avp(avp_def, value.as_any()).unwrap();
            // The whole AVP, by hand: 701 with V and M, length 18, vendor
            // 10415, 31 61 23 45 67 8F with the nibbles swapped, padding.
            assert_eq!(
                encoded,
                [
                    0x00, 0x00, 0x02, 0xbd, 0xc0, 0x00, 0x00, 0x12, 0x00, 0x00, 0x28, 0xaf, 0x13,
                    0x16, 0x32, 0x54, 0x76, 0xf8, 0x00, 0x00,
                ],
                "got {encoded:02x?}"
            );

            // Bytes are sent as given, which is how a script addresses a peer
            // that wants something else in the AVP.
            let raw = pyo3::types::PyBytes::new(python, &[0x91, 0x13, 0x16]);
            let encoded = encode_kwarg_avp(avp_def, raw.as_any()).unwrap();
            assert_eq!(&encoded[12..15], &[0x91, 0x13, 0x16]);
        });
    }

    /// `timeout_ms` was accepted, documented as per-request, and then dropped
    /// on the floor (`let _ = timeout_ms`), so every call waited the peer's
    /// fixed 10 s. It now reaches `send_request_timeout`, with a floor so that
    /// a zero cannot mean "give up before the request can be answered".
    #[test]
    fn request_timeout_honours_the_value_and_floors_zero() {
        assert_eq!(request_timeout(2_000), std::time::Duration::from_secs(2));
        assert_eq!(request_timeout(10_000), std::time::Duration::from_secs(10));
        assert_eq!(request_timeout(150), std::time::Duration::from_millis(150));
        // Floor, matching `forward_to`.
        assert_eq!(request_timeout(0), std::time::Duration::from_millis(100));
        assert_eq!(request_timeout(50), std::time::Duration::from_millis(100));
    }

    #[test]
    fn decode_isdn_address_handles_bytes_str_and_bare_tbcd() {
        pyo3::Python::initialize();
        let py_diameter = PyDiameter::new(Arc::new(DiameterManager::new()));
        pyo3::Python::attach(|python| {
            // Raw ISDN-AddressString bytes (0x91 ToN/NPI + TBCD) → E.164 str.
            let raw =
                pyo3::types::PyBytes::new(python, &[0x91, 0x13, 0x16, 0x32, 0x54, 0x76, 0xF8]);
            assert_eq!(
                py_diameter.decode_isdn_address(raw.as_any()).unwrap(),
                "31612345678",
            );

            // Bare TBCD whose first octet has bit 8 clear cannot be an
            // ISDN-AddressString and is read as digits.
            let bare = pyo3::types::PyBytes::new(python, &[0x13, 0x16, 0x32, 0x54, 0x76, 0xF8]);
            assert_eq!(
                py_diameter.decode_isdn_address(bare.as_any()).unwrap(),
                "31612345678",
            );

            // An already-decoded str is returned unchanged (idempotent) — so
            // decode_isdn_address(get_avp("MSISDN")) is safe either way.
            let already = "31612345678".into_pyobject(python).unwrap();
            assert_eq!(
                py_diameter.decode_isdn_address(already.as_any()).unwrap(),
                "31612345678",
            );

            // Wrong type → TypeError.
            let bad = 42i64.into_pyobject(python).unwrap();
            assert!(py_diameter.decode_isdn_address(bad.as_any()).is_err());
        });
    }

    #[test]
    fn encode_isdn_address_emits_ton_npi_and_roundtrips() {
        pyo3::Python::initialize();
        let py_diameter = PyDiameter::new(Arc::new(DiameterManager::new()));
        pyo3::Python::attach(|python| {
            let encoded = py_diameter.encode_isdn_address(python, "31612345678", None);
            assert_eq!(
                encoded.as_bytes(),
                &[0x91, 0x13, 0x16, 0x32, 0x54, 0x76, 0xF8],
            );
            // Round-trips back through the decoder.
            assert_eq!(
                py_diameter.decode_isdn_address(encoded.as_any()).unwrap(),
                "31612345678",
            );
            // A leading '+' is stripped (international form is the ToN/NPI byte).
            let plus = py_diameter.encode_isdn_address(python, "+31612345678", None);
            assert_eq!(plus.as_bytes(), &[0x91, 0x13, 0x16, 0x32, 0x54, 0x76, 0xF8]);
        });
    }

    /// Register a connected peer called `name` and hand its client back.
    fn register_routed_peer(manager: &DiameterManager, name: &str) -> Arc<DiameterClient> {
        let (write_tx, write_rx) = tokio::sync::mpsc::channel(1);
        // Keep the receiver alive for the peer's lifetime; nothing reads it.
        std::mem::forget(write_rx);
        let peer = Arc::new(crate::diameter::peer::DiameterPeer::new_for_test(
            rx_test_peer_config(None),
            write_tx,
        ));
        let client = Arc::new(DiameterClient::new(peer));
        manager.register(name.to_string(), Arc::clone(&client));
        client
    }

    fn route_to(
        application: crate::config::DiameterApplication,
        peer: &str,
    ) -> crate::config::DiameterRouteEntry {
        crate::config::DiameterRouteEntry {
            application,
            realm: None,
            peers: vec![peer.to_string()],
            algorithm: "failover".to_string(),
        }
    }

    /// A manager with `routes` and the peers `names`, registered in that order.
    fn routed_diameter(
        routes: &[crate::config::DiameterRouteEntry],
        names: &[&str],
    ) -> (PyDiameter, Vec<Arc<DiameterClient>>) {
        let manager = Arc::new(DiameterManager::with_routes(routes));
        let clients = names
            .iter()
            .map(|name| register_routed_peer(&manager, name))
            .collect();
        (PyDiameter::new(manager), clients)
    }

    /// A call that takes `peer=` and is given none goes to the peer the table
    /// routes its application at. It used to take whichever peer the map
    /// yielded first, so with an OCS and a CDF connected a Credit-Control
    /// request reached the CDF in some process runs and not in others.
    #[test]
    fn pick_peer_without_a_name_follows_the_route_of_the_application() {
        use crate::config::DiameterApplication::{Rf, Ro, S6a};
        let routes = [
            route_to(Ro, "ocs"),
            route_to(Rf, "cdf"),
            route_to(S6a, "hss"),
        ];
        let order = ["ocs", "cdf", "hss"];
        let reversed = ["hss", "cdf", "ocs"];
        // The map hashes with a random seed, so its order differs from one
        // manager to the next as well: build several per registration order.
        for names in [order, reversed].into_iter().cycle().take(32) {
            let (diameter, clients) = routed_diameter(&routes, &names);
            for (application, routed) in [(Ro, "ocs"), (Rf, "cdf"), (S6a, "hss")] {
                let index = names.iter().position(|name| *name == routed).unwrap();
                let picked = diameter
                    .pick_peer(&application, None)
                    .unwrap_or_else(|| panic!("{application:?} resolves"));
                assert!(
                    Arc::ptr_eq(&picked, &clients[index]),
                    "{application:?} must reach {routed} with peers registered as {names:?}"
                );
            }
        }
    }

    /// The table is authoritative: an application it does not cover gets no
    /// peer, rather than the one another application is routed at.
    #[test]
    fn pick_peer_without_a_name_gives_none_for_an_application_with_no_route() {
        use crate::config::DiameterApplication::{Rf, Ro};
        let (diameter, _clients) = routed_diameter(&[route_to(Rf, "cdf")], &["cdf", "ocs"]);
        assert!(diameter.pick_peer(&Ro, None).is_none());
        assert!(diameter.pick_peer(&Rf, None).is_some());
    }

    /// With no table at all, a node with one peer keeps sending to it.
    #[test]
    fn pick_peer_without_a_name_takes_the_connected_peer_when_no_routes_exist() {
        use crate::config::DiameterApplication::{Rf, Ro, S6a};
        let (diameter, clients) = routed_diameter(&[], &["ocs"]);
        for application in [Ro, Rf, S6a] {
            let picked = diameter.pick_peer(&application, None).unwrap();
            assert!(Arc::ptr_eq(&picked, &clients[0]), "{application:?}");
        }
    }

    /// A name the script passes wins over the table, as it always has.
    #[test]
    fn pick_peer_with_a_name_takes_that_peer_whatever_the_table_says() {
        use crate::config::DiameterApplication::Ro;
        let (diameter, clients) = routed_diameter(&[route_to(Ro, "ocs")], &["ocs", "standby"]);
        let picked = diameter.pick_peer(&Ro, Some("standby")).unwrap();
        assert!(Arc::ptr_eq(&picked, &clients[1]));
        assert!(diameter.pick_peer(&Ro, Some("absent")).is_none());
    }
}
