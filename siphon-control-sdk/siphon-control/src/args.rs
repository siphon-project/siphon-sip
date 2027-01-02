//! Python arguments turned into the client's typed values: route targets, play
//! sources, header and variable dicts, the bridge hangup policy, and an
//! originate's media plan and session timer. Each refuses what the server would
//! refuse, before a frame goes out.

use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;

use siphon_control_client::proto::media_flags::{MediaFlags, VadEngine};
use siphon_control_client::proto::sip::{PeerHangupPolicy, PlayRepeat};
use siphon_control_client::sip::{
    AorRing, DialOffer, DialOnAnswer, DialStrategy, DialTarget, OriginateMedia, OriginatePrivacy,
    PlaySource, RecordChannels, RecordDirection, RecordFormat, Ringback, RouteTarget,
    SessionRefresher, SessionTimer, SourceInput, SourceOptions, StreamChannels, StreamDirection,
    StreamMode, TargetIdentity, TransferTarget,
};
use siphon_control_client::StreamMetadata;

/// Extract one `route` target: a bare URI `str`, or a dict
/// `{uri, next_hop?, headers?, timeout?, reroute_after_progress?, route?,
/// contact_host?, contact_user?, verify_server?}`.
pub(crate) fn extract_route_target(item: &Bound<'_, PyAny>) -> PyResult<RouteTarget> {
    if let Ok(uri) = item.extract::<String>() {
        return Ok(RouteTarget::uri(uri));
    }
    let dict = item.cast::<pyo3::types::PyDict>().map_err(|_| {
        PyValueError::new_err(
            "each route target must be a URI str or a dict \
             {uri, next_hop, headers, timeout, reroute_after_progress, route, contact_host, \
             contact_user, verify_server}",
        )
    })?;
    let uri: String = match dict.get_item("uri")? {
        Some(value) => value.extract()?,
        None => {
            return Err(PyValueError::new_err(
                "route target dict requires a string 'uri'",
            ))
        }
    };
    let next_hop = match dict.get_item("next_hop")? {
        Some(value) if !value.is_none() => Some(value.extract::<String>()?),
        _ => None,
    };
    let headers = match dict.get_item("headers")? {
        Some(value) if !value.is_none() => extract_headers(&value)?,
        _ => Vec::new(),
    };
    let timeout_secs = match dict.get_item("timeout")? {
        Some(value) if !value.is_none() => Some(value.extract::<u32>()?),
        _ => None,
    };
    // A policy flag: anything but a real bool is refused, as the server refuses
    // it, rather than read as false and quietly left on the default rule.
    let reroute_after_progress = match dict.get_item("reroute_after_progress")? {
        Some(value) if !value.is_none() => value.extract::<bool>().map_err(|_| {
            PyTypeError::new_err("route target 'reroute_after_progress' must be a bool")
        })?,
        _ => false,
    };
    let route = extract_route_set(dict)?;
    let contact_host = optional_string(dict, "contact_host")?;
    let contact_user = optional_string(dict, "contact_user")?;
    Ok(RouteTarget {
        uri,
        next_hop,
        headers,
        timeout_secs,
        reroute_after_progress,
        route,
        contact_host,
        contact_user,
        verify_server: optional_verify_server(dict)?,
        session_modification: optional_session_modification(dict)?,
    })
}

/// A target's `session_modification`: `"allowed"`, `"barred"`, or absent for
/// the gateway group's default. `ValueError` for anything else, as the server
/// refuses it.
pub(crate) fn optional_session_modification(
    dict: &Bound<'_, pyo3::types::PyDict>,
) -> PyResult<Option<siphon_control_client::SessionModification>> {
    session_modification_named(optional_string(dict, "session_modification")?)
}

/// The `session_modification=` keyword of a verb, read as
/// [`optional_session_modification`] reads a target's.
pub(crate) fn session_modification_named(
    name: Option<String>,
) -> PyResult<Option<siphon_control_client::SessionModification>> {
    match name.as_deref() {
        None => Ok(None),
        Some("allowed") => Ok(Some(siphon_control_client::SessionModification::Allowed)),
        Some("barred") => Ok(Some(siphon_control_client::SessionModification::Barred)),
        Some(other) => Err(PyValueError::new_err(format!(
            "session_modification must be \"allowed\" or \"barred\", not {other:?}"
        ))),
    }
}

/// Read a target's `route`: the route set its INVITE carries, a list of Route
/// values in name-addr form (`"<sip:scscf.example;lr>"`), topmost first.
///
/// A lone string is refused rather than taken as a one-entry list: a request
/// sent with the wrong route set goes somewhere else entirely. Whether each
/// entry is exactly one Route value is the server's call, which answers
/// `bad_request` when it is not.
fn extract_route_set(dict: &Bound<'_, pyo3::types::PyDict>) -> PyResult<Vec<String>> {
    let value = match dict.get_item("route")? {
        Some(value) if !value.is_none() => value,
        _ => return Ok(Vec::new()),
    };
    if value.is_instance_of::<pyo3::types::PyString>() {
        return Err(PyTypeError::new_err(
            "target 'route' must be a list of Route entries, not a str",
        ));
    }
    value
        .extract::<Vec<String>>()
        .map_err(|_| PyTypeError::new_err("target 'route' must be a list of Route entry strings"))
}

/// Extract the `targets` of a `dial` into typed targets, refusing every shape
/// that would place a different call than the one that was written down.
pub(crate) fn extract_dial_targets(items: &[Bound<'_, PyAny>]) -> PyResult<Vec<DialTarget>> {
    let mut targets = Vec::with_capacity(items.len());
    for item in items {
        targets.push(extract_dial_target(item)?);
    }
    Ok(targets)
}

/// Extract one `dial` target: a dict `{uri, next_hop?, headers?, to?, route?,
/// contact_host?, contact_user?, profile?, offer?, reroute_after_progress?,
/// verify_server?}` dialed as written, or `{aor, headers?, to?, contact_host?,
/// contact_user?, profile?, offer?, reroute_after_progress?, verify_server?}`
/// forked to every registered contact. `contact_host` is the host of siphon's
/// own Contact on the branch (every branch of an AoR), for a peer that
/// identifies the tenant by that host, and `contact_user` the user part of that
/// Contact, otherwise userless. `profile` is the media profile for that branch
/// alone, over the dial's own; a target without one inherits the dial's.
/// `reroute_after_progress` (a `bool`, server default `True`) set `False` ends a
/// sequential dial on this target once it has rung. `verify_server` (a bool)
/// verifies the server certificate on the branch's outbound TLS.
/// `gateway_group` (a `{uri}` target only, never beside `next_hop`) sends the
/// branch through a member of that configured gateway group, as its account.
/// `instance` (a `+sip.instance`, any quoting) and `reg_id` (a non-negative
/// int, needs `instance`) on an `{aor}` target ring only that registered
/// device's binding, over its own flow; refused on a `{uri}` target.
///
/// A bare string is refused although the server accepts one as a URI. The two
/// forms do entirely different things — an AoR forks to every contact over that
/// contact's own captured flow, the only way to reach a phone registered over
/// TCP, TLS or WSS behind NAT — and `"sip:204@pbx.example"` is a plausible
/// spelling of both, so the wrong one places a call that connects to nothing
/// while the trace looks healthy.
fn extract_dial_target(item: &Bound<'_, PyAny>) -> PyResult<DialTarget> {
    let Ok(dict) = item.cast::<pyo3::types::PyDict>() else {
        return Err(PyValueError::new_err(
            "each dial target must be a dict: {\"uri\": ...} to dial it as written, \
             or {\"aor\": ...} to fork to every registered contact over its own flow",
        ));
    };
    let uri = optional_string(dict, "uri")?;
    let aor = optional_string(dict, "aor")?;
    let next_hop = optional_string(dict, "next_hop")?;
    let gateway_group = optional_string(dict, "gateway_group")?;
    let credentials =
        crate::credentials::extract_credentials(dict.get_item("credentials")?.as_ref())?;
    let to = optional_string(dict, "to")?;
    let contact_host = optional_string(dict, "contact_host")?;
    let contact_user = optional_string(dict, "contact_user")?;
    // A policy flag: anything but a real bool is refused, as the server refuses
    // it, rather than read as the default and quietly left on the old rule.
    let reroute_after_progress = match dict.get_item("reroute_after_progress")? {
        Some(value) if !value.is_none() => Some(value.extract::<bool>().map_err(|_| {
            PyTypeError::new_err("dial target 'reroute_after_progress' must be a bool")
        })?),
        _ => None,
    };
    let profile = optional_string(dict, "profile")?;
    let offer = extract_dial_offer(optional_string(dict, "offer")?)?;
    let verify_server = optional_verify_server(dict)?;
    let session_modification = optional_session_modification(dict)?;
    let route = extract_route_set(dict)?;
    let instance = optional_string(dict, "instance")?;
    let reg_id = match dict.get_item("reg_id")? {
        Some(value) if !value.is_none() => Some(value.extract::<u32>().map_err(|_| {
            PyValueError::new_err("dial target 'reg_id' must be a non-negative integer")
        })?),
        _ => None,
    };
    if (instance.is_some() || reg_id.is_some()) && aor.is_none() {
        // Only a registered AoR has bindings to choose between; the server
        // refuses the pair on a URI target.
        return Err(PyValueError::new_err(
            "a dial target's \"instance\" and \"reg_id\" select a binding of an \"aor\" target",
        ));
    }
    if reg_id.is_some() && instance.is_none() {
        return Err(PyValueError::new_err(
            "a dial target's \"reg_id\" needs the \"instance\" whose flow it names",
        ));
    }
    let headers = match dict.get_item("headers")? {
        Some(value) if !value.is_none() => extract_headers(&value)?,
        _ => Vec::new(),
    };

    let mut target = match (uri, aor) {
        (Some(_), Some(_)) => {
            return Err(PyValueError::new_err(
                "a dial target names \"uri\" or \"aor\", never both — siphon reads the \
                 aor and ignores the uri beside it",
            ))
        }
        (None, None) => {
            return Err(PyValueError::new_err(
                "a dial target requires a string \"uri\" or \"aor\"",
            ))
        }
        (Some(_), None) if gateway_group.is_some() && next_hop.is_some() => {
            // Two answers to where the branch goes; the server refuses the pair.
            return Err(PyValueError::new_err(
                "a dial target names \"gateway_group\" or \"next_hop\", never both: \
                 each says where the branch goes",
            ));
        }
        (Some(uri), None) => DialTarget::Uri {
            uri,
            next_hop,
            gateway_group,
            credentials,
            headers: Vec::new(),
            identity: TargetIdentity::default(),
            to: None,
            route,
            contact_host: None,
            contact_user: None,
            reroute_after_progress: None,
            profile: None,
            offer: None,
            verify_server: None,
            session_modification: None,
        },
        (None, Some(aor)) => {
            if next_hop.is_some() {
                // Each branch of an AoR routes over its own binding's captured
                // flow, so the server has nothing to apply a next hop to and
                // drops it.
                return Err(PyValueError::new_err(
                    "an aor target takes no \"next_hop\": each of its branches routes \
                     over its own contact's captured flow",
                ));
            }
            if gateway_group.is_some() || credentials.is_some() {
                // A registered phone is reached over the flow it registered on,
                // never through a trunk's group nor as an account; the server
                // refuses either.
                return Err(PyValueError::new_err(
                    "an aor target takes no \"gateway_group\" or \"credentials\": each of \
                     its branches routes over its own contact's captured flow",
                ));
            }
            if !route.is_empty() {
                // Each branch of an AoR follows its own binding's Path, which
                // a route set here would replace or sit in front of, so the
                // server refuses the pair.
                return Err(PyValueError::new_err(
                    "an aor target takes no \"route\": each of its branches follows \
                     its own contact's Path",
                ));
            }
            match instance {
                Some(instance) => DialTarget::aor_binding(aor, instance, reg_id),
                None => DialTarget::aor(aor),
            }
        }
    };
    for (name, value) in headers {
        target = target.header(name, value);
    }
    if let Some(to) = to {
        target = target.to(to);
    }
    if let Some(contact_host) = contact_host {
        target = target.contact_host(contact_host);
    }
    if let Some(contact_user) = contact_user {
        target = target.contact_user(contact_user);
    }
    if let Some(reroute) = reroute_after_progress {
        target = target.reroute_after_progress(reroute);
    }
    if let Some(profile) = profile {
        target = target.profile(profile);
    }
    if let Some(offer) = offer {
        target = target.offer(offer);
    }
    if let Some(setting) = session_modification {
        target = target.session_modification(setting);
    }
    if let Some(verify_server) = verify_server {
        target = target.verify_server(verify_server);
    }
    Ok(target)
}

/// Read a target's optional `verify_server`. Anything but a real bool is
/// refused, as the server refuses it: read as `false`, it would send the call
/// to a peer the app asked to have authenticated without authenticating it.
fn optional_verify_server(dict: &Bound<'_, pyo3::types::PyDict>) -> PyResult<Option<bool>> {
    match dict.get_item("verify_server")? {
        Some(value) if !value.is_none() => {
            if !value.is_instance_of::<pyo3::types::PyBool>() {
                return Err(PyTypeError::new_err(
                    "a target's 'verify_server' must be a bool",
                ));
            }
            Ok(Some(value.extract::<bool>()?))
        }
        _ => Ok(None),
    }
}

/// Read an optional non-`None` string entry out of a dict.
fn optional_string(dict: &Bound<'_, pyo3::types::PyDict>, key: &str) -> PyResult<Option<String>> {
    match dict.get_item(key)? {
        Some(value) if !value.is_none() => Ok(Some(value.extract()?)),
        _ => Ok(None),
    }
}

/// Parse a `privacy=` argument. Refused here rather than defaulted: guessing at
/// a privacy setting is how identities leak, and "I asked for restricted and got
/// presented" is not something the wire tells you afterwards.
pub(crate) fn extract_privacy(
    verb: &str,
    privacy: Option<String>,
) -> PyResult<Option<OriginatePrivacy>> {
    match privacy.as_deref() {
        None => Ok(None),
        Some("allowed") => Ok(Some(OriginatePrivacy::Allowed)),
        Some("restricted") => Ok(Some(OriginatePrivacy::Restricted)),
        Some(other) => Err(PyValueError::new_err(format!(
            "{verb} privacy must be \"allowed\" or \"restricted\", not {other:?}"
        ))),
    }
}

/// Parse `dial(strategy=...)`. Refused here rather than at the server, so a typo
/// raises before the caller's INVITEs go anywhere.
pub(crate) fn extract_dial_strategy(strategy: Option<String>) -> PyResult<Option<DialStrategy>> {
    match strategy {
        None => Ok(None),
        Some(name) => DialStrategy::from_name(&name).map(Some).ok_or_else(|| {
            PyValueError::new_err(format!(
                "dial strategy must be \"parallel\" or \"sequential\", not {name:?}"
            ))
        }),
    }
}

/// Parse `dial(on_answer=..., ringback=...)`.
///
/// A ringback is refused on a connecting dial, as the server refuses it
/// (`requires_bridge`): it would otherwise be sent and fail the whole dial.
/// A dial's or a target's `offer`: `"early"` or `"delayed"`, `None` for the
/// server's default.
pub(crate) fn extract_dial_offer(offer: Option<String>) -> PyResult<Option<DialOffer>> {
    offer
        .map(|name| {
            DialOffer::from_name(&name).ok_or_else(|| {
                PyValueError::new_err(format!(
                    "dial offer must be \"early\" or \"delayed\", not {name:?}"
                ))
            })
        })
        .transpose()
}

pub(crate) fn extract_dial_on_answer(
    on_answer: Option<String>,
    ringback: Option<Bound<'_, PyAny>>,
) -> PyResult<Option<DialOnAnswer>> {
    let ringback = ringback
        .map(|ringback| extract_ringback(&ringback))
        .transpose()?;
    match (on_answer.as_deref(), ringback) {
        (None, None) => Ok(None),
        (Some("connect"), None) => Ok(Some(DialOnAnswer::Connect)),
        (Some("bridge"), ringback) => Ok(Some(DialOnAnswer::Bridge { ringback })),
        (None | Some("connect"), Some(_)) => Err(PyValueError::new_err(
            "dial ringback needs on_answer=\"bridge\": a connecting dial's caller hears the phones' own ringing",
        )),
        (Some(other), _) => Err(PyValueError::new_err(format!(
            "dial on_answer must be \"connect\" or \"bridge\", not {other:?}"
        ))),
    }
}

/// A ringback: `True` for the server's default tone, `False` for none, or a
/// tone preset / cadence string. A bool is checked first, since Python's `True`
/// is also an int.
fn extract_ringback(object: &Bound<'_, PyAny>) -> PyResult<Ringback> {
    if let Ok(flag) = object.cast::<pyo3::types::PyBool>() {
        return Ok(if flag.is_true() {
            Ringback::Default
        } else {
            Ringback::Silent
        });
    }
    match object.extract::<String>() {
        Ok(tone) if !tone.is_empty() => Ok(Ringback::Tone(tone)),
        _ => Err(PyTypeError::new_err(
            "dial ringback must be a non-empty tone string or a bool",
        )),
    }
}

/// Parse `originate(aor=..., strategy=..., total_timeout=...)`'s ring options.
pub(crate) fn extract_aor_ring(
    strategy: Option<String>,
    total_timeout: Option<u64>,
) -> PyResult<AorRing> {
    let strategy = match strategy {
        None => None,
        Some(name) => Some(DialStrategy::from_name(&name).ok_or_else(|| {
            PyValueError::new_err(format!(
                "originate strategy must be \"parallel\" or \"sequential\", not {name:?}"
            ))
        })?),
    };
    Ok(AorRing {
        strategy,
        total_timeout_secs: total_timeout,
    })
}

/// Build the options of `fax_receive` / `fax_send`: `t38` is `"prefer"` or
/// `"never"`, anything else a `ValueError`.
pub(crate) fn fax_options(
    path: String,
    t38: Option<String>,
    station_id: Option<String>,
    ecm: Option<bool>,
    max_rate: Option<u32>,
) -> PyResult<siphon_control_client::FaxOptions> {
    use siphon_control_client::proto::fax::T38Policy;
    let mut options = siphon_control_client::FaxOptions::new(path);
    match t38.as_deref() {
        None => {}
        Some("prefer") => options = options.t38(T38Policy::Prefer),
        Some("never") => options = options.t38(T38Policy::Never),
        Some(other) => {
            return Err(pyo3::exceptions::PyValueError::new_err(format!(
                "t38 must be 'prefer' or 'never', not {other:?}"
            )))
        }
    }
    if let Some(station_id) = station_id {
        options = options.station_id(station_id);
    }
    if let Some(ecm) = ecm {
        options = options.ecm(ecm);
    }
    if let Some(max_rate) = max_rate {
        options = options.max_rate(max_rate);
    }
    Ok(options)
}

/// Parse `record_start(direction=...)`.
pub(crate) fn extract_record_direction(
    direction: Option<String>,
) -> PyResult<Option<RecordDirection>> {
    match direction {
        None => Ok(None),
        Some(name) => RecordDirection::from_name(&name).map(Some).ok_or_else(|| {
            PyValueError::new_err(format!(
                "record direction must be \"ingress\", \"egress\" or \"both\", not {name:?}"
            ))
        }),
    }
}

/// Parse `record_start(channels=...)`.
pub(crate) fn extract_record_channels(
    channels: Option<String>,
) -> PyResult<Option<RecordChannels>> {
    match channels {
        None => Ok(None),
        Some(name) => RecordChannels::from_name(&name).map(Some).ok_or_else(|| {
            PyValueError::new_err(format!(
                "record channels must be \"mono\" or \"stereo\", not {name:?}"
            ))
        }),
    }
}

/// Parse `record_start(format=...)`.
pub(crate) fn extract_record_format(format: Option<String>) -> PyResult<Option<RecordFormat>> {
    match format {
        None => Ok(None),
        Some(name) => RecordFormat::from_name(&name).map(Some).ok_or_else(|| {
            PyValueError::new_err(format!(
                "record format must be \"wav\" or \"ogg_opus\", not {name:?}"
            ))
        }),
    }
}

/// Parse `record_add_source(ingress=..., egress=..., owner_egress=...)`.
pub(crate) fn extract_source_options(
    ingress: Option<String>,
    egress: Option<String>,
    owner_egress: Option<String>,
) -> PyResult<SourceOptions> {
    let input = |key: &str, name: Option<String>| -> PyResult<SourceInput> {
        match name {
            None => Ok(SourceInput::None),
            Some(name) => SourceInput::from_name(&name).ok_or_else(|| {
                PyValueError::new_err(format!(
                    "record_add_source {key} must be \"left\", \"right\" or \"none\", not {name:?}"
                ))
            }),
        }
    };
    let mut options = SourceOptions::default()
        .ingress(input("ingress", ingress)?)
        .egress(input("egress", egress)?);
    match owner_egress.as_deref() {
        None | Some("record") => {}
        Some("mute") => options = options.mute_owner_egress(),
        Some(other) => {
            return Err(PyValueError::new_err(format!(
                "record_add_source owner_egress must be \"record\" or \"mute\", not {other:?}"
            )))
        }
    }
    Ok(options)
}

/// Parse `stream_start(mode=...)` / `stream_stop(mode=...)`.
pub(crate) fn extract_stream_mode(mode: &str) -> PyResult<StreamMode> {
    StreamMode::from_name(mode).ok_or_else(|| {
        PyValueError::new_err(format!(
            "stream mode must be \"tee\", \"bridge\", \"split\" or \"join\", not {mode:?}"
        ))
    })
}

/// Parse a `party=` / `whisper_to=` argument: `"offerer"` or `"answerer"`.
/// Anything else raises `ValueError` naming the argument, never read as the
/// default party.
pub(crate) fn extract_party(
    argument: &str,
    party: Option<String>,
) -> PyResult<Option<siphon_control_client::BridgeParty>> {
    party
        .map(|name| {
            siphon_control_client::BridgeParty::from_name(&name).ok_or_else(|| {
                PyValueError::new_err(format!(
                    "{argument} must be \"offerer\" or \"answerer\", not {name:?}"
                ))
            })
        })
        .transpose()
}

/// Parse `stream_start(direction=...)`.
pub(crate) fn extract_stream_direction(
    direction: Option<String>,
) -> PyResult<Option<StreamDirection>> {
    match direction {
        None => Ok(None),
        Some(name) => StreamDirection::from_name(&name).map(Some).ok_or_else(|| {
            PyValueError::new_err(format!(
                "stream direction must be \"both\", \"caller\" or \"callee\", not {name:?}"
            ))
        }),
    }
}

/// Parse `stream_start(channels=...)`.
pub(crate) fn extract_stream_channels(channels: Option<u8>) -> PyResult<Option<StreamChannels>> {
    match channels {
        None => Ok(None),
        Some(count) => StreamChannels::from_count(count).map(Some).ok_or_else(|| {
            PyValueError::new_err(format!(
                "stream channels must be 1 (mono) or 2 (stereo), not {count}"
            ))
        }),
    }
}

/// Build a [`PlaySource`] from the mutually-exclusive `file` / `db_id` / `blob`
/// kwargs (exactly one must be set — mirrors the in-process `play_media`).
/// A bridge's `metadata`: a `dict`, checked against the same 4096-byte bound
/// the server and the engine hold it to, so a bad one never leaves the process.
/// The error names the size, never the content.
pub(crate) fn extract_stream_metadata(
    object: Option<&Bound<'_, PyAny>>,
) -> PyResult<Option<StreamMetadata>> {
    let Some(object) = object.filter(|object| !object.is_none()) else {
        return Ok(None);
    };
    if !object.is_instance_of::<pyo3::types::PyDict>() {
        return Err(PyValueError::new_err(
            "stream_start metadata must be a dict (a JSON object)",
        ));
    }
    let value = crate::py_to_json(object)?;
    StreamMetadata::try_from(value)
        .map(Some)
        .map_err(|error| PyValueError::new_err(format!("stream_start metadata: {error}")))
}

pub(crate) fn build_play_source(
    file: Option<String>,
    db_id: Option<u64>,
    blob: Option<Vec<u8>>,
    tone: Option<String>,
    url: Option<String>,
) -> PyResult<PlaySource> {
    match (file, db_id, blob, tone, url) {
        (Some(file), None, None, None, None) => Ok(PlaySource::file(file)),
        (None, Some(db_id), None, None, None) => Ok(PlaySource::db_id(db_id)),
        (None, None, Some(blob), None, None) => Ok(PlaySource::blob(blob)),
        (None, None, None, Some(tone), None) => Ok(PlaySource::tone(tone)),
        (None, None, None, None, Some(url)) => Ok(PlaySource::url(url)),
        _ => Err(PyValueError::new_err(
            "play requires exactly one of file (str), db_id (int), blob (bytes), tone (str), \
             or url (str)",
        )),
    }
}

/// Read the `repeat` argument of `play`: a total play count, or `"inf"` to play
/// until stopped. Refused here rather than at the server, so a typo raises
/// before the call is touched.
pub(crate) fn extract_play_repeat(
    repeat: Option<&Bound<'_, PyAny>>,
) -> PyResult<Option<PlayRepeat>> {
    let Some(repeat) = repeat.filter(|repeat| !repeat.is_none()) else {
        return Ok(None);
    };
    if let Ok(times) = repeat.extract::<u64>() {
        return Ok(Some(PlayRepeat::Times(times)));
    }
    match repeat.extract::<String>() {
        Ok(token) if token.eq_ignore_ascii_case("inf") => Ok(Some(PlayRepeat::Forever)),
        _ => Err(PyValueError::new_err(
            "repeat must be a total play count (a non-negative integer) or \"inf\" to play until stopped",
        )),
    }
}

/// Parse the `on_peer_hangup` argument of `bridge`. Refused here rather than at
/// the server, so a typo raises before anything touches the two live calls.
pub(crate) fn parse_peer_hangup(policy: Option<String>) -> PyResult<Option<PeerHangupPolicy>> {
    match policy {
        None => Ok(None),
        Some(token) => PeerHangupPolicy::parse(&token).map(Some).ok_or_else(|| {
            PyValueError::new_err(format!(
                "on_peer_hangup must be \"hangup\" or \"hold\", got {token:?}"
            ))
        }),
    }
}

/// Extract a `{name: value}` header dict into ordered string pairs.
pub(crate) fn extract_headers(object: &Bound<'_, PyAny>) -> PyResult<Vec<(String, String)>> {
    extract_string_pairs(object, "headers")
}

/// A verb's optional `headers=`: none is no headers.
pub(crate) fn optional_headers(
    headers: Option<Bound<'_, PyAny>>,
) -> PyResult<Vec<(String, String)>> {
    headers.map_or_else(|| Ok(Vec::new()), |headers| extract_headers(&headers))
}

/// Extract a `{str: str}` dict named `what` into ordered string pairs.
pub(crate) fn extract_string_pairs(
    object: &Bound<'_, PyAny>,
    what: &str,
) -> PyResult<Vec<(String, String)>> {
    let dict = object
        .cast::<pyo3::types::PyDict>()
        .map_err(|_| PyValueError::new_err(format!("{what} must be a dict of str -> str")))?;
    let mut pairs = Vec::with_capacity(dict.len());
    for (key, value) in dict.iter() {
        pairs.push((key.extract::<String>()?, value.extract::<String>()?));
    }
    Ok(pairs)
}

/// `media_flags={...}`: a dict of the twelve processing settings the server
/// merges over the profile for one call. `ValueError` for a key it does not
/// take, a `None` value or a `ws_vad_engine` other than `"energy"` /
/// `"neural"`; `TypeError` for a value of the wrong type. The server checks the
/// ranges.
pub(crate) fn extract_media_flags(object: &Bound<'_, PyAny>) -> PyResult<MediaFlags> {
    let dict = object.cast::<pyo3::types::PyDict>().map_err(|_| {
        PyTypeError::new_err("media_flags must be a dict of processing setting to value")
    })?;
    let mut flags = MediaFlags::default();
    for (key, value) in dict.iter() {
        let key: String = key.extract()?;
        if value.is_none() {
            return Err(PyValueError::new_err(format!(
                "media_flags {key:?} is None; leave the key out to keep the profile's value"
            )));
        }
        let flag = |value: &Bound<'_, PyAny>| -> PyResult<bool> {
            // A Python int is not a bool here, whatever `bool(1)` says.
            value
                .cast::<pyo3::types::PyBool>()
                .map(|flag| flag.is_true())
                .map_err(|_| PyTypeError::new_err(format!("media_flags {key:?} must be a bool")))
        };
        match key.as_str() {
            "echo_cancellation" => flags.echo_cancellation = Some(flag(&value)?),
            "echo_long_tail" => flags.echo_long_tail = Some(flag(&value)?),
            "echo_residual_suppression" => flags.echo_residual_suppression = Some(flag(&value)?),
            "noise_suppression" => flags.noise_suppression = Some(flag(&value)?),
            "ws_vad" => flags.ws_vad = Some(flag(&value)?),
            "ws_barge_in" => flags.ws_barge_in = Some(flag(&value)?),
            "echo_delay_search_ms" => flags.echo_delay_search_ms = Some(value.extract()?),
            "ws_vad_min_speech_ms" => flags.ws_vad_min_speech_ms = Some(value.extract()?),
            "ws_vad_hangover_ms" => flags.ws_vad_hangover_ms = Some(value.extract()?),
            "ws_sample_rate" => flags.ws_sample_rate = Some(value.extract()?),
            "ws_vad_threshold" => flags.ws_vad_threshold = Some(value.extract()?),
            "ws_vad_engine" => {
                let name: String = value.extract()?;
                let engine = match name.to_ascii_lowercase().as_str() {
                    "energy" => Some(VadEngine::Energy),
                    "neural" => Some(VadEngine::Neural),
                    _ => None,
                };
                let Some(engine) = engine else {
                    let message = format!(
                        "media_flags ws_vad_engine must be \"energy\" or \"neural\", not {name:?}"
                    );
                    return Err(PyValueError::new_err(message));
                };
                flags.ws_vad_engine = Some(engine);
            }
            other => {
                return Err(PyValueError::new_err(format!(
                    "media_flags takes echo_cancellation, echo_delay_search_ms, echo_long_tail, \
                     echo_residual_suppression, noise_suppression, ws_vad, ws_vad_engine, \
                     ws_vad_min_speech_ms, ws_vad_threshold, ws_vad_hangover_ms, ws_barge_in \
                     and ws_sample_rate, not {other:?}"
                )))
            }
        }
    }
    Ok(flags)
}

/// The optional `media_flags=` keyword, read with [`extract_media_flags`].
pub(crate) fn optional_media_flags(
    object: Option<&Bound<'_, PyAny>>,
) -> PyResult<Option<MediaFlags>> {
    object
        .filter(|object| !object.is_none())
        .map(extract_media_flags)
        .transpose()
}

/// The media plan of `client.originate(...)`: exactly one of `media=True`
/// (siphon anchors the leg, shaped by `profile` / `ws_uri` / `media_flags`),
/// `sdp` (your own offer) or `body` with its `content_type`. Anything else
/// raises `ValueError` before a frame goes out, as the server would refuse it.
pub(crate) fn originate_media(
    media: bool,
    profile: Option<String>,
    ws_uri: Option<String>,
    media_flags: Option<MediaFlags>,
    offer: Option<DialOffer>,
    sdp: Option<String>,
    body: Option<String>,
    content_type: Option<String>,
) -> PyResult<OriginateMedia> {
    let plan = match (media, sdp, body) {
        (true, None, None) if content_type.is_none() => {
            return Ok(OriginateMedia::Anchor {
                profile,
                ws_uri,
                media_flags,
                offer,
            })
        }
        (false, Some(sdp), None) if content_type.is_none() => OriginateMedia::Sdp(sdp),
        (false, None, Some(body)) => OriginateMedia::Body {
            body,
            content_type: content_type.unwrap_or_else(|| "application/sdp".to_string()),
        },
        (false, None, None) => {
            return Err(PyValueError::new_err(
                "originate needs a media plan: media=True (siphon anchors the leg), sdp=... or body=...",
            ))
        }
        _ => {
            return Err(PyValueError::new_err(
                "originate takes exactly one media plan: media=True, sdp=... or body=... (content_type goes with body)",
            ))
        }
    };
    if profile.is_some() || ws_uri.is_some() || media_flags.is_some() || offer.is_some() {
        return Err(PyValueError::new_err(
            "originate profile, ws_uri, media_flags and offer go with media=True, where siphon anchors the leg",
        ));
    }
    Ok(plan)
}

/// `session_timer={"expires", "min_se", "refresher"}`, the dict the script API's
/// `b2bua.originate` takes, each key left out taking the server's default.
/// `ValueError` for another key or a refresher that is not `uac`, `uas` or
/// `b2bua`, `TypeError` for an interval that is not an int.
pub(crate) fn extract_session_timer(object: &Bound<'_, PyAny>) -> PyResult<SessionTimer> {
    if let Ok(name) = object.extract::<String>() {
        if name == "off" {
            return Ok(SessionTimer::off());
        }
        return Err(PyValueError::new_err(format!(
            "session_timer must be \"off\" or a dict, not {name:?}"
        )));
    }
    let dict = object.cast::<pyo3::types::PyDict>().map_err(|_| {
        PyTypeError::new_err(
            "session_timer must be a dict: {\"expires\", \"min_se\", \"refresher\"}",
        )
    })?;
    let mut timer = SessionTimer::default();
    for (key, value) in dict.iter() {
        let key: String = key.extract()?;
        match key.as_str() {
            "expires" => timer.expires = Some(value.extract()?),
            "min_se" => timer.min_se = Some(value.extract()?),
            "refresher" => {
                let name: String = value.extract()?;
                let Some(refresher) = SessionRefresher::from_name(&name) else {
                    return Err(PyValueError::new_err(format!(
                        "session_timer refresher must be \"uac\", \"uas\" or \"b2bua\", not {name:?}"
                    )));
                };
                timer.refresher = Some(refresher);
            }
            other => {
                return Err(PyValueError::new_err(format!(
                    "session_timer takes expires, min_se and refresher, not {other:?}"
                )))
            }
        }
    }
    Ok(timer)
}

/// The target of a transfer verb: a URI, or a registered AoR — never both.
/// `route` is the route set of a URI target's INVITE: an AoR follows its own
/// binding's Path, and with no target the Refer-To is dialled as the referrer
/// wrote it, so a route set beside either is refused rather than dropped.
/// `instance` (and `reg_id`, which needs it) narrows an `aor` to one
/// registered device, and is refused without one, as the server refuses it.
pub(crate) fn transfer_target(
    verb: &str,
    target: Option<String>,
    aor: Option<String>,
    route: Option<Vec<String>>,
    instance: Option<String>,
    reg_id: Option<u32>,
) -> PyResult<Option<TransferTarget>> {
    let route = route.unwrap_or_default();
    if (instance.is_some() || reg_id.is_some()) && aor.is_none() {
        return Err(PyValueError::new_err(format!(
            "{verb} instance= and reg_id= select a binding of an aor=, and none is given"
        )));
    }
    if reg_id.is_some() && instance.is_none() {
        return Err(PyValueError::new_err(format!(
            "{verb} reg_id= needs the instance= whose flow it names"
        )));
    }
    match (target, aor) {
        (Some(_), Some(_)) => Err(PyValueError::new_err(format!(
            "{verb} takes a target URI or aor=, not both"
        ))),
        (Some(uri), None) if route.is_empty() => Ok(Some(TransferTarget::Uri(uri))),
        (Some(uri), None) => Ok(Some(TransferTarget::uri_routed(uri, route))),
        (None, Some(_)) if !route.is_empty() => Err(PyValueError::new_err(format!(
            "{verb} route= applies to a target URI: an aor= routes each contact over its \
                 own binding's Path"
        ))),
        (None, Some(aor)) => Ok(Some(match instance {
            Some(instance) => TransferTarget::aor_binding(aor, instance, reg_id),
            None => TransferTarget::Aor(aor),
        })),
        (None, None) if !route.is_empty() => Err(PyValueError::new_err(format!(
            "{verb} route= needs the target URI it is the route set of"
        ))),
        (None, None) => Ok(None),
    }
}
