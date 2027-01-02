//! Fax termination on the media engine (siphon-rtp 1.17.0): what siphon asks
//! for, what it keeps of an armed fax, and the events the engine reports.
//!
//! The engine is the fax terminal (ITU-T T.30 over T.38, UDPTL) of a
//! single-leg call it answered or offered itself. It is armed as a receiver or
//! a sender (`fax_receive` / `fax_send`), answers with a `fax_id`, and from
//! then on reports the session as `fax_*` events until exactly one of
//! `fax_completed` and `fax_failed` ends it. The switch of the call to T.38 is
//! a re-INVITE, which is siphon's to send or to answer
//! ([`crate::dispatcher::b2bua::fax_t38`]).
//!
//! siphon keeps one [`FaxRecord`] per armed fax ([`fax_registry`]) so a
//! controller that reconnects finds it (`resync`) and `fax_stop` can name the
//! channel's fax without its id. A record goes with the event that ends the
//! fax, and a sweep drops the record of a call that is gone
//! ([`sweep_ended_faxes`]), so the store drains back to empty however a fax
//! ends.

use std::sync::OnceLock;

use dashmap::DashMap;

/// What an engine that terminates fax over T.38 lists in `node_info`.
pub const FAX_T38_FEATURE: &str = "fax_t38";

/// What an engine that runs the fax modems on the audio stream lists in
/// `node_info`: the only way `t38: never` can carry a fax.
pub const FAX_AUDIO_FEATURE: &str = "fax_audio";

/// Which way the document goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaxDirection {
    /// The engine receives the document into the armed file.
    Receive,
    /// The engine sends the armed file.
    Send,
}

impl FaxDirection {
    /// The wire name: `receive` or `send`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Receive => "receive",
            Self::Send => "send",
        }
    }
}

/// Whether siphon switches the call to T.38 itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum T38Policy {
    /// siphon re-INVITEs the call to T.38 as soon as the fax is armed, and
    /// takes the peer's own switch too. The default: a gateway that never
    /// re-offers would otherwise leave the fax waiting until T.30's T1 ran
    /// out.
    Prefer,
    /// The fax runs on the audio stream: nothing is re-offered, and it is
    /// armed only on an engine that lists [`FAX_AUDIO_FEATURE`].
    Never,
}

impl T38Policy {
    /// Read a `t38` argument: absent is [`T38Policy::Prefer`].
    pub fn parse(value: Option<&str>) -> Result<Self, String> {
        match value {
            None | Some("prefer") => Ok(Self::Prefer),
            Some("never") => Ok(Self::Never),
            Some(other) => Err(format!("t38 {other:?} is prefer or never")),
        }
    }

    /// The wire name: `prefer` or `never`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Prefer => "prefer",
            Self::Never => "never",
        }
    }
}

/// What a `fax_receive` or `fax_send` asks the engine for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FaxRequest {
    pub direction: FaxDirection,
    /// Absolute path of the TIFF Class F file to write (receive) or send.
    pub path: String,
    /// Our CSI (receive) or TSI (send): digits, `+` and space, at most 20.
    pub local_station_id: Option<String>,
    /// Error correction mode (T.30 Annex A); absent is offered.
    pub ecm: Option<bool>,
    /// The fastest rate, in bit/s; absent is no cap.
    pub max_rate_bps: Option<u32>,
    /// The SIP Call-ID the engine stamps on every fax event.
    pub sip_call_id: Option<String>,
}

impl FaxRequest {
    /// A request from what a controller or a script gave, checked the way the
    /// engine checks it, so a bad argument is refused before the engine is
    /// asked. The SIP Call-ID is filled in by whoever arms it.
    pub fn build(
        direction: FaxDirection,
        path: &str,
        local_station_id: Option<String>,
        ecm: Option<bool>,
        max_rate_bps: Option<u32>,
    ) -> Result<Self, String> {
        if !path.starts_with('/') {
            return Err(format!("path must be an absolute path, not {path:?}"));
        }
        if let Some(station_id) = local_station_id.as_deref() {
            check_station_id(station_id)?;
        }
        if let Some(rate) = max_rate_bps {
            check_max_rate(rate)?;
        }
        Ok(Self {
            direction,
            path: path.to_string(),
            local_station_id,
            ecm,
            max_rate_bps,
            sip_call_id: None,
        })
    }
}

/// The longest station identifier T.30 carries (Table 3: 20 characters).
const STATION_ID_MAX: usize = 20;

/// Check a station identifier the way the engine does (T.30 Table 3: digits,
/// `+` and space, at most 20), so a bad one is refused before the engine is
/// asked.
pub fn check_station_id(station_id: &str) -> Result<(), String> {
    if station_id.chars().count() > STATION_ID_MAX {
        return Err(format!(
            "station_id is at most {STATION_ID_MAX} characters (T.30 Table 3)"
        ));
    }
    if let Some(bad) = station_id
        .chars()
        .find(|character| !(character.is_ascii_digit() || *character == '+' || *character == ' '))
    {
        return Err(format!(
            "station_id holds {bad:?}: only digits, '+' and space (T.30 Table 3)"
        ));
    }
    Ok(())
}

/// Check a rate cap the way the engine does: below V.27 ter's 2400 bit/s is
/// refused.
pub fn check_max_rate(max_rate_bps: u32) -> Result<(), String> {
    if max_rate_bps < siphon_rtp_proto::FAX_MIN_RATE_BPS {
        return Err(format!(
            "max_rate_bps {max_rate_bps} is below {} bit/s, the slowest rate T.30 has",
            siphon_rtp_proto::FAX_MIN_RATE_BPS
        ));
    }
    Ok(())
}

/// Which `fax_*` event the engine sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaxEventKind {
    /// A fax tone was heard on a call armed with `fax_detection`.
    Detected,
    /// The armed fax moved to T.38.
    TransportChanged,
    /// One page was received or sent and answered.
    Page,
    /// The whole document went through; a received file is in place.
    Completed,
    /// The fax ended without the whole document.
    Failed,
}

impl FaxEventKind {
    /// The control-plane event name (`FaxDetected`, ...).
    pub fn control_name(self) -> &'static str {
        match self {
            Self::Detected => "FaxDetected",
            Self::TransportChanged => "FaxTransportChanged",
            Self::Page => "FaxPage",
            Self::Completed => "FaxCompleted",
            Self::Failed => "FaxFailed",
        }
    }

    /// The name a script's `@rtpengine.on_fax` handler is given
    /// (`detected`, ...).
    pub fn script_name(self) -> &'static str {
        match self {
            Self::Detected => "detected",
            Self::TransportChanged => "transport_changed",
            Self::Page => "page",
            Self::Completed => "completed",
            Self::Failed => "failed",
        }
    }

    /// Whether the event ends the fax (exactly one of these ends every armed
    /// fax).
    pub fn ends_fax(self) -> bool {
        matches!(self, Self::Completed | Self::Failed)
    }
}

/// A `fax_*` event, carried by
/// [`crate::rtpengine::events::RtpEngineEvent::Fax`].
#[derive(Debug, Clone)]
pub struct FaxEvent {
    /// The engine call-id the fax runs on.
    pub call_id: String,
    pub from_tag: String,
    pub kind: FaxEventKind,
    /// The armed fax; absent on `fax_detected`, which comes before anything
    /// is armed.
    pub fax_id: Option<String>,
    /// The SIP Call-ID the engine stamped, when it had one.
    pub sip_call_id: Option<String>,
    /// The event's own fields as the engine sent them (`signal`, `page`,
    /// `path`, `reason`, ...), without `event`, `call_id`, `from_tag`,
    /// `fax_id` and `sip_call_id`.
    pub details: serde_json::Value,
}

impl FaxEvent {
    /// The event as the control plane and scripts see it: its details with
    /// the `fax_id` put back.
    pub fn payload(&self) -> serde_json::Value {
        let mut payload = match &self.details {
            serde_json::Value::Object(map) => map.clone(),
            _ => serde_json::Map::new(),
        };
        if let Some(fax_id) = &self.fax_id {
            payload.insert("fax_id".to_string(), serde_json::json!(fax_id));
        }
        serde_json::Value::Object(payload)
    }
}

/// What siphon keeps of one armed fax.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FaxRecord {
    pub fax_id: String,
    /// The engine call and tag it runs on.
    pub engine_call_id: String,
    pub from_tag: String,
    /// The SIP Call-ID of the channel it is armed on.
    pub sip_call_id: String,
    pub direction: FaxDirection,
    pub t38: T38Policy,
    /// `t38` once the call switched; absent while it is still on audio.
    pub transport: Option<String>,
    /// Pages kept (receive) or confirmed (send) so far.
    pub pages: u32,
    /// The media session store that holds the call: the registry is
    /// process-wide, and a sweep may only judge the records of its own store.
    pub owner: usize,
}

impl FaxRecord {
    /// The fax as `resync` reports it.
    pub fn snapshot(&self) -> serde_json::Value {
        serde_json::json!({
            "fax_id": self.fax_id,
            "direction": self.direction.as_str(),
            "t38": self.t38.as_str(),
            "transport": self.transport,
            "pages": self.pages,
        })
    }
}

/// Every armed fax, keyed by `fax_id`.
pub fn fax_registry() -> &'static DashMap<String, FaxRecord> {
    static REGISTRY: OnceLock<DashMap<String, FaxRecord>> = OnceLock::new();
    REGISTRY.get_or_init(DashMap::new)
}

/// Keep `record`: the engine accepted the arming verb.
pub fn record_armed(record: FaxRecord) {
    fax_registry().insert(record.fax_id.clone(), record);
}

/// The fax armed on the channel `sip_call_id`, if any.
pub fn armed_on(sip_call_id: &str) -> Option<FaxRecord> {
    fax_registry()
        .iter()
        .find(|entry| entry.sip_call_id == sip_call_id)
        .map(|entry| entry.value().clone())
}

/// Bring the record of the fax `event` names up to date, and drop it when the
/// event ends the fax. Returns the SIP Call-ID of the channel the fax is armed
/// on, when siphon armed it.
pub fn apply_event(event: &FaxEvent) -> Option<String> {
    let fax_id = event.fax_id.as_deref()?;
    if event.kind.ends_fax() {
        return fax_registry()
            .remove(fax_id)
            .map(|(_, record)| record.sip_call_id);
    }
    let mut record = fax_registry().get_mut(fax_id)?;
    match event.kind {
        FaxEventKind::TransportChanged => {
            record.transport = event
                .details
                .get("transport")
                .and_then(|transport| transport.as_str())
                .map(str::to_string);
        }
        FaxEventKind::Page => {
            let kept = event
                .details
                .get("result")
                .and_then(|result| result.as_str())
                .is_some_and(|result| result != "rejected");
            if kept {
                record.pages += 1;
            }
        }
        _ => {}
    }
    Some(record.sip_call_id.clone())
}

/// Drop the records of faxes whose channel is gone: the engine ends a fax
/// with its call (`fax_failed` reason `call_ended`), but a lost control
/// connection never delivers that, and a record must not outlive its call.
pub fn sweep_ended_faxes(owner: usize, call_is_live: impl Fn(&str) -> bool) {
    fax_registry().retain(|_, record| record.owner != owner || call_is_live(&record.sip_call_id));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(fax_id: &str, sip_call_id: &str) -> FaxRecord {
        FaxRecord {
            fax_id: fax_id.to_string(),
            engine_call_id: sip_call_id.to_string(),
            from_tag: "caller-tag".to_string(),
            sip_call_id: sip_call_id.to_string(),
            direction: FaxDirection::Receive,
            t38: T38Policy::Prefer,
            transport: None,
            pages: 0,
            owner: 1,
        }
    }

    fn event(fax_id: &str, kind: FaxEventKind, details: serde_json::Value) -> FaxEvent {
        FaxEvent {
            call_id: "engine-call".to_string(),
            from_tag: "caller-tag".to_string(),
            kind,
            fax_id: Some(fax_id.to_string()),
            sip_call_id: None,
            details,
        }
    }

    #[test]
    fn t38_policy_reads_prefer_by_default_and_refuses_anything_else() {
        assert_eq!(T38Policy::parse(None), Ok(T38Policy::Prefer));
        assert_eq!(T38Policy::parse(Some("prefer")), Ok(T38Policy::Prefer));
        assert_eq!(T38Policy::parse(Some("never")), Ok(T38Policy::Never));
        assert!(T38Policy::parse(Some("always")).is_err());
        assert_eq!(T38Policy::Prefer.as_str(), "prefer");
        assert_eq!(T38Policy::Never.as_str(), "never");
    }

    #[test]
    fn a_request_is_checked_before_the_engine_is_asked() {
        let request = FaxRequest::build(
            FaxDirection::Receive,
            "/var/spool/fax/in.tif",
            Some("+1 555 0100".to_string()),
            Some(false),
            Some(9_600),
        )
        .expect("a good request");
        assert_eq!(request.path, "/var/spool/fax/in.tif");
        assert_eq!(request.sip_call_id, None);
        let refused = |path: &str, station: Option<&str>, rate: Option<u32>| {
            FaxRequest::build(
                FaxDirection::Send,
                path,
                station.map(str::to_string),
                None,
                rate,
            )
            .expect_err("refused")
        };
        assert!(refused("in.tif", None, None).contains("absolute"));
        assert!(refused("", None, None).contains("absolute"));
        assert!(refused("/in.tif", Some("abc"), None).contains("station_id"));
        assert!(refused("/in.tif", None, Some(2_399)).contains("2400"));
    }

    #[test]
    fn station_ids_follow_t30_table_3() {
        assert!(check_station_id("+1 555 0100").is_ok());
        assert!(check_station_id("").is_ok());
        assert!(check_station_id("12345678901234567890").is_ok());
        assert!(check_station_id("123456789012345678901").is_err());
        assert!(check_station_id("555-0100").is_err());
        assert!(check_station_id("fax").is_err());
    }

    #[test]
    fn a_rate_below_v27ter_is_refused() {
        assert!(check_max_rate(2_400).is_ok());
        assert!(check_max_rate(14_400).is_ok());
        assert!(check_max_rate(2_399).is_err());
        assert!(check_max_rate(0).is_err());
    }

    #[test]
    fn event_names_for_the_control_plane_and_scripts() {
        let kinds = [
            (FaxEventKind::Detected, "FaxDetected", "detected", false),
            (
                FaxEventKind::TransportChanged,
                "FaxTransportChanged",
                "transport_changed",
                false,
            ),
            (FaxEventKind::Page, "FaxPage", "page", false),
            (FaxEventKind::Completed, "FaxCompleted", "completed", true),
            (FaxEventKind::Failed, "FaxFailed", "failed", true),
        ];
        for (kind, control, script, ends) in kinds {
            assert_eq!(kind.control_name(), control);
            assert_eq!(kind.script_name(), script);
            assert_eq!(kind.ends_fax(), ends);
        }
        assert_eq!(FaxDirection::Receive.as_str(), "receive");
        assert_eq!(FaxDirection::Send.as_str(), "send");
    }

    #[test]
    fn the_payload_carries_the_details_and_the_fax_id() {
        let page = event(
            "fax-payload",
            FaxEventKind::Page,
            serde_json::json!({"page": 1, "result": "confirmed"}),
        );
        assert_eq!(
            page.payload(),
            serde_json::json!({"page": 1, "result": "confirmed", "fax_id": "fax-payload"})
        );
    }

    #[test]
    fn events_update_the_record_and_the_end_drops_it() {
        record_armed(record("fax-events", "sip-events"));
        assert_eq!(
            armed_on("sip-events").map(|record| record.fax_id),
            Some("fax-events".to_string())
        );
        let changed = event(
            "fax-events",
            FaxEventKind::TransportChanged,
            serde_json::json!({"transport": "t38"}),
        );
        assert_eq!(apply_event(&changed).as_deref(), Some("sip-events"));
        for result in ["confirmed", "rejected", "degraded"] {
            apply_event(&event(
                "fax-events",
                FaxEventKind::Page,
                serde_json::json!({"result": result}),
            ));
        }
        let kept = armed_on("sip-events").expect("armed");
        assert_eq!(kept.transport.as_deref(), Some("t38"));
        assert_eq!(kept.pages, 2, "a rejected page is not kept");
        assert_eq!(
            kept.snapshot(),
            serde_json::json!({
                "fax_id": "fax-events",
                "direction": "receive",
                "t38": "prefer",
                "transport": "t38",
                "pages": 2,
            })
        );
        let completed = event("fax-events", FaxEventKind::Completed, serde_json::json!({}));
        assert_eq!(apply_event(&completed).as_deref(), Some("sip-events"));
        assert!(armed_on("sip-events").is_none());
        assert!(apply_event(&completed).is_none(), "nothing left to end");
    }

    #[test]
    fn the_sweep_drops_the_fax_of_a_call_that_is_gone() {
        record_armed(record("fax-sweep-live", "sip-sweep-live"));
        record_armed(record("fax-sweep-gone", "sip-sweep-gone"));
        let mut other_store = record("fax-sweep-other", "sip-sweep-other");
        other_store.owner = 2;
        record_armed(other_store);
        sweep_ended_faxes(1, |sip_call_id| sip_call_id == "sip-sweep-live");
        assert!(armed_on("sip-sweep-live").is_some());
        assert!(armed_on("sip-sweep-gone").is_none());
        assert!(
            armed_on("sip-sweep-other").is_some(),
            "another store's record is not this sweep's to judge"
        );
        fax_registry().remove("fax-sweep-other");
        fax_registry().remove("fax-sweep-live");
    }

    #[test]
    fn a_detection_names_no_fax_and_touches_no_record() {
        let detected = FaxEvent {
            fax_id: None,
            ..event(
                "unused",
                FaxEventKind::Detected,
                serde_json::json!({"signal": "cng"}),
            )
        };
        assert!(apply_event(&detected).is_none());
        assert_eq!(detected.payload(), serde_json::json!({"signal": "cng"}));
    }
}
