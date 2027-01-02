//! The typed `fax_receive` / `fax_send` / `fax_stop` surface.
//!
//! Split from [`sip`](crate::sip) for the reason [`recording`](crate::recording)
//! is: that file is at its size budget.
//!
//! The media engine is the fax terminal of a call it answered itself (siphon-rtp
//! on an engine that lists `fax_t38`). The reply is the arming; the fax reports
//! as `FaxTransportChanged`, `FaxPage`, then one `FaxCompleted` (sent only once
//! a received file is closed) or `FaxFailed` on the channel's events, their
//! payloads in [`siphon_control_proto::fax`].

use serde_json::json;

use siphon_control_proto::fax::T38Policy;
use siphon_control_proto::sip::SipVerb;

use crate::error::ControlError;
use crate::sip::Call;

/// Shaping for [`Call::fax_receive`] and [`Call::fax_send`]. Every field left
/// `None` takes the server's default.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FaxOptions {
    path: String,
    t38: Option<T38Policy>,
    station_id: Option<String>,
    ecm: Option<bool>,
    max_rate: Option<u32>,
}

impl FaxOptions {
    /// The absolute path of the TIFF Class F file to write (receive) or send.
    pub fn new(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            ..Self::default()
        }
    }

    /// How the fax gets onto T.38; the server's default is
    /// [`T38Policy::Prefer`].
    pub fn t38(mut self, t38: T38Policy) -> Self {
        self.t38 = Some(t38);
        self
    }

    /// Our CSI (receive) or TSI (send): digits, `+` and space, at most 20.
    pub fn station_id(mut self, station_id: impl Into<String>) -> Self {
        self.station_id = Some(station_id.into());
        self
    }

    /// Offer error correction mode (the server's default is on).
    pub fn ecm(mut self, ecm: bool) -> Self {
        self.ecm = Some(ecm);
        self
    }

    /// Cap the rate, in bit/s (at least 2400).
    pub fn max_rate(mut self, max_rate: u32) -> Self {
        self.max_rate = Some(max_rate);
        self
    }

    fn to_json(&self) -> serde_json::Value {
        let mut args = serde_json::Map::new();
        args.insert("path".to_string(), json!(self.path));
        if let Some(t38) = self.t38 {
            args.insert("t38".to_string(), json!(t38.as_str()));
        }
        if let Some(station_id) = &self.station_id {
            args.insert("station_id".to_string(), json!(station_id));
        }
        if let Some(ecm) = self.ecm {
            args.insert("ecm".to_string(), json!(ecm));
        }
        if let Some(max_rate) = self.max_rate {
            args.insert("max_rate".to_string(), json!(max_rate));
        }
        serde_json::Value::Object(args)
    }
}

/// What the server answers an accepted arming with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fax {
    /// The channel the fax is on.
    pub channel: String,
    /// The id every fax event carries and [`Call::fax_stop`] names.
    pub fax_id: String,
}

fn fax_from(call: &Call, result: &serde_json::Value) -> Fax {
    let text = |name: &str| {
        result
            .get(name)
            .and_then(|value| value.as_str())
            .map(str::to_string)
    };
    Fax {
        channel: text("channel").unwrap_or_else(|| call.channel_id().to_string()),
        fax_id: text("fax_id").unwrap_or_default(),
    }
}

impl Call {
    /// Arm the media engine as the fax receiver of this call. Under
    /// [`T38Policy::Prefer`] the server re-INVITEs the caller to T.38 right
    /// after arming and keeps the audio when the caller refuses.
    ///
    /// An engine refusal carries its `fax-` token in the error's details
    /// (`fax-not-single-leg`, `fax-bad-path`, ...); a backend or engine without
    /// fax resolves to [`ControlError::is_unsupported_verb`].
    pub async fn fax_receive(&self, options: FaxOptions) -> Result<Fax, ControlError> {
        let result = self.sip(SipVerb::FaxReceive, options.to_json()).await?;
        Ok(fax_from(self, &result))
    }

    /// Arm the media engine as the fax sender of this call. It calls with CNG
    /// until the call is on T.38.
    pub async fn fax_send(&self, options: FaxOptions) -> Result<Fax, ControlError> {
        let result = self.sip(SipVerb::FaxSend, options.to_json()).await?;
        Ok(fax_from(self, &result))
    }

    /// Stop the fax `fax_id`, or the one armed on this call when `None`.
    /// Resolves on the accept; `FaxFailed` reason `stopped` follows.
    pub async fn fax_stop(&self, fax_id: Option<&str>) -> Result<(), ControlError> {
        let mut args = serde_json::Map::new();
        if let Some(fax_id) = fax_id {
            args.insert("fax_id".to_string(), json!(fax_id));
        }
        self.sip(SipVerb::FaxStop, serde_json::Value::Object(args))
            .await
            .map(drop)
    }
}
