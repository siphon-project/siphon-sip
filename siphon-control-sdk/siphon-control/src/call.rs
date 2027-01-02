//! The `Call` pyclass — the per-call verb surface, shared by both connection
//! modes (`ControlClient` and `ControlServer` hand out the same handle).
//!
//! Split from [`lib`](crate) because pyo3 accepts a single `#[pymethods]` block
//! per class without the `multiple-pymethods` feature, so this surface grows in
//! one place, and that place had reached the repository's per-file budget.

use pyo3::prelude::*;

use siphon_control_client::sip::{
    Call as RustCall, CallerContact, DialOptions, DtmfOptions, PlayOptions, RecordOptions,
    ResponseOptions, StreamMode, StreamOptions, TransferDial,
};

use crate::args::{
    build_play_source, extract_dial_offer, extract_dial_on_answer, extract_dial_strategy,
    extract_dial_targets, extract_headers, extract_party, extract_play_repeat, extract_privacy,
    extract_record_channels, extract_record_direction, extract_record_format, extract_route_target,
    extract_source_options, extract_stream_channels, extract_stream_direction,
    extract_stream_metadata, extract_stream_mode, optional_media_flags, parse_peer_hangup,
    transfer_target,
};
use crate::replies::dialing_to_json;
use crate::{attach_if_running, interpreter_gone, json_to_py, optional_json, to_pyerr};

/// A handed-over SIP call. Async methods return awaitables.
#[pyclass(module = "siphon_control", name = "Call")]
pub(crate) struct Call {
    pub(crate) inner: RustCall,
}

#[pymethods]
impl Call {
    #[getter]
    fn channel_id(&self) -> String {
        self.inner.channel_id().to_string()
    }

    #[getter]
    fn call_id(&self) -> Option<String> {
        self.inner.call_id().map(str::to_string)
    }

    #[getter]
    fn sip_call_id(&self) -> Option<String> {
        self.inner.sip_call_id().map(str::to_string)
    }

    #[getter]
    fn app(&self) -> Option<String> {
        self.inner.app().map(str::to_string)
    }

    #[getter]
    fn is_reattached(&self) -> bool {
        self.inner.is_reattached()
    }

    #[getter]
    fn payload(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        json_to_py(py, self.inner.payload())
    }

    /// Answer the parked caller with ``200 OK``.
    ///
    /// ``contact_host`` (here and on ``answer_with``, ``answer_anchored``,
    /// ``ring`` and ``progress``) is the host siphon presents in its own
    /// ``Contact`` toward the caller, in place of the address it advertises,
    /// for a peer that identifies the tenant or account by that host. Only the
    /// host changes, and every later Contact siphon presents the caller carries
    /// it. Once an 18x or 2xx went out it is fixed: the same host again is
    /// accepted, another raises ``ControlError`` ``invalid_state``.
    ///
    /// ``contact_user`` (on the same verbs) is the user part of that
    /// ``Contact``, which is otherwise userless
    /// (``<sip:trunk-7@sbc.example.net:5061;transport=tls>``), for a peer that
    /// identifies the trunk or account by it. An RFC 3261 SIP URI user: an
    /// empty or invalid one raises ``bad_request``. It sticks exactly as
    /// ``contact_host`` does: another one after an 18x or 2xx raises
    /// ``invalid_state`` with ``details["reason"] == "contact_already_presented"``.
    #[pyo3(signature = (*, contact_host=None, contact_user=None))]
    fn answer<'py>(
        &self,
        py: Python<'py>,
        contact_host: Option<String>,
        contact_user: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let call = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            if contact_host.is_none() && contact_user.is_none() {
                call.answer().await
            } else {
                call.answer_with_options(&ResponseOptions {
                    contact_host,
                    contact_user,
                    ..ResponseOptions::default()
                })
                .await
            }
            .map_err(to_pyerr)
        })
    }

    #[pyo3(signature = (code, reason=None, body=None, content_type=None, *, contact_host=None, contact_user=None))]
    #[allow(clippy::too_many_arguments)]
    fn answer_with<'py>(
        &self,
        py: Python<'py>,
        code: u16,
        reason: Option<String>,
        body: Option<String>,
        content_type: Option<String>,
        contact_host: Option<String>,
        contact_user: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let call = self.inner.clone();
        let options = ResponseOptions {
            code: Some(code),
            reason,
            body,
            content_type,
            contact_host,
            contact_user,
            ..ResponseOptions::default()
        };
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            call.answer_with_options(&options).await.map_err(to_pyerr)
        })
    }

    /// Answer the parked A-leg **and** anchor its media to the media engine in
    /// one act — the verb form of the routing script's
    /// ``call.handover(answer=True, profile=..., ws_uri=...)``.
    ///
    /// This is how an application that accepted an **un-answered** handover
    /// connects the call. It can already hold the call open for as long as its
    /// own policy says with ``ring()``; what it could not do is connect the
    /// caller to anything, because a plain ``answer()`` sends a 2xx and anchors
    /// nothing. Answering first and attaching a stream afterwards is not the
    /// same thing: ``received_from``, echo cancellation and the VAD engine are
    /// properties of the answer, not of a bridge attached after it.
    ///
    /// ``profile`` names a media profile (default ``voice_ai``) and ``ws_uri``
    /// overrides that profile's WebSocket bridge URI for this call, with
    /// ``{call_id}`` / ``{from_tag}`` / ``{from_user}`` / ``{to_user}``
    /// templating. ``{call_id}`` is the call's SIP Call-ID (``sip_call_id``),
    /// not the control-plane ``call_id``.
    ///
    /// Synthesizing the RFC 3264 answer against the media engine is a
    /// siphon-rtp capability, so on rtpengine / rtpproxy this raises with
    /// ``code == "unavailable"`` rather than sending a 200 with nothing behind
    /// it. On any media failure the 2xx is never sent and the call stays parked
    /// — retry with another profile, or reject it.
    ///
    /// ```python
    /// @client.on_call
    /// async def handle(call):
    ///     await call.ring()
    ///     agent = await pick_an_agent(call)      # only the app knows when
    ///     await call.answer_anchored(profile="voice_ai")
    /// ```
    #[pyo3(signature = (profile=None, ws_uri=None, *, contact_host=None, contact_user=None, media_flags=None))]
    fn answer_anchored<'py>(
        &self,
        py: Python<'py>,
        profile: Option<String>,
        ws_uri: Option<String>,
        contact_host: Option<String>,
        contact_user: Option<String>,
        media_flags: Option<Bound<'py, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let media_flags = optional_media_flags(media_flags.as_ref())?;
        let call = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            if contact_host.is_none() && contact_user.is_none() && media_flags.is_none() {
                call.answer_anchored(profile.as_deref(), ws_uri.as_deref())
                    .await
            } else {
                call.answer_with_options(&ResponseOptions {
                    anchor: true,
                    profile,
                    ws_uri,
                    contact_host,
                    contact_user,
                    media_flags,
                    ..ResponseOptions::default()
                })
                .await
            }
            .map_err(to_pyerr)
        })
    }

    /// Send ``180 Ringing``: alerting only, no early media.
    ///
    /// RFC 3261 §13.2.1 makes the 180 the "callee is being alerted" signal, and
    /// RFC 3960 §3.1 puts early media on a response that carries SDP — two
    /// different acts, so two verbs. Ring for as long as your own policy says,
    /// then ``answer()``; open an early-media path with ``progress_with()``.
    #[pyo3(signature = (reason=None, *, contact_host=None, contact_user=None))]
    fn ring<'py>(
        &self,
        py: Python<'py>,
        reason: Option<String>,
        contact_host: Option<String>,
        contact_user: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let call = self.inner.clone();
        let contact = CallerContact {
            host: contact_host,
            user: contact_user,
        };
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            if contact != CallerContact::default() {
                call.ring_with_caller_contact(reason.as_deref(), &contact)
                    .await
            } else if let Some(reason) = reason {
                call.ring_with_reason(&reason).await
            } else {
                call.ring().await
            }
            .map_err(to_pyerr)
        })
    }

    #[pyo3(signature = (*, contact_host=None, contact_user=None))]
    fn progress<'py>(
        &self,
        py: Python<'py>,
        contact_host: Option<String>,
        contact_user: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let call = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            if contact_host.is_none() && contact_user.is_none() {
                call.progress().await
            } else {
                call.progress_with_options(&ResponseOptions {
                    contact_host,
                    contact_user,
                    ..ResponseOptions::default()
                })
                .await
            }
            .map_err(to_pyerr)
        })
    }

    /// Accept a recording session (a channel whose ``StasisStart`` has
    /// ``kind == "siprec"``): siphon answers the recording client and records
    /// each stream. ``profile`` names a media profile in place of
    /// ``srs.rtpengine_profile``, ``format`` is ``"wav"`` (the default) or
    /// ``"ogg_opus"`` with an optional ``bitrate_bps``, ``channels="stereo"``
    /// writes a two-stream session as one file (a participant per channel),
    /// and ``path`` is an
    /// absolute directory siphon writes the files to. Refuse one with
    /// ``reject``; doing neither within the handoff deadline refuses it 503.
    #[pyo3(signature = (profile=None, format=None, bitrate_bps=None, channels=None, path=None))]
    fn accept_recording<'py>(
        &self,
        py: Python<'py>,
        profile: Option<String>,
        format: Option<String>,
        bitrate_bps: Option<u32>,
        channels: Option<String>,
        path: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let recording = siphon_control_client::RecordingAccept {
            profile,
            format: extract_record_format(format)?,
            bitrate_bps,
            channels: extract_record_channels(channels)?,
            path,
        };
        let call = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            call.accept_recording(&recording).await.map_err(to_pyerr)
        })
    }

    #[pyo3(signature = (code, reason=None))]
    fn reject<'py>(
        &self,
        py: Python<'py>,
        code: u16,
        reason: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let call = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            call.reject(code, reason.as_deref()).await.map_err(to_pyerr)
        })
    }

    #[pyo3(signature = (reason=None))]
    fn hangup<'py>(&self, py: Python<'py>, reason: Option<String>) -> PyResult<Bound<'py, PyAny>> {
        let call = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            match reason {
                Some(reason) => call.hangup_with_reason(&reason).await,
                None => call.hangup().await,
            }
            .map_err(to_pyerr)
        })
    }

    /// Abandon this **un-answered** call with nothing on the wire — no final
    /// response, no CANCEL — and release it.
    ///
    /// The third way out of a parked call, and the only silent one. `reject` and
    /// an un-answered `hangup` both answer, and on a SIP port reachable from the
    /// internet that answer is the prize: a `404` to an INVITE for a number
    /// nobody claims confirms the number to an enumeration sweep, where silence
    /// leaves it unable to tell a missing extension from a filtered one.
    ///
    /// Not a way to hang up: an answered dialog is owed a BYE (RFC 3261 §15), so
    /// an answered call raises `ControlError` with `code == "invalid_state"` —
    /// use `hangup` there. A call that has already ended is `"not_found"`.
    ///
    /// `reason` is for the record, not the wire: it reaches siphon's log and the
    /// CDR (`sip_reason`, beside `disconnect_initiator: "control"` and no
    /// response code).
    ///
    /// ``ban=True`` also scores the caller's source address toward an auto-ban
    /// in siphon's ``security.failed_auth_ban`` store, so a source the
    /// controller keeps dropping is refused at the transport before its next
    /// INVITE is parsed. One drop is a strong signal over TCP, TLS, WS or WSS,
    /// whose handshake proved the address, and counts once over UDP, where a
    /// datagram can name any address. A no-op without ``failed_auth_ban``;
    /// ``trusted_cidrs`` are never scored; a refused drop scores nothing.
    #[pyo3(signature = (reason=None, *, ban=false))]
    fn drop<'py>(
        &self,
        py: Python<'py>,
        reason: Option<String>,
        ban: bool,
    ) -> PyResult<Bound<'py, PyAny>> {
        let call = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            if ban {
                call.drop_and_ban(reason.as_deref()).await
            } else {
                call.drop(reason.as_deref()).await
            }
            .map_err(to_pyerr)
        })
    }

    /// Give up on the dial ringing for this call and leave the caller alone.
    ///
    /// Every phone still ringing is CANCELled, each reported by
    /// ``DialBranchFailed`` with cause ``cancelled``, and the dial ends in
    /// ``DialFailed`` with code 487. The caller is exactly as the dial found
    /// it, still this app's, and free to be dialled for again. ``hangup`` ends
    /// the caller as well.
    ///
    /// ``reason`` is reported as the ``cause`` of a bridging dial's
    /// ``DialFailed`` (default ``cancelled``). Raises ``ControlError``
    /// (``invalid_state``) when nothing is ringing, and once a phone has
    /// answered and is being bridged.
    #[pyo3(signature = (reason=None))]
    fn cancel_dial<'py>(
        &self,
        py: Python<'py>,
        reason: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let call = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            call.cancel_dial(reason.as_deref()).await.map_err(to_pyerr)
        })
    }

    fn refer<'py>(&self, py: Python<'py>, to: String) -> PyResult<Bound<'py, PyAny>> {
        let call = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            call.refer(&to).await.map_err(to_pyerr)
        })
    }

    /// Blind-transfer alias for `refer`.
    fn transfer<'py>(&self, py: Python<'py>, to: String) -> PyResult<Bound<'py, PyAny>> {
        self.refer(py, to)
    }

    /// Accept a pending inbound REFER (surfaced as a `TransferRequested` event)
    /// and run the transfer. `target` overrides the Refer-To URI, `next_hop`
    /// steers egress, and `mode` is `"terminate"` / `"transparent"`. No pending
    /// REFER raises `ControlError` with `code == "not_found"`.
    ///
    /// `profile` names the media profile for the pairing the transfer creates,
    /// and is **required when the call is anchored with a direction-bound
    /// profile** (`srtp_to_rtp` and every other SRTP edge): its answer half was
    /// written for the party being transferred away, so inheriting it re-offers
    /// that party's transport to whoever remains and the survivor answers
    /// `m=audio 0` — a connected call with no audio either way. Pass the profile
    /// for the pair that remains, commonly `"rtp_passthrough"`.
    ///
    /// `aor` names the target by its registered address-of-record instead of
    /// a URI: it is dialled over the flow its phone registered on, the only
    /// way to reach one on TCP, TLS or WebSocket. Nobody registered raises
    /// `not_found`; several registered contacts all ring, the first to answer
    /// is kept and the rest are CANCELled. `instance=` (a `+sip.instance`, in
    /// any quoting) and `reg_id=` (an int, needs `instance=`) narrow `aor` to
    /// that one registered device, over its own flow: the app a push just
    /// woke, once it has registered again. No such binding, or one with no
    /// flow, raises `not_found`; either without `aor` raises `ValueError`.
    /// `from_uri`,
    /// `from_display`, `p_asserted_identity`, `privacy` and `headers` are the
    /// identity arguments `dial` takes, for the leg the transfer dials.
    /// `route=` is the route set that leg's INVITE carries, a list of Route
    /// values in name-addr form (`"<sip:scscf.example;lr>"`), topmost first, as a
    /// `dial` target's `route` is: how an IMS application server sends the leg
    /// back through the S-CSCF that gave it the Route. It needs `target`, refuses
    /// `aor=` and `mode="transparent"`, which dials no leg.
    /// `number_policy` names a number policy configured on the server for the
    /// numbers in that leg's identity headers, and `format` gives one format
    /// instead (`"e164"`, `"plain"`, `"international"`, `"national"`); the
    /// server refuses the two together. `contact_host` / `contact_user` name
    /// siphon's Contact on that leg, as on a `dial` target. `gateway_group`
    /// sends that leg through a member of the configured gateway group, as its
    /// account, and `credentials` answers its challenges, as on a `dial`
    /// target (neither with `aor`, nor a group with `next_hop`). All of
    /// these and `aor` apply to `mode="terminate"`; `"transparent"` dials no
    /// leg.
    ///
    /// `mode="controller"` is the transfer this app carries out itself: the
    /// server answers `202`, sends the first sipfrag NOTIFY and dials nothing.
    /// Move the parties with `bridge` / `unbridge` / `replace_peer` / `dial`,
    /// then report with `complete_refer`. `timeout` is how many seconds there
    /// are to report in (default 60, at most 180); past it the server reports
    /// `503` to the referrer itself and tells this app with a
    /// `TransferTimedOut` event, payload `{"reason": "timeout", "code": 503,
    /// "referrer_leg": "a" | "b"}`. This mode takes `timeout` only, and
    /// `timeout` belongs to this mode only: anything else raises `ValueError`.
    #[pyo3(signature = (
        target=None, next_hop=None, mode=None, profile=None, *, aor=None, from_uri=None,
        from_display=None, p_asserted_identity=None, privacy=None, headers=None, timeout=None,
        number_policy=None, format=None, route=None, contact_host=None, contact_user=None,
        session_modification=None, gateway_group=None, credentials=None, instance=None,
        reg_id=None,
    ))]
    #[allow(clippy::too_many_arguments)]
    fn accept_refer<'py>(
        &self,
        py: Python<'py>,
        target: Option<String>,
        next_hop: Option<String>,
        mode: Option<String>,
        profile: Option<String>,
        aor: Option<String>,
        from_uri: Option<String>,
        from_display: Option<String>,
        p_asserted_identity: Option<String>,
        privacy: Option<String>,
        headers: Option<Bound<'py, PyAny>>,
        timeout: Option<u32>,
        number_policy: Option<String>,
        format: Option<String>,
        route: Option<Vec<String>>,
        contact_host: Option<String>,
        contact_user: Option<String>,
        session_modification: Option<String>,
        gateway_group: Option<String>,
        credentials: Option<Bound<'py, PyAny>>,
        instance: Option<String>,
        reg_id: Option<u32>,
    ) -> PyResult<Bound<'py, PyAny>> {
        if mode.as_deref() == Some("controller") {
            let dials_a_leg = target.is_some()
                || aor.is_some()
                || next_hop.is_some()
                || gateway_group.is_some()
                || credentials.is_some()
                || profile.is_some()
                || from_uri.is_some()
                || from_display.is_some()
                || p_asserted_identity.is_some()
                || privacy.is_some()
                || headers.is_some()
                || number_policy.is_some()
                || format.is_some()
                || route.is_some()
                || contact_host.is_some()
                || contact_user.is_some()
                || instance.is_some()
                || reg_id.is_some();
            if dials_a_leg {
                return Err(pyo3::exceptions::PyValueError::new_err(
                    "accept_refer mode \"controller\" dials no leg: it takes timeout only",
                ));
            }
            let call = self.inner.clone();
            return pyo3_async_runtimes::tokio::future_into_py(py, async move {
                call.accept_refer_controller(timeout)
                    .await
                    .map_err(to_pyerr)
            });
        }
        if timeout.is_some() {
            return Err(pyo3::exceptions::PyValueError::new_err(
                "accept_refer timeout applies to mode \"controller\"",
            ));
        }
        let target = transfer_target("accept_refer", target, aor, route, instance, reg_id)?;
        let dial = TransferDial {
            next_hop,
            from: from_uri,
            from_display,
            p_asserted_identity,
            privacy: extract_privacy("accept_refer", privacy)?,
            number_policy,
            format,
            headers: crate::args::optional_headers(headers)?,
            contact_host,
            contact_user,
            session_modification: crate::args::session_modification_named(session_modification)?,
            gateway_group,
            credentials: crate::credentials::extract_credentials(credentials.as_ref())?,
        };
        let call = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            call.accept_refer_dialling(target.as_ref(), mode.as_deref(), profile.as_deref(), &dial)
                .await
                .map_err(to_pyerr)
        })
    }

    /// Reject a pending inbound REFER with a final non-2xx (default
    /// `603 Decline`). No pending REFER raises `code == "not_found"`.
    #[pyo3(signature = (code, reason=None))]
    fn reject_refer<'py>(
        &self,
        py: Python<'py>,
        code: u16,
        reason: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let call = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            call.reject_refer(code, reason.as_deref())
                .await
                .map_err(to_pyerr)
        })
    }

    /// Report how a transfer accepted with `accept_refer(mode="controller")`
    /// went: the server sends the referrer the sipfrag NOTIFY that ends its
    /// subscription. `code` is the status in it (200-699), a 2xx for a
    /// transfer that succeeded; `reason` its reason phrase, used as given.
    ///
    /// Report before releasing the referrer's leg: the NOTIFY travels on its
    /// dialog, and afterwards this raises `code == "not_found"`. With no such
    /// transfer open on the call it raises `code == "invalid_state"`.
    #[pyo3(signature = (code, reason=None))]
    fn complete_refer<'py>(
        &self,
        py: Python<'py>,
        code: u16,
        reason: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let call = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            call.complete_refer(code, reason.as_deref())
                .await
                .map_err(to_pyerr)
        })
    }

    /// Join this call to another leg the app owns, so the two parties hear each
    /// other.
    ///
    /// **This call is the anchor.** It keeps its media session — its ports and
    /// everything attached to them; the `with_channel` leg's own media session
    /// is deleted and it becomes the second party on this one's. So bridge
    /// *into* the leg whose media you want to keep (the one being recorded,
    /// teed, or carrying the prompt). The argument is named `with_channel`
    /// because `with` is a Python keyword; on the wire it is `with`.
    ///
    /// Both legs must already be answered. `on_peer_hangup` is `"hangup"` (the
    /// default) to tear the survivor down when its partner leaves, or `"hold"`
    /// to keep it up, held and still owned so it can be bridged to somebody
    /// else; anything else raises `ValueError`.
    ///
    /// Returns as soon as the media has been re-pointed and the first re-INVITE
    /// is on the wire — that is *offered*, not *bridged*. A bridge is two
    /// RFC 3261 §14 re-INVITEs across two dialogs, so the outcome arrives on the
    /// event stream instead: exactly one `ChannelBridged` / `BridgeFailed`, on
    /// **both** channels.
    ///
    /// The return value is the reply `result` (`{"channel", "with", "anchor",
    /// "call_id", "peer_call_id", "anchored", "on_peer_hangup", "profile",
    /// "joined", "state"}`). `state` is `"bridging"` while the re-INVITEs are
    /// out, or `"bridged"` with `joined: true` when the media engine joined
    /// the two legs with no re-INVITE: `ChannelBridged` is then already sent.
    /// Raises `ControlError` with a `code` a caller can act on: `"not_found"`
    /// (no such leg), `"invalid_state"` (a leg has not answered, is already
    /// bridged, has a re-INVITE outstanding, or carries no media description),
    /// `"bad_request"` (the same leg named twice), `"forbidden"` (the other
    /// channel belongs to another app), `"unsupported_verb"` (the media backend
    /// cannot express it).
    #[pyo3(signature = (with_channel, on_peer_hangup=None))]
    fn bridge<'py>(
        &self,
        py: Python<'py>,
        with_channel: String,
        on_peer_hangup: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let policy = parse_peer_hangup(on_peer_hangup)?;
        let call = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let value = call.bridge(&with_channel, policy).await.map_err(to_pyerr)?;
            attach_if_running(|py| json_to_py(py, &value))
                .unwrap_or_else(|| Err(interpreter_gone()))
        })
    }

    /// Break this call's bridge.
    ///
    /// Both legs stay answered, owned and held — re-offered `a=sendonly`
    /// (RFC 3264 §8.4, which RFC 6337 §3.1 prefers to `c=0.0.0.0`). Neither is
    /// hung up: that would be indistinguishable from two hangups and would take
    /// away the calls the app still owns. A later `bridge` re-offers `sendrecv`.
    ///
    /// `reason` is free text carried on the `ChannelUnbridged` event both
    /// channels receive (default `"unbridged"`). Returns the reply `result`
    /// (`{"channel", "with", "reason", "state": "unbridged"}`), where `"with"`
    /// is the channel id of the leg that was on the other side. A call that is
    /// not bridged raises `ControlError` with `code == "invalid_state"`.
    #[pyo3(signature = (reason=None))]
    fn unbridge<'py>(
        &self,
        py: Python<'py>,
        reason: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let call = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let value = call.unbridge(reason.as_deref()).await.map_err(to_pyerr)?;
            attach_if_running(|py| json_to_py(py, &value))
                .unwrap_or_else(|| Err(interpreter_gone()))
        })
    }

    /// Replace one leg of this answered call with a freshly dialed target,
    /// with no REFER involved.
    ///
    /// The transfer siphon already runs for a REFER it terminates, reachable
    /// because *this app* decided: an IVR that has worked out where the caller
    /// should go, a controller handing a call from an AI to a human, a
    /// supervisor take-over. siphon dials `target` as a new leg on the same
    /// call, re-anchors the surviving party's media onto it, and once the
    /// target answers promotes it into the surviving pair and BYEs the leg it
    /// replaced.
    ///
    /// The replaced leg **stays up while the target rings**, so the surviving
    /// party hears ringback rather than silence, and a target that refuses or
    /// never answers leaves the call exactly as it was.
    ///
    /// `replace_a_leg` picks the direction: `False` (default) replaces the
    /// callee and keeps the caller, `True` does the reverse. `profile` names the
    /// media profile for the pair this creates — required when the call is
    /// anchored with a direction-bound one, whose answer half describes the
    /// party that is leaving. `timeout` bounds the ring in seconds (`0` = no
    /// ring policy, only siphon's guard against a target that answers nothing).
    ///
    /// Returns as soon as the INVITE is on the wire
    /// (`{"channel", "replacement": "dialing", "target"}`) and says nothing
    /// about the target. Wait for the `PeerReplaced` / `ReplaceFailed` event
    /// for the outcome — acting on the reply alone would tear down a call whose
    /// replacement is still ringing.
    ///
    /// Raises `ControlError` with `code == "not_found"` (no such call),
    /// `"invalid_state"` (not answered, no peer leg, or a replacement already
    /// in flight — all worth retrying later), or `"bad_request"` (the target
    /// will not parse or route).
    ///
    /// Pass `aor=` instead of `target` to dial a registered address-of-record
    /// over the flow its phone registered on (`not_found` when nobody is
    /// registered; several registered contacts all ring, the first to answer
    /// is kept and the rest are CANCELled). `instance=` and `reg_id=` narrow
    /// `aor=` to one registered device, as on `accept_refer`. `route=` is the
    /// route set the new
    /// leg's INVITE carries, a list of Route values in name-addr form
    /// (`"<sip:scscf.example;lr>"`), topmost first, as a `dial` target's `route`
    /// is: the INVITE goes to the topmost entry unless `next_hop` pins it, and
    /// the leg's own route set is the 2xx's Record-Route. It needs `target` and
    /// refuses `aor=` (`ValueError`). `from_uri`,
    /// `from_display`, `p_asserted_identity`, `privacy` and `headers` are the
    /// identity arguments `dial` takes, for the new leg, and
    /// `session_modification="barred"` never sends it a re-INVITE or UPDATE.
    /// `number_policy` names
    /// a number policy configured on the server for the numbers in its
    /// identity headers, and `format` gives one format instead (`"e164"`,
    /// `"plain"`, `"international"`, `"national"`); the server refuses the two
    /// together. `contact_host` / `contact_user` name siphon's Contact on the
    /// new leg, as on a `dial` target, and `gateway_group` sends it through a
    /// member of that configured gateway group, as its account (not with
    /// `next_hop` or `aor`).
    #[pyo3(signature = (
        target=None, next_hop=None, replace_a_leg=None, profile=None, timeout=None, *, aor=None,
        from_uri=None, from_display=None, p_asserted_identity=None, privacy=None, headers=None,
        number_policy=None, format=None, route=None, contact_host=None, contact_user=None,
        session_modification=None, gateway_group=None, credentials=None, instance=None,
        reg_id=None,
    ))]
    #[allow(clippy::too_many_arguments)]
    fn replace_peer<'py>(
        &self,
        py: Python<'py>,
        target: Option<String>,
        next_hop: Option<String>,
        replace_a_leg: Option<bool>,
        profile: Option<String>,
        timeout: Option<u32>,
        aor: Option<String>,
        from_uri: Option<String>,
        from_display: Option<String>,
        p_asserted_identity: Option<String>,
        privacy: Option<String>,
        headers: Option<Bound<'py, PyAny>>,
        number_policy: Option<String>,
        format: Option<String>,
        route: Option<Vec<String>>,
        contact_host: Option<String>,
        contact_user: Option<String>,
        session_modification: Option<String>,
        gateway_group: Option<String>,
        credentials: Option<Bound<'py, PyAny>>,
        instance: Option<String>,
        reg_id: Option<u32>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let Some(target) = transfer_target("replace_peer", target, aor, route, instance, reg_id)?
        else {
            return Err(pyo3::exceptions::PyValueError::new_err(
                "replace_peer requires a target URI or aor=",
            ));
        };
        let dial = TransferDial {
            next_hop,
            from: from_uri,
            from_display,
            p_asserted_identity,
            privacy: extract_privacy("replace_peer", privacy)?,
            number_policy,
            format,
            headers: crate::args::optional_headers(headers)?,
            contact_host,
            contact_user,
            session_modification: crate::args::session_modification_named(session_modification)?,
            gateway_group,
            credentials: crate::credentials::extract_credentials(credentials.as_ref())?,
        };
        let call = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let value = call
                .replace_peer_dialling(&target, replace_a_leg, profile.as_deref(), timeout, &dial)
                .await
                .map_err(to_pyerr)?;
            attach_if_running(|py| json_to_py(py, &value))
                .unwrap_or_else(|| Err(interpreter_gone()))
        })
    }

    /// Finish an attended transfer: move the party on the other end of the
    /// consultation call `from_dialog` names onto this call, in the place of
    /// the referrer.
    ///
    /// For a REFER whose `Replaces` named a call the server hosts, accepted
    /// with `accept_refer_controller()`. `from_dialog` is the `replaces["local"]`
    /// dict of the `TransferRequested` event (only its `call_actor_id` and
    /// `leg` are used): the referrer's own dialog on the consultation call.
    /// The server re-INVITEs the *other* party of that call (the colleague)
    /// onto this call's media and, once it answers, puts it where the referrer
    /// was. The reply says the re-INVITE is on the wire (`adoption`:
    /// `"offering"`, `peer_sip_call_id`); the outcome arrives as `PeerReplaced`
    /// (`origin == "adopt"`) or `ReplaceFailed`. Then report with
    /// `complete_refer()` and hang up the consultation call; the referrer's
    /// dialog on this call is not hung up for you (it BYEs it itself after the
    /// final NOTIFY, and the server BYEs it 32 s after that if it does not).
    ///
    /// Raises `ControlError` with `code == "invalid_state"` and
    /// `details["token"]` one of `replaces-not-referrers`, `early-only`,
    /// `no-attended-transfer`, `not-the-replaced-dialog`, `not-answered`,
    /// `busy`, `media-refused` or `unanchored`; `"not_found"` for a call that is
    /// not there and `"forbidden"` for another app's. `ValueError` when
    /// `from_dialog` lacks a `call_actor_id` string or a `leg` of `"a"`/`"b"`.
    fn adopt_peer<'py>(
        &self,
        py: Python<'py>,
        from_dialog: Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let field = |name: &str| -> PyResult<String> {
            from_dialog
                .get_item(name)
                .and_then(|value| value.extract::<String>())
                .map_err(|_| {
                    pyo3::exceptions::PyValueError::new_err(format!(
                        "adopt_peer from_dialog needs a str `{name}`, as replaces[\"local\"] has"
                    ))
                })
        };
        let hosted = siphon_control_proto::sip::HostedDialog {
            call_actor_id: field("call_actor_id")?,
            channel: None,
            leg: field("leg")?,
            bridged_with: None,
            peer: None,
        };
        if hosted.leg != "a" && hosted.leg != "b" {
            return Err(pyo3::exceptions::PyValueError::new_err(
                "adopt_peer from_dialog `leg` must be \"a\" or \"b\"",
            ));
        }
        let call = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let value = call.adopt_peer(&hosted).await.map_err(to_pyerr)?;
            attach_if_running(|py| json_to_py(py, &value))
                .unwrap_or_else(|| Err(interpreter_gone()))
        })
    }

    /// Un-park this controlled call and dial the B-leg via siphon's LCR
    /// sequential-failover engine, returning control to siphon.
    ///
    /// `targets` is a non-empty list of carriers tried cheapest-first: each entry
    /// is a bare URI `str` or a dict
    /// `{"uri", "next_hop"?, "headers"?, "timeout"?, "reroute_after_progress"?, "route"?,
    /// "contact_host"?, "contact_user"?}`. A target's `contact_host` is the host
    /// of siphon's own Contact on that attempt, as for `dial`, and its
    /// `contact_user` the user part of that Contact; `caller_contact_host` /
    /// `caller_contact_user` are the host and user part of siphon's Contact
    /// toward the caller, as `contact_host` / `contact_user` are on `answer()`.
    /// A target's `route` is the route set its attempt's INVITE carries, a list
    /// of Route values in name-addr form (`"<sip:scscf.example;lr>"`), topmost
    /// first; the attempt goes to the topmost entry unless `next_hop` pins it.
    /// A target's `timeout` bounds the wait for it to show progress (a 101-199);
    /// one that has keeps the call past it, and the call then fails with 408,
    /// unless it sets `"reroute_after_progress": True`. That flag must be a
    /// `bool` (anything else raises `TypeError`) and is sent only when true.
    /// `strategy` defaults to `"sequential"` (v1 supports only sequential/single —
    /// anything else raises `ControlError` with `code == "unsupported_verb"`).
    /// `headers` is an optional dict applied to every attempt's B-leg INVITE.
    ///
    /// Returns the reply `result` (`{"channel", "state": "routing", "targets": N}`).
    /// An empty / invalid `targets` list raises `ControlError` (`code ==
    /// "bad_request"`); a call that is already gone raises `code == "not_found"`.
    #[pyo3(signature = (targets, strategy="sequential".to_string(), headers=None, *, caller_contact_host=None, caller_contact_user=None))]
    fn route<'py>(
        &self,
        py: Python<'py>,
        targets: Vec<Bound<'py, PyAny>>,
        strategy: String,
        headers: Option<Bound<'py, PyAny>>,
        caller_contact_host: Option<String>,
        caller_contact_user: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let mut route_targets = Vec::with_capacity(targets.len());
        for item in targets {
            route_targets.push(extract_route_target(&item)?);
        }
        let extra_headers = match headers {
            Some(headers) => extract_headers(&headers)?,
            None => Vec::new(),
        };
        let call = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let caller_contact = CallerContact {
                host: caller_contact_host,
                user: caller_contact_user,
            };
            let value = if caller_contact == CallerContact::default() {
                call.route(route_targets, Some(strategy.as_str()), extra_headers)
                    .await
            } else {
                call.route_with_caller_contact(
                    route_targets,
                    Some(strategy.as_str()),
                    extra_headers,
                    &caller_contact,
                )
                .await
            }
            .map_err(to_pyerr)?;
            attach_if_running(|py| json_to_py(py, &value))
                .unwrap_or_else(|| Err(interpreter_gone()))
        })
    }

    fn set_header<'py>(
        &self,
        py: Python<'py>,
        name: String,
        value: String,
    ) -> PyResult<Bound<'py, PyAny>> {
        let call = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            call.set_header(&name, &value).await.map_err(to_pyerr)
        })
    }

    fn get_header<'py>(&self, py: Python<'py>, name: String) -> PyResult<Bound<'py, PyAny>> {
        let call = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            call.get_header(&name).await.map_err(to_pyerr)
        })
    }

    /// Remove a header from the stored A-leg INVITE.
    fn remove_header<'py>(&self, py: Python<'py>, name: String) -> PyResult<Bound<'py, PyAny>> {
        let call = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            call.remove_header(&name).await.map_err(to_pyerr)
        })
    }

    fn set_var<'py>(
        &self,
        py: Python<'py>,
        key: String,
        value: String,
    ) -> PyResult<Bound<'py, PyAny>> {
        let call = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            call.set_var(&key, &value).await.map_err(to_pyerr)
        })
    }

    fn get_var<'py>(&self, py: Python<'py>, key: String) -> PyResult<Bound<'py, PyAny>> {
        let call = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            call.get_var(&key).await.map_err(to_pyerr)
        })
    }

    /// Play an announcement on the A-leg media (fire-and-forget). Pass exactly one
    /// of `file` (str), `db_id` (int), `blob` (bytes, base64-encoded on the
    /// wire), `tone` (a preset name such as `"ringback_eu"`, or a cadence such
    /// as `"425/1000,0/4000*inf"`) or `url` (an `http://` or `https://` URL the
    /// media engine fetches); the rest shape playback. A call with no anchored
    /// media session raises `ControlError` with `code == "not_found"`.
    ///
    /// `repeat` is a total play count, or `"inf"` to play until stopped (music
    /// on hold; `stop` ends it). Any other value raises `ValueError`.
    /// `gain_decibels` plays louder (positive) or quieter (negative) by that
    /// many decibels. `party` (`"offerer"`, the default, or `"answerer"`)
    /// names who hears it: the parked party of a takeover.
    #[pyo3(signature = (
        file=None, db_id=None, blob=None, repeat=None, start_ms=None, duration_ms=None,
        to_tag=None, *, tone=None, url=None, gain_decibels=None, party=None,
    ))]
    #[allow(clippy::too_many_arguments)]
    fn play<'py>(
        &self,
        py: Python<'py>,
        file: Option<String>,
        db_id: Option<u64>,
        blob: Option<Vec<u8>>,
        repeat: Option<Bound<'py, PyAny>>,
        start_ms: Option<u64>,
        duration_ms: Option<u64>,
        to_tag: Option<String>,
        tone: Option<String>,
        url: Option<String>,
        gain_decibels: Option<i32>,
        party: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let source = build_play_source(file, db_id, blob, tone, url)?;
        let options = PlayOptions {
            repeat: extract_play_repeat(repeat.as_ref())?,
            start_ms,
            duration_ms,
            gain_decibels,
            to_tag,
            party: extract_party("party", party)?,
        };
        let call = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            call.play(source, options).await.map_err(to_pyerr)
        })
    }

    /// Convenience for `play(file=...)` with default options.
    fn play_file<'py>(&self, py: Python<'py>, file: String) -> PyResult<Bound<'py, PyAny>> {
        let call = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            call.play_file(&file).await.map_err(to_pyerr)
        })
    }

    /// Stop the announcement currently playing on the A-leg media, or toward
    /// `party` (`"offerer"` or `"answerer"`).
    #[pyo3(signature = (*, party=None))]
    fn stop<'py>(&self, py: Python<'py>, party: Option<String>) -> PyResult<Bound<'py, PyAny>> {
        let party = extract_party("party", party)?;
        let call = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            match party {
                Some(party) => call.stop_party(party).await,
                None => call.stop().await,
            }
            .map_err(to_pyerr)
        })
    }

    /// Inject DTMF digits toward the A-leg (fire-and-forget). The optional
    /// `duration_ms` / `volume_dbm0` / `pause_ms` / `to_tag` shape the tones;
    /// `party` names who hears them, as on `play`.
    #[pyo3(signature = (digits, duration_ms=None, volume_dbm0=None, pause_ms=None, to_tag=None, *, party=None))]
    #[allow(clippy::too_many_arguments)]
    fn dtmf<'py>(
        &self,
        py: Python<'py>,
        digits: String,
        duration_ms: Option<u64>,
        volume_dbm0: Option<i64>,
        pause_ms: Option<u64>,
        to_tag: Option<String>,
        party: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let options = DtmfOptions {
            duration_ms,
            volume_dbm0,
            pause_ms,
            to_tag,
            party: extract_party("party", party)?,
        };
        let call = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            call.dtmf(&digits, options).await.map_err(to_pyerr)
        })
    }

    /// Silence the call's media in both directions on the media engine.
    ///
    /// A media gate, not a SIP hold: nothing is sent on either dialog, so no
    /// phone shows a held call. Raises ``ControlError`` (``invalid_state``) on
    /// a call the engine only relays; to hold one party of a bridge, use
    /// ``unbridge``.
    fn hold<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let call = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            call.hold().await.map_err(to_pyerr)
        })
    }

    /// Restore the call's media after a `hold`.
    fn unhold<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let call = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            call.unhold().await.map_err(to_pyerr)
        })
    }

    /// Attach a WebSocket audio stream to ``ws_uri``.
    ///
    /// ``mode`` picks one of three operations:
    ///
    /// - ``"tee"`` (default) is additive: a copy of the call's decoded audio
    ///   streams to ``ws_uri`` while the call keeps relaying. Use it for
    ///   transcription, agent assist and compliance.
    /// - ``"bridge"`` is a takeover: the WebSocket server becomes the leg's far
    ///   side and the call's own media path is unwired. On a leg that already
    ///   has a bridge it re-points in place.
    /// - ``"split"`` streams both legs of an answered two-party call to one
    ///   duplex stereo socket and isolates the parties from each other: channel
    ///   0 is the offerer, channel 1 the answerer, and each party hears only
    ///   what the server sends on its channel. This is live translation. It
    ///   needs an engine that lists ``ws_split`` (``ControlError`` with
    ///   ``code == "unsupported_verb"`` otherwise). ``sample_rate`` is 8000,
    ///   16000, 24000 or 48000 here, and ``offerer_profile`` /
    ///   ``answerer_profile`` name the media profile whose ``noise_suppression``
    ///   runs on that party's uplink (the engine refuses a profile that asks
    ///   for more). An engine refusal arrives as ``ControlError`` with its token
    ///   (``ws-split-not-answered``, ``ws-split-answer-local``,
    ///   ``ws-split-seated``, ``ws-split-already-bridged``, ...) in the details.
    ///   The ``WsSplitStarted`` event names the SIP party on each channel, and
    ///   after a ``WsSplitEnded`` whose ``isolated`` is true the call stays
    ///   isolated and silent until ``await call.stream_stop(mode="split")``.
    ///
    /// - ``"join"`` adds a bot to the call: both parties keep talking and hear
    ///   it, or only the ``whisper_to`` party (``"offerer"`` or
    ///   ``"answerer"``) for a whisper. It needs an engine that lists
    ///   ``ws_bridge_join``; ``stream_stop(mode="join")`` ends it.
    ///
    /// ``party`` (``"bridge"`` only) is the party a takeover takes:
    /// ``"offerer"`` (default) or ``"answerer"``, which needs an engine that
    /// lists ``ws_takeover_party``. The other party is parked and hears what
    /// ``play(party=...)`` sends it.
    ///
    /// ``mode`` always goes on the wire, ``"tee"`` included, so a server whose
    /// default moved can never turn a transcription into a takeover.
    ///
    /// The rest shape a **tee** only (the server refuses them alongside
    /// ``mode="bridge"``): ``direction`` is ``"both"`` (default) / ``"caller"`` /
    /// ``"callee"``; ``channels`` is ``1`` (mixed mono) or ``2`` (caller/callee
    /// stereo, only with ``"both"``); ``sample_rate`` is the L16 rate in Hz, a
    /// multiple of 1000 within 8000-48000. A bad ``mode`` / ``direction`` /
    /// ``channels`` raises ``ValueError`` before anything is sent.
    ///
    /// ``profile`` shapes a **bridge** only (refused on a tee): the name of a
    /// media profile on the server whose bridge settings (wire rate, noise
    /// suppression, echo cancellation, VAD, barge-in) the bridge runs with, as
    /// an ``answer`` with ``ws_uri`` would. Without it the bridge runs at the
    /// leg's own rate with uplink processing off.
    ///
    /// ``metadata`` is for a **bridge** only (refused on a tee or a split): a
    /// ``dict`` of at most 4096 bytes as compact JSON, handed unchanged to the
    /// bot the takeover connects, in its start frame. A re-pointed bridge sends
    /// its own. Anything that is not a ``dict``, or is over the bound, raises
    /// ``ValueError`` before anything is sent. The server refuses it with
    /// ``unsupported_verb`` on an engine that cannot carry it.
    ///
    /// ``ws_uri`` may use ``{call_id}`` / ``{from_tag}`` / ``{from_user}`` /
    /// ``{to_user}``, which siphon expands before the engine sees it:
    /// ``{call_id}`` expands to the call's SIP Call-ID (``call.sip_call_id``),
    /// not the control-plane ``call_id``. siphon-rtp backend only: rtpengine /
    /// rtpproxy raise ``ControlError`` (``code == "unsupported_verb"``).
    ///
    /// .. code-block:: python
    ///
    ///     await call.stream_start("wss://ai.example/stream/{call_id}",
    ///                             direction="caller", sample_rate=16000)
    ///     await call.stream_start("wss://ai.example/agent", mode="bridge",
    ///                             profile="voice_ai")
    ///     await call.stream_start("wss://ai.example/agent", mode="bridge",
    ///                             metadata={"reason": "breakout"})
    ///     await call.stream_start("wss://translate.example/call", mode="split",
    ///                             sample_rate=16000, offerer_profile="denoise")
    ///     await call.stream_start("wss://asr.example/t", stream_id="transcript")
    ///
    /// ``stream_id`` names a **tee** (refused on a bridge or a split), so one
    /// call can carry several, up to 4: 1 to 64 characters of
    /// ``[A-Za-z0-9._:-]``. Unset is the call's default tee, as before.
    /// Starting a name that is already running re-points only that tee. An
    /// engine that cannot keep several tees raises ``ControlError``
    /// (``unsupported_verb``) rather than replacing the default tee, and a
    /// fifth tee ``invalid_state`` (``details["token"] == "ws-tee-limit"``).
    /// The tee's ``WsTeeStarted`` / ``WsTeeEnded`` carry it as ``stream_id``.
    #[pyo3(signature = (ws_uri, direction=None, channels=None, *, mode="tee", sample_rate=None, profile=None, media_flags=None, offerer_profile=None, answerer_profile=None, metadata=None, stream_id=None, party=None, whisper_to=None))]
    #[allow(clippy::too_many_arguments)]
    fn stream_start<'py>(
        &self,
        py: Python<'py>,
        ws_uri: String,
        direction: Option<String>,
        channels: Option<u8>,
        mode: &str,
        sample_rate: Option<u32>,
        profile: Option<String>,
        media_flags: Option<Bound<'py, PyAny>>,
        offerer_profile: Option<String>,
        answerer_profile: Option<String>,
        metadata: Option<Bound<'py, PyAny>>,
        stream_id: Option<String>,
        party: Option<String>,
        whisper_to: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let options = StreamOptions {
            party: extract_party("party", party)?,
            whisper_to: extract_party("whisper_to", whisper_to)?,
            mode: extract_stream_mode(mode)?,
            direction: extract_stream_direction(direction)?,
            channels: extract_stream_channels(channels)?,
            sample_rate,
            profile,
            media_flags: optional_media_flags(media_flags.as_ref())?,
            offerer_profile,
            answerer_profile,
            metadata: extract_stream_metadata(metadata.as_ref())?,
            stream_id,
        };
        let call = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            call.stream_start_with(&ws_uri, options)
                .await
                .map_err(to_pyerr)
        })
    }

    /// Detach the WebSocket stream of ``mode`` (``"tee"`` by default, sent
    /// explicitly).
    ///
    /// A tee detach is idempotent. A bridge detach is not: the engine refuses
    /// one where there is no relay to hand the call back to, and that raises
    /// ``ControlError`` rather than leaving a live call with no audio path. A
    /// split detach puts the direct path back between the parties without a
    /// re-INVITE and is idempotent; it is also how a split that ended on its own
    /// (``WsSplitEnded`` with ``isolated`` true) is released.
    ///
    /// ``stream_id`` detaches the tee of that name and leaves every other tee
    /// running; unset, ``mode="tee"`` detaches the call's default tee. A
    /// ``stream_id`` with another mode raises ``ValueError`` before anything
    /// is sent.
    #[pyo3(signature = (*, mode="tee", stream_id=None))]
    fn stream_stop<'py>(
        &self,
        py: Python<'py>,
        mode: &str,
        stream_id: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let mode = extract_stream_mode(mode)?;
        if stream_id.is_some() && mode != StreamMode::Tee {
            return Err(pyo3::exceptions::PyValueError::new_err(
                "stream_id names a tee: it applies to mode=\"tee\" only",
            ));
        }
        let call = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            match stream_id {
                Some(stream_id) => call.stream_stop_tee(&stream_id).await,
                None => call.stream_stop_with(mode).await,
            }
            .map_err(to_pyerr)
        })
    }

    /// Send an arbitrary SIP verb + args, returning the reply `result` object.
    #[pyo3(signature = (verb, args=None))]
    fn command<'py>(
        &self,
        py: Python<'py>,
        verb: String,
        args: Option<Bound<'py, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let call = self.inner.clone();
        let args = optional_json(args)?;
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let value = call.command(&verb, args).await.map_err(to_pyerr)?;
            attach_if_running(|py| json_to_py(py, &value))
                .unwrap_or_else(|| Err(interpreter_gone()))
        })
    }

    /// Await the next event for this call — a dict `{kind, payload}` or `None`.
    fn next_event<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let call = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            match call.next_event().await {
                Some(event) => attach_if_running(|py| {
                    let dict = pyo3::types::PyDict::new(py);
                    dict.set_item("kind", event.kind.as_str())?;
                    dict.set_item("payload", json_to_py(py, &event.payload)?)?;
                    Ok(dict.into_any().unbind())
                })
                .unwrap_or_else(|| Err(interpreter_gone())),
                None => attach_if_running(|py| py.None()).ok_or_else(interpreter_gone),
            }
        })
    }

    /// Ring one or more targets as B-legs while the caller stays **unanswered**
    /// and this application keeps the channel.
    ///
    /// The difference from ``route()`` is who holds the call afterwards.
    /// ``route()`` hands it back to siphon, so the app gets
    /// ``StasisEnd{reason: routed}`` and loses it; there is then no way to say
    /// "ring the extension, and if nobody answers, voicemail" without answering
    /// the caller first — which starts billing before anyone picks up, records
    /// an unanswered call as answered, and denies the caller the callee's own
    /// ringback.
    ///
    /// The first 2xx answers the caller with the winner's SDP and the pair
    /// becomes an ordinary two-leg call, still owned by this app. A failure or a
    /// timeout arrives as a ``DialFailed`` event with the caller still ringing
    /// and still parked, so the app decides what happens next.
    ///
    /// Every branch is named on the event stream: ``DialBranch`` when it is
    /// created, then ``DialBranchFailed`` (with ``code``, ``reason`` and a
    /// ``cause`` of ``rejected`` / ``timeout`` / ``cancelled`` / ``unsent``) or
    /// ``DialAnswered``. Each carries ``leg_id`` and ``leg_sip_call_id``, the
    /// Call-ID the branch's INVITE went out with, and ``DialFailed`` lists every
    /// branch under ``branches``.
    ///
    /// Each target is a dict: ``{"uri": ..., "next_hop": ..., "headers": {...}}``
    /// is dialed as written and resolved by DNS, while
    /// ``{"aor": ..., "headers": {...}}`` is forked to **every** contact
    /// registered against it, each branch over that contact's own captured flow
    /// — the only way to reach a phone registered over TCP, TLS or WSS behind
    /// NAT. A bare string raises ``ValueError``: it does not say which was
    /// meant, and the wrong one places a call that connects to nothing while the
    /// trace looks healthy.
    ///
    /// A ``{"uri": ...}`` target may carry ``"route"``, the route set its
    /// INVITE carries: a list of Route values in name-addr form
    /// (``"<sip:scscf.example;lr>"``), topmost first. The branch goes to the
    /// topmost entry unless ``next_hop`` pins it. This is how an IMS
    /// application server continues a session through the S-CSCF with the
    /// Route the S-CSCF gave it (TS 24.229 §5.7.5.2.1); ``Route`` cannot ride
    /// ``headers``. A ``route`` beside an ``"aor"`` raises ``ValueError``, since
    /// each of its branches follows its own contact's Path.
    ///
    /// Either form may carry ``"to"``, the branch's called party: its ``To``
    /// URI. The target's URI is the Request-URI, and without ``to`` the B-leg's
    /// ``To`` keeps the caller's user at the target's host, which is right for a
    /// forward and wrong for a divert: a next hop that routes on ``To`` serves
    /// the call as one to the original number and can send it straight back.
    /// siphon keeps it as the leg's dialog ``To``, so a ``headers`` override is
    /// no substitute.
    ///
    /// ``caller_contact_host`` is the host of siphon's own ``Contact`` toward the
    /// caller, as ``contact_host`` is on ``answer()``; on a bridging dial, whose
    /// caller is answered already, it can only repeat the host that answer
    /// carried (another raises ``invalid_state``). ``caller_contact_user`` is
    /// the user part of that ``Contact``, as ``contact_user`` is on
    /// ``answer()``, and sticks the same way.
    ///
    /// Either form may carry ``"contact_host"``, the host siphon presents in its
    /// own ``Contact`` on the branch (every branch of an AoR) in place of the
    /// address it advertises, for a peer that identifies the tenant or account
    /// by that host. Only the host changes, so in-dialog requests still reach the
    /// listener that sent the INVITE, and siphon keeps it as the leg's dialog
    /// Contact. The server refuses anything but a hostname or an IP address
    /// with ``bad_request``. Either form may also carry ``"contact_user"``, the
    /// user part of that ``Contact``, which is otherwise userless
    /// (``<sip:trunk-7@sbc.example.net:5061;transport=tls>``); an empty or
    /// invalid RFC 3261 user raises ``bad_request``.
    ///
    /// A ``{"uri": ...}`` target may carry ``"gateway_group"``, a configured
    /// gateway group the branch is sent through: a member of it (lowest
    /// priority tier first, as an LCR route's) is the next hop while ``uri``
    /// stays the Request-URI, and a 401/407 on the branch is answered with that
    /// group's credentials alone. ``gateway_group`` on the dial is the group of
    /// every ``{"uri": ...}`` target naming neither a group nor a ``next_hop``.
    /// Beside ``next_hop`` or on an ``{"aor": ...}`` it raises ``ValueError``;
    /// an unknown group is ``not_found``, one with no member up ``unavailable``.
    /// ``"credentials"`` answer its challenges first; ``credentials=`` is every target's.
    ///
    /// Either form may carry ``"reroute_after_progress"``, a ``bool`` (anything
    /// else raises ``TypeError``), sent only when given. The server's default
    /// is ``True``: a sequential dial moves on when a phone rings out or is
    /// busy. ``False`` ends a sequential dial on that target once it has rung
    /// (sent a 101-199): its ring timeout, busy or other failure is the dial's,
    /// and no later target is rung. For a hunt across several routes to the
    /// same destination. A target that never rang, and a ``503`` carrying
    /// ``Retry-After``, still move the hunt on; a ``6xx`` ends a sequential dial
    /// whatever the flag says. A parallel dial ignores it.
    ///
    /// ``strategy`` is ``"parallel"`` or ``"sequential"`` and ``timeout`` is the
    /// ring timeout in seconds; each left out takes the server's own default
    /// (parallel, 30 s). ``headers`` is applied to every branch's INVITE.
    ///
    /// ``profile`` names a configured media profile and anchors both legs
    /// through it, so the caller and the phones never exchange media directly —
    /// what a carrier-delivered call to a ring group needs, since the carrier
    /// hands over plain RTP at a routable address and every phone answers from
    /// an address on its own LAN.
    ///
    /// Either target form may carry ``"profile"``, the media profile for that
    /// branch alone (every branch of an AoR) over the dial's own; a target
    /// without one inherits the dial's. One ring can then reach a phone behind
    /// NAT that needs a latching relay and a trunk that asks for SDES-SRTP. An
    /// unknown name fails the dial as an unknown dial-level ``profile`` does.
    /// A connecting dial that names no ``profile`` anchors every branch or
    /// none, so either every target names one or none does (a mix raises
    /// ``bad_request``). On ``on_answer="bridge"`` each phone leg is anchored
    /// with its target's profile over the dial's.
    ///
    /// ``offer="early"`` (on the dial, or ``"offer"`` on a target, which wins)
    /// sends each phone of an ``on_answer="bridge"`` dial an SDP offer in its
    /// INVITE, allocated on the media engine from the caller's media under the
    /// phone's profile, for peers that refuse a delayed-offer INVITE. The phone
    /// answers in its 2xx and only the caller is re-INVITEd at the bridge; a
    /// 2xx without SDP fails that branch with 488. ``"delayed"`` (the server's
    /// default) sends the INVITE offerless. Any other value raises
    /// ``ValueError``; the server refuses ``offer`` on a connecting dial.
    ///
    /// ``from`` / ``from_display`` / ``p_asserted_identity`` / ``privacy``
    /// present a calling identity of the app's choosing. Without them a B-leg
    /// presents the caller's own ``From``, which on a call out to a trunk is the
    /// internal extension: a carrier that looks its account up by the ``From``
    /// user does not recognise it, challenges the INVITE, and keeps challenging
    /// however correct the digest is. A ``headers`` entry cannot do this —
    /// ``From`` is framework-managed on a B-leg and is rewritten after the fact.
    /// ``privacy="restricted"`` anonymises ``From`` and asserts ``Privacy: id``
    /// while ``p_asserted_identity`` keeps the real identity for the trusted
    /// next hop (RFC 3323 §4.1 / RFC 3325 §9.1 / TS 24.607).
    ///
    /// ``on_answer="bridge"`` rings phones for a caller the app already
    /// **answered** and anchored on the media engine (``answer_anchored()``),
    /// which is what lets it play a greeting and a menu first, and bridges the
    /// first phone to pick up to it. Each phone is a call siphon places itself,
    /// and none of the caller's INVITE headers reach it. ``ringback`` is what
    /// the caller hears while phones alert: a tone preset or cadence
    /// (``"ringback_eu"``, ``"425/1000,0/4000*inf"``), ``True`` for the default
    /// or ``False`` for none; left out, the server plays ``ringback_eu``. It
    /// raises ``ValueError`` without ``on_answer="bridge"``. An answer is kept
    /// only once its phone is bridged: a phone whose bridge fails is hung up
    /// (``DialBranchFailed`` cause ``bridge_failed``) and the dial goes on.
    /// ``DialAnswered`` names the bridged phone and a ``channel`` siphon minted
    /// for it; ``DialFailed`` carries a ``cause`` and leaves the caller answered
    /// and owned.
    ///
    /// Returns ``{"channel", "targets", "strategy", "timeout"}``, where
    /// ``targets`` counts the **branches** the server resolved — one AoR
    /// registered on three devices reports three. A bridge dial adds
    /// ``"on_answer"``, ``"group_id"``, ``"total_timeout"``, ``"ringback"``,
    /// ``"offer"`` and
    /// ``"branches"`` (one dict per phone, as its ``DialBranch`` event names
    /// it). Raises ``ControlError`` with ``code == "not_found"`` (the call is
    /// gone, or no target yielded a branch), ``"invalid_state"`` (already
    /// answered; for a bridge, ``details["reason"]`` says ``not_answered``,
    /// ``not_anchored``, ``already_bridged`` or ``dial_in_progress``),
    /// ``"bad_request"`` or ``"unsupported_verb"``.
    #[pyo3(signature = (
        targets,
        strategy=None,
        timeout=None,
        headers=None,
        profile=None,
        from_uri=None,
        from_display=None,
        p_asserted_identity=None,
        privacy=None,
        on_answer=None,
        ringback=None,
        caller_contact_host=None,
        caller_contact_user=None,
        offer=None,
        gateway_group=None,
        credentials=None,
    ))]
    #[allow(clippy::too_many_arguments)]
    fn dial<'py>(
        &self,
        py: Python<'py>,
        targets: Vec<Bound<'py, PyAny>>,
        strategy: Option<String>,
        timeout: Option<u32>,
        headers: Option<Bound<'py, PyAny>>,
        profile: Option<String>,
        // `from` is a Python keyword, so the identity argument cannot be spelled
        // the way the wire spells it. Named for what it is instead of mangled.
        from_uri: Option<String>,
        from_display: Option<String>,
        p_asserted_identity: Option<String>,
        privacy: Option<String>,
        on_answer: Option<String>,
        ringback: Option<Bound<'py, PyAny>>,
        caller_contact_host: Option<String>,
        caller_contact_user: Option<String>,
        offer: Option<String>,
        gateway_group: Option<String>,
        credentials: Option<Bound<'py, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let options = DialOptions {
            strategy: extract_dial_strategy(strategy)?,
            timeout_secs: timeout,
            headers: crate::args::optional_headers(headers)?,
            profile,
            from: from_uri,
            from_display,
            p_asserted_identity,
            privacy: extract_privacy("dial", privacy)?,
            on_answer: extract_dial_on_answer(on_answer, ringback)?,
            caller_contact_host,
            caller_contact_user,
            offer: extract_dial_offer(offer)?,
            gateway_group,
            credentials: crate::credentials::extract_credentials(credentials.as_ref())?,
        };
        let dial_targets = extract_dial_targets(&targets)?;
        let call = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let dialing = call.dial(dial_targets, options).await.map_err(to_pyerr)?;
            let value = dialing_to_json(&dialing);
            attach_if_running(|py| json_to_py(py, &value))
                .unwrap_or_else(|| Err(interpreter_gone()))
        })
    }

    /// Record this call's decoded audio to a wav file.
    ///
    /// Returns ``{"channel", "recording_id"}``. The ``recording_id`` is what a
    /// later ``record_stop()`` addresses and what the ``RecordingFinished``
    /// event carries. The reply is **not** the file: ``RecordingFinished`` fires
    /// when the file is *closed* and names its path, which is what an app that
    /// mails the audio has to wait for — acting on this reply races a
    /// half-written file.
    ///
    /// ``direction`` is ``"ingress"`` (the default: what the parties *sent*,
    /// which is what a recorded message is), ``"egress"`` or ``"both"``;
    /// ``channels`` is ``"mono"`` (default) or ``"stereo"``; ``format`` is
    /// ``"wav"`` (default) or ``"ogg_opus"``, about a seventh of the size, and
    /// ``bitrate_bps`` its Opus bitrate (6000 to 510000, ``ogg_opus`` only).
    /// An engine that cannot write Ogg Opus refuses the verb.
    /// ``max_duration_ms`` and ``silence_ms`` are the two stop conditions a
    /// voicemail greeting announces, and the engine evaluates both where the
    /// decoded audio already is. Each left out takes the server's own default.
    ///
    /// Not ``li.record()`` / SIPREC, which hands a recording *server* its own
    /// leg: this writes a file and works on a single-leg, engine-terminated
    /// call, which is what a voicemail box is. siphon-rtp backend only —
    /// rtpengine / rtpproxy raise ``ControlError`` with
    /// ``code == "unsupported_verb"``, and a call with no anchored media session
    /// raises ``"not_found"``.
    #[pyo3(signature = (direction=None, channels=None, max_duration_ms=None, silence_ms=None, path=None, format=None, bitrate_bps=None))]
    #[allow(clippy::too_many_arguments)]
    fn record_start<'py>(
        &self,
        py: Python<'py>,
        direction: Option<String>,
        channels: Option<String>,
        max_duration_ms: Option<u64>,
        silence_ms: Option<u64>,
        path: Option<String>,
        format: Option<String>,
        bitrate_bps: Option<u32>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let options = RecordOptions {
            direction: extract_record_direction(direction)?,
            channels: extract_record_channels(channels)?,
            max_duration_ms,
            silence_ms,
            path,
            format: extract_record_format(format)?,
            bitrate_bps,
        };
        let call = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let recording = call.record_start(options).await.map_err(to_pyerr)?;
            let value = serde_json::json!({
                "channel": recording.channel,
                "recording_id": recording.recording_id,
            });
            attach_if_running(|py| json_to_py(py, &value))
                .unwrap_or_else(|| Err(interpreter_gone()))
        })
    }

    /// Arm the media engine as the **fax receiver** of this call, a call it
    /// answered itself. Returns ``{"channel", "fax_id"}``; every fax event
    /// (``FaxTransportChanged``, ``FaxPage``, then ``FaxCompleted``, sent only
    /// once the file is closed, or ``FaxFailed``) carries the ``fax_id``.
    ///
    /// ``path`` is the absolute path of the TIFF Class F file to write.
    /// ``t38`` is ``"prefer"`` (the server's default: it re-INVITEs the caller
    /// to T.38 right after arming and keeps the audio when the caller
    /// refuses) or ``"never"`` (audio fax, on an engine that lists
    /// ``fax_audio``). ``station_id`` is the CSI, ``ecm`` error correction
    /// and ``max_rate`` the rate cap in bit/s. An engine refusal raises
    /// ``ControlError`` with its ``fax-`` token in ``details``.
    #[pyo3(signature = (path, t38=None, station_id=None, ecm=None, max_rate=None))]
    fn fax_receive<'py>(
        &self,
        py: Python<'py>,
        path: String,
        t38: Option<String>,
        station_id: Option<String>,
        ecm: Option<bool>,
        max_rate: Option<u32>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let options = crate::args::fax_options(path, t38, station_id, ecm, max_rate)?;
        let call = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let fax = call.fax_receive(options).await.map_err(to_pyerr)?;
            let value = serde_json::json!({ "channel": fax.channel, "fax_id": fax.fax_id });
            attach_if_running(|py| json_to_py(py, &value))
                .unwrap_or_else(|| Err(interpreter_gone()))
        })
    }

    /// Arm the media engine as the **fax sender** of this call; ``path`` is
    /// the TIFF Class F file to send, the rest as for ``fax_receive()``.
    #[pyo3(signature = (path, t38=None, station_id=None, ecm=None, max_rate=None))]
    fn fax_send<'py>(
        &self,
        py: Python<'py>,
        path: String,
        t38: Option<String>,
        station_id: Option<String>,
        ecm: Option<bool>,
        max_rate: Option<u32>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let options = crate::args::fax_options(path, t38, station_id, ecm, max_rate)?;
        let call = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let fax = call.fax_send(options).await.map_err(to_pyerr)?;
            let value = serde_json::json!({ "channel": fax.channel, "fax_id": fax.fax_id });
            attach_if_running(|py| json_to_py(py, &value))
                .unwrap_or_else(|| Err(interpreter_gone()))
        })
    }

    /// Stop the fax ``fax_id``, or the one armed on this call when left out.
    /// Resolves on the accept; ``FaxFailed`` reason ``stopped`` follows.
    #[pyo3(signature = (fax_id=None))]
    fn fax_stop<'py>(
        &self,
        py: Python<'py>,
        fax_id: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let call = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            call.fax_stop(fax_id.as_deref()).await.map_err(to_pyerr)
        })
    }

    /// Stop the recording named by ``recording_id``, or **every** recording on
    /// this call when it is left out.
    ///
    /// Resolves once the engine has accepted the stop; the file is not closed
    /// yet. ``RecordingFinished`` says that, and carries the path and the reason
    /// (``stopped``, ``max_duration``, ``silence``, ``call_ended``, ``error``).
    #[pyo3(signature = (recording_id=None))]
    fn record_stop<'py>(
        &self,
        py: Python<'py>,
        recording_id: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let call = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            call.record_stop(recording_id.as_deref())
                .await
                .map_err(to_pyerr)
        })
    }

    /// Sum another channel this app owns into ``recording_id``, a recording
    /// running on this call: a warm transfer's consult, on the caller's
    /// timeline, inside the hold.
    ///
    /// ``ingress`` is where what the source's party says goes, ``egress`` where
    /// what it is sent goes: ``"left"``, ``"right"`` or ``"none"`` (the
    /// default). At least one must be recorded. ``owner_egress="mute"`` records
    /// silence in place of what this call is sent while the source is on, so
    /// the consult replaces the hold music in the file.
    ///
    /// The recording never ends because of the source.
    /// ``RecordingSourceRemoved`` fires on this channel when it comes off, with
    /// ``reason`` ``requested``, ``source_ended`` or ``source_released`` (its
    /// media moved where the recording cannot follow, as a bridge does).
    /// A channel of another app raises ``"forbidden"``; a backend that is not
    /// siphon-rtp 1.4.0+ raises ``"unsupported_verb"``.
    #[pyo3(signature = (recording_id, source_channel, ingress=None, egress=None, owner_egress=None))]
    fn record_add_source<'py>(
        &self,
        py: Python<'py>,
        recording_id: String,
        source_channel: String,
        ingress: Option<String>,
        egress: Option<String>,
        owner_egress: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let options = extract_source_options(ingress, egress, owner_egress)?;
        let call = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            call.record_add_source(&recording_id, &source_channel, options)
                .await
                .map_err(to_pyerr)
        })
    }

    /// Take ``source_channel`` off ``recording_id``; the recording goes on.
    /// Resolves on the accept, and ``RecordingSourceRemoved`` with reason
    /// ``requested`` follows.
    fn record_remove_source<'py>(
        &self,
        py: Python<'py>,
        recording_id: String,
        source_channel: String,
    ) -> PyResult<Bound<'py, PyAny>> {
        let call = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            call.record_remove_source(&recording_id, &source_channel)
                .await
                .map_err(to_pyerr)
        })
    }

    fn __repr__(&self) -> String {
        format!(
            "Call(channel_id={:?}, sip_call_id={:?}, reattached={})",
            self.inner.channel_id(),
            self.inner.sip_call_id(),
            self.inner.is_reattached()
        )
    }
}
