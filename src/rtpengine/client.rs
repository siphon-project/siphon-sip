//! RTPEngine NG protocol UDP client.
//!
//! Sends bencode-encoded commands to RTPEngine and correlates responses
//! using a random cookie prefix.  A background receiver task dispatches
//! responses to waiting callers via oneshot channels.

use std::net::SocketAddr;
use std::sync::Arc;

use bytes::BytesMut;
use dashmap::DashMap;
use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use tracing::{debug, error, trace, warn};

use super::bencode::{self, BencodeValue};
use super::error::RtpEngineError;
use super::profile::NgFlags;

/// Source for the `play media` command.
///
/// Exactly one variant is sent per command:
/// - `File` — absolute path on the rtpengine host
/// - `Blob` — raw audio bytes embedded in the ng command (binary-safe via bencode)
/// - `DbId` — reference to a prompt stored in rtpengine's internal database
/// - `Tone` — a synthesised call-progress tone (`siphon-rtp` only)
/// - `Http` — a WAV the *engine* fetches over HTTP(S) (`siphon-rtp` only)
#[derive(Debug, Clone)]
pub enum PlayMediaSource {
    File(String),
    Blob(Vec<u8>),
    DbId(u64),
    /// A synthesised call-progress tone — no audio file to ship or provision.
    ///
    /// Either a **preset name** (`ringback_eu`, `busy_na`, `dial_uk`, …) or an
    /// explicit **cadence spec** in the engine's tone grammar, e.g.
    /// `425/1000,0/4000*inf` for 425 Hz one second on, four seconds off,
    /// forever.  The two are told apart by the `/`: a preset name never contains
    /// one and a cadence spec is never valid without one.  Rendered directly at
    /// the leg's codec rate, so it is never resampled.
    ///
    /// A native `siphon-rtp` extension — the NG/bencode and rtpproxy backends
    /// have no equivalent.
    Tone(String),
    /// A WAV fetched over HTTP(S) **by the engine**, from the engine's own
    /// network position.
    ///
    /// siphon never performs this fetch: it passes the URL and the engine
    /// bounds it (connect timeout, first-byte timeout, overall deadline,
    /// response-size cap, redirect cap — all daemon-side settings) off the media
    /// path, so a URL that never answers can never stall the leg.  The accept is
    /// immediate with no duration (the length is unknown until the body
    /// arrives); a fetch that fails for any reason ends the playback with a
    /// play-finished `error` reason carrying the same `play_id`.
    ///
    /// A native `siphon-rtp` extension — the NG/bencode and rtpproxy backends
    /// have no equivalent.
    Http(String),
}

/// Worst-case JSON bytes one audio byte costs inside a `blob` source.
///
/// The siphon-rtp control frame is JSON, and `serde_json` has no raw-bytes
/// representation — a byte array renders as decimal numbers with separators, so
/// the widest a single byte gets is `"255,"`: three digits and a comma.
const JSON_BYTES_PER_BLOB_BYTE: usize = 4;

/// Room left for everything in a `play media` frame that is not the blob — the
/// request envelope, the command name, the call-id, the tags and the playback
/// arguments. Generous on purpose: the bound it produces has to hold for the
/// longest Call-ID a carrier will hand us, not for the shortest.
const PLAY_FRAME_ENVELOPE_RESERVE: usize = 4096;

/// The largest inline `blob` a `play` may carry, in **bytes of audio**.
///
/// Derived from the media control frame budget ([`siphon_rtp_proto::MAX_FRAME_LEN`])
/// rather than guessed, and stated in the unit the caller supplied rather than
/// in encoded frame length: a controller hands us audio, so the bound it is held
/// to has to be about audio. Checked *before* the frame is built, so a prompt
/// that cannot fit is a `bad_request` naming the argument and this limit,
/// instead of a frame-encode failure reported as an unreachable engine.
///
/// Content-independent by construction (the worst case, not the average), so the
/// same prompt is always either accepted or refused, and a controller can apply
/// the same check itself before sending. Audio past this bound belongs in a
/// `file` or a `url` source, which ship a reference instead of the bytes.
pub const MAX_PLAY_BLOB_BYTES: usize =
    (siphon_rtp_proto::MAX_FRAME_LEN - PLAY_FRAME_ENVELOPE_RESERVE) / JSON_BYTES_PER_BLOB_BYTE;

impl PlayMediaSource {
    /// The source's name as it appears in the scripting API, for error text.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::File(_) => "file",
            Self::Blob(_) => "blob",
            Self::DbId(_) => "db_id",
            Self::Tone(_) => "tone",
            Self::Http(_) => "url",
        }
    }

    /// The blob's length when this is an inline `blob` that will not fit a media
    /// control frame, `None` for every source that fits (and for every source
    /// that carries a reference rather than the bytes).
    ///
    /// Asked before the command is built. The alternative — letting the frame
    /// encoder find out — answers in the encoder's own vocabulary (a JSON frame
    /// length the caller never constructed) with a transport error code, which
    /// is indistinguishable from an engine that is not running.
    pub fn oversized_blob_len(&self) -> Option<usize> {
        match self {
            Self::Blob(data) if data.len() > MAX_PLAY_BLOB_BYTES => Some(data.len()),
            _ => None,
        }
    }
}

/// Async client for the RTPEngine NG control protocol.
pub struct RtpEngineClient {
    /// Local UDP socket bound to an ephemeral port.
    socket: Arc<UdpSocket>,
    /// RTPEngine NG control address.
    address: SocketAddr,
    /// Pending requests awaiting responses, keyed by cookie.
    pending: Arc<DashMap<String, oneshot::Sender<BencodeValue>>>,
    /// Response timeout in milliseconds.
    timeout_ms: u64,
}

impl RtpEngineClient {
    /// Create a new client and spawn the background receiver task.
    pub async fn new(address: SocketAddr, timeout_ms: u64) -> Result<Self, RtpEngineError> {
        // Bind to an ephemeral port (0 = OS-assigned).
        let socket = UdpSocket::bind("0.0.0.0:0").await?;
        let socket = Arc::new(socket);
        let pending: Arc<DashMap<String, oneshot::Sender<BencodeValue>>> = Arc::new(DashMap::new());

        // Spawn background receiver.
        {
            let socket = Arc::clone(&socket);
            let pending = Arc::clone(&pending);
            tokio::spawn(async move {
                receiver_loop(socket, pending).await;
            });
        }

        Ok(Self {
            socket,
            address,
            pending,
            timeout_ms,
        })
    }

    /// Address of the RTPEngine NG control endpoint this client talks to.
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// Send an `offer` command with SDP, returning the rewritten SDP.
    pub async fn offer(
        &self,
        call_id: &str,
        from_tag: &str,
        sdp: &[u8],
        flags: &NgFlags,
    ) -> Result<Vec<u8>, RtpEngineError> {
        let mut pairs: Vec<(&str, BencodeValue)> = vec![
            ("command", BencodeValue::string("offer")),
            ("call-id", BencodeValue::string(call_id)),
            ("from-tag", BencodeValue::string(from_tag)),
            ("sdp", BencodeValue::String(sdp.to_vec())),
        ];
        pairs.extend(flags.to_bencode_pairs());

        let response = self.send_command(BencodeValue::dict(pairs)).await?;
        self.extract_sdp_response(&response)
    }

    /// Send an `answer` command with SDP, returning the rewritten SDP.
    pub async fn answer(
        &self,
        call_id: &str,
        from_tag: &str,
        to_tag: &str,
        sdp: &[u8],
        flags: &NgFlags,
    ) -> Result<Vec<u8>, RtpEngineError> {
        let mut pairs: Vec<(&str, BencodeValue)> = vec![
            ("command", BencodeValue::string("answer")),
            ("call-id", BencodeValue::string(call_id)),
            ("from-tag", BencodeValue::string(from_tag)),
            ("to-tag", BencodeValue::string(to_tag)),
            ("sdp", BencodeValue::String(sdp.to_vec())),
        ];
        pairs.extend(flags.to_bencode_pairs());

        let response = self.send_command(BencodeValue::dict(pairs)).await?;
        self.extract_sdp_response(&response)
    }

    /// Send a `delete` command to tear down a media session.
    pub async fn delete(&self, call_id: &str, from_tag: &str) -> Result<(), RtpEngineError> {
        let pairs: Vec<(&str, BencodeValue)> = vec![
            ("command", BencodeValue::string("delete")),
            ("call-id", BencodeValue::string(call_id)),
            ("from-tag", BencodeValue::string(from_tag)),
        ];

        let response = self.send_command(BencodeValue::dict(pairs)).await?;
        self.check_result(&response)?;
        Ok(())
    }

    /// Tear down a whole call by id, omitting `from-tag`.
    ///
    /// rtpengine scopes a `delete` to one party when given a tag and to the
    /// whole call when not, which is what a reap needs: the session that knew
    /// the tags is exactly what was lost.
    pub async fn delete_call(&self, call_id: &str) -> Result<(), RtpEngineError> {
        let pairs: Vec<(&str, BencodeValue)> = vec![
            ("command", BencodeValue::string("delete")),
            ("call-id", BencodeValue::string(call_id)),
        ];

        let response = self.send_command(BencodeValue::dict(pairs)).await?;
        self.check_result(&response)?;
        Ok(())
    }

    /// Every live call-id this rtpengine is handling, via the NG `list` command.
    ///
    /// **Unscoped.** rtpengine has no notion of which controller created a
    /// call, so this answers with every call on the engine, including another
    /// node's. Anything acting on the result has to treat that as the hazard it
    /// is — see `media.reap_orphans_at_startup`.
    ///
    /// `limit` is passed through so a large engine does not return an
    /// unbounded answer in one datagram.
    pub async fn list(&self, limit: Option<usize>) -> Result<Vec<String>, RtpEngineError> {
        let mut pairs: Vec<(&str, BencodeValue)> = vec![("command", BencodeValue::string("list"))];
        if let Some(limit) = limit {
            pairs.push(("limit", BencodeValue::from_integer(limit as i64)));
        }

        let response = self.send_command(BencodeValue::dict(pairs)).await?;
        self.check_result(&response)?;
        let Some(calls) = response.dict_get("calls") else {
            // An engine with nothing live omits the key rather than sending an
            // empty list, so this is "no calls", not a protocol error.
            return Ok(Vec::new());
        };
        let Some(items) = calls.as_list() else {
            return Err(RtpEngineError::Protocol(
                "'calls' in a list response is not a list".to_string(),
            ));
        };
        Ok(items
            .iter()
            .filter_map(|item| item.as_str().map(str::to_string))
            .collect())
    }

    /// Send a `query` command to get session statistics.
    pub async fn query(
        &self,
        call_id: &str,
        from_tag: &str,
    ) -> Result<BencodeValue, RtpEngineError> {
        let pairs: Vec<(&str, BencodeValue)> = vec![
            ("command", BencodeValue::string("query")),
            ("call-id", BencodeValue::string(call_id)),
            ("from-tag", BencodeValue::string(from_tag)),
        ];

        self.send_command(BencodeValue::dict(pairs)).await
    }

    /// Send a `play media` command — play an audio file/blob/db-id into a call.
    ///
    /// The `from-tag` selects the monologue whose outgoing audio is replaced by
    /// the prompt. Per rtpengine semantics, the **peer** of that monologue hears
    /// the prompt. Optional `to_tag` scopes the injection to a specific peer
    /// when the monologue has multiple subscribers (relevant for MPTY).
    ///
    /// Requires rtpengine built with `--with-transcoding` and launched with
    /// `--audio-player=on-demand`. VoLTE prompts (AMR-NB/WB) need licensed codec
    /// plugins; G.711 and Opus prompts work without them.
    ///
    /// Returns the prompt duration in milliseconds, if the engine reports one.
    pub async fn play_media(
        &self,
        call_id: &str,
        from_tag: &str,
        source: &PlayMediaSource,
        repeat_times: Option<u64>,
        start_pos_ms: Option<u64>,
        duration_ms: Option<u64>,
        to_tag: Option<&str>,
    ) -> Result<Option<u64>, RtpEngineError> {
        let mut pairs: Vec<(&str, BencodeValue)> = vec![
            ("command", BencodeValue::string("play media")),
            ("call-id", BencodeValue::string(call_id)),
            ("from-tag", BencodeValue::string(from_tag)),
        ];
        if let Some(tag) = to_tag {
            pairs.push(("to-tag", BencodeValue::string(tag)));
        }
        match source {
            PlayMediaSource::File(path) => {
                pairs.push(("file", BencodeValue::string(path)));
            }
            PlayMediaSource::Blob(bytes) => {
                pairs.push(("blob", BencodeValue::String(bytes.clone())));
            }
            PlayMediaSource::DbId(id) => {
                pairs.push(("db-id", BencodeValue::Integer(*id as i64)));
            }
            // Native siphon-rtp sources with no NG equivalent.  Refused rather
            // than dropped: silently omitting the source would send a `play
            // media` with no source at all, which the engine either rejects
            // opaquely or answers with a play that never produces audio.
            PlayMediaSource::Tone(_) => {
                return Err(RtpEngineError::Unsupported {
                    operation: "play_media(tone=...)",
                    backend: "rtpengine",
                });
            }
            PlayMediaSource::Http(_) => {
                return Err(RtpEngineError::Unsupported {
                    operation: "play_media(url=...)",
                    backend: "rtpengine",
                });
            }
        }
        if let Some(repeat) = repeat_times {
            pairs.push(("repeat-times", BencodeValue::Integer(repeat as i64)));
        }
        if let Some(start) = start_pos_ms {
            pairs.push(("start-pos", BencodeValue::Integer(start as i64)));
        }
        if let Some(duration) = duration_ms {
            pairs.push(("duration", BencodeValue::Integer(duration as i64)));
        }

        let response = self.send_command(BencodeValue::dict(pairs)).await?;
        self.check_result(&response)?;
        Ok(response
            .dict_get("duration")
            .and_then(|value| value.as_integer())
            .map(|number| number as u64))
    }

    /// Send a `stop media` command — stop any prompt currently playing on the
    /// monologue selected by `from-tag`.
    pub async fn stop_media(&self, call_id: &str, from_tag: &str) -> Result<(), RtpEngineError> {
        let pairs: Vec<(&str, BencodeValue)> = vec![
            ("command", BencodeValue::string("stop media")),
            ("call-id", BencodeValue::string(call_id)),
            ("from-tag", BencodeValue::string(from_tag)),
        ];
        let response = self.send_command(BencodeValue::dict(pairs)).await?;
        self.check_result(&response)?;
        Ok(())
    }

    /// Send a `play DTMF` command — inject DTMF tone(s) into the call.
    ///
    /// `code` is a single digit (`"0"`–`"9"`, `"*"`, `"#"`, `"A"`–`"D"`) or a
    /// string sequence. `volume_dbm0` is typically `-8` (the default used by
    /// rtpengine). `pause_ms` is the inter-tone gap when `code` is a sequence.
    pub async fn play_dtmf(
        &self,
        call_id: &str,
        from_tag: &str,
        code: &str,
        duration_ms: Option<u64>,
        volume_dbm0: Option<i64>,
        pause_ms: Option<u64>,
        to_tag: Option<&str>,
    ) -> Result<(), RtpEngineError> {
        let mut pairs: Vec<(&str, BencodeValue)> = vec![
            ("command", BencodeValue::string("play DTMF")),
            ("call-id", BencodeValue::string(call_id)),
            ("from-tag", BencodeValue::string(from_tag)),
            ("code", BencodeValue::string(code)),
        ];
        if let Some(tag) = to_tag {
            pairs.push(("to-tag", BencodeValue::string(tag)));
        }
        if let Some(duration) = duration_ms {
            pairs.push(("duration", BencodeValue::Integer(duration as i64)));
        }
        if let Some(volume) = volume_dbm0 {
            pairs.push(("volume", BencodeValue::Integer(volume)));
        }
        if let Some(pause) = pause_ms {
            pairs.push(("pause", BencodeValue::Integer(pause as i64)));
        }
        let response = self.send_command(BencodeValue::dict(pairs)).await?;
        self.check_result(&response)?;
        Ok(())
    }

    /// Send a `silence media` command — replace the selected monologue's
    /// outgoing audio with silence. Use for hold-music gating and LI warnings.
    pub async fn silence_media(&self, call_id: &str, from_tag: &str) -> Result<(), RtpEngineError> {
        self.simple_tag_command("silence media", call_id, from_tag)
            .await
    }

    /// Send an `unsilence media` command — stop replacing outgoing audio with
    /// silence; pass the original stream through again.
    pub async fn unsilence_media(
        &self,
        call_id: &str,
        from_tag: &str,
    ) -> Result<(), RtpEngineError> {
        self.simple_tag_command("unsilence media", call_id, from_tag)
            .await
    }

    /// Send a `block media` command — drop the selected monologue's outgoing
    /// packets entirely (peer hears nothing, not even comfort silence).
    pub async fn block_media(&self, call_id: &str, from_tag: &str) -> Result<(), RtpEngineError> {
        self.simple_tag_command("block media", call_id, from_tag)
            .await
    }

    /// Send an `unblock media` command — resume forwarding the selected
    /// monologue's packets after a prior `block media`.
    pub async fn unblock_media(&self, call_id: &str, from_tag: &str) -> Result<(), RtpEngineError> {
        self.simple_tag_command("unblock media", call_id, from_tag)
            .await
    }

    /// Shared shape for `silence`/`unsilence`/`block`/`unblock media`:
    /// `{command, call-id, from-tag}` → `{result: ok}`.
    async fn simple_tag_command(
        &self,
        command: &str,
        call_id: &str,
        from_tag: &str,
    ) -> Result<(), RtpEngineError> {
        let pairs: Vec<(&str, BencodeValue)> = vec![
            ("command", BencodeValue::string(command)),
            ("call-id", BencodeValue::string(call_id)),
            ("from-tag", BencodeValue::string(from_tag)),
        ];
        let response = self.send_command(BencodeValue::dict(pairs)).await?;
        self.check_result(&response)?;
        Ok(())
    }

    /// Send a `subscribe request` command for SIPREC media forking.
    ///
    /// Creates a subscription on an existing call's media, returning SDP
    /// for the recording leg. Used to fork RTP to a Session Recording Server.
    pub async fn subscribe_request(
        &self,
        call_id: &str,
        from_tag: &str,
        to_tag: &str,
        sdp: Option<&[u8]>,
        flags: &NgFlags,
    ) -> Result<Vec<u8>, RtpEngineError> {
        let mut pairs: Vec<(&str, BencodeValue)> = vec![
            ("command", BencodeValue::string("subscribe request")),
            ("call-id", BencodeValue::string(call_id)),
            ("from-tag", BencodeValue::string(from_tag)),
            ("to-tag", BencodeValue::string(to_tag)),
        ];
        if let Some(sdp_bytes) = sdp {
            pairs.push(("sdp", BencodeValue::String(sdp_bytes.to_vec())));
        }
        pairs.extend(flags.to_bencode_pairs());

        let response = self.send_command(BencodeValue::dict(pairs)).await?;
        self.extract_sdp_response(&response)
    }

    /// Send a SIPREC-mode `subscribe request` — subscribes to both directions.
    ///
    /// Uses `flags: ["all", "siprec"]` and `from-tags` to select both call
    /// participants (A-leg from_tag + B-leg to_tag).  RTPEngine returns a
    /// combined SDP with 2 m= lines (one per call direction) plus a `to-tag`
    /// for the subscription.
    ///
    /// Returns `(sdp, to_tag)` on success.
    pub async fn subscribe_request_siprec(
        &self,
        call_id: &str,
        from_tags: &[&str],
        profile_flags: Option<&super::NgFlags>,
    ) -> Result<(Vec<u8>, String), RtpEngineError> {
        // Mandatory SIPREC flags — always present.
        let mut siprec_flags = vec!["all", "siprec"];

        // Merge profile flags if provided.
        let mut pairs: Vec<(&str, BencodeValue)> = vec![
            ("command", BencodeValue::string("subscribe request")),
            ("call-id", BencodeValue::string(call_id)),
        ];

        // from-tags selects which call participants to subscribe to.
        // Both monologue tags are needed to get 2 m= lines in the response.
        if !from_tags.is_empty() {
            pairs.push(("from-tags", BencodeValue::string_list(from_tags)));
        }

        if let Some(flags) = profile_flags {
            // Merge any profile-level flags into the siprec flags list.
            let extra: Vec<&str> = flags.flags.iter().map(|s| s.as_str()).collect();
            for flag in &extra {
                if !siprec_flags.contains(flag) {
                    siprec_flags.push(flag);
                }
            }
            // Add non-flag profile pairs (transport-protocol, ICE, DTLS, etc.)
            // but skip "flags" since we handle it separately above.
            for (key, value) in flags.to_bencode_pairs() {
                if key != "flags" {
                    pairs.push((key, value));
                }
            }
        }

        pairs.push(("flags", BencodeValue::string_list(&siprec_flags)));

        let response = self.send_command(BencodeValue::dict(pairs)).await?;
        self.check_result(&response)?;

        let sdp = response
            .dict_get_bytes("sdp")
            .map(|bytes| bytes.to_vec())
            .ok_or_else(|| RtpEngineError::Protocol("response missing 'sdp' field".to_string()))?;

        let to_tag = response
            .dict_get_str("to-tag")
            .map(|s| s.to_string())
            .unwrap_or_default();

        Ok((sdp, to_tag))
    }

    /// Send a `subscribe answer` command to complete SIPREC media subscription.
    ///
    /// Returns the rewritten SDP if RTPEngine includes one, or an empty vec
    /// if the command succeeded without returning SDP (which is valid for
    /// subscribe answer — unlike offer/answer, the response may omit SDP).
    pub async fn subscribe_answer(
        &self,
        call_id: &str,
        from_tag: &str,
        to_tag: &str,
        sdp: &[u8],
        flags: &NgFlags,
    ) -> Result<Vec<u8>, RtpEngineError> {
        let mut pairs: Vec<(&str, BencodeValue)> = vec![
            ("command", BencodeValue::string("subscribe answer")),
            ("call-id", BencodeValue::string(call_id)),
            ("from-tag", BencodeValue::string(from_tag)),
            ("to-tag", BencodeValue::string(to_tag)),
            ("sdp", BencodeValue::String(sdp.to_vec())),
        ];
        pairs.extend(flags.to_bencode_pairs());

        let response = self.send_command(BencodeValue::dict(pairs)).await?;
        self.check_result(&response)?;

        // subscribe answer may or may not return SDP — both are valid.
        Ok(response
            .dict_get_bytes("sdp")
            .map(|bytes| bytes.to_vec())
            .unwrap_or_default())
    }

    /// Send an `unsubscribe` command to stop SIPREC media forking.
    pub async fn unsubscribe(
        &self,
        call_id: &str,
        from_tag: &str,
        to_tag: &str,
    ) -> Result<(), RtpEngineError> {
        let pairs: Vec<(&str, BencodeValue)> = vec![
            ("command", BencodeValue::string("unsubscribe")),
            ("call-id", BencodeValue::string(call_id)),
            ("from-tag", BencodeValue::string(from_tag)),
            ("to-tag", BencodeValue::string(to_tag)),
        ];

        let response = self.send_command(BencodeValue::dict(pairs)).await?;
        self.check_result(&response)?;
        Ok(())
    }

    /// Send a `ping` command — health check.
    pub async fn ping(&self) -> Result<(), RtpEngineError> {
        let pairs: Vec<(&str, BencodeValue)> = vec![("command", BencodeValue::string("ping"))];

        let response = self.send_command(BencodeValue::dict(pairs)).await?;
        let result = response.dict_get_str("result").ok_or_else(|| {
            RtpEngineError::Protocol("ping response missing 'result'".to_string())
        })?;

        if result == "pong" {
            Ok(())
        } else {
            Err(RtpEngineError::Protocol(format!(
                "expected 'pong', got '{result}'"
            )))
        }
    }

    /// Send a bencode command and wait for the response.
    async fn send_command(&self, command: BencodeValue) -> Result<BencodeValue, RtpEngineError> {
        let cookie = generate_cookie();
        let encoded = bencode::encode(&command);

        // Build the wire message: "<cookie> <bencode>"
        let mut message = Vec::with_capacity(cookie.len() + 1 + encoded.len());
        message.extend_from_slice(cookie.as_bytes());
        message.push(b' ');
        message.extend_from_slice(&encoded);

        // Register the pending request before sending.
        let (sender, receiver) = oneshot::channel();
        self.pending.insert(cookie.clone(), sender);

        trace!(cookie = %cookie, address = %self.address, "sending NG command");

        // Send the UDP packet.
        self.socket.send_to(&message, self.address).await?;

        // Wait for the response with timeout.
        let timeout_duration = std::time::Duration::from_millis(self.timeout_ms);
        match tokio::time::timeout(timeout_duration, receiver).await {
            Ok(Ok(response)) => {
                debug!(cookie = %cookie, "received NG response");
                Ok(response)
            }
            Ok(Err(_)) => {
                // Sender was dropped (receiver task crashed or cleaned up).
                Err(RtpEngineError::Protocol(
                    "response channel closed unexpectedly".to_string(),
                ))
            }
            Err(_) => {
                // Timeout — clean up the pending entry.
                self.pending.remove(&cookie);
                Err(RtpEngineError::Timeout {
                    timeout_ms: self.timeout_ms,
                })
            }
        }
    }

    /// Extract the rewritten SDP from an NG response, checking for errors.
    fn extract_sdp_response(&self, response: &BencodeValue) -> Result<Vec<u8>, RtpEngineError> {
        self.check_result(response)?;

        response
            .dict_get_bytes("sdp")
            .map(|bytes| bytes.to_vec())
            .ok_or_else(|| RtpEngineError::Protocol("response missing 'sdp' field".to_string()))
    }

    /// Check the `result` field of a response for errors.
    fn check_result(&self, response: &BencodeValue) -> Result<(), RtpEngineError> {
        let result = response.dict_get_str("result").ok_or_else(|| {
            RtpEngineError::Protocol("response missing 'result' field".to_string())
        })?;

        if result == "ok" {
            Ok(())
        } else {
            let reason = response.dict_get_str("error-reason").unwrap_or(result);
            Err(RtpEngineError::EngineError(reason.to_string()))
        }
    }
}

/// Generate a random cookie string for request/response correlation.
fn generate_cookie() -> String {
    // Use UUID v4, take the first 8 hex chars (no dashes).
    let uuid = uuid::Uuid::new_v4();
    uuid.simple().to_string()[..8].to_string()
}

/// Background receiver loop — reads UDP responses and dispatches to waiters.
async fn receiver_loop(
    socket: Arc<UdpSocket>,
    pending: Arc<DashMap<String, oneshot::Sender<BencodeValue>>>,
) {
    let mut buffer = BytesMut::zeroed(65535);

    loop {
        match socket.recv_from(&mut buffer).await {
            Ok((size, source)) => {
                let data = &buffer[..size];
                trace!(size, source = %source, "received NG response packet");

                // Split on the first space: cookie + bencode payload.
                let space_position = match data.iter().position(|&byte| byte == b' ') {
                    Some(position) => position,
                    None => {
                        warn!("NG response missing space separator, ignoring");
                        continue;
                    }
                };

                let cookie = match std::str::from_utf8(&data[..space_position]) {
                    Ok(cookie) => cookie.to_string(),
                    Err(_) => {
                        warn!("NG response cookie is not valid UTF-8, ignoring");
                        continue;
                    }
                };

                let payload = &data[space_position + 1..];
                match bencode::decode_full_dict(payload) {
                    Ok(value) => {
                        if let Some((_, sender)) = pending.remove(&cookie) {
                            let _ = sender.send(value);
                        } else {
                            debug!(cookie = %cookie, "no pending request for cookie (stale or duplicate)");
                        }
                    }
                    Err(error) => {
                        warn!(cookie = %cookie, error = %error, "failed to decode NG response");
                    }
                }
            }
            Err(error) => {
                error!(error = %error, "NG receiver socket error");
                // Brief pause before retrying to avoid busy-loop on persistent errors.
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Multi-instance set with weighted round-robin
// ---------------------------------------------------------------------------

/// A set of RTPEngine instances with weighted round-robin selection.
///
/// Call-ID affinity: once a call-id is assigned to an instance (via `offer`),
/// subsequent commands for that call-id go to the same instance.
pub struct RtpEngineSet {
    clients: Vec<RtpEngineClient>,
    /// Cumulative weights for weighted selection.
    cumulative_weights: Vec<u32>,
    total_weight: u32,
    /// Atomic counter for round-robin.
    counter: std::sync::atomic::AtomicU64,
    /// Call-ID → client index affinity.
    affinity: DashMap<String, usize>,
}

impl RtpEngineSet {
    /// Create a set from multiple address/timeout/weight triples.
    pub async fn new(instances: Vec<(SocketAddr, u64, u32)>) -> Result<Self, RtpEngineError> {
        if instances.is_empty() {
            return Err(RtpEngineError::Protocol(
                "at least one RTPEngine instance is required".to_string(),
            ));
        }

        let mut clients = Vec::with_capacity(instances.len());
        let mut cumulative_weights = Vec::with_capacity(instances.len());
        let mut running_total = 0u32;

        for (address, timeout_ms, weight) in &instances {
            clients.push(RtpEngineClient::new(*address, *timeout_ms).await?);
            running_total += weight;
            cumulative_weights.push(running_total);
        }

        Ok(Self {
            clients,
            cumulative_weights,
            total_weight: running_total,
            counter: std::sync::atomic::AtomicU64::new(0),
            affinity: DashMap::new(),
        })
    }

    /// Select a client by call-id affinity or weighted round-robin.
    fn select(&self, call_id: &str) -> &RtpEngineClient {
        &self.clients[self.pick(call_id)]
    }

    /// The index [`Self::select`] chooses for `call_id`. A command that binds
    /// affinity sends to this index and then binds this index, never one
    /// recomputed after its await (another call may have picked in between).
    fn pick(&self, call_id: &str) -> usize {
        if self.clients.len() == 1 {
            return 0;
        }
        if let Some(index) = self.affinity.get(call_id) {
            return *index;
        }
        // Weighted round-robin: increment counter, mod by total weight,
        // then find the first cumulative weight that exceeds the value.
        let tick = self
            .counter
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let position = (tick % self.total_weight as u64) as u32;
        self.cumulative_weights
            .iter()
            .position(|&cw| position < cw)
            .unwrap_or(0)
    }

    /// Bind call-id affinity to `index`, the instance that took the call's
    /// first command. A binding already there wins.
    fn bind_affinity(&self, call_id: &str, index: usize) {
        if self.clients.len() <= 1 || self.affinity.contains_key(call_id) {
            return;
        }
        self.affinity.entry(call_id.to_string()).or_insert(index);
    }

    /// Send an `offer` command, binding call-id affinity to the selected instance.
    pub async fn offer(
        &self,
        call_id: &str,
        from_tag: &str,
        sdp: &[u8],
        flags: &NgFlags,
    ) -> Result<Vec<u8>, RtpEngineError> {
        let index = self.pick(call_id);
        let result = self.clients[index]
            .offer(call_id, from_tag, sdp, flags)
            .await?;
        self.bind_affinity(call_id, index);
        Ok(result)
    }

    /// Send an `answer` command to the affinity-bound instance.
    pub async fn answer(
        &self,
        call_id: &str,
        from_tag: &str,
        to_tag: &str,
        sdp: &[u8],
        flags: &NgFlags,
    ) -> Result<Vec<u8>, RtpEngineError> {
        let client = self.select(call_id);
        client.answer(call_id, from_tag, to_tag, sdp, flags).await
    }

    /// Send a `delete` command and remove affinity.
    pub async fn delete(&self, call_id: &str, from_tag: &str) -> Result<(), RtpEngineError> {
        let client = self.select(call_id);
        let result = client.delete(call_id, from_tag).await;
        self.affinity.remove(call_id);
        result
    }

    /// Tear down a whole call by id on whichever instance holds it.
    pub async fn delete_call(&self, call_id: &str) -> Result<(), RtpEngineError> {
        let mut last: Option<RtpEngineError> = None;
        for client in &self.clients {
            match client.delete_call(call_id).await {
                Ok(()) => {
                    self.affinity.remove(call_id);
                    return Ok(());
                }
                Err(error) => last = Some(error),
            }
        }
        Err(last
            .unwrap_or_else(|| RtpEngineError::Protocol("no rtpengine to delete on".to_string())))
    }

    /// Every live call-id across the set, de-duplicated.
    ///
    /// **Unscoped, like the per-instance call it fans out to**: rtpengine
    /// answers with every call it holds, whoever created it. An instance that
    /// does not answer contributes nothing and is reported rather than failing
    /// the enumeration, since the caller can only act on what it was told.
    pub async fn list(&self, limit: Option<usize>) -> Result<Vec<String>, RtpEngineError> {
        let mut call_ids: Vec<String> = Vec::new();
        let mut reached = 0usize;
        for client in &self.clients {
            match client.list(limit).await {
                Ok(ids) => {
                    reached += 1;
                    call_ids.extend(ids);
                }
                Err(error) => {
                    warn!(%error, "rtpengine did not answer `list`; its calls are not enumerated")
                }
            }
        }
        if reached == 0 && !self.clients.is_empty() {
            return Err(RtpEngineError::Protocol(
                "no rtpengine answered `list`".to_string(),
            ));
        }
        call_ids.sort();
        call_ids.dedup();
        Ok(call_ids)
    }

    /// Send a `query` command to the affinity-bound instance.
    pub async fn query(
        &self,
        call_id: &str,
        from_tag: &str,
    ) -> Result<BencodeValue, RtpEngineError> {
        let client = self.select(call_id);
        client.query(call_id, from_tag).await
    }

    /// Send a `play media` command to the affinity-bound instance.
    pub async fn play_media(
        &self,
        call_id: &str,
        from_tag: &str,
        source: &PlayMediaSource,
        repeat_times: Option<u64>,
        start_pos_ms: Option<u64>,
        duration_ms: Option<u64>,
        to_tag: Option<&str>,
    ) -> Result<Option<u64>, RtpEngineError> {
        let client = self.select(call_id);
        client
            .play_media(
                call_id,
                from_tag,
                source,
                repeat_times,
                start_pos_ms,
                duration_ms,
                to_tag,
            )
            .await
    }

    /// Send a `stop media` command to the affinity-bound instance.
    pub async fn stop_media(&self, call_id: &str, from_tag: &str) -> Result<(), RtpEngineError> {
        let client = self.select(call_id);
        client.stop_media(call_id, from_tag).await
    }

    /// Send a `play DTMF` command to the affinity-bound instance.
    pub async fn play_dtmf(
        &self,
        call_id: &str,
        from_tag: &str,
        code: &str,
        duration_ms: Option<u64>,
        volume_dbm0: Option<i64>,
        pause_ms: Option<u64>,
        to_tag: Option<&str>,
    ) -> Result<(), RtpEngineError> {
        let client = self.select(call_id);
        client
            .play_dtmf(
                call_id,
                from_tag,
                code,
                duration_ms,
                volume_dbm0,
                pause_ms,
                to_tag,
            )
            .await
    }

    /// Send a `silence media` command to the affinity-bound instance.
    pub async fn silence_media(&self, call_id: &str, from_tag: &str) -> Result<(), RtpEngineError> {
        let client = self.select(call_id);
        client.silence_media(call_id, from_tag).await
    }

    /// Send an `unsilence media` command to the affinity-bound instance.
    pub async fn unsilence_media(
        &self,
        call_id: &str,
        from_tag: &str,
    ) -> Result<(), RtpEngineError> {
        let client = self.select(call_id);
        client.unsilence_media(call_id, from_tag).await
    }

    /// Send a `block media` command to the affinity-bound instance.
    pub async fn block_media(&self, call_id: &str, from_tag: &str) -> Result<(), RtpEngineError> {
        let client = self.select(call_id);
        client.block_media(call_id, from_tag).await
    }

    /// Send an `unblock media` command to the affinity-bound instance.
    pub async fn unblock_media(&self, call_id: &str, from_tag: &str) -> Result<(), RtpEngineError> {
        let client = self.select(call_id);
        client.unblock_media(call_id, from_tag).await
    }

    /// Send a `subscribe request` command to the affinity-bound instance.
    pub async fn subscribe_request(
        &self,
        call_id: &str,
        from_tag: &str,
        to_tag: &str,
        sdp: Option<&[u8]>,
        flags: &NgFlags,
    ) -> Result<Vec<u8>, RtpEngineError> {
        let client = self.select(call_id);
        client
            .subscribe_request(call_id, from_tag, to_tag, sdp, flags)
            .await
    }

    /// Send a SIPREC-mode `subscribe request` to the affinity-bound instance.
    pub async fn subscribe_request_siprec(
        &self,
        call_id: &str,
        from_tags: &[&str],
        profile_flags: Option<&NgFlags>,
    ) -> Result<(Vec<u8>, String), RtpEngineError> {
        let client = self.select(call_id);
        client
            .subscribe_request_siprec(call_id, from_tags, profile_flags)
            .await
    }

    /// Send a `subscribe answer` command to the affinity-bound instance.
    pub async fn subscribe_answer(
        &self,
        call_id: &str,
        from_tag: &str,
        to_tag: &str,
        sdp: &[u8],
        flags: &NgFlags,
    ) -> Result<Vec<u8>, RtpEngineError> {
        let client = self.select(call_id);
        client
            .subscribe_answer(call_id, from_tag, to_tag, sdp, flags)
            .await
    }

    /// Send an `unsubscribe` command to the affinity-bound instance.
    pub async fn unsubscribe(
        &self,
        call_id: &str,
        from_tag: &str,
        to_tag: &str,
    ) -> Result<(), RtpEngineError> {
        let client = self.select(call_id);
        client.unsubscribe(call_id, from_tag, to_tag).await
    }

    /// Ping all instances. Returns Ok only if all respond.
    pub async fn ping_all(&self) -> Result<(), RtpEngineError> {
        for client in &self.clients {
            client.ping().await?;
        }
        Ok(())
    }

    /// Ping every instance in parallel and return per-instance health status.
    ///
    /// Returns one `(address, healthy)` tuple per configured instance, in the
    /// same order they were registered.  `healthy` is `true` when the
    /// instance answered with `pong` within its configured timeout, and
    /// `false` for a timeout, transport error, or unexpected response.
    pub async fn health_check(&self) -> Vec<(SocketAddr, bool)> {
        let probes = self.clients.iter().map(|client| async move {
            let healthy = client.ping().await.is_ok();
            (client.address(), healthy)
        });
        futures_util::future::join_all(probes).await
    }

    /// Ping any one instance (the first healthy one). For quick health checks.
    pub async fn ping(&self) -> Result<(), RtpEngineError> {
        if let Some(client) = self.clients.first() {
            client.ping().await
        } else {
            Err(RtpEngineError::Protocol(
                "no RTPEngine instances".to_string(),
            ))
        }
    }

    /// Number of active call-id affinities.
    pub fn active_sessions(&self) -> usize {
        self.affinity.len()
    }

    /// Number of configured instances.
    pub fn instance_count(&self) -> usize {
        self.clients.len()
    }

    /// Addresses of every configured instance, in registration order.
    pub fn instance_addresses(&self) -> Vec<SocketAddr> {
        self.clients.iter().map(|client| client.address()).collect()
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookie_format() {
        let cookie = generate_cookie();
        assert_eq!(cookie.len(), 8);
        assert!(cookie.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn cookie_uniqueness() {
        let cookies: Vec<String> = (0..100).map(|_| generate_cookie()).collect();
        let unique: std::collections::HashSet<&String> = cookies.iter().collect();
        // With 8 hex chars (32 bits), collision in 100 samples is astronomically unlikely.
        assert_eq!(unique.len(), cookies.len());
    }

    #[tokio::test]
    async fn ping_roundtrip_with_mock() {
        // Spawn a mock RTPEngine that responds to ping with pong.
        let mock_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock_socket.local_addr().unwrap();

        tokio::spawn(async move {
            let mut buffer = BytesMut::zeroed(4096);
            if let Ok((size, source)) = mock_socket.recv_from(&mut buffer).await {
                let data = &buffer[..size];
                // Extract cookie.
                let space = data.iter().position(|&b| b == b' ').unwrap();
                let cookie = std::str::from_utf8(&data[..space]).unwrap();

                // Build pong response.
                let response = BencodeValue::dict(vec![("result", BencodeValue::string("pong"))]);
                let encoded = bencode::encode(&response);
                let mut reply = Vec::new();
                reply.extend_from_slice(cookie.as_bytes());
                reply.push(b' ');
                reply.extend_from_slice(&encoded);

                mock_socket.send_to(&reply, source).await.unwrap();
            }
        });

        let client = RtpEngineClient::new(mock_addr, 2000).await.unwrap();
        client.ping().await.unwrap();
    }

    #[tokio::test]
    async fn offer_roundtrip_with_mock() {
        let mock_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock_socket.local_addr().unwrap();

        let rewritten_sdp = concat!(
            "v=0\r\n",
            "o=- 0 0 IN IP4 203.0.113.1\r\n",
            "s=-\r\n",
            "c=IN IP4 203.0.113.1\r\n",
            "t=0 0\r\n",
            "m=audio 30000 RTP/AVP 0\r\n",
        );

        let rewritten_sdp_clone = rewritten_sdp.to_string();
        tokio::spawn(async move {
            let mut buffer = BytesMut::zeroed(65535);
            if let Ok((size, source)) = mock_socket.recv_from(&mut buffer).await {
                let data = &buffer[..size];
                let space = data.iter().position(|&b| b == b' ').unwrap();
                let cookie = std::str::from_utf8(&data[..space]).unwrap();

                // Verify the command is an offer.
                let payload = &data[space + 1..];
                let command = bencode::decode_full_dict(payload).unwrap();
                assert_eq!(command.dict_get_str("command"), Some("offer"));
                assert_eq!(command.dict_get_str("call-id"), Some("test-call-1"));
                assert_eq!(command.dict_get_str("from-tag"), Some("tag-a"));

                // Build response with rewritten SDP.
                let response = BencodeValue::dict(vec![
                    ("result", BencodeValue::string("ok")),
                    ("sdp", BencodeValue::string(&rewritten_sdp_clone)),
                ]);
                let encoded = bencode::encode(&response);
                let mut reply = Vec::new();
                reply.extend_from_slice(cookie.as_bytes());
                reply.push(b' ');
                reply.extend_from_slice(&encoded);

                mock_socket.send_to(&reply, source).await.unwrap();
            }
        });

        let client = RtpEngineClient::new(mock_addr, 2000).await.unwrap();

        let original_sdp = concat!(
            "v=0\r\n",
            "o=- 0 0 IN IP4 10.0.0.1\r\n",
            "s=-\r\n",
            "c=IN IP4 10.0.0.1\r\n",
            "t=0 0\r\n",
            "m=audio 8000 RTP/AVP 0\r\n",
        );

        let flags = NgFlags::default();
        let result = client
            .offer("test-call-1", "tag-a", original_sdp.as_bytes(), &flags)
            .await
            .unwrap();

        let result_str = std::str::from_utf8(&result).unwrap();
        assert!(result_str.contains("203.0.113.1"));
        assert!(result_str.contains("30000"));
    }

    #[tokio::test]
    async fn answer_roundtrip_with_mock() {
        let mock_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock_socket.local_addr().unwrap();

        tokio::spawn(async move {
            let mut buffer = BytesMut::zeroed(65535);
            if let Ok((size, source)) = mock_socket.recv_from(&mut buffer).await {
                let data = &buffer[..size];
                let space = data.iter().position(|&b| b == b' ').unwrap();
                let cookie = std::str::from_utf8(&data[..space]).unwrap();

                let payload = &data[space + 1..];
                let command = bencode::decode_full_dict(payload).unwrap();
                assert_eq!(command.dict_get_str("command"), Some("answer"));
                assert_eq!(command.dict_get_str("to-tag"), Some("tag-b"));

                let response = BencodeValue::dict(vec![
                    ("result", BencodeValue::string("ok")),
                    (
                        "sdp",
                        BencodeValue::string("v=0\r\nc=IN IP4 203.0.113.1\r\n"),
                    ),
                ]);
                let encoded = bencode::encode(&response);
                let mut reply = Vec::new();
                reply.extend_from_slice(cookie.as_bytes());
                reply.push(b' ');
                reply.extend_from_slice(&encoded);
                mock_socket.send_to(&reply, source).await.unwrap();
            }
        });

        let client = RtpEngineClient::new(mock_addr, 2000).await.unwrap();
        let flags = NgFlags::default();
        let result = client
            .answer(
                "call-1",
                "tag-a",
                "tag-b",
                b"v=0\r\nc=IN IP4 10.0.0.1\r\n",
                &flags,
            )
            .await
            .unwrap();
        assert!(std::str::from_utf8(&result)
            .unwrap()
            .contains("203.0.113.1"));
    }

    #[tokio::test]
    async fn delete_roundtrip_with_mock() {
        let mock_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock_socket.local_addr().unwrap();

        tokio::spawn(async move {
            let mut buffer = BytesMut::zeroed(65535);
            if let Ok((size, source)) = mock_socket.recv_from(&mut buffer).await {
                let data = &buffer[..size];
                let space = data.iter().position(|&b| b == b' ').unwrap();
                let cookie = std::str::from_utf8(&data[..space]).unwrap();

                let payload = &data[space + 1..];
                let command = bencode::decode_full_dict(payload).unwrap();
                assert_eq!(command.dict_get_str("command"), Some("delete"));

                let response = BencodeValue::dict(vec![("result", BencodeValue::string("ok"))]);
                let encoded = bencode::encode(&response);
                let mut reply = Vec::new();
                reply.extend_from_slice(cookie.as_bytes());
                reply.push(b' ');
                reply.extend_from_slice(&encoded);
                mock_socket.send_to(&reply, source).await.unwrap();
            }
        });

        let client = RtpEngineClient::new(mock_addr, 2000).await.unwrap();
        client.delete("call-1", "tag-a").await.unwrap();
    }

    #[tokio::test]
    async fn timeout_on_no_response() {
        // Bind a socket but never respond.
        let mock_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock_socket.local_addr().unwrap();

        // Keep the socket alive so the send doesn't fail with "connection refused".
        let _keep_alive = mock_socket;

        let client = RtpEngineClient::new(mock_addr, 100).await.unwrap();
        let result = client.ping().await;
        assert!(matches!(result, Err(RtpEngineError::Timeout { .. })));
    }

    #[tokio::test]
    async fn engine_error_response() {
        let mock_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock_socket.local_addr().unwrap();

        tokio::spawn(async move {
            let mut buffer = BytesMut::zeroed(65535);
            if let Ok((size, source)) = mock_socket.recv_from(&mut buffer).await {
                let data = &buffer[..size];
                let space = data.iter().position(|&b| b == b' ').unwrap();
                let cookie = std::str::from_utf8(&data[..space]).unwrap();

                let response = BencodeValue::dict(vec![
                    ("result", BencodeValue::string("error")),
                    ("error-reason", BencodeValue::string("session not found")),
                ]);
                let encoded = bencode::encode(&response);
                let mut reply = Vec::new();
                reply.extend_from_slice(cookie.as_bytes());
                reply.push(b' ');
                reply.extend_from_slice(&encoded);
                mock_socket.send_to(&reply, source).await.unwrap();
            }
        });

        let client = RtpEngineClient::new(mock_addr, 2000).await.unwrap();
        let result = client.delete("call-1", "tag-a").await;
        assert!(matches!(result, Err(RtpEngineError::EngineError(_))));
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("session not found"));
    }

    // -- RtpEngineSet tests --

    /// Helper: spawn a mock RTPEngine that responds to all commands with "ok".
    async fn spawn_mock_rtpengine() -> SocketAddr {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();

        tokio::spawn(async move {
            let mut buffer = BytesMut::zeroed(65535);
            while let Ok((size, source)) = socket.recv_from(&mut buffer).await {
                let data = &buffer[..size];
                let space = data.iter().position(|&b| b == b' ').unwrap();
                let cookie = std::str::from_utf8(&data[..space]).unwrap().to_string();

                let payload = &data[space + 1..];
                let command = bencode::decode_full_dict(payload).unwrap();
                let cmd_name = command.dict_get_str("command").unwrap_or("unknown");

                let response = if cmd_name == "ping" {
                    BencodeValue::dict(vec![("result", BencodeValue::string("pong"))])
                } else {
                    let mut pairs = vec![("result", BencodeValue::string("ok"))];
                    if cmd_name == "offer"
                        || cmd_name == "answer"
                        || cmd_name == "subscribe request"
                        || cmd_name == "subscribe answer"
                    {
                        pairs.push((
                            "sdp",
                            BencodeValue::string("v=0\r\nc=IN IP4 203.0.113.1\r\n"),
                        ));
                    }
                    BencodeValue::dict(pairs)
                };

                let encoded = bencode::encode(&response);
                let mut reply = Vec::new();
                reply.extend_from_slice(cookie.as_bytes());
                reply.push(b' ');
                reply.extend_from_slice(&encoded);
                let _ = socket.send_to(&reply, source).await;
            }
        });

        addr
    }

    /// Memory-leak guard for the NG control path: the `pending` correlation map
    /// MUST drain back to empty after every command settles. On the success path
    /// the receiver loop removes the cookie when the answer lands; this pins that
    /// invariant across a full offer → answer → delete lifecycle run many times.
    /// A regression that drops the removal leaks one `oneshot::Sender` per command
    /// for the life of the process (threads/FDs stay flat — only the heap grows).
    #[tokio::test]
    async fn pending_map_drains_on_success() {
        let addr = spawn_mock_rtpengine().await;
        let client = RtpEngineClient::new(addr, 2000).await.unwrap();
        let flags = NgFlags::default();
        let sdp = b"v=0\r\nc=IN IP4 10.0.0.1\r\nm=audio 8000 RTP/AVP 0\r\n";

        // Each call is awaited to completion, so the receiver loop must have
        // removed its cookie before the next command begins.
        for index in 0..500 {
            let call_id = format!("leak-success-{index}");
            client.offer(&call_id, "from", sdp, &flags).await.unwrap();
            client
                .answer(&call_id, "from", "to", sdp, &flags)
                .await
                .unwrap();
            client.delete(&call_id, "from").await.unwrap();
        }

        assert_eq!(
            client.pending.len(),
            0,
            "pending correlation map must drain to empty after completed commands \
             — a non-zero count is one leaked oneshot::Sender per command"
        );
    }

    /// The timeout path must clean up too: point the client at a bound-but-silent
    /// socket so every command times out, and confirm `pending` is still empty
    /// afterwards (i.e. `send_command`'s timeout arm removes the cookie). Without
    /// that removal, every timed-out command — exactly what happens when rtpengine
    /// is briefly unreachable under load — would leak a pending entry.
    #[tokio::test]
    async fn pending_map_drains_on_timeout() {
        // Bind a socket so the address is valid but never answer on it.
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let silent_addr = silent.local_addr().unwrap();

        // Short timeout keeps the test fast (~1s worst case for the whole loop).
        let client = RtpEngineClient::new(silent_addr, 50).await.unwrap();
        let flags = NgFlags::default();
        let sdp = b"v=0\r\nc=IN IP4 10.0.0.1\r\nm=audio 8000 RTP/AVP 0\r\n";

        for index in 0..20 {
            let call_id = format!("leak-timeout-{index}");
            let result = client.offer(&call_id, "from", sdp, &flags).await;
            assert!(result.is_err(), "command to a silent peer must time out");
        }

        assert_eq!(
            client.pending.len(),
            0,
            "pending correlation map must drain on the timeout path too — a leaked \
             entry here accumulates one sender per timed-out command"
        );
    }

    #[tokio::test]
    async fn set_single_instance() {
        let addr = spawn_mock_rtpengine().await;
        let set = RtpEngineSet::new(vec![(addr, 2000, 1)]).await.unwrap();
        assert_eq!(set.instance_count(), 1);
        set.ping().await.unwrap();
    }

    #[tokio::test]
    async fn set_multiple_instances_ping_all() {
        let addr1 = spawn_mock_rtpengine().await;
        let addr2 = spawn_mock_rtpengine().await;
        let set = RtpEngineSet::new(vec![(addr1, 2000, 1), (addr2, 2000, 1)])
            .await
            .unwrap();
        assert_eq!(set.instance_count(), 2);
        set.ping_all().await.unwrap();
    }

    #[tokio::test]
    async fn set_call_id_affinity() {
        let addr1 = spawn_mock_rtpengine().await;
        let addr2 = spawn_mock_rtpengine().await;
        let set = RtpEngineSet::new(vec![(addr1, 2000, 1), (addr2, 2000, 1)])
            .await
            .unwrap();

        let flags = NgFlags::default();

        // First offer binds affinity.
        set.offer("call-abc", "tag-a", b"v=0\r\n", &flags)
            .await
            .unwrap();
        assert_eq!(set.active_sessions(), 1);

        // Answer goes to the same instance (affinity).
        set.answer("call-abc", "tag-a", "tag-b", b"v=0\r\n", &flags)
            .await
            .unwrap();
        assert_eq!(set.active_sessions(), 1);

        // Delete removes affinity.
        set.delete("call-abc", "tag-a").await.unwrap();
        assert_eq!(set.active_sessions(), 0);
    }

    /// A mock rtpengine that logs `(command, call-id)` for every command it is
    /// sent and holds its replies while `open` is false.
    async fn spawn_gated_mock_rtpengine(
        open: tokio::sync::watch::Receiver<bool>,
    ) -> (SocketAddr, Arc<std::sync::Mutex<Vec<(String, String)>>>) {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = Arc::clone(&log);
        tokio::spawn(async move {
            let mut open = open;
            let mut buffer = BytesMut::zeroed(65535);
            while let Ok((size, source)) = socket.recv_from(&mut buffer).await {
                let data = &buffer[..size];
                let space = data.iter().position(|&b| b == b' ').unwrap();
                let cookie = std::str::from_utf8(&data[..space]).unwrap().to_string();
                let command = bencode::decode_full_dict(&data[space + 1..]).unwrap();
                let name = command
                    .dict_get_str("command")
                    .unwrap_or("unknown")
                    .to_string();
                let call_id = command.dict_get_str("call-id").unwrap_or("").to_string();
                seen.lock().unwrap().push((name.clone(), call_id));
                let _ = open.wait_for(|open| *open).await;
                let mut pairs = vec![("result", BencodeValue::string("ok"))];
                if name == "offer" || name == "answer" {
                    pairs.push((
                        "sdp",
                        BencodeValue::string("v=0\r\nc=IN IP4 203.0.113.1\r\n"),
                    ));
                }
                let mut reply = cookie.into_bytes();
                reply.push(b' ');
                reply.extend_from_slice(&bencode::encode(&BencodeValue::dict(pairs)));
                let _ = socket.send_to(&reply, source).await;
            }
        });
        (addr, log)
    }

    fn logged(log: &std::sync::Mutex<Vec<(String, String)>>, name: &str, call_id: &str) -> bool {
        log.lock()
            .unwrap()
            .iter()
            .any(|(logged_name, logged_call)| logged_name == name && logged_call == call_id)
    }

    #[tokio::test]
    async fn set_offer_awaited_while_another_call_is_offered_keeps_its_instance() {
        let (first_open, first_gate) = tokio::sync::watch::channel(false);
        let (_second_open, second_gate) = tokio::sync::watch::channel(true);
        let (first, first_log) = spawn_gated_mock_rtpengine(first_gate).await;
        let (second, second_log) = spawn_gated_mock_rtpengine(second_gate).await;
        let set = Arc::new(
            RtpEngineSet::new(vec![(first, 2000, 1), (second, 2000, 1)])
                .await
                .unwrap(),
        );
        let flags = NgFlags::default();

        // The first call's offer goes to the first instance and waits there.
        let held = {
            let set = Arc::clone(&set);
            let flags = flags.clone();
            tokio::spawn(async move { set.offer("held-call", "caller", b"v=0\r\n", &flags).await })
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !logged(&first_log, "offer", "held-call") {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();

        // Meanwhile another call's offer goes to the second instance.
        set.offer("quick-call", "caller", b"v=0\r\n", &flags)
            .await
            .unwrap();
        assert!(logged(&second_log, "offer", "quick-call"));

        first_open.send_replace(true);
        held.await.unwrap().unwrap();

        set.answer("held-call", "caller", "callee", b"v=0\r\n", &flags)
            .await
            .unwrap();
        set.answer("quick-call", "caller", "callee", b"v=0\r\n", &flags)
            .await
            .unwrap();
        assert!(
            logged(&first_log, "answer", "held-call"),
            "the held call's answer went to the instance that took its offer"
        );
        assert!(!logged(&second_log, "answer", "held-call"));
        assert!(logged(&second_log, "answer", "quick-call"));
    }

    #[tokio::test]
    async fn set_empty_instances_rejected() {
        let result = RtpEngineSet::new(vec![]).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn subscribe_request_roundtrip_with_mock() {
        let mock_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock_socket.local_addr().unwrap();

        tokio::spawn(async move {
            let mut buffer = BytesMut::zeroed(65535);
            if let Ok((size, source)) = mock_socket.recv_from(&mut buffer).await {
                let data = &buffer[..size];
                let space = data.iter().position(|&b| b == b' ').unwrap();
                let cookie = std::str::from_utf8(&data[..space]).unwrap();

                let payload = &data[space + 1..];
                let command = bencode::decode_full_dict(payload).unwrap();
                assert_eq!(command.dict_get_str("command"), Some("subscribe request"));
                assert_eq!(command.dict_get_str("call-id"), Some("call-1"));
                assert_eq!(command.dict_get_str("from-tag"), Some("tag-a"));
                assert_eq!(command.dict_get_str("to-tag"), Some("tag-b"));

                let response = BencodeValue::dict(vec![
                    ("result", BencodeValue::string("ok")),
                    (
                        "sdp",
                        BencodeValue::string(
                            "v=0\r\nc=IN IP4 203.0.113.1\r\nm=audio 40000 RTP/AVP 0\r\n",
                        ),
                    ),
                ]);
                let encoded = bencode::encode(&response);
                let mut reply = Vec::new();
                reply.extend_from_slice(cookie.as_bytes());
                reply.push(b' ');
                reply.extend_from_slice(&encoded);
                mock_socket.send_to(&reply, source).await.unwrap();
            }
        });

        let client = RtpEngineClient::new(mock_addr, 2000).await.unwrap();
        let flags = NgFlags::default();
        let result = client
            .subscribe_request("call-1", "tag-a", "tag-b", None, &flags)
            .await
            .unwrap();
        let result_str = std::str::from_utf8(&result).unwrap();
        assert!(result_str.contains("203.0.113.1"));
        assert!(result_str.contains("40000"));
    }

    #[tokio::test]
    async fn unsubscribe_roundtrip_with_mock() {
        let mock_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock_socket.local_addr().unwrap();

        tokio::spawn(async move {
            let mut buffer = BytesMut::zeroed(65535);
            if let Ok((size, source)) = mock_socket.recv_from(&mut buffer).await {
                let data = &buffer[..size];
                let space = data.iter().position(|&b| b == b' ').unwrap();
                let cookie = std::str::from_utf8(&data[..space]).unwrap();

                let payload = &data[space + 1..];
                let command = bencode::decode_full_dict(payload).unwrap();
                assert_eq!(command.dict_get_str("command"), Some("unsubscribe"));

                let response = BencodeValue::dict(vec![("result", BencodeValue::string("ok"))]);
                let encoded = bencode::encode(&response);
                let mut reply = Vec::new();
                reply.extend_from_slice(cookie.as_bytes());
                reply.push(b' ');
                reply.extend_from_slice(&encoded);
                mock_socket.send_to(&reply, source).await.unwrap();
            }
        });

        let client = RtpEngineClient::new(mock_addr, 2000).await.unwrap();
        client
            .unsubscribe("call-1", "tag-a", "tag-b")
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn set_subscribe_uses_affinity() {
        let addr = spawn_mock_rtpengine().await;
        let set = RtpEngineSet::new(vec![(addr, 2000, 1)]).await.unwrap();
        let flags = NgFlags::default();

        // First offer to bind affinity.
        set.offer("call-sub", "tag-a", b"v=0\r\n", &flags)
            .await
            .unwrap();

        // subscribe_request uses the same instance via affinity.
        let result = set
            .subscribe_request("call-sub", "tag-a", "tag-b", None, &flags)
            .await
            .unwrap();
        assert!(!result.is_empty());
    }

    // -- play_media / stop_media / play_dtmf / silence / block --

    /// Spawn a mock that captures each request's decoded bencode dict in a
    /// shared Vec and responds with `{result: ok, duration: N}` for play_media.
    async fn spawn_capturing_mock() -> (SocketAddr, Arc<tokio::sync::Mutex<Vec<BencodeValue>>>) {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let captured: Arc<tokio::sync::Mutex<Vec<BencodeValue>>> =
            Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let captured_clone = Arc::clone(&captured);

        tokio::spawn(async move {
            let mut buffer = BytesMut::zeroed(65535);
            while let Ok((size, source)) = socket.recv_from(&mut buffer).await {
                let data = &buffer[..size];
                let space = data.iter().position(|&b| b == b' ').unwrap();
                let cookie = std::str::from_utf8(&data[..space]).unwrap().to_string();

                let payload = &data[space + 1..];
                let command = bencode::decode_full_dict(payload).unwrap();
                let cmd_name = command.dict_get_str("command").unwrap_or("").to_string();
                captured_clone.lock().await.push(command);

                let response = if cmd_name == "play media" {
                    BencodeValue::dict(vec![
                        ("result", BencodeValue::string("ok")),
                        ("duration", BencodeValue::from_integer(12345)),
                    ])
                } else {
                    BencodeValue::dict(vec![("result", BencodeValue::string("ok"))])
                };
                let encoded = bencode::encode(&response);
                let mut reply = Vec::new();
                reply.extend_from_slice(cookie.as_bytes());
                reply.push(b' ');
                reply.extend_from_slice(&encoded);
                let _ = socket.send_to(&reply, source).await;
            }
        });

        (addr, captured)
    }

    #[tokio::test]
    async fn play_media_file_bencode_shape() {
        let (addr, captured) = spawn_capturing_mock().await;
        let client = RtpEngineClient::new(addr, 2000).await.unwrap();

        let duration = client
            .play_media(
                "call-1",
                "tag-a",
                &PlayMediaSource::File("/var/lib/siphon/prompts/announcement.wav".to_string()),
                Some(2),
                Some(500),
                Some(10_000),
                Some("tag-b"),
            )
            .await
            .unwrap();

        assert_eq!(duration, Some(12345));

        let captured = captured.lock().await;
        assert_eq!(captured.len(), 1);
        let command = &captured[0];
        assert_eq!(command.dict_get_str("command"), Some("play media"));
        assert_eq!(command.dict_get_str("call-id"), Some("call-1"));
        assert_eq!(command.dict_get_str("from-tag"), Some("tag-a"));
        assert_eq!(command.dict_get_str("to-tag"), Some("tag-b"));
        assert_eq!(
            command.dict_get_str("file"),
            Some("/var/lib/siphon/prompts/announcement.wav")
        );
        assert_eq!(
            command
                .dict_get("repeat-times")
                .and_then(|v| v.as_integer()),
            Some(2)
        );
        assert_eq!(
            command.dict_get("start-pos").and_then(|v| v.as_integer()),
            Some(500)
        );
        assert_eq!(
            command.dict_get("duration").and_then(|v| v.as_integer()),
            Some(10_000)
        );
    }

    #[tokio::test]
    async fn play_media_blob_is_binary_safe() {
        let (addr, captured) = spawn_capturing_mock().await;
        let client = RtpEngineClient::new(addr, 2000).await.unwrap();

        // Include NUL + high bytes to prove binary safety through bencode.
        let blob_bytes = vec![0x00, 0xff, 0x52, 0x49, 0x46, 0x46, 0xde, 0xad, 0xbe, 0xef];
        client
            .play_media(
                "call-blob",
                "tag-a",
                &PlayMediaSource::Blob(blob_bytes.clone()),
                None,
                None,
                None,
                None,
            )
            .await
            .unwrap();

        let captured = captured.lock().await;
        let command = &captured[0];
        assert_eq!(command.dict_get_str("command"), Some("play media"));
        assert_eq!(command.dict_get_bytes("blob"), Some(blob_bytes.as_slice()));
        assert!(command.dict_get("file").is_none());
        assert!(command.dict_get("db-id").is_none());
        assert!(command.dict_get("to-tag").is_none());
    }

    #[tokio::test]
    async fn play_media_db_id_shape() {
        let (addr, captured) = spawn_capturing_mock().await;
        let client = RtpEngineClient::new(addr, 2000).await.unwrap();

        client
            .play_media(
                "call-db",
                "tag-a",
                &PlayMediaSource::DbId(42),
                None,
                None,
                None,
                None,
            )
            .await
            .unwrap();

        let captured = captured.lock().await;
        let command = &captured[0];
        assert_eq!(
            command.dict_get("db-id").and_then(|v| v.as_integer()),
            Some(42)
        );
        assert!(command.dict_get("file").is_none());
        assert!(command.dict_get("blob").is_none());
    }

    #[tokio::test]
    async fn play_media_omits_optionals_when_none() {
        let (addr, captured) = spawn_capturing_mock().await;
        let client = RtpEngineClient::new(addr, 2000).await.unwrap();
        client
            .play_media(
                "call-min",
                "tag-a",
                &PlayMediaSource::File("/tmp/x.wav".to_string()),
                None,
                None,
                None,
                None,
            )
            .await
            .unwrap();
        let captured = captured.lock().await;
        let command = &captured[0];
        assert!(command.dict_get("repeat-times").is_none());
        assert!(command.dict_get("start-pos").is_none());
        assert!(command.dict_get("duration").is_none());
        assert!(command.dict_get("to-tag").is_none());
    }

    #[tokio::test]
    async fn stop_media_shape() {
        let (addr, captured) = spawn_capturing_mock().await;
        let client = RtpEngineClient::new(addr, 2000).await.unwrap();
        client.stop_media("call-stop", "tag-a").await.unwrap();
        let captured = captured.lock().await;
        let command = &captured[0];
        assert_eq!(command.dict_get_str("command"), Some("stop media"));
        assert_eq!(command.dict_get_str("call-id"), Some("call-stop"));
        assert_eq!(command.dict_get_str("from-tag"), Some("tag-a"));
    }

    #[tokio::test]
    async fn play_dtmf_shape_full() {
        let (addr, captured) = spawn_capturing_mock().await;
        let client = RtpEngineClient::new(addr, 2000).await.unwrap();
        client
            .play_dtmf(
                "call-dtmf",
                "tag-a",
                "123#",
                Some(100),
                Some(-8),
                Some(60),
                None,
            )
            .await
            .unwrap();
        let captured = captured.lock().await;
        let command = &captured[0];
        assert_eq!(command.dict_get_str("command"), Some("play DTMF"));
        assert_eq!(command.dict_get_str("code"), Some("123#"));
        assert_eq!(
            command.dict_get("duration").and_then(|v| v.as_integer()),
            Some(100)
        );
        assert_eq!(
            command.dict_get("volume").and_then(|v| v.as_integer()),
            Some(-8)
        );
        assert_eq!(
            command.dict_get("pause").and_then(|v| v.as_integer()),
            Some(60)
        );
    }

    #[tokio::test]
    async fn play_dtmf_shape_minimal() {
        let (addr, captured) = spawn_capturing_mock().await;
        let client = RtpEngineClient::new(addr, 2000).await.unwrap();
        client
            .play_dtmf("call-dtmf2", "tag-a", "5", None, None, None, None)
            .await
            .unwrap();
        let captured = captured.lock().await;
        let command = &captured[0];
        assert_eq!(command.dict_get_str("code"), Some("5"));
        assert!(command.dict_get("duration").is_none());
        assert!(command.dict_get("volume").is_none());
        assert!(command.dict_get("pause").is_none());
    }

    #[tokio::test]
    async fn silence_and_unsilence_shape() {
        let (addr, captured) = spawn_capturing_mock().await;
        let client = RtpEngineClient::new(addr, 2000).await.unwrap();
        client.silence_media("call-s", "tag-a").await.unwrap();
        client.unsilence_media("call-s", "tag-a").await.unwrap();
        let captured = captured.lock().await;
        assert_eq!(captured.len(), 2);
        assert_eq!(captured[0].dict_get_str("command"), Some("silence media"));
        assert_eq!(captured[1].dict_get_str("command"), Some("unsilence media"));
    }

    #[tokio::test]
    async fn block_and_unblock_shape() {
        let (addr, captured) = spawn_capturing_mock().await;
        let client = RtpEngineClient::new(addr, 2000).await.unwrap();
        client.block_media("call-b", "tag-a").await.unwrap();
        client.unblock_media("call-b", "tag-a").await.unwrap();
        let captured = captured.lock().await;
        assert_eq!(captured.len(), 2);
        assert_eq!(captured[0].dict_get_str("command"), Some("block media"));
        assert_eq!(captured[1].dict_get_str("command"), Some("unblock media"));
    }

    #[tokio::test]
    async fn play_media_engine_error_propagates() {
        let mock_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock_socket.local_addr().unwrap();

        tokio::spawn(async move {
            let mut buffer = BytesMut::zeroed(65535);
            if let Ok((size, source)) = mock_socket.recv_from(&mut buffer).await {
                let data = &buffer[..size];
                let space = data.iter().position(|&b| b == b' ').unwrap();
                let cookie = std::str::from_utf8(&data[..space]).unwrap();
                let response = BencodeValue::dict(vec![
                    ("result", BencodeValue::string("error")),
                    (
                        "error-reason",
                        BencodeValue::string("audio player not enabled"),
                    ),
                ]);
                let encoded = bencode::encode(&response);
                let mut reply = Vec::new();
                reply.extend_from_slice(cookie.as_bytes());
                reply.push(b' ');
                reply.extend_from_slice(&encoded);
                mock_socket.send_to(&reply, source).await.unwrap();
            }
        });

        let client = RtpEngineClient::new(mock_addr, 2000).await.unwrap();
        let result = client
            .play_media(
                "call-err",
                "tag-a",
                &PlayMediaSource::File("/nope.wav".to_string()),
                None,
                None,
                None,
                None,
            )
            .await;
        assert!(matches!(result, Err(RtpEngineError::EngineError(_))));
        assert!(result.unwrap_err().to_string().contains("audio player"));
    }

    #[tokio::test]
    async fn health_check_reports_mixed_up_and_down() {
        // Live mock — answers ping with pong.
        let live_addr = spawn_mock_rtpengine().await;

        // Dead address: bind a socket to grab a free port, then drop it so
        // packets sent there get no response. UDP "connection refused" is
        // best-effort; either way our 100 ms timeout catches it.
        let dead_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_socket.local_addr().unwrap();
        drop(dead_socket);

        let set = RtpEngineSet::new(vec![(live_addr, 2000, 1), (dead_addr, 100, 1)])
            .await
            .unwrap();

        let results = set.health_check().await;
        assert_eq!(results.len(), 2);

        // Order matches registration order.
        assert_eq!(results[0].0, live_addr);
        assert!(results[0].1, "live instance should be healthy");
        assert_eq!(results[1].0, dead_addr);
        assert!(!results[1].1, "dead instance should be unhealthy");
    }

    #[tokio::test]
    async fn instance_addresses_preserves_registration_order() {
        let addr1 = spawn_mock_rtpengine().await;
        let addr2 = spawn_mock_rtpengine().await;
        let addr3 = spawn_mock_rtpengine().await;
        let set = RtpEngineSet::new(vec![(addr1, 2000, 1), (addr2, 2000, 1), (addr3, 2000, 1)])
            .await
            .unwrap();

        let addresses = set.instance_addresses();
        assert_eq!(addresses, vec![addr1, addr2, addr3]);
    }

    #[tokio::test]
    async fn client_address_accessor_returns_configured_address() {
        let addr = spawn_mock_rtpengine().await;
        let client = RtpEngineClient::new(addr, 2000).await.unwrap();
        assert_eq!(client.address(), addr);
    }

    #[tokio::test]
    async fn set_play_media_uses_affinity() {
        let addr = spawn_mock_rtpengine().await;
        let set = RtpEngineSet::new(vec![(addr, 2000, 1)]).await.unwrap();
        let flags = NgFlags::default();
        set.offer("call-play-aff", "tag-a", b"v=0\r\n", &flags)
            .await
            .unwrap();
        // `spawn_mock_rtpengine` returns `result: ok` for unknown commands,
        // so play_media succeeds with no duration. Success alone proves the
        // set routed to the affinity-bound instance without timing out.
        let result = set
            .play_media(
                "call-play-aff",
                "tag-a",
                &PlayMediaSource::File("/a.wav".to_string()),
                None,
                None,
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(result, None);
    }

    // -- `list` / `delete_call`: what the startup orphan reap is built on --

    /// A mock that answers `list` with a fixed set of call-ids and captures
    /// every command dict, so a test can assert on the wire form and not only
    /// on the reply.
    async fn spawn_mock_listing(
        calls: Vec<&'static str>,
    ) -> (SocketAddr, Arc<tokio::sync::Mutex<Vec<BencodeValue>>>) {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let captured: Arc<tokio::sync::Mutex<Vec<BencodeValue>>> =
            Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let recorder = Arc::clone(&captured);

        tokio::spawn(async move {
            let mut buffer = BytesMut::zeroed(65535);
            while let Ok((size, source)) = socket.recv_from(&mut buffer).await {
                let data = &buffer[..size];
                let space = data.iter().position(|&b| b == b' ').unwrap();
                let cookie = std::str::from_utf8(&data[..space]).unwrap().to_string();
                let command = bencode::decode_full_dict(&data[space + 1..]).unwrap();
                let cmd_name = command.dict_get_str("command").unwrap_or("").to_string();
                recorder.lock().await.push(command);

                let response = if cmd_name == "list" {
                    BencodeValue::dict(vec![
                        ("result", BencodeValue::string("ok")),
                        (
                            "calls",
                            BencodeValue::List(
                                calls
                                    .iter()
                                    .map(|call| BencodeValue::string(call))
                                    .collect(),
                            ),
                        ),
                    ])
                } else {
                    BencodeValue::dict(vec![("result", BencodeValue::string("ok"))])
                };

                let encoded = bencode::encode(&response);
                let mut reply = Vec::new();
                reply.extend_from_slice(cookie.as_bytes());
                reply.push(b' ');
                reply.extend_from_slice(&encoded);
                let _ = socket.send_to(&reply, source).await;
            }
        });

        (addr, captured)
    }

    #[tokio::test]
    async fn list_reads_the_calls_key() {
        let (addr, _captured) = spawn_mock_listing(vec!["call-a", "call-b"]).await;
        let client = RtpEngineClient::new(addr, 2000).await.unwrap();

        let calls = client.list(None).await.unwrap();

        assert_eq!(calls, vec!["call-a".to_string(), "call-b".to_string()]);
    }

    #[tokio::test]
    async fn list_passes_the_limit_through() {
        let (addr, captured) = spawn_mock_listing(vec!["call-a"]).await;
        let client = RtpEngineClient::new(addr, 2000).await.unwrap();

        client.list(Some(64)).await.unwrap();

        let captured = captured.lock().await;
        assert_eq!(
            captured[0].dict_get("limit").and_then(|v| v.as_integer()),
            Some(64),
            "without the limit on the wire, a large engine answers with every \
             call it holds in one datagram"
        );
    }

    /// An engine with nothing live omits `calls` rather than sending an empty
    /// list. Reading that as a protocol error would turn "no orphans to reap"
    /// into a failed reap on exactly the healthy case.
    #[tokio::test]
    async fn list_with_no_calls_key_is_empty_not_an_error() {
        // spawn_mock_rtpengine answers every non-ping command with a bare "ok".
        let addr = spawn_mock_rtpengine().await;
        let client = RtpEngineClient::new(addr, 2000).await.unwrap();

        let calls = client.list(None).await.unwrap();

        assert!(calls.is_empty());
    }

    /// The reap knows a call-id and nothing else — the session that held the
    /// tags is precisely what the restart lost. rtpengine scopes a `delete` to
    /// one party when given a `from-tag`, so sending one would leave the other
    /// side relaying.
    #[tokio::test]
    async fn delete_call_omits_the_from_tag() {
        let (addr, captured) = spawn_mock_listing(vec![]).await;
        let client = RtpEngineClient::new(addr, 2000).await.unwrap();

        client.delete_call("orphan-1").await.unwrap();

        let captured = captured.lock().await;
        assert_eq!(captured[0].dict_get_str("command"), Some("delete"));
        assert_eq!(captured[0].dict_get_str("call-id"), Some("orphan-1"));
        assert!(
            captured[0].dict_get("from-tag").is_none(),
            "a from-tag scopes the delete to one party, leaving the other relaying"
        );
    }

    #[tokio::test]
    async fn set_list_deduplicates_across_instances() {
        let (first, _) = spawn_mock_listing(vec!["shared", "only-first"]).await;
        let (second, _) = spawn_mock_listing(vec!["shared", "only-second"]).await;
        let set = RtpEngineSet::new(vec![(first, 2000, 1), (second, 2000, 1)])
            .await
            .unwrap();

        let calls = set.list(None).await.unwrap();

        assert_eq!(
            calls,
            vec![
                "only-first".to_string(),
                "only-second".to_string(),
                "shared".to_string(),
            ]
        );
    }

    /// An instance that does not answer contributes nothing, but the answer is
    /// still usable: the calls the reachable instance named are real. Failing
    /// the whole enumeration would strand them.
    #[tokio::test]
    async fn set_list_survives_one_silent_instance() {
        let (reachable, _) = spawn_mock_listing(vec!["live-one"]).await;
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let silent_addr = silent.local_addr().unwrap();
        let set = RtpEngineSet::new(vec![(reachable, 2000, 1), (silent_addr, 200, 1)])
            .await
            .unwrap();

        let calls = set.list(None).await.unwrap();

        assert_eq!(calls, vec!["live-one".to_string()]);
    }

    /// Every instance silent is not "the engine holds nothing", it is "we were
    /// not told". Answering `Ok(vec![])` would let a reap conclude that every
    /// call is gone.
    #[tokio::test]
    async fn set_list_errors_when_no_instance_answers() {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let silent_addr = silent.local_addr().unwrap();
        let set = RtpEngineSet::new(vec![(silent_addr, 200, 1)])
            .await
            .unwrap();

        assert!(
            set.list(None).await.is_err(),
            "an unanswered enumeration must not read as an empty engine"
        );
    }
}
