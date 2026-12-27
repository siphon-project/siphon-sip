//! The media half of `call.capture_start(media=True)` and `call.capture_stop()`:
//! the engine is told to start or end the call's media capture.
//!
//! The script's method is synchronous and runs attached to Python, so it never
//! talks to the engine: it queues the command here, which spawns it on the
//! dispatcher's runtime and returns at once. A failure is the engine's reason
//! in the log and a metric, since the script has moved on; what can be known at
//! the call (the node's media backend is not siphon-rtp) is refused there.

use crate::dispatcher::*;
use crate::pcap_spool::CaptureRequest;
use crate::rtpengine::MediaBackend;

/// The two parties of the call's media session on the engine: the caller's tag
/// and, once answered, the callee's. A per-leg media capture names the party
/// whose leg it covers by its tag, and so does a prompt played to one party of
/// a takeover (the control plane's `party`).
pub(crate) fn b2bua_media_party_tags(sip_call_id: &str) -> Option<(String, Option<String>)> {
    let session = B2BUA_CONTROL
        .get()?
        .state
        .rtpengine_sessions
        .as_ref()?
        .get(sip_call_id)?;
    Some((session.from_tag.clone(), session.to_tag.clone()))
}

/// Whether the media session of the call keyed by `sip_call_id` has been
/// answered: the engine has a media path to capture only from then on.
fn b2bua_media_answered(sip_call_id: &str) -> bool {
    B2BUA_CONTROL
        .get()
        .and_then(|control| control.state.rtpengine_sessions.as_ref())
        .and_then(|sessions| sessions.get(sip_call_id))
        .is_some_and(|session| session.to_tag.is_some())
}

/// The Call-ID of each leg of a call that has a party on the engine, with that
/// party's tag: the caller's A-leg, and once answered the B-leg that answered.
/// A B2BUA call's media capture is one file per leg, each named after its
/// leg's own Call-ID.
fn parties(
    a_leg_sip_call_id: &str,
    from_tag: String,
    to_tag: Option<String>,
    answered_b_leg: Option<String>,
) -> Vec<(String, String)> {
    let mut parties = vec![(a_leg_sip_call_id.to_string(), from_tag)];
    if let (Some(b_leg), Some(to_tag)) = (answered_b_leg, to_tag) {
        parties.push((b_leg, to_tag));
    }
    parties
}

/// [`parties`] of the live call whose A-leg Call-ID is `a_leg_sip_call_id`.
fn media_parties(a_leg_sip_call_id: &str) -> Vec<(String, String)> {
    let Some((from_tag, to_tag)) = b2bua_media_party_tags(a_leg_sip_call_id) else {
        return Vec::new();
    };
    let answered = crate::b2bua::actor::global_call_store()
        .and_then(|store| store.answered_b_leg_sip_call_id(a_leg_sip_call_id));
    parties(a_leg_sip_call_id, from_tag, to_tag, answered)
}

/// What to ask the engine to start for `parties`: a capture request for each
/// leg that has none on the engine yet and is captured with its media. A leg
/// whose offer or answer already carried the request has the engine capturing:
/// a second request would be refused, and the file it makes is the one the SIP
/// side waits for. Handing a request out is what makes the SIP side wait.
fn start_requests(parties: Vec<(String, String)>) -> Vec<(String, String, CaptureRequest)> {
    let mut requests = Vec::new();
    for (leg_sip_call_id, from_tag) in parties {
        if crate::pcap_spool::media_already_requested(&leg_sip_call_id) {
            debug!(call_id = %leg_sip_call_id, "the leg's command already carried the media capture; nothing to start");
            continue;
        }
        let Some(request) = crate::pcap_spool::media_request(&leg_sip_call_id, None) else {
            debug!(call_id = %leg_sip_call_id, "leg is captured SIP only; no media capture to start");
            continue;
        };
        requests.push((leg_sip_call_id, from_tag, request));
    }
    requests
}

/// Tell the engine to capture the media of the live call whose A-leg Call-ID
/// is `a_leg_sip_call_id`, with what its capture was started with: one capture
/// for each of the call's two parties, each in the file of its own leg. A call
/// not anchored on the engine yet needs no command: its offer carries the
/// capture.
pub(crate) fn b2bua_capture_media_start(a_leg_sip_call_id: &str) {
    let Some(control) = B2BUA_CONTROL.get() else {
        debug!(call_id = %a_leg_sip_call_id, "no dispatcher running; the media capture is not started");
        return;
    };
    let Some((backend, call_id, _)) = b2bua_media_target(a_leg_sip_call_id) else {
        debug!(
            call_id = %a_leg_sip_call_id,
            "call has no media session yet; its offer carries the media capture"
        );
        return;
    };
    // The engine has no media path to capture before the call is answered; the
    // answer carries the request.
    if !b2bua_media_answered(a_leg_sip_call_id) {
        debug!(call_id = %a_leg_sip_call_id, "call is not answered yet; its answer carries the media capture");
        return;
    }
    for (leg_sip_call_id, from_tag, request) in start_requests(media_parties(a_leg_sip_call_id)) {
        let backend = Arc::clone(&backend);
        let call_id = call_id.clone();
        control.runtime.spawn(async move {
            run_start(&backend, &leg_sip_call_id, &call_id, &from_tag, &request).await;
        });
    }
}

/// Tell the engine to end the media capture of the call whose A-leg Call-ID is
/// `a_leg_sip_call_id`, each party's leg file, so the files are closed and
/// reported while the SIP side is still waiting for them. A call with no media
/// session has nothing to stop.
pub(crate) fn b2bua_capture_media_stop(a_leg_sip_call_id: &str) {
    let Some(control) = B2BUA_CONTROL.get() else {
        return;
    };
    let Some((backend, call_id, _)) = b2bua_media_target(a_leg_sip_call_id) else {
        return;
    };
    for (leg_sip_call_id, from_tag) in media_parties(a_leg_sip_call_id) {
        let backend = Arc::clone(&backend);
        let call_id = call_id.clone();
        control.runtime.spawn(async move {
            run_stop(
                &backend,
                &leg_sip_call_id,
                &call_id,
                &from_tag,
                siphon_rtp_proto::CaptureCoverage::Leg,
            )
            .await;
        });
    }
}

/// The `start_capture` command, and what its failure means for the SIP side.
pub(crate) async fn run_start(
    backend: &MediaBackend,
    sip_call_id: &str,
    call_id: &str,
    from_tag: &str,
    request: &CaptureRequest,
) {
    match backend.start_capture(call_id, from_tag, request).await {
        Ok(()) => debug!(%sip_call_id, name = %request.name, "media capture started"),
        Err(error) => {
            // The engine will report no file, so the SIP side must not wait
            // for one.
            error!(
                %sip_call_id,
                name = %request.name,
                "the media engine refused the media capture, the call is captured SIP only: {error}"
            );
            crate::pcap_spool::media_refused(sip_call_id);
        }
    }
}

/// The `stop_capture` command.
pub(crate) async fn run_stop(
    backend: &MediaBackend,
    sip_call_id: &str,
    call_id: &str,
    from_tag: &str,
    coverage: siphon_rtp_proto::CaptureCoverage,
) {
    if let Err(error) = backend.stop_capture(call_id, from_tag, coverage).await {
        error!(
            %sip_call_id,
            "the media engine could not end the media capture, it ends with the call: {error}"
        );
        crate::pcap_spool::note_media_start_failed();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pcap_spool::{test_support::install_global, CaptureMode};
    use crate::rtpengine::test_native_engine::NativeTestEngine;
    use crate::rtpengine::NgFlags;

    fn request(name: &str) -> CaptureRequest {
        CaptureRequest {
            name: name.to_string(),
            payload: Default::default(),
            coverage: Default::default(),
        }
    }

    #[tokio::test]
    async fn a_started_capture_reaches_the_engine_and_a_stop_ends_it() {
        let engine = NativeTestEngine::start_with_pcap_capture().await;
        let backend = engine.backend();
        backend
            .offer("c1", "t1", b"v=0\r\n", &NgFlags::default())
            .await
            .expect("offered");
        run_start(&backend, "sip-1", "c1", "t1", &request("name-one")).await;
        run_stop(&backend, "sip-1", "c1", "t1", Default::default()).await;
        let started = engine.commands("start_capture");
        assert_eq!(started.len(), 1);
        assert_eq!(
            started[0].detail.as_deref(),
            Some("name-one audio=header_only dtmf=full text=full coverage=leg")
        );
        assert_eq!(engine.commands("stop_capture").len(), 1);
    }

    #[test]
    fn an_unanswered_call_has_one_party_and_an_answered_one_two() {
        assert_eq!(
            parties("a@x", "t1".into(), None, None),
            vec![("a@x".to_string(), "t1".to_string())]
        );
        assert_eq!(
            parties("a@x", "t1".into(), Some("t2".into()), Some("b@x".into())),
            vec![
                ("a@x".to_string(), "t1".to_string()),
                ("b@x".to_string(), "t2".to_string())
            ]
        );
        assert_eq!(
            parties("a@x", "t1".into(), Some("t2".into()), None).len(),
            1,
            "no answering B-leg, no second party"
        );
    }

    /// A call captured with its media mid-call: each party gets a capture of
    /// its own leg, named after that leg's Call-ID, and each is stopped
    /// separately.
    #[tokio::test]
    async fn a_mid_call_start_and_stop_go_to_the_engine_once_per_leg() {
        let spool = install_global();
        let a_leg = "capture-media-legs-a@example.test";
        let b_leg = "capture-media-legs-b@example.test";
        let call = spool
            .begin(CaptureMode::B2bua, a_leg, None)
            .expect("begins");
        spool.add_leg(a_leg, b_leg);
        spool.start_media(&call, Default::default());

        let requests = start_requests(parties(
            a_leg,
            "tag-a".into(),
            Some("tag-b".into()),
            Some(b_leg.into()),
        ));
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].1, "tag-a");
        assert_eq!(requests[0].2.name, call.name());
        assert_eq!(requests[1].1, "tag-b");
        assert_eq!(
            requests[1].2.name,
            crate::pcap_spool::naming::capture_file_name(b_leg)
        );
        assert_ne!(requests[0].2.name, requests[1].2.name);
        assert!(requests
            .iter()
            .all(|(_, _, request)| request.coverage == siphon_rtp_proto::CaptureCoverage::Leg));
        // Asked once: a leg whose request went out is not asked again.
        assert!(start_requests(parties(
            a_leg,
            "tag-a".into(),
            Some("tag-b".into()),
            Some(b_leg.into()),
        ))
        .is_empty());

        let engine = NativeTestEngine::start_with_pcap_capture().await;
        let backend = engine.backend();
        backend
            .offer("c1", "tag-a", b"v=0\r\n", &NgFlags::default())
            .await
            .expect("offered");
        for (leg, tag, request) in &requests {
            run_start(&backend, leg, "c1", tag, request).await;
            run_stop(
                &backend,
                leg,
                "c1",
                tag,
                siphon_rtp_proto::CaptureCoverage::Leg,
            )
            .await;
        }
        let started = engine.commands("start_capture");
        assert_eq!(started.len(), 2, "{started:?}");
        assert_eq!(started[0].from_tag, "tag-a");
        assert_eq!(started[1].from_tag, "tag-b");
        assert!(started.iter().all(|command| command
            .detail
            .as_deref()
            .is_some_and(|detail| detail.ends_with("coverage=leg"))));
        let stopped = engine.commands("stop_capture");
        assert_eq!(stopped.len(), 2, "{stopped:?}");
        assert!(stopped
            .iter()
            .all(|command| command.detail.as_deref() == Some("coverage=leg")));
        spool.end(a_leg);
    }

    #[tokio::test]
    async fn a_refused_start_stops_the_sip_side_waiting_for_a_file() {
        let spool = install_global();
        let id = "capture-media-refused@example.test";
        let call = spool.begin(CaptureMode::B2bua, id, None).expect("begins");
        spool.start_media(&call, Default::default());
        let asked = call.media_request().expect("request");
        assert!(call.media_requested());

        // An engine that predates the verbs refuses before the wire.
        let engine = NativeTestEngine::start().await;
        let backend = engine.backend();
        backend
            .offer("c1", "t1", b"v=0\r\n", &NgFlags::default())
            .await
            .expect("offered");
        run_start(&backend, id, "c1", "t1", &asked).await;
        assert!(
            !call.media_requested(),
            "the engine will report nothing, so the capture is not held for it"
        );
        assert!(engine.commands("start_capture").is_empty());
        spool.end(id);
    }

    #[tokio::test]
    async fn a_failed_stop_is_logged_and_leaves_the_call_to_end_the_capture() {
        let engine = NativeTestEngine::start().await;
        let backend = engine.backend();
        // No panic and nothing sent: the capture ends with the call.
        run_stop(&backend, "sip-2", "c1", "t1", Default::default()).await;
        assert!(engine.commands("stop_capture").is_empty());
    }

    /// The engine's event, through the dispatcher's handler, merges its file
    /// into the call's SIP file.
    #[test]
    fn the_engines_report_merges_its_file_into_the_calls_pcap() {
        let spool = install_global();
        let id = "capture-media-merge@example.test";
        let call = spool.begin(CaptureMode::B2bua, id, None).expect("begins");
        spool.start_media(&call, Default::default());
        let name = call.media_request().expect("request").name;
        spool.record(
            id,
            false,
            "192.0.2.10:5060".parse().expect("peer"),
            Some("192.0.2.1:5060".parse().expect("local")),
            crate::transport::Transport::Udp,
            &bytes::Bytes::from_static(
                b"INVITE sip:bob@example.test SIP/2.0\r\nCall-ID: x\r\n\r\n",
            ),
        );
        spool.end(id);
        spool.flush();

        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join(format!("{name}.node-one.media.pcap"));
        let mut media = Vec::new();
        media.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
        media.extend_from_slice(&[2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        media.extend_from_slice(&65_535u32.to_le_bytes());
        media.extend_from_slice(&1u32.to_le_bytes());
        for index in 0..3u32 {
            media.extend_from_slice(&(4_000_000_000u32).to_le_bytes());
            media.extend_from_slice(&(index * 20_000).to_le_bytes());
            media.extend_from_slice(&60u32.to_le_bytes());
            media.extend_from_slice(&60u32.to_le_bytes());
            media.extend_from_slice(&[0u8; 60]);
        }
        std::fs::write(&path, media).expect("write");
        crate::dispatcher::rtpengine_events::on_pcap_finalized(
            crate::rtpengine::events::PcapFinalized {
                call_id: "c1".to_string(),
                from_tag: "t1".to_string(),
                name: name.clone(),
                path: path.display().to_string(),
                packets: 3,
                dropped: 0,
                reason: "call_deleted",
            },
        );
        let mut merged = false;
        for _ in 0..500 {
            let files = crate::pcap_spool::test_support::files_for(id);
            if files.len() == 1
                && files[0].extension().is_some_and(|ext| ext == "pcap")
                && !path.exists()
            {
                merged = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(
            merged,
            "{:?}",
            crate::pcap_spool::test_support::files_for(id)
        );
        let files = crate::pcap_spool::test_support::files_for(id);
        // One SIP message, then the three media records sorted after it.
        assert_eq!(
            crate::pcap_spool::test_support::message_texts(&files[0]).len(),
            4
        );
    }
}
