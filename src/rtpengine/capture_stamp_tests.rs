//! Which commands carry the call's media capture, and which calls get one.

use super::NgFlags;
use crate::pcap_spool::{
    test_support::install_global, CaptureDecision, CaptureMode, CapturePayload, PayloadOverride,
};

fn media_decision(audio: Option<CapturePayload>) -> CaptureDecision {
    CaptureDecision {
        enabled: true,
        media: true,
        payload: PayloadOverride {
            audio,
            ..PayloadOverride::default()
        },
        per_leg: false,
    }
}

#[test]
fn a_call_captured_with_media_stamps_its_name_on_every_command_that_names_it() {
    let spool = install_global();
    let id = "stamp-media-a@example.test";
    let call = spool.begin(CaptureMode::B2bua, id, None).expect("begins");
    spool.start_media(&call, PayloadOverride::default());

    let mut flags = NgFlags::default();
    flags.stamp_sip_call_id(id);
    let capture = flags.capture.expect("the offer carries the capture");
    assert_eq!(capture.name, call.name());
    assert_eq!(capture.payload.audio, CapturePayload::HeaderOnly);
    assert!(
        call.media_requested(),
        "the SIP side now waits for the file"
    );
    spool.end(id);
}

#[test]
fn each_leg_of_a_b2bua_call_carries_its_own_capture_name_with_leg_coverage() {
    let spool = install_global();
    let a_leg = "stamp-media-b2b-a@example.test";
    let b_leg = "stamp-media-b2b-b@example.test";
    let call = spool
        .begin(CaptureMode::B2bua, a_leg, None)
        .expect("begins");
    spool.add_leg(a_leg, b_leg);
    spool.start_media(&call, PayloadOverride::default());

    let mut offer = NgFlags::default();
    offer.stamp_sip_call_id(a_leg);
    let offer = offer.capture.expect("the A-leg's capture");
    assert_eq!(offer.name, call.name());
    assert_eq!(offer.coverage, siphon_rtp_proto::CaptureCoverage::Leg);

    let mut answer = NgFlags::default();
    answer.stamp_sip_call_id(b_leg);
    let answer = answer.capture.expect("the B-leg's capture");
    assert_eq!(
        answer.name,
        crate::pcap_spool::naming::capture_file_name(b_leg),
        "the B-leg's file is named after its own Call-ID"
    );
    assert_ne!(answer.name, offer.name);
    assert_eq!(answer.coverage, siphon_rtp_proto::CaptureCoverage::Leg);
    spool.end(a_leg);
}

#[test]
fn a_proxied_call_asks_the_engine_for_one_capture_of_the_whole_call() {
    let spool = install_global();
    let id = "stamp-media-proxy@example.test";
    let call = spool
        .begin(CaptureMode::Proxy, id, Some(1))
        .expect("begins");
    spool.start_media(&call, PayloadOverride::default());
    let mut flags = NgFlags::default();
    flags.stamp_sip_call_id(id);
    assert_eq!(
        flags.capture.expect("capture").coverage,
        siphon_rtp_proto::CaptureCoverage::Call
    );
    spool.end(id);
}

#[test]
fn a_pending_b2bua_decision_asks_for_leg_coverage_and_a_proxy_one_for_the_call() {
    install_global();
    let id = "stamp-pending-cover@example.test";
    let mut flags = NgFlags::default();
    flags.stamp_capture(id, Some(media_decision(None).per_leg()));
    assert_eq!(
        flags.capture.expect("stamped").coverage,
        siphon_rtp_proto::CaptureCoverage::Leg
    );
    let mut flags = NgFlags::default();
    flags.stamp_capture(id, Some(media_decision(None)));
    assert_eq!(
        flags.capture.expect("stamped").coverage,
        siphon_rtp_proto::CaptureCoverage::Call
    );
}

#[test]
fn a_sip_only_or_unknown_call_stamps_nothing() {
    let spool = install_global();
    let id = "stamp-sip-only@example.test";
    let call = spool.begin(CaptureMode::B2bua, id, None).expect("begins");
    let mut flags = NgFlags::default();
    flags.stamp_sip_call_id(id);
    assert!(flags.capture.is_none());
    assert!(!call.media_requested());

    let mut flags = NgFlags::default();
    flags.stamp_sip_call_id("stamp-never-captured@example.test");
    assert!(flags.capture.is_none());
    spool.end(id);
}

#[test]
fn a_pending_decision_stamps_before_the_capture_exists() {
    // The proxy handler's offer runs before the capture opens.
    install_global();
    let id = "stamp-pending@example.test";
    let mut flags = NgFlags::default();
    flags.stamp_capture(id, Some(media_decision(Some(CapturePayload::Full))));
    let capture = flags.capture.expect("the decision is the evidence");
    assert_eq!(
        capture.name,
        crate::pcap_spool::naming::capture_file_name(id),
        "named as the capture will be"
    );
    assert_eq!(capture.payload.audio, CapturePayload::Full);

    let mut flags = NgFlags::default();
    flags.stamp_capture(id, Some(CaptureDecision::sip(true)));
    assert!(
        flags.capture.is_none(),
        "a SIP-only decision stamps nothing"
    );
    let mut flags = NgFlags::default();
    flags.stamp_capture(id, Some(CaptureDecision::sip(false)));
    assert!(flags.capture.is_none());
}

#[test]
fn an_existing_request_is_never_cleared() {
    install_global();
    let mut flags = NgFlags::default();
    flags.stamp_capture("stamp-keep@example.test", Some(media_decision(None)));
    let before = flags.capture.clone();
    assert!(before.is_some());
    flags.stamp_capture("stamp-keep-other@example.test", None);
    assert_eq!(flags.capture, before);
}

#[test]
fn a_handlers_media_false_is_read_with_the_call_id_so_the_nodes_default_never_rides_the_offer() {
    // `capture.pcap.default: sip_and_media` opened the call's capture with
    // media on receipt. The handler then said `media=False` and offered: the
    // offer must carry nothing, and the SIP side must not wait for a file.
    let spool = install_global();
    let id = "stamp-media-false@example.test";
    let call = spool.begin(CaptureMode::B2bua, id, None).expect("begins");
    spool.start_media(&call, PayloadOverride::default());

    let mut flags = NgFlags::default();
    flags.stamp_sip_call_id_deciding(id, Some(CaptureDecision::sip(true)));
    assert!(
        flags.capture.is_none(),
        "the handler's decision beats the default's request"
    );
    assert!(
        !call.media_requested(),
        "nothing was asked of the engine, so nothing is waited for"
    );
    spool.end(id);
}

/// An offer made inside the handler of a B2BUA call finds the capture the
/// receipt opened, still waiting for its script: it asks for a capture of the
/// leg, not of the whole call (the engine would refuse the B-leg's after it).
#[test]
fn an_offer_in_the_handler_of_a_b2bua_call_asks_for_leg_coverage() {
    let spool = install_global();
    let id = "stamp-provisional-b2bua@example.test";
    // The capture as the receipt opened it, not yet confirmed.
    assert!(spool.begin_provisional(CaptureMode::B2bua, id, Some(1), None));
    assert!(spool.is_provisional(id));

    // The default's media (no decision yet).
    let provisional = spool.capture_of(id).expect("provisional");
    spool.start_media(&provisional, PayloadOverride::default());
    let mut flags = NgFlags::default();
    flags.stamp_sip_call_id(id);
    assert_eq!(
        flags.capture.expect("capture").coverage,
        siphon_rtp_proto::CaptureCoverage::Leg
    );
    // A decision the handler made over a default without media.
    let mut flags = NgFlags::default();
    flags.stamp_capture(id, Some(media_decision(None)));
    assert_eq!(
        flags.capture.expect("capture").coverage,
        siphon_rtp_proto::CaptureCoverage::Leg
    );
    spool.discard(id);
}

#[test]
fn an_offer_in_the_handler_of_a_proxied_call_asks_for_the_whole_call() {
    let spool = install_global();
    let id = "stamp-provisional-proxy@example.test";
    assert!(spool.begin_provisional(CaptureMode::Proxy, id, Some(1), None));
    let provisional = spool.capture_of(id).expect("provisional");
    spool.start_media(&provisional, PayloadOverride::default());
    let mut flags = NgFlags::default();
    flags.stamp_sip_call_id(id);
    assert_eq!(
        flags.capture.expect("capture").coverage,
        siphon_rtp_proto::CaptureCoverage::Call
    );
    spool.discard(id);
}
