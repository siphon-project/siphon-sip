use siphon_rtp_proto::{encode_data_channel_payload, DataChannelCloseReason, Event};

use super::convert_event;
use crate::rtpengine::data_channel::{DataChannelEvent, DataChannelEventKind};
use crate::rtpengine::events::RtpEngineEvent;

/// The engine's wire form, so the test reads what siphon reads off the socket.
fn from_wire(json: &str) -> RtpEngineEvent {
    convert_event(serde_json::from_str::<Event>(json).expect("a proto event"))
}

fn data_channel(event: RtpEngineEvent) -> DataChannelEvent {
    match event {
        RtpEngineEvent::DataChannel(event) => event,
        other => panic!("expected a data channel event, got {other:?}"),
    }
}

#[test]
fn an_open_channel_keeps_its_call_label_stream_and_protocol() {
    let open = data_channel(from_wire(
        r#"{"event":"data_channel_open","call_id":"data-1","from_tag":"tag-1","label":"chat","stream_id":2,"protocol":""}"#,
    ));
    assert_eq!(
        open,
        DataChannelEvent {
            call_id: "data-1".to_owned(),
            from_tag: "tag-1".to_owned(),
            label: "chat".to_owned(),
            stream_id: 2,
            kind: DataChannelEventKind::Open {
                protocol: String::new()
            },
        }
    );
}

#[test]
fn a_string_message_is_its_utf8_and_a_binary_one_is_decoded() {
    let text = data_channel(from_wire(
        r#"{"event":"data_channel_message","call_id":"data-1","from_tag":"tag-1","label":"chat","stream_id":2,"binary":false,"payload":"{\"msgType\":\"call\"}"}"#,
    ));
    assert_eq!(
        text.kind,
        DataChannelEventKind::Message {
            binary: false,
            payload: br#"{"msgType":"call"}"#.to_vec(),
        }
    );
    let encoded = encode_data_channel_payload(true, &[0x00, 0x02, 0x05, 0x00]);
    let binary = data_channel(from_wire(&format!(
        r#"{{"event":"data_channel_message","call_id":"data-1","from_tag":"tag-1","label":"chat","stream_id":4,"binary":true,"payload":"{encoded}"}}"#
    )));
    assert_eq!(
        binary.kind,
        DataChannelEventKind::Message {
            binary: true,
            payload: vec![0x00, 0x02, 0x05, 0x00],
        }
    );
}

#[test]
fn a_binary_message_that_is_not_base64_is_surfaced_not_passed_on() {
    let event = from_wire(
        r#"{"event":"data_channel_message","call_id":"data-1","from_tag":"tag-1","label":"chat","stream_id":4,"binary":true,"payload":"not base64!"}"#,
    );
    match event {
        RtpEngineEvent::Unknown {
            event,
            call_id,
            from_tag,
        } => {
            assert_eq!(event, "data_channel_message");
            assert_eq!(call_id.as_deref(), Some("data-1"));
            assert_eq!(from_tag.as_deref(), Some("tag-1"));
        }
        other => panic!("expected Unknown, got {other:?}"),
    }
}

#[test]
fn every_close_reason_arrives() {
    for (token, reason) in [
        ("peer", DataChannelCloseReason::Peer),
        ("overflow", DataChannelCloseReason::Overflow),
        ("rate", DataChannelCloseReason::Rate),
        ("too_large", DataChannelCloseReason::TooLarge),
        ("association_lost", DataChannelCloseReason::AssociationLost),
    ] {
        let closed = data_channel(from_wire(&format!(
            r#"{{"event":"data_channel_closed","call_id":"data-1","from_tag":"tag-1","label":"chat","stream_id":2,"reason":"{token}"}}"#
        )));
        assert_eq!(
            closed.kind,
            DataChannelEventKind::Closed { reason },
            "{token}"
        );
    }
}

#[test]
fn an_unscoped_data_call_keeps_its_id_through_the_scope_split() {
    let mut event = from_wire(
        r#"{"event":"data_channel_open","call_id":"data-1","from_tag":"tag-1","label":"chat","stream_id":2,"protocol":""}"#,
    );
    assert_eq!(
        crate::rtpengine::backend::split_event_scope(&mut event),
        None
    );
    assert_eq!(data_channel(event).call_id, "data-1");
}

fn join_ended(event: RtpEngineEvent) -> crate::rtpengine::events::JoinEndedEvent {
    match event {
        RtpEngineEvent::JoinEnded(event) => event,
        other => panic!("expected a join end, got {other:?}"),
    }
}

/// Each reason the engine names arrives as its own string, with both calls.
#[test]
fn every_join_end_reason_arrives_with_both_calls() {
    for (wire, reason) in [
        ("unjoined", "unjoined"),
        ("peer_deleted", "peer_deleted"),
        ("peer_media_timeout", "peer_media_timeout"),
        ("error", "error"),
    ] {
        let ended = join_ended(from_wire(&format!(
            r#"{{"event":"join_ended","call_id":"desk-call","from_tag":"desk-tag","peer_call_id":"browser-call","reason":"{wire}"}}"#
        )));
        assert_eq!(ended.call_id, "desk-call");
        assert_eq!(ended.from_tag, "desk-tag");
        assert_eq!(ended.peer_call_id, "browser-call");
        assert_eq!(ended.reason, reason);
        assert_eq!(ended.left_without_media(), reason == "error");
    }
}

/// A reason a newer engine adds still ends the join, read `unknown`.
#[test]
fn a_join_end_reason_this_build_does_not_know_reads_unknown() {
    let ended = join_ended(from_wire(
        r#"{"event":"join_ended","call_id":"c","from_tag":"t","peer_call_id":"p","reason":"something_new"}"#,
    ));
    assert_eq!(ended.reason, "unknown");
    assert!(!ended.left_without_media());
}
