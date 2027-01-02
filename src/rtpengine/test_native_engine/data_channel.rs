//! The test engine's data-channel verbs: what each carried, recorded, on a
//! call the engine must hold.

use siphon_rtp_proto::{CmdResult, Command};

use super::Recorded;

/// The stream id the test engine gives every channel siphon opens: even, as
/// RFC 8832 §6 gives the DTLS client's side.
pub(crate) const OPENED_STREAM_ID: u16 = 2;

/// `send_data_channel` (detail: the label, then the payload), `open_data_channel`
/// (detail: the label) or `ice_candidate` (detail: the candidates, one per
/// line, then `end-of-candidates` when the app said so). Each needs the call.
pub(super) fn record(command: &Command) -> Option<(Option<Recorded>, Option<String>, bool, bool)> {
    let record = match command {
        Command::SendDataChannel {
            call_id,
            from_tag,
            label,
            payload,
            ..
        } => Recorded {
            detail: Some(format!("{}\n{payload}", label.clone().unwrap_or_default())),
            ..Recorded::new("send_data_channel", call_id, from_tag)
        },
        Command::OpenDataChannel {
            call_id,
            from_tag,
            label,
            ..
        } => Recorded {
            detail: Some(label.clone()),
            ..Recorded::new("open_data_channel", call_id, from_tag)
        },
        Command::IceCandidate {
            call_id,
            from_tag,
            candidates,
            end_of_candidates,
            ..
        } => {
            let mut lines = candidates.clone();
            if *end_of_candidates {
                lines.push("end-of-candidates".to_owned());
            }
            Recorded {
                detail: Some(lines.join("\n")),
                ..Recorded::new("ice_candidate", call_id, from_tag)
            }
        }
        _ => return None,
    };
    Some((Some(record), None, false, true))
}

/// The result for an accepted `open_data_channel`: its stream id.
pub(super) fn opened() -> CmdResult {
    CmdResult::Ok {
        sdp: None,
        duration_ms: None,
        play_id: None,
        recording_id: None,
        to_tag: None,
        stats: None,
        streams: Vec::new(),
        video_declined: None,
        stream_id: Some(OPENED_STREAM_ID),
        fax_id: None,
        fax: None,
    }
}
