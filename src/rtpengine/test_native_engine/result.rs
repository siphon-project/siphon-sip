//! The test engine's `ok` for a command it accepted.

use siphon_rtp_proto::CmdResult;

/// The SDP, playback and recording identifiers the engine hands back for a
/// command it accepted, nothing else.
pub(super) fn accepted_result(
    sdp: Option<String>,
    play_id: Option<u64>,
    recording_id: Option<String>,
) -> CmdResult {
    CmdResult::Ok {
        sdp,
        duration_ms: None,
        play_id,
        recording_id,
        to_tag: None,
        stats: None,
        streams: Vec::new(),
        video_declined: None,
        stream_id: None,
        fax_id: None,
        fax: None,
    }
}
