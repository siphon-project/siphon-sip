//! The SIPREC (RFC 7866) commands the test engine records.

use super::*;

/// A SIPREC fork completed by the SRS's answer (RFC 7866): recorded, answered
/// with no SDP, needing no call the engine holds.
pub(super) fn subscribe_answer_record(
    command: &Command,
) -> (Option<Recorded>, Option<String>, bool, bool) {
    let Command::SubscribeAnswer {
        call_id,
        to_tag,
        sdp,
        ..
    } = command
    else {
        return (None, None, false, false);
    };
    let record = Recorded {
        detail: Some(sdp.clone()),
        ..Recorded::new("subscribe_answer", call_id, to_tag)
    };
    (Some(record), None, false, false)
}
