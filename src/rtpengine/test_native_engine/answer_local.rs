//! The test engine's `answer_local`: one fixed answer, in the direction that
//! answers the offer's.

/// The SDP answer the engine returns for every `answer_local`: its own address,
/// so a test can tell the engine's answer from any SDP a peer sent.
pub(crate) const NATIVE_ENGINE_ANSWER: &str = concat!(
    "v=0\r\n",
    "o=- 7 7 IN IP4 203.0.113.60\r\n",
    "s=-\r\n",
    "c=IN IP4 203.0.113.60\r\n",
    "t=0 0\r\n",
    "m=audio 51000 RTP/AVP 0 101\r\n",
    "a=rtpmap:0 PCMU/8000\r\n",
    "a=rtpmap:101 telephone-event/8000\r\n",
    "a=sendrecv\r\n",
);

/// [`NATIVE_ENGINE_ANSWER`] in the direction that answers `offer`'s (RFC 3264
/// §6.1): a `sendonly` offer, a hold, is answered `recvonly`, as a live engine
/// does.
pub(super) fn native_engine_answer_to(offer: &str) -> String {
    let answered = if offer.contains("a=sendonly") {
        "a=recvonly"
    } else if offer.contains("a=recvonly") {
        "a=sendonly"
    } else if offer.contains("a=inactive") {
        "a=inactive"
    } else {
        return NATIVE_ENGINE_ANSWER.to_string();
    };
    NATIVE_ENGINE_ANSWER.replace("a=sendrecv", answered)
}
