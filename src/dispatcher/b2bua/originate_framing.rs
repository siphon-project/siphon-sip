//! The framing of the INVITE an originate puts on the wire: the
//! `Content-Type` its body is read under, the check that body still carries
//! the media plan's offer once `headers` has been applied, and the headers a
//! caller may not set.

use crate::dispatcher::*;

/// The `Content-Type` a built message carries, compact form included: a caller
/// can spell the header either way in `headers` (RFC 3261 §7.3.1, §20).
pub fn message_content_type(message: &SipMessage) -> &str {
    message
        .headers
        .get("Content-Type")
        .or_else(|| message.headers.get("c"))
        .map(String::as_str)
        .unwrap_or_default()
}

/// Refuse an originate whose body and `Content-Type` no longer match its media
/// plan once `headers` has been applied. See the call site for why this runs
/// after the custom headers rather than before them.
pub fn originate_check_body(
    invite: &SipMessage,
    media: &OriginateMedia,
) -> Result<(), OriginateError> {
    let content_type = message_content_type(invite);
    match media {
        OriginateMedia::Offer { .. } => crate::media::body::sdp_from_body(content_type, &invite.body)
            .map(|_| ())
            .map_err(OriginateError::InvalidBody),
        // An anchored originate sends no body at all, so a Content-Type on it
        // describes a body that is not there.
        OriginateMedia::Anchor { .. } if !content_type.is_empty() => {
            Err(OriginateError::InvalidBody(format!(
                "originate with media anchoring sends an offerless INVITE, so the Content-Type '{content_type}' supplied in headers describes a body that is not there"
            )))
        }
        OriginateMedia::Anchor { .. } => Ok(()),
    }
}

/// Headers an `originate` caller must not set: the dialog identity and framing
/// the stack owns (RFC 3261 §8.1.1). Setting them from `args.headers` would
/// desynchronise the stored dialog from the wire — the leg would be
/// unaddressable for its own ACK / BYE.
pub fn is_originate_reserved_header(name: &str) -> bool {
    [
        "via",
        "from",
        "to",
        "call-id",
        "cseq",
        "contact",
        "max-forwards",
        "content-length",
        "route",
        "record-route",
    ]
    .contains(&name.trim().to_ascii_lowercase().as_str())
}
