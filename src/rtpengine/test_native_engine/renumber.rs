//! The SDP the test engine presents a party, shaped for a command and
//! renumbered by the formats the party already agreed.

/// `base` with each dynamic payload type renumbered to the number the receiving
/// party already agreed for the same encoding and clock rate, the way the engine
/// presents a party its own numbers (RFC 3264 §8.3.2). A format the party has
/// not agreed keeps the number it has in `base`.
pub(super) fn renumbered_by(
    base: &str,
    receiver_formats: &[siphon_rtp_proto::AgreedFormat],
) -> String {
    let mut sdp = base.to_string();
    for line in base.lines() {
        let Some(rtpmap) = line.strip_prefix("a=rtpmap:") else {
            continue;
        };
        let Some((number, encoding)) = rtpmap.split_once(' ') else {
            continue;
        };
        let Some((name, rate)) = encoding.split_once('/') else {
            continue;
        };
        let (Ok(number), Ok(rate)) = (number.parse::<u8>(), rate.parse::<u32>()) else {
            continue;
        };
        if number < 96 {
            continue;
        }
        let Some(agreed) = receiver_formats
            .iter()
            .find(|format| format.encoding.eq_ignore_ascii_case(name) && format.clock_rate == rate)
        else {
            continue;
        };
        sdp = sdp
            .replace(
                &format!("a=rtpmap:{number} "),
                &format!("a=rtpmap:{} ", agreed.payload_type),
            )
            .replace(
                &format!(" {number}\r\n"),
                &format!(" {}\r\n", agreed.payload_type),
            );
    }
    sdp
}

/// `base` as the engine shapes it for a command: on the profile's `transport`
/// (with an RFC 4568 SDES key when it is a secure one), and carrying the
/// direction the SDP it was given (`input`) states, the way an engine relays a
/// party's `sendonly` hold to the other party and the other's `recvonly` back.
pub(super) fn native_engine_sdp(
    base: &str,
    port: &str,
    profile: &siphon_rtp_proto::ProfileFlags,
    input: &str,
) -> String {
    let transport = profile.transport_protocol.as_deref();
    let receiver_formats = &profile.receiver_formats;
    let mut sdp = base.to_string();
    if let Some(transport) = transport {
        sdp = sdp.replace(
            &format!("m=audio {port} RTP/AVP 0 101"),
            &format!("m=audio {port} {transport} 0 101"),
        );
    }
    if let Some(direction) = ["sendonly", "recvonly", "inactive"]
        .into_iter()
        .find(|direction| input.contains(&format!("a={direction}")))
    {
        sdp = sdp.replace("a=sendrecv", &format!("a={direction}"));
    }
    if transport.is_some_and(|transport| transport.contains("SAVP")) {
        sdp.push_str(
            "a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:WVNfX19zZW1jdGwgKCkgewkyMjA7fQp9CnVubGVz\r\n",
        );
    }
    renumbered_by(&sdp, receiver_formats)
}
