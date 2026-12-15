//! SWm, SWx and S6b procedures (TS 29.273 clauses 7, 8 and 9).
use super::codec::{Avp, AvpData};
use super::dictionary::{self, avp};

/// Additional Server-Assignment-Type values, TS 29.273 clause 8.2.3.12.
pub const AAA_USER_DATA_REQUEST: u32 = 12;
pub const PGW_UPDATE: u32 = 13;
pub const RESTORATION: u32 = 14;
/// EAP-AKA authentication scheme, TS 29.273 clause 8.1.2.1.
pub const EAP_AKA: &str = "EAP-AKA";
/// RAT-Type values for non-3GPP access (TS 29.212).
pub const RAT_WLAN: u32 = 0;
pub const RAT_VIRTUAL: u32 = 1;
pub const RAT_TRUSTED_N3GA: u32 = 2;
pub const RAT_WIRELINE: u32 = 3;
pub const RAT_WIRELINE_CABLE: u32 = 4;
pub const RAT_WIRELINE_BBF: u32 = 5;

/// AVPs owned by the typed request API, including the routing envelope.
pub const FIXED_AVPS: &[u32] = &[
    avp::SESSION_ID,
    avp::ORIGIN_HOST,
    avp::ORIGIN_REALM,
    avp::DESTINATION_HOST,
    avp::DESTINATION_REALM,
    avp::AUTH_APPLICATION_ID,
    avp::VENDOR_SPECIFIC_APPLICATION_ID,
    avp::AUTH_SESSION_STATE,
    avp::USER_NAME,
    avp::AUTH_REQUEST_TYPE,
    avp::TERMINATION_CAUSE,
];

/// Application identity followed by the user's identity. SWx maintains no
/// session state; SWm/S6b use Auth-Application-Id without Auth-Session-State.
pub fn request_avps(application: u32, user_name: &str) -> Vec<Avp> {
    let mut result = if application == dictionary::SWX_APP_ID {
        vec![
            Avp {
                code: avp::VENDOR_SPECIFIC_APPLICATION_ID,
                vendor: 0,
                flags: 0x40,
                value: AvpData::Grouped(vec![
                    Avp::u32(avp::VENDOR_ID, 0, dictionary::VENDOR_3GPP),
                    Avp::u32(avp::AUTH_APPLICATION_ID, 0, application),
                ]),
            },
            Avp::u32(avp::AUTH_SESSION_STATE, 0, 1),
        ]
    } else {
        vec![Avp::u32(avp::AUTH_APPLICATION_ID, 0, application)]
    };
    result.push(Avp::utf8(avp::USER_NAME, 0, user_name));
    result
}

/// SWm's table 7.2.3.1/1 requires M on RAT-Type, whereas the defining
/// policy application clears it. Apply only to AVPs this node constructs;
/// forwarded messages must retain their original flags.
pub(crate) fn application_flags(application: u32, item: &mut Avp) {
    if application != dictionary::SWM_APP_ID {
        return;
    }
    if item.code == avp::RAT_TYPE && item.vendor == dictionary::VENDOR_3GPP {
        item.flags |= super::codec::AVP_FLAG_MANDATORY;
    }
    if let AvpData::Grouped(members) = &mut item.value {
        for member in members {
            application_flags(application, member);
        }
    }
}

/// The generic kwargs request has already encoded its AVPs. Normalize the
/// one application with a flag override without changing any other request.
pub(crate) fn request_wire(wire: Vec<u8>, application: u32) -> Vec<u8> {
    if application != dictionary::SWM_APP_ID {
        return wire;
    }
    let Ok(mut message) = super::codec::DiameterMsg::from_wire(&wire) else {
        return wire;
    };
    for item in &mut message.avps {
        application_flags(application, item);
    }
    message.to_wire()
}

#[cfg(test)]
pub(crate) mod tests;
