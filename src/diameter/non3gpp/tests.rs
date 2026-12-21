use super::*;
#[test]
fn applications_resolve_in_both_directions() {
    for (name, id) in [("SWm", 16777264), ("SWx", 16777265), ("S6b", 16777272)] {
        assert_eq!(dictionary::app_id_by_name(name), Some((10415, id)));
        assert_eq!(dictionary::app_name_by_id(id), Some(name));
    }
}

#[path = "vectors.rs"]
mod vectors;
use crate::diameter::codec::{hex, DiameterMsg};

pub(crate) fn vector(name: &str) -> Vec<u8> {
    hex::decode(vectors::VECTORS.iter().find(|v| v.0 == name).unwrap().4).unwrap()
}

pub(crate) fn emit(name: &str, wire: &[u8]) {
    if let Ok(directory) = std::env::var("SIPHON_NON3GPP_HEX_DIR") {
        use std::fmt::Write;
        let mut dump = String::new();
        for (i, chunk) in wire.chunks(16).enumerate() {
            write!(&mut dump, "{:06x} ", i * 16).unwrap();
            for byte in chunk {
                write!(&mut dump, "{byte:02x} ").unwrap();
            }
            dump.push('\n');
        }
        dump.push('\n');
        std::fs::write(format!("{directory}/{name}.hex"), dump).unwrap();
    }
}

#[test]
fn every_spec_command_parses_and_round_trips() {
    for &(name, application, command, request, literal) in vectors::VECTORS {
        let wire = hex::decode(literal).unwrap();
        let message = DiameterMsg::from_wire(&wire).unwrap();
        assert_eq!(
            (
                message.application_id,
                message.command_code,
                message.is_request()
            ),
            (application, command, request),
            "{name}"
        );
        assert_eq!(message.get_str(avp::SESSION_ID).as_deref(), Some("pgw;1;1"));
        if !request {
            assert_eq!(message.answer_result_codes().0, Some(2001));
        }
        assert_eq!(message.to_wire(), wire, "{name}");
        emit(name, &message.to_wire());
    }
}

#[test]
fn vectors_exercise_nested_profiles_and_aka_octets() {
    let answer = crate::diameter::codec::decode_diameter(&vector("swx_maa")).unwrap();
    let item = &answer.avps["SIP-Auth-Data-Item"];
    assert_eq!(item["SIP-Authentication-Scheme"], "EAP-AKA");
    assert_eq!(
        item["SIP-Authenticate"],
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
    );
    assert_eq!(item["SIP-Authorization"], "2021222324252627");
    let answer = crate::diameter::codec::decode_diameter(&vector("swx_saa")).unwrap();
    let profile = &answer.avps["Non-3GPP-User-Data"];
    assert_eq!(profile["Non-3GPP-IP-Access"], 0);
    assert_eq!(
        profile["APN-Configuration"]["Service-Selection"],
        "internet"
    );
}

#[test]
fn capabilities_advertise_all_three_as_vendor_auth_applications() {
    let mut config = crate::diameter::gba::test_support::bsf_peer_config();
    config.application_ids = vec![(10415, 16777264), (10415, 16777265), (10415, 16777272)];
    for (name, wire) in [
        ("cer", crate::diameter::peer::build_cer(&config, 1, 2)),
        ("cea", crate::diameter::peer::build_cea(&config, 2001, 1, 2)),
    ] {
        let msg = DiameterMsg::from_wire(&wire).unwrap();
        let ids: Vec<u32> = msg
            .avps
            .iter()
            .filter(|a| a.code == 260)
            .flat_map(|a| match &a.value {
                AvpData::Grouped(members) => members
                    .iter()
                    .filter(|a| a.code == 258)
                    .filter_map(Avp::as_u32)
                    .collect::<Vec<_>>(),
                _ => panic!("group expected"),
            })
            .collect();
        assert_eq!(ids, vec![16777264, 16777265, 16777272]);
        emit(name, &wire);
    }
}

#[test]
fn swm_rat_type_override_does_not_change_other_applications_or_relay_octets() {
    let mut rat = Avp::u32(avp::RAT_TYPE, 10415, RAT_WLAN);
    assert_eq!(rat.flags, 0x80);
    application_flags(dictionary::SWX_APP_ID, &mut rat);
    assert_eq!(rat.flags, 0x80);
    application_flags(dictionary::SWM_APP_ID, &mut rat);
    assert_eq!(rat.flags, 0xc0);
    // Parsing and re-encoding a forwarded request preserves its peer's flags.
    let mut msg = DiameterMsg::from_wire(&vector("swm_der")).unwrap();
    msg.avps.push(Avp::u32(avp::RAT_TYPE, 10415, RAT_WLAN));
    let raw = msg.to_wire();
    assert_eq!(DiameterMsg::from_wire(&raw).unwrap().to_wire(), raw);
    let constructed = request_wire(raw, dictionary::SWM_APP_ID);
    assert_eq!(
        DiameterMsg::from_wire(&constructed)
            .unwrap()
            .find(avp::RAT_TYPE, 10415)
            .unwrap()
            .flags,
        0xc0
    );
    emit("script_swm_der", &constructed);
}
