//! Building a [`RegistrantEntry`] from a `registrant.entries[]` item of
//! `siphon.yaml`.
//!
//! Lives beside the entry rather than in the server bootstrap so the rules for
//! what a YAML entry may say (transport, AKA, IPsec, IMS tags, its own
//! address, refresh window) sit next to the type they build, and are unit
//! testable without starting a server.

use crate::config::{RegistrantEntryConfig, RegistrantYamlConfig};
use crate::ipsec::{EncryptionAlgorithm, IntegrityAlgorithm};
use crate::transport::Transport;

use super::destination::RegistrarDestination;
use super::register_extras::RegisterExtras;
use super::{
    aka, AuthMode, ImsContactParams, RefreshWindow, RegistrantCredentials, RegistrantEntry, UeIpsec,
};

/// Build the entry `entry_config` describes, or the reason it cannot be.
///
/// Resolves the registrar (DNS for a hostname, kept for re-resolution on
/// failure). The reason is phrased for a log line naming the AoR.
pub fn entry_from_config(
    entry_config: &RegistrantEntryConfig,
    registrant_config: &RegistrantYamlConfig,
) -> Result<RegistrantEntry, String> {
    // Refused at load by `Config::validate_registrant_transports`; refused here
    // too rather than defaulting to UDP, which is how an `sctp` or mis-cased
    // trunk registered on a transport nobody named.
    let entry_transport = entry_config.outbound_transport("registrant transport")?;
    let proxy = entry_config.outbound_proxy("registrant proxy")?;

    // With a proxy the registrar is only the Request-URI: it is never resolved.
    let planned = RegistrarDestination::plan(&entry_config.registrar, entry_transport, proxy);
    let transport_type = planned.transport;
    let (destination, peer_addresses) = planned.resolve_all(&format!(
        "registrant host {}",
        entry_config
            .registrar
            .strip_prefix("sip:")
            .or_else(|| entry_config.registrar.strip_prefix("sips:"))
            .unwrap_or(&entry_config.registrar)
    ))?;
    let is_hostname = planned.is_hostname();
    let address_str = planned.address_str;
    let proxy = planned.proxy;
    let mut entry = RegistrantEntry::new(
        entry_config.aor.clone(),
        entry_config.registrar.clone(),
        destination,
        transport_type,
        RegistrantCredentials::password(
            entry_config.user.clone(),
            entry_config.password.clone(),
            entry_config.realm.clone(),
        ),
        entry_config
            .interval
            .unwrap_or(registrant_config.default_interval),
        entry_config.contact.clone(),
    );
    if is_hostname {
        entry.address_str = Some(address_str);
    }
    entry = entry.with_outbound_proxy(proxy);
    entry.peer_addresses = peer_addresses;
    entry.contact_user = super::parse_contact_user(
        "registrant contact_user",
        entry_config.contact_user.as_deref(),
    )?;
    warn_contact_wins(&entry);

    // IMS AKAv1-MD5 (3GPP TS 33.203): attach the USIM secrets so the 401 runs
    // through Milenage instead of password digest.
    if entry_config
        .auth
        .as_deref()
        .is_some_and(|mode| mode.eq_ignore_ascii_case("aka"))
    {
        let aka_config = entry_config
            .aka
            .as_ref()
            .ok_or_else(|| "auth: aka requires an `aka:` block".to_string())?;
        let credentials = aka::AkaCredentials::from_hex(
            &aka_config.k,
            aka_config.op.as_deref(),
            aka_config.opc.as_deref(),
            &aka_config.amf,
        )
        .map_err(|error| format!("invalid AKA credentials: {error}"))?;
        let initial_sqn = match crate::ipsec::milenage::hex_to_bytes(&aka_config.sqn) {
            Some(bytes) if bytes.len() == 6 => {
                let mut sqn = [0u8; 6];
                sqn.copy_from_slice(&bytes);
                sqn
            }
            _ => return Err("sqn must be 12 hex chars".to_string()),
        };
        entry = entry.with_aka(credentials, initial_sqn);
    }

    // IPsec sec-agree (UE side) — only meaningful alongside auth: aka.
    if let Some(ipsec_config) = &entry_config.ipsec {
        if entry.auth_mode != AuthMode::Aka {
            return Err("registrant ipsec requires auth: aka".to_string());
        }
        let aalg = IntegrityAlgorithm::from_sec_agree_name(ipsec_config.alg_token())
            .ok_or_else(|| format!("unknown ipsec alg {}", ipsec_config.alg_token()))?;
        let ealg = EncryptionAlgorithm::from_sec_agree_name(ipsec_config.ealg_token())
            .ok_or_else(|| format!("unknown ipsec ealg {}", ipsec_config.ealg_token()))?;
        let mut ue_ipsec = UeIpsec::new(ipsec_config.ue_port_c, ipsec_config.ue_port_s, aalg, ealg);
        if let Some(offer) = &ipsec_config.offer {
            if ipsec_config.alg.is_some() || ipsec_config.ealg.is_some() {
                return Err(
                    "registrant ipsec: `offer` names the algorithms offered; drop `alg` / `ealg`"
                        .to_string(),
                );
            }
            let pairs: Vec<(&str, &str)> = offer
                .iter()
                .map(|pair| (pair.alg.as_str(), pair.ealg.as_str()))
                .collect();
            ue_ipsec = ue_ipsec.with_offer(super::ipsec_offer::parse_ipsec_offer(&pairs)?);
        }
        entry = entry.with_ipsec(ue_ipsec);
    }

    // IMS Contact feature tags (instance ID + MMTel/video/SMS).
    if let Some(ims_config) = &entry_config.ims {
        entry = entry.with_ims_contact(ImsContactParams::from_features(
            ims_config.imei.clone(),
            &ims_config.features,
        )?);
    }

    if let Some(register) = &entry_config.register {
        let body = match (&register.content_type, &register.body) {
            (Some(content_type), Some(body)) => {
                Some((content_type.clone(), body.clone().into_bytes()))
            }
            (None, None) => None,
            _ => return Err("register needs content_type and body together".to_string()),
        };
        let headers = register
            .headers
            .iter()
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect();
        entry = entry.with_register_extras(RegisterExtras::new(body, headers)?);
    }

    if let Some(local_addr) = entry_config.local_addr {
        if !matches!(transport_type, Transport::Udp | Transport::Tcp) {
            return Err(format!(
                "local_addr needs transport udp or tcp, not {transport_type}"
            ));
        }
        entry = entry.with_local_addr(local_addr);
    } else if entry_config.require_local_addr {
        entry = entry.requiring_local_addr();
    }
    if let Some(pair) = entry_config.refresh_window {
        entry = entry.with_refresh_window(RefreshWindow::from_pair(pair)?);
    }

    Ok(entry)
}

/// `contact` and `contact_user` together: the whole `contact` is used as
/// given and `contact_user` is ignored. Said once, when the entry is built.
pub fn warn_contact_wins(entry: &RegistrantEntry) {
    if let (Some(contact), Some(user)) = (&entry.contact_uri, &entry.contact_user) {
        tracing::warn!(
            aor = %entry.aor, %contact, contact_user = %user,
            "registrant sets both contact and contact_user: contact is used as given, \
             contact_user is ignored"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registrant_config(yaml: &str) -> RegistrantYamlConfig {
        serde_saphyr::from_str(yaml).expect("a registrant block")
    }

    const UE_YAML: &str = concat!(
        "entries:\n",
        "  - aor: \"sip:001010000000001@ims.mnc01.mcc001.3gppnetwork.org\"\n",
        "    registrar: \"sip:198.51.100.10:5060\"\n",
        "    user: \"001010000000001@ims.mnc01.mcc001.3gppnetwork.org\"\n",
        "    auth: aka\n",
        "    aka:\n",
        "      k: \"465b5ce8b199b49faa5f0a2ee238a6bc\"\n",
        "      opc: \"cd63cb71954a9f4e48a5994e37a02baf\"\n",
        "    ipsec:\n",
        "      ue_port_c: 6100\n",
        "      ue_port_s: 6101\n",
        "    ims:\n",
        "      imei: \"01234567-000001-0\"\n",
        "      features: [mmtel, smsip]\n",
        "    local_addr: \"192.0.2.77\"\n",
        "    refresh_window: [0.4, 0.6]\n",
    );

    const TRUNK_YAML: &str = concat!(
        "entries:\n",
        "  - aor: \"sip:+15550100100@carrier.example\"\n",
        "    registrar: \"sip:198.51.100.10:5060\"\n",
        "    user: \"account-7\"\n",
        "    password: \"secret\"\n",
    );

    #[test]
    fn a_yaml_contact_user_reaches_the_entry_and_a_bad_one_is_refused() {
        let numbered =
            registrant_config(&format!("{TRUNK_YAML}    contact_user: \"+15550100100\"\n"));
        let entry = entry_from_config(&numbered.entries[0], &numbered).expect("valid");
        assert_eq!(entry.generated_contact_user(), "+15550100100");

        let plain = registrant_config(TRUNK_YAML);
        let entry = entry_from_config(&plain.entries[0], &plain).expect("valid");
        assert_eq!(entry.generated_contact_user(), "account-7");

        let bad = registrant_config(&format!("{TRUNK_YAML}    contact_user: \"a@b\"\n"));
        let error = entry_from_config(&bad.entries[0], &bad).expect_err("refused");
        assert!(error.contains("contact_user"), "{error}");
    }

    #[test]
    fn a_ue_entry_carries_its_address_window_and_ipsec() {
        let config = registrant_config(UE_YAML);
        let entry = entry_from_config(&config.entries[0], &config).expect("a valid entry");
        assert_eq!(entry.local_addr, Some("192.0.2.77".parse().expect("ip")));
        assert!(entry.require_local_addr);
        assert_eq!(
            entry.refresh_window,
            Some(RefreshWindow::new(0.4, 0.6).expect("window"))
        );
        assert_eq!(entry.auth_mode, AuthMode::Aka);
        assert_eq!(
            entry.ue_ipsec.as_ref().map(|ipsec| ipsec.ue_port_c),
            Some(6100)
        );
        assert!(entry
            .ims_contact
            .as_ref()
            .is_some_and(|ims| ims.mmtel && ims.smsip));
    }

    #[test]
    fn an_entry_without_an_address_keeps_the_process_address() {
        let config = registrant_config(concat!(
            "entries:\n",
            "  - aor: \"sip:trunk@carrier.example\"\n",
            "    registrar: \"sip:198.51.100.20:5060\"\n",
            "    user: \"trunk\"\n",
            "    password: \"secret\"\n",
        ));
        let entry = entry_from_config(&config.entries[0], &config).expect("a valid entry");
        assert_eq!(entry.local_addr, None);
        assert!(!entry.require_local_addr);
        assert_eq!(entry.refresh_window, None);
        assert_eq!(entry.auth_mode, AuthMode::Digest);
    }

    #[test]
    fn require_local_addr_without_one_is_a_promise() {
        let config = registrant_config(concat!(
            "entries:\n",
            "  - aor: \"sip:ue@ims.mnc01.mcc001.3gppnetwork.org\"\n",
            "    registrar: \"sip:198.51.100.10:5060\"\n",
            "    user: \"ue\"\n",
            "    require_local_addr: true\n",
        ));
        let entry = entry_from_config(&config.entries[0], &config).expect("a valid entry");
        assert_eq!(entry.local_addr, None);
        assert!(entry.require_local_addr);
    }

    #[test]
    fn a_local_addr_on_tls_is_refused_and_on_tcp_accepted() {
        let entry_on = |transport: &str| {
            let config = registrant_config(&format!(
                concat!(
                    "entries:\n",
                    "  - aor: \"sip:trunk@carrier.example\"\n",
                    "    registrar: \"sip:198.51.100.20:5060\"\n",
                    "    user: \"trunk\"\n",
                    "    transport: {}\n",
                    "    local_addr: \"192.0.2.77\"\n",
                ),
                transport
            ));
            entry_from_config(&config.entries[0], &config)
        };
        let error = entry_on("tls").expect_err("refused");
        assert!(error.contains("udp or tcp"), "{error}");
        let entry = entry_on("tcp").expect("a TCP entry on its own address");
        assert_eq!(entry.transport, Transport::Tcp);
        assert_eq!(entry.local_addr, Some("192.0.2.77".parse().unwrap()));
    }

    fn trunk_yaml(extra: &str) -> String {
        format!(
            concat!(
                "entries:\n",
                "  - aor: \"sip:trunk@carrier.example\"\n",
                "    registrar: \"sip:198.51.100.20:5060\"\n",
                "    user: \"trunk\"\n",
                "{}",
            ),
            extra
        )
    }

    #[test]
    fn an_mcptt_entry_carries_its_register_body_and_headers() {
        let config = registrant_config(&trunk_yaml(concat!(
            "    ims:\n",
            "      features: [mcptt]\n",
            "    register:\n",
            "      content_type: \"application/vnd.3gpp.mcptt-info+xml\"\n",
            "      body: \"<mcpttinfo/>\"\n",
            "      headers:\n",
            "        P-Preferred-Service: \"urn:urn-7:3gpp-service.ims.icsi.mcptt\"\n",
        )));
        let entry = entry_from_config(&config.entries[0], &config).expect("a valid entry");
        assert!(entry.ims_contact.as_ref().is_some_and(|ims| ims.mcptt));
        let extras = entry.register_extras.expect("register extras");
        assert_eq!(
            extras.body,
            Some((
                "application/vnd.3gpp.mcptt-info+xml".to_string(),
                b"<mcpttinfo/>".to_vec()
            ))
        );
        assert_eq!(extras.headers.len(), 1);
    }

    #[test]
    fn a_register_block_naming_an_owned_header_or_half_a_body_is_refused() {
        let owned = registrant_config(&trunk_yaml(concat!(
            "    register:\n",
            "      headers:\n",
            "        Contact: \"<sip:x@192.0.2.1>\"\n",
        )));
        assert!(entry_from_config(&owned.entries[0], &owned).is_err());
        let half = registrant_config(&trunk_yaml(concat!(
            "    register:\n",
            "      body: \"x\"\n",
        )));
        assert!(entry_from_config(&half.entries[0], &half).is_err());
        let unknown = registrant_config(&trunk_yaml(concat!(
            "    ims:\n",
            "      features: [mcptx]\n",
        )));
        assert!(entry_from_config(&unknown.entries[0], &unknown).is_err());
    }

    #[test]
    fn a_bad_refresh_window_is_refused() {
        let config = registrant_config(concat!(
            "entries:\n",
            "  - aor: \"sip:trunk@carrier.example\"\n",
            "    registrar: \"sip:198.51.100.20:5060\"\n",
            "    user: \"trunk\"\n",
            "    refresh_window: [0.9, 0.2]\n",
        ));
        assert!(entry_from_config(&config.entries[0], &config).is_err());
    }

    fn ue_with_ipsec_block(block: &str) -> RegistrantYamlConfig {
        registrant_config(&format!(
            concat!(
                "entries:\n",
                "  - aor: \"sip:001010000000001@ims.mnc01.mcc001.3gppnetwork.org\"\n",
                "    registrar: \"sip:198.51.100.10:5060\"\n",
                "    user: \"001010000000001@ims.mnc01.mcc001.3gppnetwork.org\"\n",
                "    auth: aka\n",
                "    aka:\n",
                "      k: \"465b5ce8b199b49faa5f0a2ee238a6bc\"\n",
                "      opc: \"cd63cb71954a9f4e48a5994e37a02baf\"\n",
                "    ipsec:\n",
                "      ue_port_c: 6100\n",
                "      ue_port_s: 6101\n",
                "{}",
            ),
            block
        ))
    }

    fn security_client_of(config: &RegistrantYamlConfig) -> Result<String, String> {
        let entry = entry_from_config(&config.entries[0], config)?;
        let ipsec = entry.ue_ipsec.expect("an ipsec entry");
        Ok(crate::ipsec::ue::build_security_client(&ipsec.offer()))
    }

    #[test]
    fn a_yaml_offer_is_the_security_client_it_names() {
        let one = ue_with_ipsec_block(concat!(
            "      offer:\n",
            "        - { alg: hmac-sha-1-96, ealg: aes-cbc }\n",
        ));
        assert_eq!(
            security_client_of(&one).expect("valid"),
            "ipsec-3gpp;prot=esp;mod=trans;spi-c=0;spi-s=0;port-c=6100;port-s=6101;alg=hmac-sha-1-96;ealg=aes-cbc"
        );
        let two = ue_with_ipsec_block(concat!(
            "      offer:\n",
            "        - { alg: hmac-md5-96 }\n",
            "        - { alg: hmac-sha-1-96, ealg: aes-cbc }\n",
        ));
        let header = security_client_of(&two).expect("valid");
        let mechanisms: Vec<&str> = header.split(", ").collect();
        assert_eq!(mechanisms.len(), 2);
        assert!(mechanisms[0].ends_with("alg=hmac-md5-96;ealg=null"));
        assert!(mechanisms[1].ends_with("alg=hmac-sha-1-96;ealg=aes-cbc"));
    }

    #[test]
    fn without_an_offer_the_default_two_mechanisms_go_out() {
        let header = security_client_of(&ue_with_ipsec_block("")).expect("valid");
        assert_eq!(header.split(", ").count(), 2);
        assert!(header.contains("alg=hmac-sha-1-96;ealg=null"));
        assert!(header.contains("alg=hmac-md5-96;ealg=null"));
    }

    #[test]
    fn a_bad_yaml_offer_is_refused() {
        for (block, needle) in [
            ("      offer: []\n", "at least one"),
            (
                "      offer:\n        - { alg: hmac-sha-9-9 }\n",
                "hmac-sha-9-9",
            ),
            (
                "      offer:\n        - { alg: hmac-sha-1-96, ealg: rot13 }\n",
                "rot13",
            ),
            (
                "      alg: hmac-md5-96\n      offer:\n        - { alg: hmac-sha-1-96 }\n",
                "drop `alg`",
            ),
            (
                "      ealg: aes-cbc\n      offer:\n        - { alg: hmac-sha-1-96 }\n",
                "drop `alg`",
            ),
        ] {
            let error = security_client_of(&ue_with_ipsec_block(block)).expect_err(block);
            assert!(error.contains(needle), "{block}: {error}");
        }
    }

    #[test]
    fn ipsec_without_aka_is_refused() {
        let config = registrant_config(concat!(
            "entries:\n",
            "  - aor: \"sip:trunk@carrier.example\"\n",
            "    registrar: \"sip:198.51.100.20:5060\"\n",
            "    user: \"trunk\"\n",
            "    ipsec:\n",
            "      ue_port_c: 6100\n",
            "      ue_port_s: 6101\n",
        ));
        let error = entry_from_config(&config.entries[0], &config).expect_err("refused");
        assert!(error.contains("aka"), "{error}");
    }
}
