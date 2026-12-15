//! AVPs used by TS 29.273 clauses 7–9, including members of reused groups.
//! Codes and types follow the defining specifications. TS 29.273 overrides
//! Mobile-Node-Identifier to OctetString and requires M for AVPs 1501/1502.
use super::{AvpDef, AvpType};
pub(super) struct Entry {
    pub definition: AvpDef,
    pub mandatory: bool,
}
const fn entry(
    vendor_id: u32,
    code: u32,
    name: &'static str,
    data_type: AvpType,
    mandatory: bool,
) -> Entry {
    Entry {
        definition: AvpDef {
            code,
            vendor_id,
            name,
            data_type,
        },
        mandatory,
    }
}
pub(super) static ENTRIES: &[Entry] = &[
    entry(0, 24, "State", AvpType::OctetString, true),
    entry(0, 124, "MIP6-Feature-Vector", AvpType::Unsigned64, true),
    entry(0, 125, "MIP6-Home-Link-Prefix", AvpType::OctetString, true),
    entry(0, 126, "Operator-Name", AvpType::OctetString, true),
    entry(0, 127, "Location-Information", AvpType::OctetString, true),
    entry(0, 128, "Location-Data", AvpType::OctetString, true),
    entry(0, 274, "Auth-Request-Type", AvpType::Enumerated, true),
    entry(0, 292, "Redirect-Host", AvpType::UTF8String, true),
    entry(0, 301, "DRMP", AvpType::Enumerated, false),
    entry(0, 334, "MIP-Home-Agent-Address", AvpType::Address, true),
    entry(0, 343, "MIP-Session-Key", AvpType::OctetString, true),
    entry(0, 348, "MIP-Home-Agent-Host", AvpType::Grouped, true),
    entry(0, 462, "EAP-Payload", AvpType::OctetString, true),
    entry(0, 463, "EAP-Reissued-Payload", AvpType::OctetString, true),
    entry(0, 464, "EAP-Master-Session-Key", AvpType::OctetString, true),
    entry(0, 486, "MIP6-Agent-Info", AvpType::Grouped, true),
    entry(0, 487, "MIP-Careof-Address", AvpType::Address, true),
    entry(0, 491, "MIP-MN-HA-SPI", AvpType::Unsigned32, true),
    entry(0, 493, "Service-Selection", AvpType::UTF8String, true),
    entry(0, 506, "Mobile-Node-Identifier", AvpType::OctetString, true),
    entry(0, 508, "QoS-Resources", AvpType::Grouped, true),
    entry(0, 509, "Filter-Rule", AvpType::Grouped, true),
    entry(0, 510, "Filter-Rule-Precedence", AvpType::Unsigned32, true),
    entry(0, 511, "Classifier", AvpType::Grouped, true),
    entry(0, 512, "Classifier-ID", AvpType::OctetString, true),
    entry(0, 513, "Protocol", AvpType::Enumerated, true),
    entry(0, 514, "Direction", AvpType::Enumerated, true),
    entry(0, 515, "From-Spec", AvpType::Grouped, true),
    entry(0, 516, "To-Spec", AvpType::Grouped, true),
    entry(0, 517, "Negated", AvpType::Enumerated, true),
    entry(0, 518, "IP-Address", AvpType::Address, true),
    entry(0, 519, "IP-Address-Range", AvpType::Grouped, true),
    entry(0, 520, "IP-Address-Start", AvpType::Address, true),
    entry(0, 521, "IP-Address-End", AvpType::Address, true),
    entry(0, 522, "IP-Address-Mask", AvpType::Grouped, true),
    entry(0, 523, "IP-Bit-Mask-Width", AvpType::Unsigned32, true),
    entry(0, 524, "MAC-Address", AvpType::OctetString, true),
    entry(0, 525, "MAC-Address-Mask", AvpType::Grouped, true),
    entry(
        0,
        526,
        "MAC-Address-Mask-Pattern",
        AvpType::OctetString,
        true,
    ),
    entry(0, 527, "EUI64-Address", AvpType::OctetString, true),
    entry(0, 528, "EUI64-Address-Mask", AvpType::Grouped, true),
    entry(
        0,
        529,
        "EUI64-Address-Mask-Pattern",
        AvpType::OctetString,
        true,
    ),
    entry(0, 530, "Port", AvpType::Integer32, true),
    entry(0, 531, "Port-Range", AvpType::Grouped, true),
    entry(0, 532, "Port-Start", AvpType::Integer32, true),
    entry(0, 533, "Port-End", AvpType::Integer32, true),
    entry(0, 534, "Use-Assigned-Address", AvpType::Enumerated, true),
    entry(0, 535, "Diffserv-Code-Point", AvpType::Enumerated, true),
    entry(0, 536, "Fragmentation-Flag", AvpType::Enumerated, true),
    entry(0, 537, "IP-Option", AvpType::Grouped, true),
    entry(0, 538, "IP-Option-Type", AvpType::Enumerated, true),
    entry(0, 539, "IP-Option-Value", AvpType::OctetString, true),
    entry(0, 540, "TCP-Option", AvpType::Grouped, true),
    entry(0, 541, "TCP-Option-Type", AvpType::Enumerated, true),
    entry(0, 542, "TCP-Option-Value", AvpType::OctetString, true),
    entry(0, 543, "TCP-Flags", AvpType::Grouped, true),
    entry(0, 544, "TCP-Flag-Type", AvpType::Unsigned32, true),
    entry(0, 545, "ICMP-Type", AvpType::Grouped, true),
    entry(0, 546, "ICMP-Type-Number", AvpType::Enumerated, true),
    entry(0, 547, "ICMP-Code", AvpType::Enumerated, true),
    entry(0, 548, "ETH-Option", AvpType::Grouped, true),
    entry(0, 549, "ETH-Proto-Type", AvpType::Grouped, true),
    entry(0, 550, "ETH-Ether-Type", AvpType::OctetString, true),
    entry(0, 551, "ETH-SAP", AvpType::OctetString, true),
    entry(0, 552, "VLAN-ID-Range", AvpType::Grouped, true),
    entry(0, 553, "S-VID-Start", AvpType::Unsigned32, true),
    entry(0, 554, "S-VID-End", AvpType::Unsigned32, true),
    entry(0, 555, "C-VID-Start", AvpType::Unsigned32, true),
    entry(0, 556, "C-VID-End", AvpType::Unsigned32, true),
    entry(0, 557, "User-Priority-Range", AvpType::Grouped, true),
    entry(0, 558, "Low-User-Priority", AvpType::Unsigned32, true),
    entry(0, 559, "High-User-Priority", AvpType::Unsigned32, true),
    entry(0, 560, "Time-Of-Day-Condition", AvpType::Grouped, true),
    entry(0, 561, "Time-Of-Day-Start", AvpType::Unsigned32, true),
    entry(0, 562, "Time-Of-Day-End", AvpType::Unsigned32, true),
    entry(0, 563, "Day-Of-Week-Mask", AvpType::Enumerated, true),
    entry(0, 564, "Day-Of-Month-Mask", AvpType::Enumerated, true),
    entry(0, 565, "Month-Of-Year-Mask", AvpType::Enumerated, true),
    entry(0, 566, "Absolute-Start-Time", AvpType::Time, true),
    entry(0, 568, "Absolute-End-Time", AvpType::Time, true),
    entry(0, 570, "Timezone-Flag", AvpType::Enumerated, true),
    entry(0, 572, "Treatment-Action", AvpType::Enumerated, true),
    entry(0, 573, "QoS-Profile-Id", AvpType::Unsigned32, true),
    entry(0, 574, "QoS-Profile-Template", AvpType::Grouped, true),
    entry(0, 575, "QoS-Semantics", AvpType::Enumerated, true),
    entry(0, 576, "QoS-Parameters", AvpType::Grouped, true),
    entry(0, 577, "Excess-Treatment", AvpType::Grouped, true),
    entry(0, 578, "QoS-Capability", AvpType::Grouped, true),
    entry(0, 648, "OC-Peer-Algo", AvpType::Unsigned64, false),
    entry(0, 649, "SourceID", AvpType::DiameterIdentity, false),
    entry(0, 650, "Load", AvpType::Grouped, false),
    entry(0, 651, "Load-Type", AvpType::Enumerated, false),
    entry(0, 652, "Load-Value", AvpType::Unsigned64, false),
    entry(
        10415,
        318,
        "3GPP-AAA-Server-Name",
        AvpType::DiameterIdentity,
        true,
    ),
    entry(10415, 1423, "Context-Identifier", AvpType::Unsigned32, true),
    entry(10415, 1427, "APN-OI-Replacement", AvpType::UTF8String, true),
    entry(10415, 1430, "APN-Configuration", AvpType::Grouped, true),
    entry(
        10415,
        1431,
        "EPS-Subscribed-QoS-Profile",
        AvpType::Grouped,
        true,
    ),
    entry(
        10415,
        1432,
        "VPLMN-Dynamic-Address-Allowed",
        AvpType::Enumerated,
        true,
    ),
    entry(10415, 1435, "AMBR", AvpType::Grouped, true),
    entry(
        10415,
        1438,
        "PDN-GW-Allocation-Type",
        AvpType::Enumerated,
        true,
    ),
    entry(
        10415,
        1452,
        "Trace-Collection-Entity",
        AvpType::Address,
        true,
    ),
    entry(10415, 1456, "PDN-Type", AvpType::Enumerated, true),
    entry(10415, 1458, "Trace-Data", AvpType::Grouped, true),
    entry(10415, 1459, "Trace-Reference", AvpType::OctetString, true),
    entry(10415, 1462, "Trace-Depth", AvpType::Enumerated, true),
    entry(
        10415,
        1463,
        "Trace-NE-Type-List",
        AvpType::OctetString,
        true,
    ),
    entry(
        10415,
        1464,
        "Trace-Interface-List",
        AvpType::OctetString,
        true,
    ),
    entry(10415, 1465, "Trace-Event-List", AvpType::OctetString, true),
    entry(10415, 1466, "OMC-Id", AvpType::OctetString, true),
    entry(10415, 1472, "Specific-APN-Info", AvpType::Grouped, true),
    entry(10415, 1500, "Non-3GPP-User-Data", AvpType::Grouped, true),
    entry(10415, 1501, "Non-3GPP-IP-Access", AvpType::Enumerated, true),
    entry(
        10415,
        1502,
        "Non-3GPP-IP-Access-APN",
        AvpType::Enumerated,
        true,
    ),
    entry(10415, 1503, "AN-Trusted", AvpType::Enumerated, false),
    entry(10415, 1504, "ANID", AvpType::UTF8String, true),
    entry(10415, 1505, "Trace-Info", AvpType::Grouped, false),
    entry(10415, 1508, "PPR-Flags", AvpType::Unsigned32, false),
    entry(10415, 1509, "WLAN-Identifier", AvpType::Grouped, false),
    entry(10415, 1510, "TWAN-Access-Info", AvpType::Grouped, false),
    entry(
        10415,
        1511,
        "Access-Authorization-Flags",
        AvpType::Unsigned32,
        false,
    ),
    entry(
        10415,
        1512,
        "TWAN-Default-APN-Context-Id",
        AvpType::Unsigned32,
        false,
    ),
    entry(
        10415,
        1518,
        "AAA-Failure-Indication",
        AvpType::Unsigned32,
        false,
    ),
    entry(10415, 1522, "RAR-Flags", AvpType::Unsigned32, false),
    entry(10415, 1523, "DER-S6b-Flags", AvpType::Unsigned32, false),
    entry(10415, 1524, "SSID", AvpType::UTF8String, true),
    entry(10415, 1525, "HESSID", AvpType::UTF8String, true),
    entry(10415, 1526, "Access-Network-Info", AvpType::Grouped, false),
    entry(
        10415,
        1536,
        "Origination-Time-Stamp",
        AvpType::Unsigned64,
        false,
    ),
    entry(10415, 1537, "Maximum-Wait-Time", AvpType::Unsigned32, false),
    entry(
        10415,
        1538,
        "Emergency-Services",
        AvpType::Unsigned32,
        false,
    ),
    entry(10415, 1539, "AAR-Flags", AvpType::Unsigned32, false),
    entry(10415, 1541, "ERP-Authorization", AvpType::Unsigned32, false),
    entry(
        10415,
        1542,
        "High-Priority-Access-Info",
        AvpType::Unsigned32,
        false,
    ),
    entry(
        10415,
        1602,
        "E-UTRAN-Cell-Global-Identity",
        AvpType::OctetString,
        false,
    ),
    entry(
        10415,
        1603,
        "Tracking-Area-Identity",
        AvpType::OctetString,
        false,
    ),
    entry(
        10415,
        1604,
        "Cell-Global-Identity",
        AvpType::OctetString,
        false,
    ),
    entry(
        10415,
        1605,
        "Routing-Area-Identity",
        AvpType::OctetString,
        false,
    ),
    entry(
        10415,
        1606,
        "Location-Area-Identity",
        AvpType::OctetString,
        false,
    ),
    entry(10415, 1612, "Active-APN", AvpType::Grouped, false),
    entry(10415, 1613, "SIPTO-Permission", AvpType::Enumerated, false),
    entry(10415, 1616, "MPS-Priority", AvpType::Unsigned32, false),
    entry(10415, 1618, "LIPA-Permission", AvpType::Enumerated, false),
    entry(10415, 1622, "MDT-Configuration", AvpType::Grouped, false),
    entry(10415, 1623, "Job-Type", AvpType::Enumerated, false),
    entry(10415, 1624, "Area-Scope", AvpType::Grouped, false),
    entry(
        10415,
        1625,
        "List-Of-Measurements",
        AvpType::Unsigned32,
        false,
    ),
    entry(10415, 1626, "Reporting-Trigger", AvpType::Unsigned32, false),
    entry(10415, 1627, "Report-Interval", AvpType::Enumerated, false),
    entry(10415, 1628, "Report-Amount", AvpType::Enumerated, false),
    entry(
        10415,
        1629,
        "Event-Threshold-RSRP",
        AvpType::Unsigned32,
        false,
    ),
    entry(
        10415,
        1630,
        "Event-Threshold-RSRQ",
        AvpType::Unsigned32,
        false,
    ),
    entry(10415, 1631, "Logging-Interval", AvpType::Enumerated, false),
    entry(10415, 1632, "Logging-Duration", AvpType::Enumerated, false),
    entry(10415, 1642, "Time-Zone", AvpType::UTF8String, false),
    entry(10415, 1649, "Local-Time-Zone", AvpType::Grouped, false),
    entry(
        10415,
        1650,
        "Daylight-Saving-Time",
        AvpType::Enumerated,
        false,
    ),
    entry(
        10415,
        1655,
        "Measurement-Period-LTE",
        AvpType::Enumerated,
        false,
    ),
    entry(
        10415,
        1656,
        "Measurement-Period-UMTS",
        AvpType::Enumerated,
        false,
    ),
    entry(
        10415,
        1657,
        "Collection-Period-RRM-LTE",
        AvpType::Enumerated,
        false,
    ),
    entry(
        10415,
        1658,
        "Collection-Period-RRM-UMTS",
        AvpType::Enumerated,
        false,
    ),
    entry(
        10415,
        1659,
        "Positioning-Method",
        AvpType::OctetString,
        false,
    ),
    entry(
        10415,
        1660,
        "Measurement-Quantity",
        AvpType::OctetString,
        false,
    ),
    entry(
        10415,
        1661,
        "Event-Threshold-Event-1F",
        AvpType::Integer32,
        false,
    ),
    entry(
        10415,
        1662,
        "Event-Threshold-Event-1I",
        AvpType::Integer32,
        false,
    ),
    entry(
        10415,
        1663,
        "Restoration-Priority",
        AvpType::Unsigned32,
        false,
    ),
    entry(
        10415,
        1665,
        "SIPTO-Local-Network-Permission",
        AvpType::Enumerated,
        false,
    ),
    entry(10415, 1667, "WLAN-offloadability", AvpType::Grouped, false),
    entry(
        10415,
        1668,
        "WLAN-offloadability-EUTRAN",
        AvpType::Unsigned32,
        false,
    ),
    entry(
        10415,
        1669,
        "WLAN-offloadability-UTRAN",
        AvpType::Unsigned32,
        false,
    ),
    entry(
        10415,
        1671,
        "MDT-Allowed-PLMN-Id",
        AvpType::OctetString,
        false,
    ),
    entry(10415, 1680, "UE-Usage-Type", AvpType::Unsigned32, false),
    entry(
        10415,
        1681,
        "Non-IP-PDN-Type-Indicator",
        AvpType::Enumerated,
        false,
    ),
    entry(
        10415,
        1682,
        "Non-IP-Data-Delivery-Mechanism",
        AvpType::Enumerated,
        false,
    ),
    entry(10415, 1684, "SCEF-Realm", AvpType::DiameterIdentity, false),
    entry(
        10415,
        1686,
        "Preferred-Data-Mode",
        AvpType::Unsigned32,
        false,
    ),
    entry(10415, 1687, "Emergency-Info", AvpType::Grouped, false),
    entry(
        10415,
        1690,
        "PDN-Connection-Continuity",
        AvpType::Enumerated,
        false,
    ),
    entry(10415, 1694, "MBSFN-Area", AvpType::Grouped, false),
    entry(10415, 1695, "MBSFN-Area-ID", AvpType::Unsigned32, false),
    entry(10415, 1696, "Carrier-Frequency", AvpType::Unsigned32, false),
    entry(10415, 1697, "RDS-Indicator", AvpType::Enumerated, false),
    entry(
        10415,
        1704,
        "Core-Network-Restrictions",
        AvpType::Unsigned32,
        false,
    ),
    entry(
        10415,
        1706,
        "Interworking-5GS-Indicator",
        AvpType::Enumerated,
        false,
    ),
    entry(10415, 2067, "SGW-Address", AvpType::Address, true),
    entry(10415, 2716, "BSSID", AvpType::UTF8String, true),
    entry(10415, 3125, "SCEF-ID", AvpType::DiameterIdentity, true),
    entry(13019, 302, "Logical-Access-ID", AvpType::OctetString, false),
];
pub(super) fn lookup(code: u32, vendor: u32) -> Option<&'static Entry> {
    ENTRIES
        .binary_search_by_key(&(vendor, code), |e| {
            (e.definition.vendor_id, e.definition.code)
        })
        .ok()
        .map(|i| &ENTRIES[i])
}
pub(super) fn definitions() -> impl Iterator<Item = &'static AvpDef> {
    ENTRIES.iter().map(|e| &e.definition)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn non3gpp_definitions_are_unique_sorted_and_resolve_by_name_and_code() {
        let mut previous = None;
        for entry in ENTRIES {
            let def = &entry.definition;
            let key = (def.vendor_id, def.code);
            assert!(previous.is_none_or(|p| p < key), "{}", def.name);
            previous = Some(key);
            assert!(
                !super::super::AVP_TABLE
                    .iter()
                    .any(|d| (d.vendor_id, d.code) == key),
                "{}",
                def.name
            );
            assert!(
                super::super::policy::lookup(def.code, def.vendor_id).is_none(),
                "{}",
                def.name
            );
            let by_name = super::super::lookup_by_name(def.name).unwrap();
            assert_eq!((by_name.vendor_id, by_name.code), key);
            assert_eq!(
                super::super::lookup_avp(def.code, def.vendor_id)
                    .unwrap()
                    .name,
                def.name
            );
            assert_eq!(
                super::super::avp_is_mandatory(def.code, def.vendor_id),
                entry.mandatory
            );
        }
        assert_eq!(
            super::super::lookup_avp(274, 0).unwrap().name,
            "Auth-Request-Type"
        );
        assert_eq!(
            super::super::lookup_avp(276, 0).unwrap().name,
            "Auth-Grace-Period"
        );
    }

    #[test]
    fn non3gpp_spec_flags_and_types_override_older_dictionary_defaults() {
        for (code, vendor, kind, mandatory) in [
            (1500, 10415, AvpType::Grouped, true),
            (1501, 10415, AvpType::Enumerated, true),
            (1502, 10415, AvpType::Enumerated, true),
            (1503, 10415, AvpType::Enumerated, false),
            (1505, 10415, AvpType::Grouped, false),
            (1518, 10415, AvpType::Unsigned32, false),
            (1536, 10415, AvpType::Unsigned64, false),
            (1538, 10415, AvpType::Unsigned32, false),
            (1680, 10415, AvpType::Unsigned32, false),
            (1704, 10415, AvpType::Unsigned32, false),
            (506, 0, AvpType::OctetString, true),
            (334, 0, AvpType::Address, true),
            (124, 0, AvpType::Unsigned64, true),
        ] {
            let entry = lookup(code, vendor).unwrap();
            assert_eq!(entry.definition.data_type, kind, "{code}");
            assert_eq!(entry.mandatory, mandatory, "{code}");
        }
    }
}
