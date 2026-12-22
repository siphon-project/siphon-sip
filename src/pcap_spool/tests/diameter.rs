//! Diameter in a call's capture: bound by Session-Id, framed as its
//! connection, secrets zeroed, bindings gone with the capture.

use super::*;
use crate::diameter::codec::{
    encode_avp_grouped_3gpp, encode_avp_octet_3gpp, encode_avp_u32, encode_avp_utf8,
    encode_diameter_message, FLAG_REQUEST,
};
use crate::diameter::wire::Endpoints;

const SESSION: &str = "pcscf.ims.mnc001.mcc001.3gppnetwork.org;1;42";
const RX: u32 = 16_777_236;
const CX: u32 = 16_777_216;
const XRES: [u8; 8] = [0x5e; 8];

fn tcp_endpoints() -> Endpoints {
    Endpoints {
        local: address("192.0.2.1:40000"),
        remote: address("192.0.2.20:3868"),
        sctp: false,
    }
}

/// An AAR (R|P) or AAA of `session`.
fn rx_message(session: &str, request: bool) -> Vec<u8> {
    let mut avps = encode_avp_utf8(263, session);
    avps.extend_from_slice(&encode_avp_u32(258, RX));
    avps.extend_from_slice(&encode_avp_utf8(
        264,
        "pcscf.ims.mnc001.mcc001.3gppnetwork.org",
    ));
    if !request {
        avps.extend_from_slice(&encode_avp_u32(268, 2001));
    }
    let flags = if request { FLAG_REQUEST | 0x40 } else { 0x40 };
    encode_diameter_message(flags, 265, RX, 7, 9, &avps)
}

/// A Cx MAA of `session` carrying an AKA vector with XRES in it.
fn maa(session: &str) -> Vec<u8> {
    let mut item = encode_avp_octet_3gpp(609, &[0xaa; 32]);
    item.extend_from_slice(&encode_avp_octet_3gpp(610, &XRES));
    let mut avps = encode_avp_utf8(263, session);
    avps.extend_from_slice(&encode_avp_u32(268, 2001));
    avps.extend_from_slice(&encode_avp_grouped_3gpp(612, &item));
    encode_diameter_message(0x40, 303, CX, 11, 12, &avps)
}

fn begin(spool: &Spool) {
    spool
        .begin(CaptureMode::B2bua, CALL_ID, None)
        .expect("begins");
    feed_in(spool, CALL_ID, &invite(CALL_ID));
}

fn finish(spool: &Spool, directory: &Path) -> PathBuf {
    assert!(spool.end(CALL_ID));
    spool.flush();
    let mut files = files_with_extension(directory, "pcap");
    assert_eq!(files.len(), 1, "{files:?}");
    files.remove(0)
}

fn payload_contains(packets: &[Vec<u8>], needle: &[u8]) -> bool {
    packets
        .iter()
        .any(|packet| packet.windows(needle.len()).any(|window| window == needle))
}

#[test]
fn a_bound_session_lands_in_the_call_file_and_an_unbound_one_does_not() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path());
    begin(&spool);
    assert!(spool.bind_diameter(SESSION, CALL_ID));
    spool.record_diameter(true, &tcp_endpoints(), &rx_message(SESSION, true));
    spool.record_diameter(false, &tcp_endpoints(), &rx_message(SESSION, false));
    spool.record_diameter(true, &tcp_endpoints(), &rx_message("other;1;1", true));
    let path = finish(&spool, directory.path());
    let packets = read_packets(&path);
    assert_eq!(packets.len(), 3, "the INVITE, the AAR and the AAA");
    assert!(payload_contains(&packets, SESSION.as_bytes()));
    assert!(!payload_contains(&packets, b"other;1;1"));
    let sidecar: serde_json::Value =
        serde_json::from_slice(&std::fs::read(path.with_extension("json")).expect("a sidecar"))
            .expect("json");
    assert_eq!(sidecar["packets"], 1, "packets stays the SIP count");
    assert_eq!(sidecar["diameter_messages"], 2);
    spool.shutdown();
}

#[test]
fn a_bind_is_refused_for_an_uncaptured_call_or_when_diameter_is_left_out() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path());
    assert!(!spool.bind_diameter(SESSION, CALL_ID), "no capture");
    spool.shutdown();

    let mut excluded = settings(directory.path());
    excluded.include_diameter = false;
    let spool = Spool::start(excluded, locals()).expect("spool starts");
    begin(&spool);
    assert!(!spool.bind_diameter(SESSION, CALL_ID));
    assert_eq!(spool.diameter_bindings(), 0);
    spool.shutdown();
}

#[test]
fn secrets_are_zeroed_in_the_file() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path());
    begin(&spool);
    assert!(spool.bind_diameter(SESSION, CALL_ID));
    spool.record_diameter(false, &tcp_endpoints(), &maa(SESSION));
    let path = finish(&spool, directory.path());
    let packets = read_packets(&path);
    assert!(payload_contains(&packets, &[0xaa; 32]), "RAND/AUTN kept");
    assert!(!payload_contains(&packets, &XRES), "XRES zeroed");
    spool.shutdown();
}

#[test]
fn messages_after_the_capture_closed_go_nowhere_and_the_binding_is_gone() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path());
    begin(&spool);
    assert!(spool.bind_diameter(SESSION, CALL_ID));
    let path = finish(&spool, directory.path());
    assert!(wait_until(|| spool.diameter_bindings() == 0));
    spool.record_diameter(true, &tcp_endpoints(), &rx_message(SESSION, true));
    assert!(
        !spool.bind_diameter("late;1;1", CALL_ID),
        "the call is gone"
    );
    spool.flush();
    assert_eq!(read_packets(&path).len(), 1);
    spool.shutdown();
}

/// The leak rule: completed, stopped and orphaned captures with bound
/// sessions all leave the binding map empty.
#[test]
fn bindings_drain_with_completed_stopped_and_orphaned_calls() {
    let directory = tempfile::tempdir().expect("tempdir");
    let mut short = settings(directory.path());
    short.open_call_max = Duration::from_millis(600);
    let spool = Spool::start(short, locals()).expect("spool starts");
    let count = 40;
    for index in 0..count {
        for kind in ["completed", "stopped", "orphaned"] {
            let call = format!("{kind}-{index}@example.test");
            spool
                .begin(CaptureMode::B2bua, &call, None)
                .expect("begins");
            for session in 0..3 {
                let session = format!("{kind};{index};{session}");
                assert!(spool.bind_diameter(&session, &call));
                spool.record_diameter(true, &tcp_endpoints(), &rx_message(&session, true));
            }
            match kind {
                "completed" => {
                    spool.end(&call);
                }
                "stopped" => {
                    spool.stop(&call);
                }
                _ => {}
            }
        }
    }
    assert_eq!(spool.diameter_bindings(), count * 3 * 3);
    assert!(
        wait_until(|| spool.diameter_bindings() == 0 && spool.open_calls() == 0),
        "{} bindings left",
        spool.diameter_bindings()
    );
    spool.shutdown();
}

#[test]
fn a_stopped_capture_takes_no_binding() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path());
    begin(&spool);
    assert!(spool.stop(CALL_ID));
    assert!(!spool.bind_diameter(SESSION, CALL_ID));
    spool.shutdown();
}

mod wireshark {
    use super::*;
    use std::process::Command;

    fn tshark(path: &Path, arguments: &[&str]) -> String {
        let output = match Command::new("tshark")
            .arg("-r")
            .arg(path)
            .args(arguments)
            .output()
        {
            Ok(output) => output,
            Err(_) => return String::new(),
        };
        assert!(
            output.status.success(),
            "tshark failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).into_owned()
    }

    fn tshark_available() -> bool {
        let found = Command::new("tshark").arg("--version").output().is_ok();
        if !found {
            eprintln!("skipped: tshark is not installed");
        }
        found
    }

    fn captured(endpoints: Endpoints) -> (tempfile::TempDir, PathBuf) {
        let directory = tempfile::tempdir().expect("tempdir");
        let spool = spool_in(directory.path());
        begin(&spool);
        assert!(spool.bind_diameter(SESSION, CALL_ID));
        spool.record_diameter(true, &endpoints, &rx_message(SESSION, true));
        spool.record_diameter(false, &endpoints, &rx_message(SESSION, false));
        spool.record_diameter(false, &endpoints, &maa(SESSION));
        let path = finish(&spool, directory.path());
        spool.shutdown();
        (directory, path)
    }

    /// Wireshark, decoding independently, reads each message's Session-Id
    /// and command, on the connection's real ports, with nothing malformed.
    fn expect_diameter(path: &Path, port_field: &str, extra: &[&str]) {
        let mut arguments = extra.to_vec();
        arguments.extend_from_slice(&[
            "-Y",
            "diameter",
            "-T",
            "fields",
            "-e",
            "diameter.Session-Id",
            "-e",
            "diameter.cmd.code",
            "-e",
            "diameter.flags.request",
            "-e",
            port_field,
            "-E",
            "separator=|",
        ]);
        let text = tshark(path, &arguments);
        let rows: Vec<&str> = text.lines().collect();
        assert_eq!(
            rows,
            [
                format!("{SESSION}|265|True|3868"),
                format!("{SESSION}|265|False|40000"),
                format!("{SESSION}|303|False|40000"),
            ],
            "{text}"
        );
        let mut verbose_arguments = extra.to_vec();
        verbose_arguments.push("-V");
        let verbose = tshark(path, &verbose_arguments);
        assert!(!verbose.contains("Malformed"), "{verbose}");
        assert!(!verbose.contains("[Expert Info (Error"), "{verbose}");
    }

    #[test]
    fn wireshark_reads_diameter_over_tcp() {
        if !tshark_available() {
            return;
        }
        let (_directory, path) = captured(tcp_endpoints());
        expect_diameter(&path, "tcp.dstport", &["-o", "tcp.check_checksum:TRUE"]);
        let checks = tshark(&path, &["-o", "tcp.check_checksum:TRUE", "-V"]);
        assert!(!checks.contains("incorrect"), "{checks}");
    }

    #[test]
    fn wireshark_reads_diameter_over_sctp_with_a_valid_crc32c() {
        if !tshark_available() {
            return;
        }
        let (_directory, path) = captured(Endpoints {
            sctp: true,
            ..tcp_endpoints()
        });
        let extra = ["-o", "sctp.checksum:CRC-32C"];
        expect_diameter(&path, "sctp.dstport", &extra);
        let fields = tshark(
            &path,
            &[
                "-o",
                "sctp.checksum:CRC-32C",
                "-Y",
                "sctp",
                "-T",
                "fields",
                "-e",
                "sctp.checksum.status",
                "-e",
                "sctp.data_payload_proto_id",
            ],
        );
        let rows: Vec<&str> = fields.lines().collect();
        assert_eq!(rows.len(), 3, "{fields}");
        for row in rows {
            // 1 is "Good" in Wireshark's checksum status.
            assert_eq!(row, "1\t46", "{fields}");
        }
    }

    #[test]
    fn wireshark_sees_the_xres_zeroed_and_the_rand_autn_kept() {
        if !tshark_available() {
            return;
        }
        let (_directory, path) = captured(tcp_endpoints());
        let text = tshark(
            &path,
            &[
                "-Y",
                "diameter.cmd.code == 303",
                "-T",
                "fields",
                "-e",
                "diameter.3GPP-SIP-Authorization",
                "-e",
                "diameter.3GPP-SIP-Authenticate",
            ],
        );
        let row = text.lines().next().expect("the MAA");
        let (authorization, authenticate) = row.split_once('\t').expect("two fields");
        assert_eq!(authorization, "0000000000000000");
        assert_eq!(authenticate, "aa".repeat(32));
    }
}
