//! SBI in a call's capture: filed by Call-ID or by a bound app session,
//! framed as HTTP/2 or HTTP/1.1, credentials redacted, bindings gone with the
//! capture.

use super::*;
use crate::pcap_spool::http::{self, Exchange, Version};

const APP_SESSION: &str = "app-session-42";
const SECRET: &[u8] = b"Bearer sbi-secret-token";

fn exchange(version: Version, path: &str, status: u16) -> Exchange {
    Exchange {
        version,
        client: address("192.0.2.1:50000"),
        server: address("192.0.2.30:8080"),
        request: http::Request {
            method: "POST".into(),
            scheme: "http".into(),
            authority: "192.0.2.30:8080".into(),
            path: path.into(),
            headers: vec![
                (
                    "content-type".into(),
                    bytes::Bytes::from_static(b"application/json"),
                ),
                (
                    "authorization".into(),
                    bytes::Bytes::from_static(http::REDACTED),
                ),
            ],
            body: bytes::Bytes::from_static(b"{\"ascReqData\":{\"suppFeat\":\"0\"}}"),
        },
        requested_at: SystemTime::now(),
        response: Some((
            http::Response {
                status,
                headers: vec![(
                    "location".into(),
                    bytes::Bytes::from(format!(
                        "http://192.0.2.30:8080/npcf-policyauthorization/v1/app-sessions/{APP_SESSION}"
                    )),
                )],
                body: bytes::Bytes::new(),
            },
            SystemTime::now(),
        )),
    }
}

fn create() -> Exchange {
    exchange(
        Version::Http2,
        "/npcf-policyauthorization/v1/app-sessions",
        201,
    )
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

fn sidecar(path: &Path) -> serde_json::Value {
    serde_json::from_slice(&std::fs::read(path.with_extension("json")).expect("a sidecar"))
        .expect("json")
}

#[test]
fn an_exchange_named_by_the_call_lands_in_its_file_and_counts_apart() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path());
    begin(&spool);
    let target = spool
        .sbi_target(Some(CALL_ID), None)
        .expect("a captured call");
    spool.record_sbi(&target, create());
    let path = finish(&spool, directory.path());
    let packets = read_packets(&path);
    assert_eq!(packets.len(), 3, "the INVITE, the request, the response");
    assert!(payload_contains(&packets, http::PREFACE));
    assert!(payload_contains(&packets, b"suppFeat"));
    let document = sidecar(&path);
    assert_eq!(document["packets"], 1, "packets stays the SIP count");
    assert_eq!(document["sbi_messages"], 2);
    spool.shutdown();
}

#[test]
fn a_bound_app_session_is_followed_and_an_unbound_one_is_not() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path());
    begin(&spool);
    assert!(
        spool.sbi_target(None, Some(APP_SESSION)).is_none(),
        "not bound yet"
    );
    assert!(spool.bind_sbi(APP_SESSION, CALL_ID));
    assert!(
        spool.bind_sbi(APP_SESSION, CALL_ID),
        "binding twice is one binding"
    );
    assert_eq!(spool.sbi_bindings(), 1);
    let target = spool
        .sbi_target(None, Some(APP_SESSION))
        .expect("the bound session");
    spool.record_sbi(
        &target,
        exchange(
            Version::Http2,
            "/npcf-policyauthorization/v1/app-sessions/app-session-42/delete",
            204,
        ),
    );
    assert!(spool.sbi_target(None, Some("another")).is_none());
    assert!(spool.sbi_target(Some("not-captured@x"), None).is_none());
    let path = finish(&spool, directory.path());
    assert!(payload_contains(&read_packets(&path), b"/delete"));
    assert_eq!(sidecar(&path)["sbi_messages"], 2);
    assert_eq!(spool.sbi_bindings(), 0, "the binding left with the capture");
    spool.shutdown();
}

#[test]
fn nothing_is_taken_for_an_uncaptured_call_or_when_sbi_is_left_out() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path());
    assert!(!spool.bind_sbi(APP_SESSION, CALL_ID), "no capture");
    assert!(spool.sbi_target(Some(CALL_ID), None).is_none());
    spool.shutdown();

    let mut excluded = settings(directory.path());
    excluded.include_sbi = false;
    let spool = Spool::start(excluded, locals()).expect("spool starts");
    begin(&spool);
    assert!(!spool.bind_sbi(APP_SESSION, CALL_ID));
    assert!(spool.sbi_target(Some(CALL_ID), None).is_none());
    assert_eq!(spool.sbi_bindings(), 0);
    assert!(
        spool.bind_diameter("diameter;1;1", CALL_ID),
        "Diameter is included on its own"
    );
    spool.shutdown();
}

#[test]
fn credentials_never_reach_the_file() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path());
    begin(&spool);
    let target = spool.sbi_target(Some(CALL_ID), None).expect("captured");
    spool.record_sbi(&target, create());
    let path = finish(&spool, directory.path());
    let bytes = std::fs::read(&path).expect("the file");
    assert!(bytes.windows(SECRET.len()).all(|window| window != SECRET));
    assert!(bytes
        .windows(http::REDACTED.len())
        .any(|window| window == http::REDACTED));
    spool.shutdown();
}

#[test]
fn a_stopped_capture_takes_no_exchange_and_no_binding() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path());
    begin(&spool);
    let target = spool.sbi_target(Some(CALL_ID), None).expect("captured");
    assert!(spool.stop(CALL_ID));
    assert!(!spool.bind_sbi(APP_SESSION, CALL_ID));
    assert!(spool.sbi_target(Some(CALL_ID), None).is_none());
    spool.record_sbi(&target, create());
    spool.flush();
    for path in files_with_extension(directory.path(), "pcap") {
        assert!(!payload_contains(&read_packets(&path), b"suppFeat"));
    }
    spool.shutdown();
}

/// Completed, stopped and orphaned (reaped by the open-call bound) captures
/// with three app sessions each all leave the binding map empty, and
/// notifications for sessions nobody holds add nothing.
#[test]
fn bindings_drain_with_completed_stopped_and_orphaned_calls() {
    let directory = tempfile::tempdir().expect("tempdir");
    let mut short = settings(directory.path());
    short.open_call_max = Duration::from_millis(600);
    let spool = Spool::start(short, locals()).expect("spool starts");
    let count = 40;
    for index in 0..count {
        for kind in ["completed", "stopped", "orphaned"] {
            let call = format!("sbi-{kind}-{index}@example.test");
            spool
                .begin(CaptureMode::B2bua, &call, None)
                .expect("begins");
            for session in 0..3 {
                let session = format!("{kind}-{index}-{session}");
                assert!(spool.bind_sbi(&session, &call));
                let target = spool.sbi_target(None, Some(&session)).expect("bound");
                spool.record_sbi(&target, create());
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
    assert_eq!(spool.sbi_bindings(), count * 3 * 3);
    assert!(
        wait_until(|| spool.sbi_bindings() == 0 && spool.open_calls() == 0),
        "{} bindings left",
        spool.sbi_bindings()
    );
    for index in 0..count {
        assert!(spool
            .sbi_target(None, Some(&format!("completed-{index}-0")))
            .is_none());
    }
    assert_eq!(spool.sbi_bindings(), 0);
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

    fn captured(exchanges: Vec<Exchange>) -> (tempfile::TempDir, PathBuf) {
        let directory = tempfile::tempdir().expect("tempdir");
        let spool = spool_in(directory.path());
        begin(&spool);
        let target = spool.sbi_target(Some(CALL_ID), None).expect("captured");
        for exchange in exchanges {
            spool.record_sbi(&target, exchange);
        }
        let path = finish(&spool, directory.path());
        spool.shutdown();
        (directory, path)
    }

    /// Wireshark, decoding independently, reads every header field siphon
    /// wrote, on the streams it chose, with the JSON body and nothing
    /// malformed.
    #[test]
    fn wireshark_reads_the_http2_exchanges() {
        if !tshark_available() {
            return;
        }
        let first = create();
        let mut update = create();
        update.request.method = "PATCH".into();
        update.request.path = format!("/npcf-policyauthorization/v1/app-sessions/{APP_SESSION}");
        update.response = Some((
            http::Response {
                status: 200,
                headers: vec![(
                    "content-type".into(),
                    bytes::Bytes::from_static(b"application/json"),
                )],
                body: bytes::Bytes::from_static(b"{\"ascRespData\":{}}"),
            },
            SystemTime::now(),
        ));
        let (_directory, path) = captured(vec![first, update]);
        // No Decode As: Wireshark finds HTTP/2 by the preface on its own.
        let decode: [&str; 0] = [];
        let mut arguments = decode.to_vec();
        arguments.extend_from_slice(&[
            "-Y",
            "http2.type == 1",
            "-T",
            "fields",
            "-e",
            "http2.streamid",
            "-e",
            "http2.headers.method",
            "-e",
            "http2.headers.path",
            "-e",
            "http2.headers.status",
            "-E",
            "separator=|",
        ]);
        let text = tshark(&path, &arguments);
        let rows: Vec<&str> = text.lines().collect();
        assert_eq!(
            rows,
            [
                // SETTINGS on stream 0 opens each side, then HEADERS and DATA.
                "0,1,1|POST|/npcf-policyauthorization/v1/app-sessions|",
                "0,1|||201",
                "3,3|PATCH|/npcf-policyauthorization/v1/app-sessions/app-session-42|",
                "3,3|||200",
            ],
            "{text}"
        );
        let mut arguments = decode.to_vec();
        arguments.extend_from_slice(&[
            "-Y",
            "http2",
            "-T",
            "fields",
            "-e",
            "http2.header.name",
            "-e",
            "http2.header.value",
        ]);
        let fields = tshark(&path, &arguments);
        assert!(fields.contains("authorization"), "{fields}");
        assert!(fields.contains("[redacted]"), "{fields}");
        assert!(fields.contains("location"), "{fields}");
        let mut arguments = decode.to_vec();
        arguments.extend_from_slice(&["-Y", "json", "-T", "fields", "-e", "json.key"]);
        let keys = tshark(&path, &arguments);
        assert!(keys.contains("ascReqData"), "{keys}");
        assert!(keys.contains("ascRespData"), "{keys}");
        let mut arguments = decode.to_vec();
        arguments.push("-V");
        let verbose = tshark(&path, &arguments);
        assert!(!verbose.contains("Malformed"), "{verbose}");
        assert!(!verbose.contains("[Expert Info (Error"), "{verbose}");
    }

    /// Exchange B was sent after A but answered first, so the spool gets B
    /// first with the earlier stamps of A behind it: the file still runs the
    /// flow's sequence and acknowledgements forward in time (no spurious
    /// retransmission) and both streams decode.
    #[test]
    fn overlapping_exchanges_keep_each_direction_in_sequence() {
        if !tshark_available() {
            return;
        }
        // A is sent at 0 and answered at 30 ms; B is sent at 10 and answered
        // at 20, so B reaches the spool first.
        let base = SystemTime::now();
        let at = |millis| base + Duration::from_millis(millis);
        let stamped = |path: &str, sent, answered| {
            let mut exchange = create();
            exchange.request.path = path.into();
            exchange.requested_at = at(sent);
            if let Some((_, answered_at)) = exchange.response.as_mut() {
                *answered_at = at(answered);
            }
            exchange
        };
        let earlier_sent = stamped("/npcf-policyauthorization/v1/app-sessions/a", 0, 30);
        let later = stamped("/npcf-policyauthorization/v1/app-sessions/b", 10, 20);
        let (_directory, path) = captured(vec![later, earlier_sent]);
        let text = tshark(
            &path,
            &[
                "-Y",
                "http2.type == 1 && http2.headers.method",
                "-T",
                "fields",
                "-e",
                "http2.headers.path",
            ],
        );
        assert_eq!(text.lines().count(), 2, "{text}");
        let analysis = tshark(&path, &["-Y", "tcp.analysis.flags"]);
        assert!(analysis.trim().is_empty(), "{analysis}");
    }

    #[test]
    fn wireshark_reads_an_http1_exchange() {
        if !tshark_available() {
            return;
        }
        let (_directory, path) = captured(vec![exchange(
            Version::Http11,
            "/npcf-policyauthorization/v1/app-sessions",
            201,
        )]);
        let text = tshark(
            &path,
            &[
                "-d",
                "tcp.port==8080,http",
                "-Y",
                "http",
                "-T",
                "fields",
                "-e",
                "http.request.method",
                "-e",
                "http.request.uri",
                "-e",
                "http.response.code",
                "-E",
                "separator=|",
            ],
        );
        let rows: Vec<&str> = text.lines().collect();
        assert_eq!(
            rows,
            // Wireshark repeats the request's URI on the response it answers.
            [
                "POST|/npcf-policyauthorization/v1/app-sessions|",
                "|/npcf-policyauthorization/v1/app-sessions|201"
            ],
            "{text}"
        );
    }
}
