//! An app session run for a captured call, over a real HTTP/2 (h2c)
//! connection: the create, update and delete land in the call's pcap as
//! Wireshark reads them, and an exchange for another session does not.
use super::npcf::{AppSessionContextReqData, AppSessionContextUpdateData, NpcfClient};
use super::{SbiConfig, SbiManager};
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto::Builder,
};
use std::net::SocketAddr;

const APP_SESSION: &str = "pcap-session-1";

/// A PCF on loopback: 201 with a Location for a create, 200 with a body for
/// an update, 204 for a delete.
async fn spawn_pcf() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("loopback listener");
    let address = listener.local_addr().expect("listener address");
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let service = hyper::service::service_fn(
                    move |request: http::Request<hyper::body::Incoming>| {
                        let path = request.uri().path().to_string();
                        let method = request.method().clone();
                        async move {
                            let builder = http::Response::builder();
                            let response = if method == http::Method::PATCH {
                                builder
                                    .status(200)
                                    .header("content-type", "application/json")
                                    .body(http_body_util::Full::new(bytes::Bytes::from_static(
                                        b"{\"ascRespData\":{}}",
                                    )))
                            } else if path.ends_with("/delete") {
                                builder
                                    .status(204)
                                    .body(http_body_util::Full::new(bytes::Bytes::new()))
                            } else {
                                builder
                                    .status(201)
                                    .header(
                                        "location",
                                        format!(
                                            "http://{address}/npcf-policyauthorization/v1/app-sessions/{APP_SESSION}"
                                        ),
                                    )
                                    .body(http_body_util::Full::new(bytes::Bytes::new()))
                            };
                            response
                        }
                    },
                );
                let _ = Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    address
}

fn tshark(path: &std::path::Path, arguments: &[&str]) -> Option<String> {
    let output = std::process::Command::new("tshark")
        .arg("-r")
        .arg(path)
        .args(arguments)
        .output()
        .ok()?;
    assert!(
        output.status.success(),
        "tshark failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}

#[tokio::test]
async fn an_app_session_for_a_captured_call_is_filed_with_its_update_and_delete() {
    let spool = crate::pcap_spool::test_support::install_global();
    let call_id = "sbi-app-session-capture@example.test";
    spool
        .begin(crate::pcap_spool::CaptureMode::B2bua, call_id, None)
        .expect("begins");
    let pcf = spawn_pcf().await;
    let manager = SbiManager::new(SbiConfig::default()).expect("manager");
    let npcf = NpcfClient::new(&format!("http://{pcf}"), manager.client().clone());

    let created = npcf
        .create_app_session_for_call(None, &AppSessionContextReqData::default(), Some(call_id))
        .await
        .expect("created");
    assert_eq!(created.app_session_id, APP_SESSION);
    assert!(
        spool.sbi_target(None, Some(APP_SESSION)).is_some(),
        "the new session is bound to the call"
    );
    let location = created.location.expect("a Location");
    npcf.update_app_session(&location, &AppSessionContextUpdateData::default())
        .await
        .expect("updated");
    npcf.delete_app_session(&location).await.expect("deleted");
    // Another session's exchange is not the call's.
    npcf.delete_app_session("someone-else")
        .await
        .expect("deleted");

    assert!(spool.end(call_id));
    spool.flush();
    assert!(spool.sbi_target(None, Some(APP_SESSION)).is_none());
    let files: Vec<_> = crate::pcap_spool::test_support::files_for(call_id)
        .into_iter()
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "pcap")
        })
        .collect();
    assert_eq!(files.len(), 1, "{files:?}");
    let bytes = std::fs::read(&files[0]).expect("the file");
    assert!(
        bytes
            .windows(crate::pcap_spool::http::PREFACE.len())
            .any(|window| window == crate::pcap_spool::http::PREFACE),
        "the connection spoke HTTP/2, so the file does"
    );
    assert!(!bytes.windows(12).any(|window| window == b"someone-else"));
    let sidecar: serde_json::Value =
        serde_json::from_slice(&std::fs::read(files[0].with_extension("json")).expect("a sidecar"))
            .expect("json");
    assert_eq!(sidecar["sbi_messages"], 6);

    // No Decode As: Wireshark finds HTTP/2 by the preface on its own.
    let Some(text) = tshark(
        &files[0],
        &[
            "-Y",
            "http2.type == 1",
            "-T",
            "fields",
            "-e",
            "http2.headers.method",
            "-e",
            "http2.headers.path",
            "-e",
            "http2.headers.status",
            "-E",
            "separator=|",
        ],
    ) else {
        eprintln!("skipped the Wireshark half: tshark is not installed");
        return;
    };
    let rows: Vec<&str> = text.lines().collect();
    assert_eq!(
        rows,
        [
            "POST|/npcf-policyauthorization/v1/app-sessions|".to_string(),
            "||201".to_string(),
            format!("PATCH|/npcf-policyauthorization/v1/app-sessions/{APP_SESSION}|"),
            "||200".to_string(),
            format!("POST|/npcf-policyauthorization/v1/app-sessions/{APP_SESSION}/delete|"),
            "||204".to_string(),
        ],
        "{text}"
    );
}
