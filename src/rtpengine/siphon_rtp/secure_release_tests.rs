//! An `answer` refused while a held call goes back to its bridge (siphon-rtp
//! 1.11.1): `secure-release-in-progress` is sent again a bounded number of
//! times, `secure-release-failed` is returned at once.

use super::super::SiphonRtpClient;
use crate::rtpengine::error::RtpEngineError;
use crate::rtpengine::profile::NgFlags;
use siphon_rtp_proto::{frame, CmdResult, Response};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

fn answered() -> CmdResult {
    CmdResult::Ok {
        stream_id: None,
        fax_id: None,
        fax: None,
        sdp: Some("v=0\r\n".to_string()),
        duration_ms: None,
        to_tag: None,
        stats: None,
        streams: Vec::new(),
        video_declined: None,
        play_id: None,
        recording_id: None,
    }
}

/// A fake engine refusing the first `refusals` answers with `reason` and
/// answering every later one; the count of answers it read.
async fn spawn_engine(refusals: usize, reason: &'static str) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let answers = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&answers);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let seen = Arc::clone(&seen);
            tokio::spawn(async move {
                let mut buffer = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    let value = match frame::decode::<serde_json::Value>(&buffer) {
                        Ok(Some((value, consumed))) => {
                            buffer.drain(..consumed);
                            value
                        }
                        Ok(None) => match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(read) => {
                                buffer.extend_from_slice(&chunk[..read]);
                                continue;
                            }
                        },
                        Err(_) => return,
                    };
                    let id = value["id"].as_u64().unwrap_or_default();
                    let result = if value["command"] == "answer" {
                        let count = seen.fetch_add(1, Ordering::SeqCst);
                        if count < refusals {
                            CmdResult::Error {
                                reason: reason.to_string(),
                            }
                        } else {
                            answered()
                        }
                    } else {
                        answered()
                    };
                    let Ok(bytes) = frame::encode(&Response { id, result }) else {
                        return;
                    };
                    if stream.write_all(&bytes).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (address, answers)
}

fn client(address: SocketAddr) -> Arc<SiphonRtpClient> {
    let (event_tx, _event_rx) = mpsc::channel(16);
    SiphonRtpClient::new(address, None, 2_000, 5_000, event_tx)
}

const IN_PROGRESS: &str =
    "answer: secure-release-in-progress: the call is being handed back to its bridge";
const FAILED: &str = "answer: secure-release-failed: the release failed and the call stays held";

#[tokio::test]
async fn an_answer_refused_while_the_release_runs_is_sent_again_and_lands() {
    let (address, answers) = spawn_engine(2, IN_PROGRESS).await;
    let sdp = client(address)
        .answer("call-1", "tag-a", "tag-b", b"v=0\r\n", &NgFlags::default())
        .await
        .expect("the third answer lands");
    assert_eq!(sdp, b"v=0\r\n");
    assert_eq!(answers.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn the_retry_is_bounded_and_the_refusal_comes_back_with_its_token() {
    let (address, answers) = spawn_engine(usize::MAX, IN_PROGRESS).await;
    let started = std::time::Instant::now();
    let error = client(address)
        .answer("call-1", "tag-a", "tag-b", b"v=0\r\n", &NgFlags::default())
        .await
        .expect_err("never accepted");
    assert_eq!(error.refusal_token(), Some("secure-release-in-progress"));
    // The first send and three more, with 50 + 100 + 200 ms between them.
    assert_eq!(answers.load(Ordering::SeqCst), 4);
    assert!(started.elapsed() < std::time::Duration::from_secs(2));
}

#[tokio::test]
async fn a_failed_release_is_returned_at_once_and_typed() {
    let (address, answers) = spawn_engine(usize::MAX, FAILED).await;
    let error = client(address)
        .answer("call-1", "tag-a", "tag-b", b"v=0\r\n", &NgFlags::default())
        .await
        .expect_err("refused");
    assert!(error.is_secure_release_failed(), "{error:?}");
    assert!(matches!(error, RtpEngineError::EngineError(_)));
    assert_eq!(answers.load(Ordering::SeqCst), 1, "never sent again");
}
