//! The pcap e2e rig's SBI peer: a loopback PCF and BSF speaking HTTP/2 (h2c
//! with prior knowledge, or HTTP/1.1, per connection).
//!
//! * `GET /nbsf-management/v1/pcfBindings`: 200 with a binding whose PCF is
//!   this peer.
//! * `POST /npcf-policyauthorization/v1/app-sessions`: 201 with a Location,
//!   then, 200 ms later, an `EventsNotification` posted to the create's
//!   `evSubsc.notifUri` (else `notifUri`) + `/notify`, over HTTP/2. The app
//!   session is named `ue-<ascReqData.ueIpv4>`, so a test script can address
//!   it at answer and teardown without keeping state.
//! * `PATCH .../app-sessions/{id}`: 200. `POST .../app-sessions/{id}/delete`:
//!   204. Anything else: 404.
//!
//! Every request it reads and every answer it gives, and the notification it
//! sends with the answer it got, is a JSON line in the log:
//! `{"time", "role": "server"|"client", "method", "path", "status"}`.
//!
//! Usage: `pcap_e2e_sbi_peer <listen address> <log path>`.
#![allow(clippy::disallowed_methods)] // a test tool: it may block

use std::io::Write;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder;

struct Peer {
    address: SocketAddr,
    log: Mutex<std::fs::File>,
    next_session: AtomicU64,
    client: reqwest::Client,
}

impl Peer {
    fn log(&self, role: &str, method: &str, path: &str, status: u16) {
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| elapsed.as_secs_f64())
            .unwrap_or_default();
        let line = serde_json::json!({
            "time": time, "role": role, "method": method, "path": path, "status": status,
        });
        if let Ok(mut log) = self.log.lock() {
            let _ = writeln!(log, "{line}");
            let _ = log.flush();
        }
    }

    fn sessions_root(&self) -> String {
        format!(
            "http://{}/npcf-policyauthorization/v1/app-sessions",
            self.address
        )
    }

    async fn answer(
        self: Arc<Self>,
        request: hyper::Request<Incoming>,
    ) -> Result<hyper::Response<Full<Bytes>>, std::convert::Infallible> {
        let method = request.method().clone();
        let path = request
            .uri()
            .path_and_query()
            .map(ToString::to_string)
            .unwrap_or_default();
        let body = match request.into_body().collect().await {
            Ok(collected) => collected.to_bytes(),
            Err(_) => Bytes::new(),
        };
        let json = |status: u16, document: serde_json::Value| {
            hyper::Response::builder()
                .status(status)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(document.to_string())))
        };
        let empty = |status: u16| {
            hyper::Response::builder()
                .status(status)
                .body(Full::new(Bytes::new()))
        };
        let response = if method == hyper::Method::GET
            && path.starts_with("/nbsf-management/v1/pcfBindings")
        {
            json(
                200,
                serde_json::json!({
                    "ipv4Addr": "192.0.2.1",
                    "dnn": "ims",
                    "pcfIpEndPoints": [{
                        "ipv4Address": self.address.ip().to_string(),
                        "transport": "TCP",
                        "port": self.address.port(),
                    }],
                    "snssai": {"sst": 1},
                }),
            )
        } else if method == hyper::Method::POST
            && path == "/npcf-policyauthorization/v1/app-sessions"
        {
            let id = match ue_address(&body) {
                Some(address) => format!("ue-{address}"),
                None => format!(
                    "rig-{}",
                    self.next_session.fetch_add(1, Ordering::Relaxed) + 1
                ),
            };
            let resource = format!("{}/{id}", self.sessions_root());
            if let Some(callback) = notification_uri(&body) {
                tokio::spawn(Arc::clone(&self).notify(callback, resource.clone()));
            }
            hyper::Response::builder()
                .status(201)
                .header("location", resource)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from_static(b"{\"ascRespData\":{}}")))
        } else if method == hyper::Method::PATCH
            && path.starts_with("/npcf-policyauthorization/v1/app-sessions/")
        {
            json(200, serde_json::json!({"ascRespData": {}}))
        } else if method == hyper::Method::POST
            && path.starts_with("/npcf-policyauthorization/v1/app-sessions/")
            && path.ends_with("/delete")
        {
            empty(204)
        } else {
            empty(404)
        };
        let response = response.unwrap_or_else(|_| hyper::Response::new(Full::new(Bytes::new())));
        self.log("server", method.as_str(), &path, response.status().as_u16());
        Ok(response)
    }

    /// The PCF's `eventNotification` for the new session.
    async fn notify(self: Arc<Self>, callback: String, resource: String) {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        let uri = format!("{}/notify", callback.trim_end_matches('/'));
        let document = serde_json::json!({
            "evSubsUri": format!("{resource}/events-subscription"),
            "evNotifs": [{"event": "SUCCESSFUL_RESOURCES_ALLOCATION"}],
        });
        let path = reqwest::Url::parse(&uri)
            .map(|url| url.path().to_string())
            .unwrap_or_default();
        let status = match self.client.post(&uri).json(&document).send().await {
            Ok(response) => response.status().as_u16(),
            Err(error) => {
                eprintln!("sbi peer: notification to {uri} failed: {error}");
                0
            }
        };
        self.log("client", "POST", &path, status);
    }
}

/// `ascReqData.ueIpv4`.
fn ue_address(body: &[u8]) -> Option<String> {
    let document: serde_json::Value = serde_json::from_slice(body).ok()?;
    document
        .pointer("/ascReqData/ueIpv4")?
        .as_str()
        .map(String::from)
}

/// `ascReqData.evSubsc.notifUri`, else `ascReqData.notifUri`.
fn notification_uri(body: &[u8]) -> Option<String> {
    let document: serde_json::Value = serde_json::from_slice(body).ok()?;
    let request = document.get("ascReqData")?;
    request
        .pointer("/evSubsc/notifUri")
        .or_else(|| request.get("notifUri"))?
        .as_str()
        .map(String::from)
}

#[tokio::main]
async fn main() {
    let mut arguments = std::env::args().skip(1);
    let (Some(listen), Some(log_path)) = (arguments.next(), arguments.next()) else {
        eprintln!("usage: pcap_e2e_sbi_peer <listen address> <log path>");
        std::process::exit(2);
    };
    let address: SocketAddr = listen.parse().expect("a listen address");
    let listener = tokio::net::TcpListener::bind(address)
        .await
        .expect("the listen address binds");
    let client = reqwest::Client::builder()
        .http2_prior_knowledge()
        .build()
        .expect("an HTTP/2 client");
    let peer = Arc::new(Peer {
        address,
        log: Mutex::new(std::fs::File::create(log_path).expect("the log opens")),
        next_session: AtomicU64::new(0),
        client,
    });
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            continue;
        };
        let peer = Arc::clone(&peer);
        tokio::spawn(async move {
            let service =
                hyper::service::service_fn(move |request| Arc::clone(&peer).answer(request));
            let _ = Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
    }
}
