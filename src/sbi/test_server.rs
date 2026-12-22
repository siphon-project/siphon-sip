//! A loopback SBI producer for tests: serves HTTP/2 (h2c prior knowledge) and
//! HTTP/1.1 on one port, answers 204, and records what arrived.
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto::Builder,
};
use std::net::SocketAddr;
use tokio::sync::mpsc;

/// One request as the producer received it.
#[derive(Debug)]
pub(crate) struct Received {
    pub method: String,
    pub path_and_query: String,
    pub version: http::Version,
    pub headers: http::HeaderMap,
}

/// Bind on loopback and serve until the runtime ends.
pub(crate) async fn spawn() -> (SocketAddr, mpsc::UnboundedReceiver<Received>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("loopback listener");
    let address = listener.local_addr().expect("listener address");
    let (sender, receiver) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let sender = sender.clone();
            tokio::spawn(async move {
                let service = hyper::service::service_fn(move |request: http::Request<_>| {
                    let _: &hyper::body::Incoming = request.body();
                    let _ = sender.send(Received {
                        method: request.method().to_string(),
                        path_and_query: request
                            .uri()
                            .path_and_query()
                            .map(ToString::to_string)
                            .unwrap_or_default(),
                        version: request.version(),
                        headers: request.headers().clone(),
                    });
                    async {
                        http::Response::builder()
                            .status(204)
                            .body(http_body_util::Empty::<bytes::Bytes>::new())
                    }
                });
                let _ = Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    (address, receiver)
}
