//! How the scheme of `proxy_pass_to` is taken: the same on both HTTP paths of the proxy, end to end.

use std::{sync::Arc, time::Duration};

use tokio::{io::AsyncReadExt, net::TcpListener, sync::Mutex};

use super::{
    ambiguous_path_tests::{start_endpoint_with_locations, H1Client, H2Client, Response},
    raw_upstream::RawUpstream,
};
use crate::configurations::ListenHttpEndpointType;

/// The answer to one request through each of the two paths to the upstream `proxy_pass_to`.
async fn answers_of(proxy_pass_to: &str) -> [(&'static str, Response); 2] {
    let locations = format!("- path: /\n  type: http\n  proxy_pass_to: '{proxy_pass_to}'\n");

    let http = start_endpoint_with_locations(ListenHttpEndpointType::Http1, &locations).await;
    let http2 = start_endpoint_with_locations(ListenHttpEndpointType::Http2, &locations).await;

    [
        (
            "http",
            H1Client::connect(http).await.get("/secret", None).await,
        ),
        (
            "http2",
            H2Client::connect(http2).await.get("/secret", None).await,
        ),
    ]
}

/// Listens, and keeps the start of what comes through each connection.
async fn start_listener() -> (u16, Arc<Mutex<Vec<[u8; 3]>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let received: Arc<Mutex<Vec<[u8; 3]>>> = Default::default();
    let result = received.clone();

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut start = [0u8; 3];
            let read = stream.read_exact(&mut start);

            if let Ok(Ok(_)) = tokio::time::timeout(Duration::from_secs(3), read).await {
                received.lock().await.push(start);
            }
        }
    });

    (port, result)
}

/// `wss://` is TLS as `https://` is. The upstream here is no TLS server: the request fails, and
/// what matters is that nothing of it went out in clear.
#[tokio::test]
async fn an_upstream_over_tls_is_sent_nothing_in_clear() {
    /// The record of a handshake, and the version it starts with.
    const CLIENT_HELLO: [u8; 2] = [0x16, 0x03];

    for scheme in ["https", "wss"] {
        let (port, received) = start_listener().await;

        for (path, answer) in answers_of(&format!("{scheme}://127.0.0.1:{port}")).await {
            assert!(answer.status >= 500, "{scheme}, {path}: {}", answer.status);
        }

        let received = received.lock().await;
        assert!(received.len() >= 2, "{scheme}: {received:?}");

        for start in received.iter() {
            assert_eq!(start[..2], CLIENT_HELLO, "{scheme}: {start:?}");
        }
    }
}

/// `host:port` with no scheme is a host of plain http.
#[tokio::test]
async fn an_upstream_without_a_scheme_is_served() {
    let upstream = RawUpstream::start(&[b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"]).await;

    for (path, answer) in answers_of(&format!("127.0.0.1:{}", upstream.port)).await {
        assert_eq!(answer.status, 200, "{path}");
        assert_eq!(answer.body, b"ok", "{path}");
    }
}
