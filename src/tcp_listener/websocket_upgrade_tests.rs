//! When a connection becomes a websocket: once the client asked for one and the upstream agreed.

use tokio::io::AsyncWriteExt;

use super::{
    ambiguous_path_tests::{start_endpoint_with_locations, H1Client},
    raw_upstream::RawUpstream,
};
use crate::configurations::ListenHttpEndpointType;

const HANDSHAKE_HEADERS: &str = "Upgrade: websocket\r\nConnection: Upgrade\r\n\
     Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n";

const SWITCHING_PROTOCOLS: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
      Connection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";

async fn start_proxy(upstream: &RawUpstream) -> H1Client {
    let port = start_endpoint_with_locations(
        ListenHttpEndpointType::Http1,
        &format!(
            "- path: /\n  type: http\n  proxy_pass_to: http://127.0.0.1:{}\n",
            upstream.port
        ),
    )
    .await;

    H1Client::connect(port).await
}

/// What the client sends after the answer has time to reach the upstream, if it goes there at all.
async fn send_after_the_answer(client: &mut H1Client, payload: &[u8]) {
    let _ = client.stream.write_all(payload).await;
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
}

#[tokio::test]
async fn a_websocket_is_open_once_the_upstream_agreed() {
    // `Content-Length` is for the client of the tests alone: it reads every answer by it.
    let upstream = RawUpstream::start(&[
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
          Content-Length: 0\r\n\r\n",
    ])
    .await;
    let mut client = start_proxy(&upstream).await;

    let response = client.request("GET", "/ws", HANDSHAKE_HEADERS, b"").await;
    assert_eq!(response.status, 101);

    send_after_the_answer(&mut client, b"a frame").await;

    let received = upstream.received();
    assert_eq!(received.len(), 1);
    assert!(received[0].ends_with("\r\n\r\na frame"), "{received:?}");
}

/// `Connection` of a browser lists more than `Upgrade`. A handshake goes to the upstream as one all
/// the same, and nothing else `Connection` names goes with it.
#[tokio::test]
async fn a_handshake_stays_one_whatever_else_its_connection_header_names() {
    let upstream = RawUpstream::start(&[
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
          Content-Length: 0\r\n\r\n",
    ])
    .await;
    let mut client = start_proxy(&upstream).await;

    let headers = HANDSHAKE_HEADERS.replace(
        "Connection: Upgrade\r\n",
        "Connection: keep-alive, Upgrade, X-Of-The-Connection\r\nX-Of-The-Connection: 1\r\n",
    );
    let response = client.request("GET", "/ws", &headers, b"").await;
    assert_eq!(response.status, 101);

    send_after_the_answer(&mut client, b"a frame").await;

    let received = upstream.received();
    assert_eq!(received.len(), 1);
    assert!(received[0].ends_with("\r\n\r\na frame"), "{received:?}");

    let head = received[0].to_ascii_lowercase();
    assert_eq!(head.matches("upgrade: websocket\r\n").count(), 1, "{head}");
    assert_eq!(head.matches("connection: upgrade\r\n").count(), 1, "{head}");
    assert_eq!(head.matches("connection").count(), 1, "{head}");
}

/// Any status but `101` is an ordinary answer - a `426` carries `Upgrade: websocket` too
/// (RFC 9110 §15.5.22) - and what the client sends after it is a request, with the checks of one.
#[tokio::test]
async fn a_refused_websocket_opens_no_tunnel() {
    let upstream = RawUpstream::start(&[
        b"HTTP/1.1 426 Upgrade Required\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
          Sec-WebSocket-Version: 13\r\nContent-Length: 0\r\n\r\n",
    ])
    .await;
    let mut client = start_proxy(&upstream).await;

    let response = client.request("GET", "/ws", HANDSHAKE_HEADERS, b"").await;
    assert_eq!(response.status, 426);

    send_after_the_answer(&mut client, b"after the refusal").await;

    let received = upstream.received();
    assert_eq!(received.len(), 1);
    assert!(received[0].ends_with("\r\n\r\n"), "{received:?}");
}

/// A request which is no handshake - here one with no `Sec-WebSocket-Key` - opens nothing, also
/// when the upstream says it does.
#[tokio::test]
async fn a_websocket_nobody_asked_for_is_an_error_of_the_upstream() {
    let upstream = RawUpstream::start(&[SWITCHING_PROTOCOLS]).await;
    let mut client = start_proxy(&upstream).await;

    let response = client
        .request(
            "GET",
            "/ws",
            "Upgrade: websocket\r\nConnection: Upgrade\r\n",
            b"",
        )
        .await;
    assert_eq!(response.status, 502);

    send_after_the_answer(&mut client, b"a frame").await;

    let received = upstream.received();
    assert_eq!(received.len(), 1);
    assert!(received[0].ends_with("\r\n\r\n"), "{received:?}");
}
