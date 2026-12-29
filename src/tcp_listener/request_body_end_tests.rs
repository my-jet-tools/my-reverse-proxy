//! Where the body of an http/1.1 request ends, and what becomes of the connections of one which
//! has no end.

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::{
    ambiguous_path_tests::{start_endpoint_with_locations, H1Client},
    raw_upstream::RawUpstream,
};
use crate::configurations::ListenHttpEndpointType;

/// The upstream answers a request with no `Content-Length` as soon as its head is there - before
/// its body, as an upstream which refuses an upload does.
const OK: &[&[u8]] = &[b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"];

async fn start_proxy(upstream: &RawUpstream) -> u16 {
    start_endpoint_with_locations(
        ListenHttpEndpointType::Http1,
        &format!(
            "- path: /\n  type: http\n  proxy_pass_to: http://127.0.0.1:{}\n",
            upstream.port
        ),
    )
    .await
}

/// Sends a request which has no end, and waits until the proxy closes the connection behind it.
async fn send_a_broken_request(port: u16, headers: &str, body: &[u8]) {
    let mut client = H1Client::connect(port).await;

    let head = format!("POST /upload HTTP/1.1\r\nHost: localhost:{port}\r\n{headers}\r\n");
    client.stream.write_all(head.as_bytes()).await.unwrap();
    client.stream.write_all(body).await.unwrap();
    client.stream.shutdown().await.unwrap();

    let mut answer = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        client.stream.read_to_end(&mut answer),
    )
    .await
    .expect("the connection is closed")
    .unwrap();

    assert!(
        answer.is_empty(),
        "there was no whole request to answer: {}",
        String::from_utf8_lossy(&answer)
    );
}

/// The upstream has read a half of a request from its connection. Whatever comes through it next
/// is the other half to it, so the request of the next client goes through another connection.
#[tokio::test]
async fn a_connection_with_half_a_request_in_it_serves_no_other_request() {
    for (headers, body) in [
        // The data of the chunk is longer than its size.
        (
            "Transfer-Encoding: chunked\r\n",
            &b"5\r\nhelloXX0\r\n\r\n"[..],
        ),
        // The client left before the last chunk.
        ("Transfer-Encoding: chunked\r\n", b"5\r\nhello\r\n"),
        // The client left before the end.
        ("X-Upload: 1\r\nContent-Length: 10\r\n", b"hello"),
    ] {
        let upstream = RawUpstream::start(OK).await;
        let port = start_proxy(&upstream).await;

        send_a_broken_request(port, headers, body).await;

        let response = H1Client::connect(port).await.get("/next", None).await;
        assert_eq!(response.status, 200);

        let received = upstream.received();
        assert_eq!(received.len(), 2, "{received:?}");
        assert!(received[0].starts_with("POST /upload "), "{received:?}");
        assert!(received[1].starts_with("GET /next "), "{received:?}");
    }
}

/// Trailers are a part of the request they come with: they do not go upstream, and the next
/// request of the connection starts behind them.
#[tokio::test]
async fn a_request_with_trailers_is_followed_by_the_next_one() {
    let upstream = RawUpstream::start(OK).await;
    let port = start_proxy(&upstream).await;
    let mut client = H1Client::connect(port).await;

    let response = client
        .request(
            "POST",
            "/upload",
            "Transfer-Encoding: chunked\r\nTrailer: X-Checksum\r\n",
            b"5\r\nhello\r\n0\r\nX-Checksum: 1\r\n\r\n",
        )
        .await;
    assert_eq!(response.status, 200);

    let response = client.get("/next", None).await;
    assert_eq!(response.status, 200);

    let received = upstream.received().concat();
    assert!(
        received.contains("\r\n\r\n5\r\nhello\r\n0\r\n\r\nGET /next "),
        "{received:?}"
    );
}
