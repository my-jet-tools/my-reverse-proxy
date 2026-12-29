//! What becomes of the body of a request which the proxy answers itself, without it: a static
//! page, a path it refuses, a request without a token. On http/1.1, where the next request of the
//! connection comes behind the body - end to end, through the entry the tcp listener uses.

use std::time::Duration;

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

use super::{
    ambiguous_path_tests::{start_endpoint_with_settings, H1Client},
    oauth_endpoint_tests,
};
use crate::configurations::ListenHttpEndpointType;

const TIMEOUT: Duration = Duration::from_secs(5);

const STATIC_PAGE: &str = "- path: /\n  type: static\n  body: <p>page</p>\n";

/// What the proxy answers without the body: an endpoint, a target there, and the status.
async fn answered_without_the_body(name: &str) -> [(u16, &'static str, u16); 3] {
    let page = start_endpoint_with_settings(ListenHttpEndpointType::Http1, "", STATIC_PAGE).await;

    let with_a_token = oauth_endpoint_tests::start_endpoint(
        ListenHttpEndpointType::Http1,
        &format!("unneeded_body_{name}"),
        "",
    )
    .await;

    [
        (page, "/", 200),
        (page, "/a/../b", 400),
        (with_a_token, "/mcp", 401),
    ]
}

fn head_of_a_post(port: u16, target: &str, headers: &str) -> String {
    format!("POST {target} HTTP/1.1\r\nHost: localhost:{port}\r\n{headers}\r\n")
}

/// Everything the proxy writes until it closes the connection. A reset is a close as well.
async fn read_to_the_close(stream: &mut TcpStream) -> String {
    let mut received = Vec::new();

    tokio::time::timeout(TIMEOUT, stream.read_to_end(&mut received))
        .await
        .expect("the connection is still open")
        .ok();

    String::from_utf8(received).unwrap()
}

/// A client which has a long body to send learns at once that nobody needs it. Once the body is
/// over, the connection serves its next request.
#[tokio::test]
async fn the_answer_does_not_wait_for_the_body() {
    for (port, target, status) in answered_without_the_body("late").await {
        for (headers, body) in [
            ("Content-Length: 10\r\n", "0123456789"),
            (
                "Transfer-Encoding: chunked\r\n",
                "5\r\n01234\r\n5\r\n56789\r\n0\r\n\r\n",
            ),
        ] {
            let mut client = H1Client::connect(port).await;

            let head = head_of_a_post(port, target, headers);
            client.stream.write_all(head.as_bytes()).await.unwrap();
            assert_eq!(client.read_response().await.status, status, "{target}");

            client.stream.write_all(body.as_bytes()).await.unwrap();
            let next = client.get(target, None).await;
            assert_eq!(next.status, status, "{target} after {headers:?}");
        }
    }
}

/// So much of a body is read for nothing, and no more.
#[tokio::test]
async fn a_body_which_does_not_end_closes_the_connection_behind_the_answer() {
    for (port, target, status) in answered_without_the_body("endless").await {
        let mut client = H1Client::connect(port).await;

        let head = head_of_a_post(port, target, "Content-Length: 1000000000000\r\n");
        client.stream.write_all(head.as_bytes()).await.unwrap();
        assert_eq!(client.read_response().await.status, status, "{target}");

        let piece = vec![b'x'; 1024 * 1024];
        let mut sent = 0;

        let closed = tokio::time::timeout(TIMEOUT, async {
            while client.stream.write_all(&piece).await.is_ok() {
                sent += piece.len();
            }
        });
        closed.await.expect("the body is read with no end");

        // What the buffers of the two sockets hold goes past the limit.
        let most = crate::consts::MAX_DISCARDED_BODY + 16 * piece.len();
        assert!(sent <= most, "{target}: {sent} bytes");
    }
}

/// A client which waits for `100 Continue` may send no body once it has another answer, and may
/// send it all the same: where the next request begins, nobody knows.
#[tokio::test]
async fn a_body_which_may_not_come_closes_the_connection_behind_the_answer() {
    for (port, target, status) in answered_without_the_body("expect").await {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();

        let head = head_of_a_post(
            port,
            target,
            "Content-Length: 10\r\nExpect: 100-continue\r\n",
        );
        stream.write_all(head.as_bytes()).await.unwrap();

        let received = read_to_the_close(&mut stream).await;
        assert!(
            received.starts_with(&format!("HTTP/1.1 {status} ")),
            "{target}: {received}"
        );
        assert_eq!(received.matches("HTTP/1.1 ").count(), 1, "{target}");
    }
}
