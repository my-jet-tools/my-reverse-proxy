//! What becomes of an http/1.1 request whose upstream connection ends before its answer.

use super::{
    ambiguous_path_tests::{start_endpoint_with_locations, H1Client},
    raw_upstream::RawUpstream,
};
use crate::configurations::ListenHttpEndpointType;

const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
const HANG_UP: &[u8] = b"";

/// The upstream takes the second request through the connection the first one was answered by, and
/// closes it without a word. It closed a connection it had no use for any more - or it has executed
/// the request, and failed to say so. Nobody can tell, so only a request which does the same when it
/// is executed twice is sent again.
#[tokio::test]
async fn a_request_the_upstream_may_have_executed_is_sent_again_only_if_that_is_safe() {
    for (method, status, sent) in [
        ("GET", 200, 2),
        ("PUT", 200, 2),
        ("DELETE", 200, 2),
        ("POST", 503, 1),
        ("PATCH", 503, 1),
    ] {
        let upstream = RawUpstream::start(&[OK, HANG_UP, OK]).await;
        let port = start_endpoint_with_locations(
            ListenHttpEndpointType::Http1,
            &format!(
                "- path: /\n  type: http\n  proxy_pass_to: http://127.0.0.1:{}\n",
                upstream.port
            ),
        )
        .await;
        let mut client = H1Client::connect(port).await;

        assert_eq!(client.get("/first", None).await.status, 200);

        let response = client
            .request(method, "/order", "Content-Length: 4\r\n", b"body")
            .await;

        let received = upstream.received();
        let came = received.concat().matches(" /order ").count();
        assert_eq!((response.status, came), (status, sent), "{method}");
        assert!(
            received[0].contains(" /order "),
            "{method}: the request did not go through the kept connection: {received:?}"
        );
    }
}
