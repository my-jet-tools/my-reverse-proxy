//! `Connection`, and every header it names, is of one connection (RFC 9110 §7.6.1). A request goes
//! through two of them, the one of the client and the one to the upstream, and nothing said of one
//! gets to the other: end to end, through the h1 pipeline (an `http` endpoint) and through hyper
//! (an `https2` one with an http/1.1 client).

use super::{
    files_location_tests::{start_host, BoxedStream, H1Client, H1Response},
    h1_to_h2_upstream_tests::H2Upstream,
    raw_upstream::RawUpstream,
};
use crate::configurations::ListenHttpEndpointType;

const BOTH_PATHS: [ListenHttpEndpointType; 2] = [
    ListenHttpEndpointType::Http1,
    ListenHttpEndpointType::Https2,
];

/// What a client says of its connection, next to one header of its request. It names a header the
/// proxy writes itself as well.
const REQUEST_HEADERS: &str = "Connection: keep-alive, X-Of-The-Connection, X-Forwarded-For\r\n\
     X-Of-The-Connection: 1\r\nX-Of-The-Request: 2\r\nKeep-Alive: timeout=5\r\n\
     Proxy-Connection: keep-alive\r\nTE: gzip\r\nUpgrade: h2c\r\n";

const OF_THE_CONNECTION: [&str; 6] = [
    "connection",
    "x-of-the-connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "upgrade",
];

/// An http/1.1 client of the endpoint, over TLS where it has it.
async fn connect(endpoint_type: ListenHttpEndpointType, port: u16) -> H1Client<BoxedStream> {
    if endpoint_type.is_https_or_mcp() {
        H1Client::connect_tls(port).await.boxed()
    } else {
        H1Client::connect(port).await.boxed()
    }
}

/// An endpoint with one location in front of the upstream.
async fn start_proxy(
    endpoint_type: ListenHttpEndpointType,
    location_type: &str,
    upstream_port: u16,
) -> u16 {
    start_host(
        endpoint_type,
        "",
        &format!(
            "- path: /\n  type: {location_type}\n  proxy_pass_to: http://127.0.0.1:{upstream_port}\n"
        ),
    )
    .await
    .port
}

/// The value of a header of the head of a request or of an answer.
fn header<'s>(head: &'s str, name: &str) -> Option<&'s str> {
    head.lines().find_map(|line| {
        let (header, value) = line.split_once(':')?;
        header.eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

#[tokio::test]
async fn an_http1_upstream_gets_nothing_said_of_the_connection_of_the_client() {
    for endpoint_type in BOTH_PATHS {
        let upstream =
            RawUpstream::start(&[b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"]).await;
        let port = start_proxy(endpoint_type, "http", upstream.port).await;

        let mut client = connect(endpoint_type, port).await;
        let response = client.request("GET", "/", REQUEST_HEADERS, b"").await;
        assert_eq!(response.status, 200);

        let received = upstream.received();
        let head = &received[0];

        for name in OF_THE_CONNECTION {
            assert_eq!(header(head, name), None, "{endpoint_type:?} {name}: {head}");
        }

        assert_eq!(header(head, "x-of-the-request"), Some("2"), "{head}");
        assert_eq!(header(head, "x-forwarded-for"), Some("127.0.0.1"), "{head}");
    }
}

/// hyper takes away what `Connection` names before it sends a request over h2: the headers the
/// proxy wrote, too, if the client could name them.
#[tokio::test]
async fn an_h2_upstream_gets_every_header_of_the_proxy() {
    for endpoint_type in BOTH_PATHS {
        let upstream = H2Upstream::start().await;
        let port = start_proxy(endpoint_type, "http2", upstream.port).await;

        let mut client = connect(endpoint_type, port).await;
        let response = client.request("GET", "/", REQUEST_HEADERS, b"").await;
        assert_eq!(response.status, 200);

        let seen = upstream.seen();
        let headers = &seen[0].headers;

        for name in OF_THE_CONNECTION {
            assert_eq!(headers.get(name), None, "{endpoint_type:?} {name}");
        }

        assert_eq!(headers.get("x-of-the-request").unwrap(), "2");
        assert_eq!(headers.get("x-forwarded-for").unwrap(), "127.0.0.1");
    }
}

/// `Connection: close` is said to the proxy: its connection is the one which is closed, behind
/// the answer - of an upstream, or of the proxy itself.
#[tokio::test]
async fn a_client_which_asks_for_it_has_its_connection_closed_behind_the_answer() {
    for endpoint_type in BOTH_PATHS {
        let upstream =
            RawUpstream::start(&[b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"]).await;
        let port = start_host(
            endpoint_type,
            "",
            &format!(
                "- path: /static\n  type: static\n  status_code: 200\n  body: <p>ok</p>\n\
                 - path: /\n  type: http\n  proxy_pass_to: http://127.0.0.1:{}\n",
                upstream.port
            ),
        )
        .await
        .port;

        for (target, body) in [("/", "ok"), ("/static", "<p>ok</p>")] {
            let mut client = connect(endpoint_type, port).await;

            for headers in ["", "Connection: close\r\n"] {
                let response = client.request("GET", target, headers, b"").await;
                assert_eq!(response.status, 200, "{endpoint_type:?} {target}");
                assert_eq!(response.body, body.as_bytes(), "{endpoint_type:?} {target}");
            }

            client.assert_closed().await;
        }

        for head in upstream.received() {
            assert_eq!(header(&head, "connection"), None, "{head}");
        }
    }
}

/// The other way round: an upstream which closes its connection closes no connection of a client,
/// and is not sent another request through it.
#[tokio::test]
async fn a_client_gets_nothing_said_of_the_connection_to_the_upstream() {
    for endpoint_type in BOTH_PATHS {
        let upstream = RawUpstream::start(&[
            b"HTTP/1.1 200 OK\r\nConnection: close, X-Of-The-Connection\r\n\
              X-Of-The-Connection: 1\r\nX-Of-The-Answer: 2\r\nKeep-Alive: timeout=5\r\n\
              Upgrade: h2c\r\ncontent-length: 2\r\n\r\nok",
        ])
        .await;
        let port = start_proxy(endpoint_type, "http", upstream.port).await;

        let mut client = connect(endpoint_type, port).await;

        for _ in 0..2 {
            let H1Response { status, head, body } = client.request("GET", "/", "", b"").await;
            assert_eq!(status, 200);
            assert_eq!(body, b"ok");

            for name in OF_THE_CONNECTION {
                assert_eq!(
                    header(&head, name),
                    None,
                    "{endpoint_type:?} {name}: {head}"
                );
            }

            assert_eq!(header(&head, "x-of-the-answer"), Some("2"), "{head}");
        }

        // The upstream here keeps its connection open: a second request through it would be seen.
        assert_eq!(upstream.received().len(), 2, "{endpoint_type:?}");
    }
}

/// `Upgrade` of a `426` is for the client: it is told the protocol it is to come with
/// (RFC 9110 §15.5.22).
#[tokio::test]
async fn a_426_says_which_protocol_it_wants() {
    for endpoint_type in BOTH_PATHS {
        let upstream = RawUpstream::start(&[
            b"HTTP/1.1 426 Upgrade Required\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
              content-length: 0\r\n\r\n",
        ])
        .await;
        let port = start_proxy(endpoint_type, "http", upstream.port).await;

        let mut client = connect(endpoint_type, port).await;
        let response = client.request("GET", "/", "", b"").await;

        assert_eq!(response.status, 426);
        assert_eq!(
            header(&response.head, "upgrade"),
            Some("websocket"),
            "{endpoint_type:?} {}",
            response.head
        );
    }
}
