//! Where the body of an answer of an http/1.1 upstream ends, and what becomes of the connections
//! behind it: end to end, on an `http` endpoint (the h1 pipeline).

use std::time::Duration;

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

use super::{
    ambiguous_path_tests::{find, start_endpoint_with_locations},
    raw_upstream::RawUpstream,
};
use crate::configurations::ListenHttpEndpointType;

const TIMEOUT: Duration = Duration::from_secs(3);

const SECOND: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecond";

async fn start_proxy(location_type: &str, upstream: &RawUpstream) -> u16 {
    start_endpoint_with_locations(
        ListenHttpEndpointType::Http1,
        &format!(
            "- path: /\n  type: {location_type}\n  proxy_pass_to: http://127.0.0.1:{}\n",
            upstream.port
        ),
    )
    .await
}

struct Client {
    stream: TcpStream,
    port: u16,
}

impl Client {
    async fn connect(port: u16) -> Self {
        Self {
            stream: TcpStream::connect(("127.0.0.1", port)).await.unwrap(),
            port,
        }
    }

    async fn send(&mut self, method: &str, target: &str, headers: &str) {
        let request = format!(
            "{method} {target} HTTP/1.1\r\nHost: localhost:{}\r\n{headers}\r\n",
            self.port
        );
        self.stream.write_all(request.as_bytes()).await.unwrap();
    }

    /// Everything up to `end` and nothing behind it: the client sends its next request only once
    /// it has the answer to this one.
    async fn read_until(&mut self, end: &[u8]) -> String {
        let mut received = Vec::new();
        let mut buffer = [0u8; 1024];

        while !received.ends_with(end) {
            let read = tokio::time::timeout(TIMEOUT, self.stream.read(&mut buffer))
                .await
                .unwrap_or_else(|_| {
                    panic!("no more came: {:?}", String::from_utf8_lossy(&received))
                })
                .unwrap();

            assert!(
                read > 0,
                "the connection is closed: {:?}",
                String::from_utf8_lossy(&received)
            );
            received.extend_from_slice(&buffer[..read]);
        }

        String::from_utf8(received).unwrap()
    }

    async fn read_to_the_end(&mut self) -> String {
        let mut received = Vec::new();
        tokio::time::timeout(TIMEOUT, self.stream.read_to_end(&mut received))
            .await
            .expect("the connection is still open")
            .unwrap();

        String::from_utf8(received).unwrap()
    }
}

/// The data of a chunked body which came whole.
fn data_of_chunks(mut body: &[u8]) -> String {
    let mut data = Vec::new();

    loop {
        let size_end = find(body, b"\r\n").expect("a size line");
        let size =
            usize::from_str_radix(std::str::from_utf8(&body[..size_end]).unwrap(), 16).unwrap();
        body = &body[size_end + 2..];

        if size == 0 {
            assert_eq!(body, b"\r\n");
            return String::from_utf8(data).unwrap();
        }

        data.extend_from_slice(&body[..size]);
        assert_eq!(&body[size..size + 2], b"\r\n");
        body = &body[size + 2..];
    }
}

/// A length in the head of such an answer is the one another request would get: nobody waits for
/// it, and the connections of both sides go on behind the head.
#[tokio::test]
async fn the_connection_goes_on_after_an_answer_with_no_body() {
    const ANSWERS: [(&str, &[&[u8]]); 5] = [
        (
            "HEAD",
            &[b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n", SECOND],
        ),
        (
            "HEAD",
            &[
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
                SECOND,
            ],
        ),
        ("HEAD", &[b"HTTP/1.1 200 OK\r\nX-Note: a\r\n\r\n", SECOND]),
        (
            "GET",
            &[
                b"HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\n\r\n",
                SECOND,
            ],
        ),
        (
            "GET",
            &[b"HTTP/1.1 204 No Content\r\nX-Note: a\r\n\r\n", SECOND],
        ),
    ];

    for (method, answers) in ANSWERS {
        let upstream = RawUpstream::start(answers).await;
        let mut client = Client::connect(start_proxy("http", &upstream).await).await;

        client.send(method, "/first", "").await;
        let head = client.read_until(b"\r\n\r\n").await;
        assert_eq!(head.as_bytes(), answers[0], "{method}");

        client.send("GET", "/second", "").await;
        let second = client.read_until(b"second").await;
        assert_eq!(second.as_bytes(), SECOND, "{method}");

        assert_eq!(upstream.received().len(), 1, "{method} {head}");
    }
}

/// An upstream which gives no length closes its connection behind the body. The client gets the
/// body in chunks - it is told where it ends - and its own connection goes on.
#[tokio::test]
async fn an_answer_with_no_length_is_passed_on_to_its_end() {
    for location_type in ["http", "mcp"] {
        let upstream = RawUpstream::start_closing(&[
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: hello\n\ndata: world\n\n",
            SECOND,
        ])
        .await;
        let mut client = Client::connect(start_proxy(location_type, &upstream).await).await;

        client.send("GET", "/first", "").await;
        let first = client.read_until(b"0\r\n\r\n").await;
        let (head, body) = first.split_once("\r\n\r\n").unwrap();

        assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
        assert!(head.contains("\r\nTransfer-Encoding: chunked"), "{head}");
        assert_eq!(
            data_of_chunks(body.as_bytes()),
            "data: hello\n\ndata: world\n\n"
        );

        client.send("GET", "/second", "").await;
        let second = client.read_until(b"second").await;
        assert_eq!(second.as_bytes(), SECOND);

        assert_eq!(upstream.received().len(), 2);
    }
}

/// The proxy would find one end of the body and the client another one: what is between the two
/// would be the start of the next answer to the client.
#[tokio::test]
async fn an_answer_with_two_ends_of_its_body_is_not_passed_on() {
    const ANSWERS: [&[&[u8]]; 4] = [
        &[b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\nhello"],
        &[b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 50\r\n\r\nhello"],
        &[b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\nhello"],
        &[b"HTTP/1.1 200 OK\r\nContent-Length: five\r\n\r\nhello"],
    ];

    for answers in ANSWERS {
        let upstream = RawUpstream::start(answers).await;
        let mut client = Client::connect(start_proxy("http", &upstream).await).await;

        client.send("GET", "/", "").await;
        let head = tokio::time::timeout(TIMEOUT, async {
            let mut buffer = [0u8; 4096];
            let read = client.stream.read(&mut buffer).await.unwrap();
            String::from_utf8_lossy(&buffer[..read]).into_owned()
        })
        .await
        .expect("answered at once");

        assert!(
            head.starts_with("HTTP/1.1 502 "),
            "{head} for {}",
            String::from_utf8_lossy(answers[0])
        );
    }
}

/// The answer to a handshake which is no `101` is an ordinary one: the client gets all of it, and
/// its connection is closed behind it.
#[tokio::test]
async fn a_refused_websocket_gets_the_whole_answer() {
    const HANDSHAKE: &str = "Upgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";

    const ANSWERS: [(&[&[u8]], &str); 2] = [
        (
            &[b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\n\r\nnot for you"],
            "not for you",
        ),
        (
            &[b"HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\n\r\n"],
            "",
        ),
    ];

    for (answers, expected) in ANSWERS {
        let upstream = RawUpstream::start_closing(answers).await;
        let mut client = Client::connect(start_proxy("http", &upstream).await).await;

        client.send("GET", "/ws", HANDSHAKE).await;
        let answer = client.read_to_the_end().await;
        let (head, body) = answer.split_once("\r\n\r\n").unwrap();

        assert_eq!(body, expected);
        assert!(head.contains("\r\nConnection: close"), "{head}");
    }
}
