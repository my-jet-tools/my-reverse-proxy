//! The encryption of the bodies of proxied requests, end to end: the client side - `network_key`
//! of the endpoint - and the upstream side - `network_key` of the location - each with its own
//! keys. A client encrypts the way FlUrl's `encrypted(&key)` does; an upstream with a key answers
//! the way a service on my-http-server does (`encode(&key)`). On an `http` endpoint - the h1
//! pipeline, to an h1 upstream and to an h2 one - and on an `http2` one with an h2 client (hyper).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use my_http_server::{EncryptedBody, HttpBodyEncryptionKey, AES128GCM_CONTENT_ENCODING};
use rust_extensions::date_time::DateTimeAsMicroseconds;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;

use super::ambiguous_path_tests::start_endpoint_with_settings;
use super::h1_to_h2_upstream_tests::{answer, Client, H2Upstream, Response, Seen};
use crate::configurations::ListenHttpEndpointType;
use crate::secure::{use_test_network_key, TEST_POOL_NETWORK_KEYS};

const TIMEOUT: Duration = Duration::from_secs(10);

const JSON: &[u8] = br#"{"id":5,"amount":"10.00"}"#;

fn orders() -> HttpBodyEncryptionKey {
    HttpBodyEncryptionKey::from_bytes(&TEST_POOL_NETWORK_KEYS[1].1).unwrap()
}

fn billing() -> HttpBodyEncryptionKey {
    HttpBodyEncryptionKey::from_bytes(&TEST_POOL_NETWORK_KEYS[2].1).unwrap()
}

/// A key the proxy does not have.
fn stranger() -> HttpBodyEncryptionKey {
    HttpBodyEncryptionKey::from_bytes(&[0x99; 32]).unwrap()
}

/// A body the way FlUrl's `encrypted(&key)` sends it, sent at `timestamp`.
fn encrypted_at(
    key: &HttpBodyEncryptionKey,
    body: &[u8],
    timestamp: DateTimeAsMicroseconds,
) -> Vec<u8> {
    EncryptedBody {
        salt: EncryptedBody::random_salt(),
        timestamp,
        body: body.to_vec(),
    }
    .encrypt(key)
}

fn encrypted(key: &HttpBodyEncryptionKey, body: &[u8]) -> Vec<u8> {
    encrypted_at(key, body, DateTimeAsMicroseconds::now())
}

/// A plain HTTP/1.1 upstream which answers as [`H2Upstream`] does: the body back, or the target.
struct H1Upstream {
    port: u16,
    seen: Arc<Mutex<Vec<Seen>>>,
}

impl H1Upstream {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let seen = Arc::new(Mutex::new(Vec::new()));
        let recorded = seen.clone();

        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };

                let recorded = recorded.clone();

                tokio::spawn(async move {
                    let service = hyper::service::service_fn(move |request| {
                        let recorded = recorded.clone();
                        async move {
                            Ok::<_, std::convert::Infallible>(
                                answer(request, recorded, Arc::new(Notify::new())).await,
                            )
                        }
                    });

                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });

        Self { port, seen }
    }

    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
}

/// What a service with a key got.
#[derive(Clone, Debug)]
struct Received {
    /// The body as it came over the wire.
    raw: Vec<u8>,
    content_encoding: Option<String>,
    /// Opened with the key of the service: the sender's clock and the body.
    opened: Option<(i64, Vec<u8>)>,
}

/// A service with a key, the way a service on my-http-server is: it opens a request body
/// encrypted with its key, and answers encrypted with it - the body it got, or the target.
struct ServiceWithKey {
    port: u16,
    received: Arc<Mutex<Vec<Received>>>,
}

impl ServiceWithKey {
    async fn start(key: HttpBodyEncryptionKey, h2: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let received = Arc::new(Mutex::new(Vec::new()));
        let recorded = received.clone();

        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };

                let (recorded, key) = (recorded.clone(), key.clone());

                tokio::spawn(async move {
                    let service = hyper::service::service_fn(move |request| {
                        let (recorded, key) = (recorded.clone(), key.clone());
                        async move {
                            Ok::<_, std::convert::Infallible>(
                                serve_with_key(request, recorded, key).await,
                            )
                        }
                    });

                    if h2 {
                        let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(stream), service)
                            .await;
                    } else {
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(TokioIo::new(stream), service)
                            .await;
                    }
                });
            }
        });

        Self { port, received }
    }

    fn received(&self) -> Vec<Received> {
        self.received.lock().unwrap().clone()
    }
}

async fn serve_with_key(
    request: hyper::Request<hyper::body::Incoming>,
    received: Arc<Mutex<Vec<Received>>>,
    key: HttpBodyEncryptionKey,
) -> hyper::Response<Full<Bytes>> {
    let (parts, body) = request.into_parts();
    let raw = body.collect().await.unwrap().to_bytes().to_vec();

    let content_encoding = parts
        .headers
        .get(hyper::header::CONTENT_ENCODING)
        .map(|value| value.to_str().unwrap().to_string());

    let opened = match content_encoding.as_deref() {
        Some(value) if value.ends_with(AES128GCM_CONTENT_ENCODING) => {
            EncryptedBody::decrypt(&raw, &key)
                .ok()
                .map(|opened| (opened.timestamp.unix_microseconds, opened.body))
        }
        _ => None,
    };

    let plain = match &opened {
        Some((_, body)) => body.clone(),
        None if raw.is_empty() => parts.uri.path().as_bytes().to_vec(),
        None => raw.clone(),
    };

    received.lock().unwrap().push(Received {
        raw,
        content_encoding,
        opened,
    });

    hyper::Response::builder()
        .header("content-encoding", AES128GCM_CONTENT_ENCODING)
        .header("cache-control", "no-store")
        .body(Full::new(Bytes::from(key.encrypt(&plain))))
        .unwrap()
}

/// The proxy under test: one endpoint, with `network_key: <endpoint_key>` when it is given.
async fn start_proxy(
    endpoint_type: ListenHttpEndpointType,
    endpoint_key: Option<&str>,
    locations: &str,
) -> u16 {
    use_test_network_key();

    let endpoint = match endpoint_key {
        Some(key) => format!("  network_key: {key}\n"),
        None => String::new(),
    };

    start_endpoint_with_settings(endpoint_type, &endpoint, locations).await
}

fn location(path: &str, location_type: &str, port: u16, network_key: Option<&str>) -> String {
    let mut yaml = format!(
        "- path: {path}\n  type: {location_type}\n  proxy_pass_to: 'http://127.0.0.1:{port}'\n"
    );

    if let Some(key) = network_key {
        yaml.push_str(&format!("  network_key: {key}\n"));
    }

    yaml
}

/// A request with a body on the raw h1 client. `headers`: more header lines, each with its `\r\n`.
async fn post(client: &mut Client, target: &str, headers: &str, body: &[u8]) -> Response {
    client
        .send_head(
            "POST",
            target,
            &format!("Content-Length: {}\r\n{headers}", body.len()),
        )
        .await;
    client.send(body).await;
    client.read_response().await
}

const ENCRYPTED_JSON: &str = "Content-Type: application/json\r\nContent-Encoding: aes128gcm\r\n";

fn plain_text(response: &Response) -> String {
    String::from_utf8_lossy(&response.body).into_owned()
}

// ---- The client side: the key of the endpoint ----

/// The endpoint has a key, its locations none: the client side is decrypted, the upstream gets
/// plain HTTP, and every answer goes back encrypted.
#[tokio::test]
async fn http_the_key_of_the_endpoint_is_of_its_clients_and_the_upstream_gets_plain_http() {
    let h1 = H1Upstream::start().await;
    let h2 = H2Upstream::start().await;

    let port = start_proxy(
        ListenHttpEndpointType::Http1,
        Some("orders"),
        &format!(
            "{}{}",
            location("/api/", "http", h1.port, None),
            location("/h2/", "http2", h2.port, None)
        ),
    )
    .await;

    // One kept connection: an encrypted exchange leaves it as an ordinary one does.
    let mut client = Client::connect(port).await;

    for target in ["/api/create", "/h2/create"] {
        let response = post(
            &mut client,
            target,
            ENCRYPTED_JSON,
            &encrypted(&orders(), JSON),
        )
        .await;

        assert_eq!(response.status, 200, "{target}: {}", response.head);
        assert_eq!(response.header("content-encoding"), Some("aes128gcm"));
        assert_eq!(response.header("cache-control"), Some("no-store"));
        assert_eq!(orders().decrypt(&response.body).unwrap(), JSON, "{target}");
    }

    for seen in h1.seen().into_iter().chain(h2.seen()) {
        assert_eq!(seen.body, JSON, "{}", seen.target);
        assert!(seen.headers.get("content-encoding").is_none(), "{seen:?}");
        assert_eq!(seen.headers["content-type"], "application/json");
    }

    // A request without a body: its answer goes encrypted too.
    let response = client.get("/api/report").await;
    assert_eq!(response.header("content-encoding"), Some("aes128gcm"));
    assert_eq!(orders().decrypt(&response.body).unwrap(), b"/api/report");
}

#[tokio::test]
async fn http_the_client_side_takes_a_body_once_and_only_encrypted_with_its_key() {
    let h1 = H1Upstream::start().await;
    let port = start_proxy(
        ListenHttpEndpointType::Http1,
        Some("orders"),
        &location("/", "http", h1.port, None),
    )
    .await;

    let mut client = Client::connect(port).await;
    let body = encrypted(&orders(), JSON);

    assert_eq!(
        post(&mut client, "/pay", ENCRYPTED_JSON, &body)
            .await
            .status,
        200
    );

    // The very same bytes again: a replay. The connection goes on after every refusal.
    let response = post(&mut client, "/pay", ENCRYPTED_JSON, &body).await;
    assert_eq!(response.status, 403);
    assert!(plain_text(&response).contains("a body with this salt was already accepted"));

    // A key the proxy does not have; a key the endpoint does not name.
    for key in [stranger(), billing()] {
        let response = post(&mut client, "/pay", ENCRYPTED_JSON, &encrypted(&key, JSON)).await;
        assert_eq!(response.status, 400);
    }

    // A body which came plain.
    let response = post(&mut client, "/pay", "", JSON).await;
    assert_eq!(response.status, 415);
    assert_eq!(response.header("accept-encoding"), Some("aes128gcm"));

    assert_eq!(h1.seen().len(), 1);
}

/// Two keys on the endpoint while one is rotated: either opens, and the answer goes with the one
/// which opened.
#[tokio::test]
async fn http_the_client_side_takes_each_of_its_keys() {
    let h1 = H1Upstream::start().await;
    let port = start_proxy(
        ListenHttpEndpointType::Http1,
        Some("[billing, orders]"),
        &location("/", "http", h1.port, None),
    )
    .await;

    let mut client = Client::connect(port).await;

    for key in [billing(), orders()] {
        let response = post(&mut client, "/x", ENCRYPTED_JSON, &encrypted(&key, JSON)).await;
        assert_eq!(response.status, 200);
        assert_eq!(key.decrypt(&response.body).unwrap(), JSON);
    }
}

#[tokio::test]
async fn http_a_side_whose_key_is_not_installed_answers_503() {
    let h1 = H1Upstream::start().await;
    let port = start_proxy(
        ListenHttpEndpointType::Http1,
        Some("not-installed"),
        &format!(
            "{}{}",
            location("/api/", "http", h1.port, None),
            "- path: /static/\n  type: static\n  body: <b>hello</b>\n"
        ),
    )
    .await;

    let mut client = Client::connect(port).await;

    let response = post(
        &mut client,
        "/api/x",
        ENCRYPTED_JSON,
        &encrypted(&orders(), JSON),
    )
    .await;
    assert_eq!(response.status, 503);
    assert!(!plain_text(&response).contains("not-installed"));

    // No body: the answer has to go encrypted, and there is nothing to encrypt it with.
    assert_eq!(client.get("/api/x").await.status, 503);
    assert_eq!(client.get("/static/x").await.status, 503);

    // The upstream side of a location whose key is not installed.
    let port = start_proxy(
        ListenHttpEndpointType::Http1,
        None,
        &location("/", "http", h1.port, Some("not-installed")),
    )
    .await;
    let mut client = Client::connect(port).await;
    assert_eq!(post(&mut client, "/x", "", JSON).await.status, 503);

    assert!(h1.seen().is_empty());
}

#[tokio::test]
async fn http_what_the_proxy_answers_itself_goes_encrypted_for_the_client() {
    let port = start_proxy(
        ListenHttpEndpointType::Http1,
        Some("orders"),
        "- path: /static/\n  type: static\n  body: <b>hello</b>\n  content_type: text/plain\n",
    )
    .await;

    let response = Client::connect(port).await.get("/static/x").await;

    assert_eq!(response.status, 200);
    assert_eq!(response.header("content-encoding"), Some("aes128gcm"));
    assert_eq!(response.header("content-type"), Some("text/plain"));
    assert_eq!(orders().decrypt(&response.body).unwrap(), b"<b>hello</b>");
}

/// A file too big to be held whole is taken whole all the same where the answer is encrypted - no
/// bigger than any other answer may be there.
#[tokio::test]
async fn a_big_file_goes_encrypted_within_max_buffered_request_body() {
    use crate::http_content_source::test_utils::{big_content, TestSite};

    const LIMIT: usize = 1024 * 1024;

    use_test_network_key();

    let site = TestSite::new();
    let within = big_content(LIMIT);
    std::fs::write(format!("{}/within.bin", site.root()), &within).unwrap();
    std::fs::write(format!("{}/above.bin", site.root()), big_content(LIMIT + 1)).unwrap();

    let endpoint = "  network_key: orders\n  max_buffered_request_body: 1Mb\n";
    let locations = format!("- proxy_pass_to: '{}'\n", site.root());

    let http = start_endpoint_with_settings(ListenHttpEndpointType::Http1, endpoint, &locations);
    let mut client = Client::connect(http.await).await;

    let response = client.get("/within.bin").await;
    assert_eq!(response.status, 200);
    assert_eq!(response.header("content-encoding"), Some("aes128gcm"));
    assert!(orders().decrypt(&response.body).unwrap() == within);

    assert_eq!(client.get("/above.bin").await.status, 502);

    let http2 = start_endpoint_with_settings(ListenHttpEndpointType::Http2, endpoint, &locations);
    let mut client = H2Client::connect(http2.await).await;

    let response = client.call("GET", "/within.bin", &[], Vec::new()).await;
    assert_eq!(response.status, 200);
    assert_eq!(response.headers["content-encoding"], "aes128gcm");
    assert!(orders().decrypt(&response.body).unwrap() == within);

    let response = client.call("GET", "/above.bin", &[], Vec::new()).await;
    assert_eq!(response.status, 502);
}

#[tokio::test]
async fn http_a_body_compressed_before_it_was_encrypted_goes_upstream_compressed() {
    use std::io::Write;

    let h1 = H1Upstream::start().await;
    let port = start_proxy(
        ListenHttpEndpointType::Http1,
        Some("orders"),
        &location("/", "http", h1.port, None),
    )
    .await;

    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(JSON).unwrap();
    let gzipped = encoder.finish().unwrap();

    let mut client = Client::connect(port).await;
    let response = post(
        &mut client,
        "/x",
        "Content-Encoding: gzip, aes128gcm\r\n",
        &encrypted(&orders(), &gzipped),
    )
    .await;

    assert_eq!(response.status, 200);
    assert_eq!(h1.seen()[0].headers["content-encoding"], "gzip");
    assert_eq!(h1.seen()[0].body, gzipped);
    assert_eq!(orders().decrypt(&response.body).unwrap(), gzipped);
}

#[tokio::test]
async fn http_a_chunked_body_is_decrypted_and_goes_upstream_with_its_length() {
    let h1 = H1Upstream::start().await;
    let port = start_proxy(
        ListenHttpEndpointType::Http1,
        Some("orders"),
        &location("/", "http", h1.port, None),
    )
    .await;

    let body = encrypted(&orders(), JSON);
    let (first, second) = body.split_at(10);

    let mut client = Client::connect(port).await;
    client
        .send_head(
            "POST",
            "/x",
            "Content-Encoding: aes128gcm\r\nTransfer-Encoding: chunked\r\n",
        )
        .await;
    client
        .send(format!("{:x}\r\n", first.len()).as_bytes())
        .await;
    client.send(first).await;
    client
        .send(format!("\r\n{:x}\r\n", second.len()).as_bytes())
        .await;
    client.send(second).await;
    client.send(b"\r\n0\r\n\r\n").await;

    let response = client.read_response().await;
    assert_eq!(response.status, 200);
    assert_eq!(orders().decrypt(&response.body).unwrap(), JSON);

    let seen = h1.seen();
    assert_eq!(seen[0].body, JSON);
    assert_eq!(seen[0].headers["content-length"], JSON.len().to_string());
    assert!(seen[0].headers.get("transfer-encoding").is_none());
}

#[tokio::test]
async fn http_expect_100_continue_is_answered_by_the_proxy_which_takes_the_body() {
    let h1 = H1Upstream::start().await;
    let port = start_proxy(
        ListenHttpEndpointType::Http1,
        Some("orders"),
        &location("/", "http", h1.port, None),
    )
    .await;

    let body = encrypted(&orders(), JSON);

    let mut client = Client::connect(port).await;
    client
        .send_head(
            "POST",
            "/x",
            &format!(
                "Content-Length: {}\r\nContent-Encoding: aes128gcm\r\nExpect: 100-continue\r\n",
                body.len()
            ),
        )
        .await;

    let (status, _) = client.read_head().await;
    assert_eq!(status, 100);

    client.send(&body).await;

    let response = client.read_response().await;
    assert_eq!(response.status, 200);
    assert_eq!(orders().decrypt(&response.body).unwrap(), JSON);
    assert!(h1.seen()[0].headers.get("expect").is_none());
}

/// The client is FlUrl itself: what it sends opens, and what it gets opens with its key.
#[tokio::test]
async fn http_a_call_of_flurl_goes_through() {
    let h1 = H1Upstream::start().await;
    let port = start_proxy(
        ListenHttpEndpointType::Http1,
        Some("orders"),
        &location("/", "http", h1.port, None),
    )
    .await;

    // `localhost`: the name of the endpoint under test, which the `Host` of the request has to be.
    let mut response = flurl::FlUrl::new(format!("http://localhost:{port}"))
        .append_path_segment("flurl")
        .encrypted(&orders())
        .post(my_http_utils::body::HttpRequestBody::from_raw_data(
            JSON.to_vec(),
            Some("application/json"),
        ))
        .await
        .unwrap();

    assert_eq!(response.get_status_code(), 200);
    assert_eq!(
        response.get_header("content-encoding").unwrap(),
        Some("aes128gcm")
    );

    let body = response
        .get_body()
        .unwrap()
        .into_vec(1024 * 1024)
        .await
        .unwrap();

    assert_eq!(orders().decrypt(&body).unwrap(), JSON);
    assert_eq!(h1.seen()[0].body, JSON);
}

#[tokio::test]
async fn http_a_websocket_is_not_passed_on_where_a_side_has_keys() {
    let h1 = H1Upstream::start().await;

    for (endpoint_key, location_key) in [(Some("orders"), None), (None, Some("orders"))] {
        let port = start_proxy(
            ListenHttpEndpointType::Http1,
            endpoint_key,
            &location("/", "http", h1.port, location_key),
        )
        .await;

        let mut client = Client::connect(port).await;
        client
            .send_head(
                "GET",
                "/ws",
                "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n",
            )
            .await;

        assert_eq!(client.read_response().await.status, 400);
    }

    assert!(h1.seen().is_empty());
}

// ---- The upstream side: the key of the location ----

/// The location has a key, the endpoint none: the client talks plain HTTP, the upstream gets the
/// body encrypted with the key of the location and its encrypted answer is opened - the client
/// gets no word of the encryption.
#[tokio::test]
async fn http_the_key_of_a_location_is_of_its_upstream_and_the_client_talks_plain() {
    for (location_type, h2) in [("http", false), ("http2", true)] {
        let service = ServiceWithKey::start(billing(), h2).await;
        let port = start_proxy(
            ListenHttpEndpointType::Http1,
            None,
            &location("/", location_type, service.port, Some("billing")),
        )
        .await;

        let mut client = Client::connect(port).await;

        let before = DateTimeAsMicroseconds::now().unix_microseconds;
        let response = post(
            &mut client,
            "/x",
            "Content-Type: application/json\r\n",
            JSON,
        )
        .await;

        assert_eq!(response.status, 200, "{location_type}: {}", response.head);
        assert_eq!(response.body, JSON, "{location_type}");
        assert_eq!(response.header("content-encoding"), None, "{location_type}");

        let received = service.received();
        let (sent_at, body) = received[0]
            .opened
            .clone()
            .expect("the body opens with the key");
        assert_eq!(body, JSON);
        assert!(sent_at >= before, "{location_type}: the proxy's own clock");
        assert_eq!(received[0].content_encoding.as_deref(), Some("aes128gcm"));

        // No body: nothing to encrypt; the encrypted answer is opened all the same.
        let response = client.get("/report").await;
        assert_eq!(response.body, b"/report", "{location_type}");
        assert_eq!(response.header("content-encoding"), None);
    }
}

/// Different keys on the two sides: the body is opened with the key of the endpoint and goes
/// upstream encrypted with the one of the location - with the clock the client sent it at - and
/// the answer comes back the other way round.
#[tokio::test]
async fn http_between_two_keys_a_body_is_encrypted_again_with_the_clock_of_the_client() {
    for (location_type, h2) in [("http", false), ("http2", true)] {
        let service = ServiceWithKey::start(billing(), h2).await;
        let port = start_proxy(
            ListenHttpEndpointType::Http1,
            Some("orders"),
            &location("/", location_type, service.port, Some("billing")),
        )
        .await;

        let mut client = Client::connect(port).await;

        let sent_at = DateTimeAsMicroseconds::now();
        let response = post(
            &mut client,
            "/x",
            ENCRYPTED_JSON,
            &encrypted_at(&orders(), JSON, sent_at),
        )
        .await;

        assert_eq!(response.status, 200, "{location_type}: {}", response.head);
        assert_eq!(response.header("content-encoding"), Some("aes128gcm"));
        assert_eq!(
            orders().decrypt(&response.body).unwrap(),
            JSON,
            "{location_type}"
        );

        let received = service.received();
        assert_eq!(
            received[0].opened,
            Some((sent_at.unix_microseconds, JSON.to_vec())),
            "{location_type}"
        );
    }
}

/// The same key on both sides: nothing is decrypted to be encrypted again - the bodies pass as
/// they are, both ways.
#[tokio::test]
async fn http_with_the_same_key_on_both_sides_the_bodies_pass_as_they_are() {
    let service = ServiceWithKey::start(orders(), false).await;
    let port = start_proxy(
        ListenHttpEndpointType::Http1,
        Some("orders"),
        &location("/", "http", service.port, Some("orders")),
    )
    .await;

    let mut client = Client::connect(port).await;
    let body = encrypted(&orders(), JSON);

    let response = post(&mut client, "/x", ENCRYPTED_JSON, &body).await;

    assert_eq!(response.status, 200);
    assert_eq!(orders().decrypt(&response.body).unwrap(), JSON);
    assert_eq!(
        service.received()[0].raw,
        body,
        "the very bytes of the client"
    );
}

// ---- The hyper path ----

/// An h2c client: requests with a body, headers of its own.
struct H2Client {
    sender: hyper::client::conn::http2::SendRequest<Full<Bytes>>,
    port: u16,
}

struct H2Response {
    status: u16,
    headers: http::HeaderMap,
    body: Vec<u8>,
}

impl H2Client {
    async fn connect(port: u16) -> Self {
        let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();

        let (sender, connection) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
                .await
                .unwrap();

        tokio::spawn(connection);

        Self { sender, port }
    }

    async fn call(
        &mut self,
        method: &str,
        target: &str,
        headers: &[(&str, &str)],
        body: Vec<u8>,
    ) -> H2Response {
        let mut request = hyper::Request::builder()
            .method(method)
            .uri(format!("http://localhost:{}{target}", self.port));

        for (name, value) in headers {
            request = request.header(*name, *value);
        }

        let response = tokio::time::timeout(
            TIMEOUT,
            self.sender
                .send_request(request.body(Full::new(Bytes::from(body))).unwrap()),
        )
        .await
        .expect("no response in time")
        .unwrap();

        let (parts, body) = response.into_parts();

        H2Response {
            status: parts.status.as_u16(),
            headers: parts.headers,
            body: body.collect().await.unwrap().to_bytes().to_vec(),
        }
    }
}

const H2_ENCRYPTED_JSON: [(&str, &str); 2] = [
    ("content-type", "application/json"),
    ("content-encoding", "aes128gcm"),
];

#[tokio::test]
async fn http2_the_client_side_is_decrypted_and_every_answer_encrypted() {
    let h1 = H1Upstream::start().await;
    let h2 = H2Upstream::start().await;

    let port = start_proxy(
        ListenHttpEndpointType::Http2,
        Some("orders"),
        &format!(
            "{}{}",
            location("/api/", "http", h1.port, None),
            location("/h2/", "http2", h2.port, None)
        ),
    )
    .await;

    let mut client = H2Client::connect(port).await;

    for target in ["/api/create", "/h2/create"] {
        let response = client
            .call(
                "POST",
                target,
                &H2_ENCRYPTED_JSON,
                encrypted(&orders(), JSON),
            )
            .await;

        assert_eq!(response.status, 200, "{target}");
        assert_eq!(response.headers["content-encoding"], "aes128gcm");
        assert_eq!(response.headers["cache-control"], "no-store");
        assert_eq!(orders().decrypt(&response.body).unwrap(), JSON, "{target}");
    }

    for seen in h1.seen().into_iter().chain(h2.seen()) {
        assert_eq!(seen.body, JSON, "{}", seen.target);
        assert!(seen.headers.get("content-encoding").is_none(), "{seen:?}");
    }

    let body = encrypted(&orders(), JSON);
    assert_eq!(
        client
            .call("POST", "/h2/pay", &H2_ENCRYPTED_JSON, body.clone())
            .await
            .status,
        200
    );
    assert_eq!(
        client
            .call("POST", "/h2/pay", &H2_ENCRYPTED_JSON, body)
            .await
            .status,
        403
    );

    let response = client
        .call(
            "POST",
            "/api/pay",
            &[("content-type", "application/json")],
            JSON.to_vec(),
        )
        .await;
    assert_eq!(response.status, 415);
    assert_eq!(response.headers["accept-encoding"], "aes128gcm");

    let response = client.call("GET", "/api/report", &[], Vec::new()).await;
    assert_eq!(orders().decrypt(&response.body).unwrap(), b"/api/report");
}

#[tokio::test]
async fn http2_between_two_keys_a_body_is_encrypted_again() {
    for (location_type, h2) in [("http", false), ("http2", true)] {
        let service = ServiceWithKey::start(billing(), h2).await;
        let port = start_proxy(
            ListenHttpEndpointType::Http2,
            Some("orders"),
            &location("/", location_type, service.port, Some("billing")),
        )
        .await;

        let mut client = H2Client::connect(port).await;

        let sent_at = DateTimeAsMicroseconds::now();
        let response = client
            .call(
                "POST",
                "/x",
                &H2_ENCRYPTED_JSON,
                encrypted_at(&orders(), JSON, sent_at),
            )
            .await;

        assert_eq!(response.status, 200, "{location_type}");
        assert_eq!(
            orders().decrypt(&response.body).unwrap(),
            JSON,
            "{location_type}"
        );
        assert_eq!(
            service.received()[0].opened,
            Some((sent_at.unix_microseconds, JSON.to_vec())),
            "{location_type}"
        );

        // The upstream side alone: the client talks plain.
        let port = start_proxy(
            ListenHttpEndpointType::Http2,
            None,
            &location("/", location_type, service.port, Some("billing")),
        )
        .await;
        let response = H2Client::connect(port)
            .await
            .call(
                "POST",
                "/y",
                &[("content-type", "application/json")],
                JSON.to_vec(),
            )
            .await;
        assert_eq!(response.status, 200, "{location_type}");
        assert_eq!(response.body, JSON, "{location_type}");
        assert!(response.headers.get("content-encoding").is_none());
    }
}
