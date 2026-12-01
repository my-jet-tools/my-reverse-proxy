//! A location with `network_key`, end to end: the client encrypts its body the way FlUrl's
//! `encrypted(&key)` does, the upstream gets it plain and answers plain, and the client gets the
//! answer encrypted with its key. On an `http` endpoint - the h1 pipeline, to an h1 upstream and to
//! an h2 one - and on an `http2` one with an h2 client (hyper), to both again.
//!
//! The upstreams answer every request with its body - or its target when it has none - and keep
//! what they got.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use my_http_server::{EncryptedBody, HttpBodyEncryptionKey};
use rust_extensions::date_time::DateTimeAsMicroseconds;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;

use super::ambiguous_path_tests::{start_endpoint_with_locations, start_endpoint_with_settings};
use super::h1_to_h2_upstream_tests::{answer, Client, H2Upstream, Response, Seen};
use crate::configurations::ListenHttpEndpointType;
use crate::secure::{use_test_network_key, TEST_NETWORK_KEY, TEST_POOL_NETWORK_KEYS};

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

/// A body the way FlUrl's `encrypted(&key)` sends it: the sender's clock, a fresh salt.
fn encrypted(key: &HttpBodyEncryptionKey, body: &[u8]) -> Vec<u8> {
    EncryptedBody {
        salt: EncryptedBody::random_salt(),
        timestamp: DateTimeAsMicroseconds::now(),
        body: body.to_vec(),
    }
    .encrypt(key)
}

/// An HTTP/1.1 upstream which answers as [`H2Upstream`] does.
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

/// `/orders/` and `/h2orders/` take the key `orders` - to the h1 and to the h2 upstream;
/// `/rotated/` takes `billing` and `orders`; `/control/` the key `default` of the tests;
/// `/missing/` names a key the pool does not have; `/plain/` has none.
fn locations(h1_port: u16, h2_port: u16) -> String {
    let h1 = format!("'http://127.0.0.1:{h1_port}'");
    let h2 = format!("'http://127.0.0.1:{h2_port}'");

    format!(
        "- path: /orders/\n  type: http\n  proxy_pass_to: {h1}\n  network_key: orders\n\
         - path: /h2orders/\n  type: http2\n  proxy_pass_to: {h2}\n  network_key: orders\n\
         - path: /rotated/\n  type: http\n  proxy_pass_to: {h1}\n  network_key: [billing, orders]\n\
         - path: /control/\n  type: http\n  proxy_pass_to: {h1}\n  network_key: default\n\
         - path: /missing/\n  type: http\n  proxy_pass_to: {h1}\n  network_key: not-installed\n\
         - path: /plain/\n  type: http\n  proxy_pass_to: {h1}\n"
    )
}

struct Proxy {
    port: u16,
    h1: H1Upstream,
    h2: H2Upstream,
}

async fn start(endpoint_type: ListenHttpEndpointType) -> Proxy {
    use_test_network_key();

    let h1 = H1Upstream::start().await;
    let h2 = H2Upstream::start().await;
    let port = start_endpoint_with_locations(endpoint_type, &locations(h1.port, h2.port)).await;

    Proxy { port, h1, h2 }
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

#[tokio::test]
async fn http_an_encrypted_body_goes_upstream_plain_and_its_answer_comes_back_encrypted() {
    let proxy = start(ListenHttpEndpointType::Http1).await;

    // One kept connection: an encrypted exchange leaves it as an ordinary one does.
    let mut client = Client::connect(proxy.port).await;

    for target in ["/orders/create", "/h2orders/create", "/orders/again"] {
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

    for seen in proxy.h1.seen().into_iter().chain(proxy.h2.seen()) {
        assert_eq!(seen.method, "POST");
        assert_eq!(seen.body, JSON, "{}", seen.target);
        assert!(seen.headers.get("content-encoding").is_none(), "{seen:?}");
        assert_eq!(seen.headers["content-type"], "application/json");
    }

    assert_eq!(proxy.h1.seen().len(), 2);
    assert_eq!(
        proxy.h1.seen()[0].headers["content-length"],
        JSON.len().to_string()
    );
    assert_eq!(proxy.h2.seen().len(), 1);
}

#[tokio::test]
async fn http_a_body_is_taken_once_and_one_which_does_not_open_goes_nowhere() {
    let proxy = start(ListenHttpEndpointType::Http1).await;
    let mut client = Client::connect(proxy.port).await;

    let body = encrypted(&orders(), JSON);

    let response = post(&mut client, "/orders/pay", ENCRYPTED_JSON, &body).await;
    assert_eq!(response.status, 200);

    // The very same bytes again: a replay. The connection goes on after every refusal.
    let response = post(&mut client, "/orders/pay", ENCRYPTED_JSON, &body).await;
    assert_eq!(response.status, 403);
    assert!(
        plain_text(&response).contains("a body with this salt was already accepted"),
        "{}",
        plain_text(&response)
    );

    // A key the proxy does not have; a key of another location.
    for key in [stranger(), billing()] {
        let response = post(
            &mut client,
            "/orders/pay",
            ENCRYPTED_JSON,
            &encrypted(&key, JSON),
        )
        .await;
        assert_eq!(response.status, 400);
        assert!(
            plain_text(&response).contains("the key is wrong or the body is damaged"),
            "{}",
            plain_text(&response)
        );
    }

    // A body which came plain.
    let response = post(
        &mut client,
        "/orders/pay",
        "Content-Type: application/json\r\n",
        JSON,
    )
    .await;
    assert_eq!(response.status, 415);
    assert_eq!(response.header("accept-encoding"), Some("aes128gcm"));

    // Only the first one reached the upstream - and a location without the setting is as it was.
    assert_eq!(proxy.h1.seen().len(), 1);

    let response = post(&mut client, "/plain/x", "", JSON).await;
    assert_eq!(response.status, 200);
    assert_eq!(response.body, JSON);
    assert_eq!(response.header("content-encoding"), None);
}

#[tokio::test]
async fn http_a_location_takes_each_of_its_keys_and_answers_with_the_one_which_opened() {
    let proxy = start(ListenHttpEndpointType::Http1).await;
    let mut client = Client::connect(proxy.port).await;

    for key in [billing(), orders()] {
        let response = post(
            &mut client,
            "/rotated/x",
            ENCRYPTED_JSON,
            &encrypted(&key, JSON),
        )
        .await;

        assert_eq!(response.status, 200);
        assert_eq!(key.decrypt(&response.body).unwrap(), JSON);
    }

    assert_eq!(proxy.h1.seen().len(), 2);
}

/// The pool is one: a location names `default` - the key of the control port - as it names any
/// other.
#[tokio::test]
async fn http_a_location_takes_a_default_key_of_the_pool_as_well() {
    let proxy = start(ListenHttpEndpointType::Http1).await;
    let mut client = Client::connect(proxy.port).await;

    let default_key = HttpBodyEncryptionKey::from_bytes(&TEST_NETWORK_KEY).unwrap();

    let response = post(
        &mut client,
        "/control/x",
        ENCRYPTED_JSON,
        &encrypted(&default_key, JSON),
    )
    .await;
    assert_eq!(response.status, 200);
    assert_eq!(default_key.decrypt(&response.body).unwrap(), JSON);

    // ... and not a key it does not name.
    let response = post(
        &mut client,
        "/control/x",
        ENCRYPTED_JSON,
        &encrypted(&orders(), JSON),
    )
    .await;
    assert_eq!(response.status, 400);

    assert_eq!(proxy.h1.seen().len(), 1);
}

#[tokio::test]
async fn http_a_location_whose_key_is_not_installed_answers_503() {
    let proxy = start(ListenHttpEndpointType::Http1).await;
    let mut client = Client::connect(proxy.port).await;

    let response = post(
        &mut client,
        "/missing/x",
        ENCRYPTED_JSON,
        &encrypted(&orders(), JSON),
    )
    .await;
    assert_eq!(response.status, 503);
    assert!(!plain_text(&response).contains("not-installed"));

    // A request with no body as well: its answer has to go encrypted, and there is nothing to
    // encrypt it with.
    let response = client.get("/missing/x").await;
    assert_eq!(response.status, 503);

    assert!(proxy.h1.seen().is_empty());
}

/// Every answer with a body goes encrypted: to a request with no body, with the first key of the
/// location - whatever the request asks for.
#[tokio::test]
async fn http_the_answer_to_a_request_without_a_body_goes_encrypted() {
    let proxy = start(ListenHttpEndpointType::Http1).await;
    let mut client = Client::connect(proxy.port).await;

    for target in ["/orders/report", "/h2orders/report"] {
        let response = client.get(target).await;
        assert_eq!(response.status, 200, "{target}");
        assert_eq!(response.header("content-encoding"), Some("aes128gcm"));
        assert_eq!(response.header("cache-control"), Some("no-store"));
        assert_eq!(orders().decrypt(&response.body).unwrap(), target.as_bytes());
    }

    // A location without the setting answers as it did.
    let response = client.get("/plain/report").await;
    assert_eq!(response.header("content-encoding"), None);
    assert_eq!(response.body, b"/plain/report");
}

#[tokio::test]
async fn http_a_body_compressed_before_it_was_encrypted_goes_upstream_compressed() {
    use std::io::Write;

    let proxy = start(ListenHttpEndpointType::Http1).await;
    let mut client = Client::connect(proxy.port).await;

    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(JSON).unwrap();
    let gzipped = encoder.finish().unwrap();

    let response = post(
        &mut client,
        "/orders/x",
        "Content-Encoding: gzip, aes128gcm\r\n",
        &encrypted(&orders(), &gzipped),
    )
    .await;

    assert_eq!(response.status, 200);

    let seen = proxy.h1.seen();
    assert_eq!(seen[0].headers["content-encoding"], "gzip");
    assert_eq!(seen[0].body, gzipped);

    // The upstream echoes the gzip bytes with no Content-Encoding of its own: they are encrypted
    // as they are.
    assert_eq!(response.header("content-encoding"), Some("aes128gcm"));
    assert_eq!(orders().decrypt(&response.body).unwrap(), gzipped);
}

#[tokio::test]
async fn http_a_chunked_body_is_decrypted_and_goes_upstream_with_its_length() {
    let proxy = start(ListenHttpEndpointType::Http1).await;
    let mut client = Client::connect(proxy.port).await;

    let body = encrypted(&orders(), JSON);
    let (first, second) = body.split_at(10);

    client
        .send_head(
            "POST",
            "/orders/x",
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

    let seen = proxy.h1.seen();
    assert_eq!(seen[0].body, JSON);
    assert_eq!(seen[0].headers["content-length"], JSON.len().to_string());
    assert!(seen[0].headers.get("transfer-encoding").is_none());
}

#[tokio::test]
async fn http_expect_100_continue_is_answered_by_the_proxy_which_takes_the_body() {
    let proxy = start(ListenHttpEndpointType::Http1).await;
    let mut client = Client::connect(proxy.port).await;

    let body = encrypted(&orders(), JSON);

    client
        .send_head(
            "POST",
            "/orders/x",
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

    assert!(proxy.h1.seen()[0].headers.get("expect").is_none());
}

/// The client is FlUrl itself: what it sends opens, and what it gets opens with its key.
#[tokio::test]
async fn http_a_call_of_flurl_goes_through() {
    let proxy = start(ListenHttpEndpointType::Http1).await;

    // `localhost`: the name of the endpoint under test, which the `Host` of the request has to be.
    let mut response = flurl::FlUrl::new(format!("http://localhost:{}", proxy.port))
        .append_path_segment("orders")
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
    assert_eq!(proxy.h1.seen()[0].body, JSON);
}

#[tokio::test]
async fn http_a_websocket_is_not_passed_on() {
    let proxy = start(ListenHttpEndpointType::Http1).await;
    let mut client = Client::connect(proxy.port).await;

    client
        .send_head(
            "GET",
            "/orders/ws",
            "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n",
        )
        .await;

    let response = client.read_response().await;
    assert_eq!(response.status, 400);
    assert!(proxy.h1.seen().is_empty());
}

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
async fn http2_an_encrypted_body_goes_upstream_plain_and_its_answer_comes_back_encrypted() {
    let proxy = start(ListenHttpEndpointType::Http2).await;
    let mut client = H2Client::connect(proxy.port).await;

    // To the h1 upstream - the body held whole for it anyway - and to the h2 one, where it would
    // have been streamed.
    for target in ["/orders/create", "/h2orders/create"] {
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

    for seen in proxy.h1.seen().into_iter().chain(proxy.h2.seen()) {
        assert_eq!(seen.body, JSON, "{}", seen.target);
        assert!(seen.headers.get("content-encoding").is_none(), "{seen:?}");
    }

    assert_eq!(proxy.h1.seen().len(), 1);
    assert_eq!(proxy.h2.seen().len(), 1);
}

#[tokio::test]
async fn http2_what_does_not_open_or_needs_a_missing_key_is_refused() {
    let proxy = start(ListenHttpEndpointType::Http2).await;
    let mut client = H2Client::connect(proxy.port).await;

    let body = encrypted(&orders(), JSON);

    let response = client
        .call("POST", "/h2orders/pay", &H2_ENCRYPTED_JSON, body.clone())
        .await;
    assert_eq!(response.status, 200);

    let response = client
        .call("POST", "/h2orders/pay", &H2_ENCRYPTED_JSON, body)
        .await;
    assert_eq!(response.status, 403);

    let response = client
        .call(
            "POST",
            "/orders/pay",
            &H2_ENCRYPTED_JSON,
            encrypted(&stranger(), JSON),
        )
        .await;
    assert_eq!(response.status, 400);

    let response = client
        .call(
            "POST",
            "/orders/pay",
            &[("content-type", "application/json")],
            JSON.to_vec(),
        )
        .await;
    assert_eq!(response.status, 415);
    assert_eq!(response.headers["accept-encoding"], "aes128gcm");

    let response = client
        .call(
            "POST",
            "/missing/pay",
            &H2_ENCRYPTED_JSON,
            encrypted(&orders(), JSON),
        )
        .await;
    assert_eq!(response.status, 503);

    // A request with no body which asks for an encrypted answer.
    let response = client
        .call(
            "GET",
            "/orders/report",
            &[("accept-encoding", "aes128gcm")],
            Vec::new(),
        )
        .await;
    assert_eq!(response.status, 200);
    assert_eq!(orders().decrypt(&response.body).unwrap(), b"/orders/report");

    assert_eq!(proxy.h2.seen().len(), 1);
    assert_eq!(proxy.h1.seen().len(), 1);
}

/// `network_key` of the endpoint goes to every location of it: one without its own takes it, one
/// with its own takes that one, one with `none` passes bodies on as they come.
#[tokio::test]
async fn http_the_network_key_of_the_endpoint_goes_to_its_locations() {
    use_test_network_key();

    let h1 = H1Upstream::start().await;
    let to = format!("'http://127.0.0.1:{}'", h1.port);

    let port = start_endpoint_with_settings(
        ListenHttpEndpointType::Http1,
        "  network_key: orders\n",
        &format!(
            "- path: /own/\n  type: http\n  proxy_pass_to: {to}\n  network_key: billing\n\
             - path: /open/\n  type: http\n  proxy_pass_to: {to}\n  network_key: none\n\
             - path: /\n  type: http\n  proxy_pass_to: {to}\n"
        ),
    )
    .await;

    let mut client = Client::connect(port).await;

    // The endpoint's key.
    let response = post(
        &mut client,
        "/api/x",
        ENCRYPTED_JSON,
        &encrypted(&orders(), JSON),
    )
    .await;
    assert_eq!(response.status, 200);
    assert_eq!(orders().decrypt(&response.body).unwrap(), JSON);

    let response = post(&mut client, "/api/x", "", JSON).await;
    assert_eq!(response.status, 415);

    // The location's own key, and not the endpoint's.
    let response = post(
        &mut client,
        "/own/x",
        ENCRYPTED_JSON,
        &encrypted(&billing(), JSON),
    )
    .await;
    assert_eq!(response.status, 200);
    assert_eq!(billing().decrypt(&response.body).unwrap(), JSON);

    let response = post(
        &mut client,
        "/own/x",
        ENCRYPTED_JSON,
        &encrypted(&orders(), JSON),
    )
    .await;
    assert_eq!(response.status, 400);

    // `none`: as it comes, both ways.
    let response = post(&mut client, "/open/x", "", JSON).await;
    assert_eq!(response.status, 200);
    assert_eq!(response.body, JSON);
    assert_eq!(response.header("content-encoding"), None);

    assert_eq!(h1.seen().len(), 3);
}
