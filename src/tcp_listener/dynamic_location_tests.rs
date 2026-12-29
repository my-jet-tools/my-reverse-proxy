//! A `dynamic` location: the upstream of a request is the one its `proxy-to` header names - on an
//! `http` endpoint (the h1 pipeline) and on an `http2` one (hyper).

use super::ambiguous_path_tests::{
    start_endpoint_with_locations, H1Client, H2Client, Response, Upstream,
};
use crate::{
    configurations::ListenHttpEndpointType,
    test_ports::{control_port, CONTROL_PORT_ANSWER},
};

const LOCATIONS: &str = "- path: /\n  type: dynamic\n";

/// The same `dynamic` location on each path of the proxy.
struct Endpoints {
    http1: u16,
    http2: u16,
}

impl Endpoints {
    async fn start(locations: &str) -> Self {
        Self {
            http1: start_endpoint_with_locations(ListenHttpEndpointType::Http1, locations).await,
            http2: start_endpoint_with_locations(ListenHttpEndpointType::Http2, locations).await,
        }
    }

    /// Each on a connection of its own.
    async fn get(&self, target: &str, proxy_to: &str) -> [Response; 2] {
        let mut http1 = H1Client::connect(self.http1).await;
        let mut http2 = H2Client::connect(self.http2).await;

        [
            http1
                .request("GET", target, &format!("proxy-to: {proxy_to}\r\n"), b"")
                .await,
            http2
                .get_with_headers(target, &[("proxy-to", proxy_to)])
                .await,
        ]
    }
}

#[tokio::test]
async fn a_request_goes_to_the_upstream_it_names() {
    let upstream = Upstream::start().await;
    let endpoints = Endpoints::start(LOCATIONS).await;

    let proxy_to = format!("http://127.0.0.1:{}", upstream.port);

    for response in endpoints.get("/a?b=c", &proxy_to).await {
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"/a?b=c");
    }
}

#[tokio::test]
async fn a_request_which_names_no_upstream_is_refused() {
    let endpoints = Endpoints::start(LOCATIONS).await;

    let too_long = format!("http://{}.example", "a".repeat(255));

    for proxy_to in ["127.0.0.1", "http://", "http://127.0.0.1:port", &too_long] {
        for response in endpoints.get("/", proxy_to).await {
            assert_eq!(response.status, 421, "{proxy_to}");
        }
    }
}

/// Nothing on the control port asks for a login. It listens on the loopback, so nobody outside gets
/// to it - and a request to a `dynamic` location comes to it from inside, by any name.
#[tokio::test]
async fn a_request_does_not_get_to_the_control_port() {
    let port = control_port();

    // The host at any port does not mean this one.
    let with_the_host = format!("{LOCATIONS}  allowed_hosts:\n  - 127.0.0.1\n");

    for (locations, hosts) in [
        (LOCATIONS, &["127.0.0.1", "localhost", "0.0.0.0"][..]),
        (&with_the_host, &["127.0.0.1"][..]),
    ] {
        let endpoints = Endpoints::start(locations).await;

        for host in hosts {
            let proxy_to = format!("http://{host}:{port}");

            for response in endpoints.get("/", &proxy_to).await {
                assert_eq!(response.status, 403, "{proxy_to}");
            }
        }

        let websocket = format!(
            "proxy-to: ws://127.0.0.1:{port}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
             Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        );
        let mut client = H1Client::connect(endpoints.http1).await;
        let response = client.request("GET", "/", &websocket, b"").await;
        assert_eq!(response.status, 403);
    }
}

#[tokio::test]
async fn a_request_gets_to_the_control_port_where_it_is_named_with_its_port() {
    let upstream = Upstream::start().await;
    let named = format!("127.0.0.1:{}", control_port());

    let endpoints = Endpoints::start(&format!(
        "{LOCATIONS}  allowed_hosts:\n  - api.example.com\n  - {named}\n"
    ))
    .await;

    for response in endpoints.get("/", &format!("http://{named}")).await {
        assert_eq!(response.status, 200);
        assert_eq!(response.body, CONTROL_PORT_ANSWER.as_bytes());
    }

    // The same host at another port is not in the list.
    let proxy_to = format!("http://127.0.0.1:{}", upstream.port);
    for response in endpoints.get("/", &proxy_to).await {
        assert_eq!(response.status, 403);
    }
}

/// The control port behind a location of its own is what the settings say. Its connection stays
/// open for the next request - and is not the one for a request which names the control port
/// itself.
#[tokio::test]
async fn a_connection_of_another_location_to_the_control_port_is_not_taken() {
    let control_port = format!("http://127.0.0.1:{}", control_port());

    let endpoints = Endpoints::start(&format!(
        "- path: /admin\n  proxy_pass_to: {control_port}\n{LOCATIONS}"
    ))
    .await;

    let mut http1 = H1Client::connect(endpoints.http1).await;
    let mut http2 = H2Client::connect(endpoints.http2).await;

    for response in [
        http1.get("/admin", None).await,
        http2.get("/admin", None).await,
    ] {
        assert_eq!(response.status, 200);
        assert_eq!(response.body, CONTROL_PORT_ANSWER.as_bytes());
    }

    let headers = format!("proxy-to: {control_port}\r\n");

    for response in [
        http1.request("GET", "/", &headers, b"").await,
        http2
            .get_with_headers("/", &[("proxy-to", &control_port)])
            .await,
    ] {
        assert_eq!(response.status, 403);
    }
}
