//! A load balancer in front of the endpoint - its `load_balancer:` -, with Cloudflare in front of
//! the balancer or without: each request is served as if it had come from the address the balancer
//! wrote down, on every type of endpoint which reads it.

use crate::test_access_log::TestAccessLog;

use super::*;

/// The address the balancer of the tests connects from.
pub(super) const LOAD_BALANCER: &str = "10.255.0.1";

/// Headers of a request: the name and the value of each.
type Headers<'s> = &'s [(&'s str, &'s str)];

/// `lines` of an endpoint which has the balancer in front of it.
fn behind_the_balancer(lines: &str) -> String {
    format!("      load_balancer:\n      - {LOAD_BALANCER}\n{lines}")
}

/// [`client_ip_probe`] through the balancer of the endpoint.
async fn balancer_probe(
    endpoint: Endpoint,
    endpoint_lines: &str,
    sections: &str,
    headers: Headers<'_>,
) -> Outcome {
    client_ip_probe_from(
        Peer::Balancer,
        endpoint,
        &behind_the_balancer(endpoint_lines),
        sections,
        headers,
    )
    .await
}

/// The proxy on `port`, as the balancer reaches it: every connection goes the way it goes after
/// it is accepted, as one from [`LOAD_BALANCER`]. The loopback the tests connect from can not be
/// the balancer itself: every other test comes from it, and a balancer of one endpoint is exempt
/// from the limits of all.
pub(super) fn serve_the_balancer(port: u16) {
    let listening_host = SocketAddr::from(([127, 0, 0, 1], port));
    let balancer = SocketAddr::new(LOAD_BALANCER.parse().unwrap(), 41000);

    tokio::spawn(async move {
        let listener = TcpListener::bind(listening_host).await.unwrap();
        let mut connection_id = 0;

        loop {
            let (stream, _) = crate::tcp_listener::accept_connection(&listener)
                .await
                .unwrap();

            tokio::spawn(crate::tcp_listener::handle_accepted_connection(
                stream,
                balancer,
                listening_host,
                connection_id,
                crate::app::ConnectionSlot::unlimited(),
            ));
            connection_id += 1;
        }
    });
}

/// The visitor of Cloudflare, and the server of Cloudflare it came through.
const VISITOR: &str = "198.51.100.4";
const CLOUDFLARE_SERVER: &str = "104.23.227.9";

/// What a balancer sends to its target of a request which came to it through Cloudflare, as it was
/// printed behind one of Hetzner (`http` and `https` services): the headers of Cloudflare as they
/// came, and behind them the ones of the balancer - a second `X-Forwarded-For` among them.
const THROUGH_CLOUDFLARE_AND_THE_BALANCER: [(&str, &str); 12] = [
    ("x-forwarded-for", VISITOR),
    ("accept", "*/*"),
    ("user-agent", "curl/8.18.0"),
    ("cf-ray", "0123456789abcdef-CDG"),
    ("cdn-loop", "cloudflare; loops=1"),
    ("cf-connecting-ip", VISITOR),
    ("cf-ipcountry", "DE"),
    ("cf-visitor", "{\"scheme\":\"https\"}"),
    ("accept-encoding", "gzip, br"),
    ("x-forwarded-port", "443"),
    ("x-forwarded-proto", "https"),
    ("x-forwarded-for", CLOUDFLARE_SERVER),
];

/// A client which goes to the balancer past Cloudflare, with everything it can send to pass for
/// somebody else, and what the balancer adds: where it really came from.
fn straight_to_the_balancer(client: &'static str) -> Vec<(&'static str, &'static str)> {
    let mut headers = CLIENT_IP_FORGED.to_vec();
    headers.extend_from_slice(&[
        ("cf-connecting-ip", "8.8.8.8"),
        ("cf-ipcountry", "XX"),
        ("x-forwarded-for", client),
    ]);
    headers
}

/// Cloudflare, a balancer, the proxy: the client is the visitor of Cloudflare, and the upstream
/// is told the very same as without the balancer. What the balancer adds besides - the port and
/// the scheme it was reached by - goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn through_cloudflare_and_a_balancer_the_client_is_of_cf_connecting_ip() {
    my_tls::install_default_crypto_providers();
    crate::cloudflare::the_ipv6_loopback_is_cloudflare_in_tests();

    for endpoint_lines in THROUGH_CLOUDFLARE {
        for endpoint in HTTP_ENDPOINTS {
            let outcome = balancer_probe(
                endpoint,
                endpoint_lines,
                "",
                &THROUGH_CLOUDFLARE_AND_THE_BALANCER,
            )
            .await;
            assert!(
                outcome.served(),
                "{endpoint_lines:?}, {endpoint:?}: {outcome:#?}"
            );

            let request = &outcome.upstream_requests[0];
            assert_eq!(
                client_ip_lines(request),
                vec![
                    "cf-connecting-ip: 198.51.100.4",
                    "cf-ipcountry: DE",
                    "x-client: 198.51.100.4",
                    "x-forwarded-for: 198.51.100.4, 104.23.227.9",
                ],
                "{endpoint_lines:?}, {endpoint:?}: {request}"
            );
            assert!(
                request.contains("\nx-forwarded-proto: https")
                    && request.contains("\nx-forwarded-port: 443"),
                "{endpoint_lines:?}, {endpoint:?}: {request}"
            );
        }
    }
}

/// With `cloudflare: false` the client is who connected to the balancer, a Cloudflare server too -
/// as it is who connected to the proxy without one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn on_a_cloudflare_false_endpoint_the_client_is_who_connected_to_the_balancer() {
    my_tls::install_default_crypto_providers();
    crate::cloudflare::the_ipv6_loopback_is_cloudflare_in_tests();

    for endpoint in HTTP_ENDPOINTS {
        let outcome = balancer_probe(
            endpoint,
            "      cloudflare: false\n",
            "",
            &THROUGH_CLOUDFLARE_AND_THE_BALANCER,
        )
        .await;
        assert!(outcome.served(), "{endpoint:?}: {outcome:#?}");

        assert_eq!(
            client_ip_lines(&outcome.upstream_requests[0]),
            vec!["x-client: 104.23.227.9", "x-forwarded-for: 104.23.227.9"],
            "{endpoint:?}"
        );
    }
}

/// A client which goes to the balancer itself is the address the balancer wrote down, whatever
/// it sends before it. It does not get through to a `cloudflare: true` endpoint: it is refused as
/// one which comes to the proxy itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_of_the_balancer_past_cloudflare_is_the_address_the_balancer_wrote() {
    my_tls::install_default_crypto_providers();
    crate::cloudflare::the_ipv6_loopback_is_cloudflare_in_tests();

    let headers = straight_to_the_balancer("203.0.113.7");

    for endpoint in HTTP_ENDPOINTS {
        for endpoint_lines in ["", "      cloudflare: false\n"] {
            let outcome = balancer_probe(endpoint, endpoint_lines, "", &headers).await;
            assert!(
                outcome.served(),
                "{endpoint_lines:?}, {endpoint:?}: {outcome:#?}"
            );

            assert_eq!(
                client_ip_lines(&outcome.upstream_requests[0]),
                vec!["x-client: 203.0.113.7", "x-forwarded-for: 203.0.113.7"],
                "{endpoint_lines:?}, {endpoint:?}"
            );
        }

        let outcome = balancer_probe(endpoint, "      cloudflare: true\n", "", &headers).await;
        assert!(
            outcome.status == Some(400) && outcome.upstream_requests.is_empty(),
            "{endpoint:?}: {outcome:#?}"
        );
    }
}

/// The very headers of the balancer are a client's own word when they come from anywhere else, and
/// so they are on an endpoint which names no balancer - the one of another endpoint, too: the
/// client is the peer of the connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn who_is_not_the_balancer_of_the_endpoint_is_not_believed() {
    my_tls::install_default_crypto_providers();
    crate::cloudflare::the_ipv6_loopback_is_cloudflare_in_tests();

    for (peer, endpoint_lines, address) in [
        (Peer::Direct, behind_the_balancer("").as_str(), "127.0.0.1"),
        (Peer::Direct, "", "127.0.0.1"),
        (Peer::Balancer, "", LOAD_BALANCER),
        (
            Peer::Balancer,
            "      load_balancer: [10.255.0.2, 10.255.1.0/24]\n",
            LOAD_BALANCER,
        ),
    ] {
        for endpoint in HTTP_ENDPOINTS {
            let outcome = client_ip_probe_from(
                peer,
                endpoint,
                endpoint_lines,
                "",
                &THROUGH_CLOUDFLARE_AND_THE_BALANCER,
            )
            .await;
            assert!(
                outcome.served(),
                "{peer:?}, {endpoint_lines:?}, {endpoint:?}: {outcome:#?}"
            );

            assert_eq!(
                client_ip_lines(&outcome.upstream_requests[0]),
                vec![
                    format!("x-client: {address}"),
                    format!("x-forwarded-for: {address}")
                ],
                "{peer:?}, {endpoint_lines:?}, {endpoint:?}"
            );
        }
    }
}

/// `cloudflare: true` with a balancer: Cloudflare is served on the way past the balancer as
/// without one - so the site can be put behind it, and taken away again, while it is served. And
/// that way lets in nobody but Cloudflare.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn past_the_balancer_a_cloudflare_endpoint_is_reached_as_without_one() {
    if no_cloudflare_peer_here() {
        return;
    }

    my_tls::install_default_crypto_providers();
    crate::cloudflare::the_ipv6_loopback_is_cloudflare_in_tests();

    let endpoint_lines = behind_the_balancer("      cloudflare: true\n");

    for endpoint in HTTP_ENDPOINTS {
        let outcome = client_ip_probe_from(
            Peer::Cloudflare,
            endpoint,
            &endpoint_lines,
            "",
            &[("x-forwarded-for", VISITOR), ("cf-connecting-ip", VISITOR)],
        )
        .await;
        assert!(outcome.served(), "{endpoint:?}: {outcome:#?}");
        assert_eq!(
            client_ip_lines(&outcome.upstream_requests[0]),
            vec![
                "cf-connecting-ip: 198.51.100.4",
                "x-client: 198.51.100.4",
                "x-forwarded-for: 198.51.100.4, ::1",
            ],
            "{endpoint:?}"
        );

        let outcome = client_ip_probe_from(
            Peer::Direct,
            endpoint,
            &endpoint_lines,
            "",
            &THROUGH_CLOUDFLARE_AND_THE_BALANCER,
        )
        .await;
        assert!(
            outcome.status.is_none() && outcome.upstream_requests.is_empty(),
            "{endpoint:?}: {outcome:#?}"
        );
    }
}

/// A request with no `X-Forwarded-For` of the balancer is its own: a health check. It is served
/// as one from the address of the balancer - and is not Cloudflare.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_the_balancer_names_nobody_for_is_its_own() {
    my_tls::install_default_crypto_providers();
    crate::cloudflare::the_ipv6_loopback_is_cloudflare_in_tests();

    for endpoint in HTTP_ENDPOINTS {
        let outcome = balancer_probe(endpoint, "", "", &[]).await;
        assert!(outcome.served(), "{endpoint:?}: {outcome:#?}");
        assert_eq!(
            client_ip_lines(&outcome.upstream_requests[0]),
            vec!["x-client: 10.255.0.1", "x-forwarded-for: 10.255.0.1"],
            "{endpoint:?}"
        );

        let outcome = balancer_probe(
            endpoint,
            "      cloudflare: true\n",
            "",
            &[("cf-connecting-ip", VISITOR)],
        )
        .await;
        assert!(
            outcome.status == Some(400) && outcome.upstream_requests.is_empty(),
            "{endpoint:?}: {outcome:#?}"
        );
    }
}

/// The allow-lists are of the client. The address of the balancer in a list lets in the balancer,
/// and nobody it brings.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn behind_a_balancer_the_allow_lists_are_of_the_client() {
    my_tls::install_default_crypto_providers();
    crate::cloudflare::the_ipv6_loopback_is_cloudflare_in_tests();

    let past_cloudflare = straight_to_the_balancer("203.0.113.7");
    let through_cloudflare = THROUGH_CLOUDFLARE_AND_THE_BALANCER.as_slice();

    let cases: [(&str, Headers<'_>, bool); 7] = [
        (VISITOR, through_cloudflare, true),
        (VISITOR, &past_cloudflare, false),
        (VISITOR, &[], false),
        ("203.0.113.7", &past_cloudflare, true),
        ("203.0.113.7", through_cloudflare, false),
        (LOAD_BALANCER, &[], true),
        (LOAD_BALANCER, through_cloudflare, false),
    ];

    for endpoint in HTTP_ENDPOINTS {
        for (listed, headers, is_served) in cases {
            let list_id = unique_id("balancer");
            let endpoint_lines = format!("      whitelisted_ip: {list_id}\n");
            let sections = format!("ip_white_lists:\n  {list_id}:\n    - \"{listed}\"\n");

            let outcome = balancer_probe(endpoint, &endpoint_lines, &sections, headers).await;

            assert_eq!(
                (outcome.served(), outcome.status == Some(401)),
                (is_served, !is_served),
                "{endpoint:?}, {listed} is let in, {headers:?}: {outcome:#?}"
            );
        }
    }
}

/// An endpoint of `endpoint`'s type behind the balancer: `lines` are added to it, its location
/// `/dropped` is a `drop` one, and any other path goes to the upstream, which is told
/// `${ENDPOINT_IP}` in `X-Client`.
async fn start_behind_the_balancer(
    endpoint: Endpoint,
    lines: &str,
    sections: &str,
) -> (Upstream, u16) {
    let upstream = Upstream::start().await;
    let port = free_port().await;

    let lines = behind_the_balancer(lines);
    let yaml = client_ip_yaml(endpoint, port, upstream.port, &lines, sections).replace(
        "    locations:\n",
        "    locations:\n    - path: /dropped\n      proxy_pass_to: drop\n",
    );

    apply_settings(&yaml).await;
    serve_for(Peer::Balancer, port);

    (upstream, port)
}

/// A connection the balancer keeps to the proxy, and sends the requests of its clients through.
enum KeptConnection {
    Http1(hyper::client::conn::http1::SendRequest<Full<Bytes>>),
    H2(hyper::client::conn::http2::SendRequest<Full<Bytes>>),
}

/// A request the balancer sends: its path, its headers and its body - a `POST` with one, a `GET`
/// without.
type Sent<'s> = (&'s str, Headers<'s>, &'static [u8]);

impl KeptConnection {
    async fn open(endpoint: Endpoint, port: u16) -> Self {
        match endpoint.client() {
            Client::PlainHttp1 => Self::http1(connect_from(Peer::Balancer, port).await).await,
            Client::PlainH2 => Self::h2(connect_from(Peer::Balancer, port).await).await,
            Client::TlsHttp1 => Self::http1(Self::tls(port, b"http/1.1").await).await,
            Client::TlsH2 => Self::h2(Self::tls(port, b"h2").await).await,
        }
    }

    async fn tls(port: u16, alpn: &[u8]) -> TlsStream<TcpStream> {
        connect_tls_from(Peer::Balancer, port, "localhost", alpn, None)
            .await
            .unwrap()
    }

    async fn http1<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(stream: S) -> Self {
        let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .unwrap();
        tokio::spawn(connection);
        Self::Http1(sender)
    }

    async fn h2<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(stream: S) -> Self {
        let (sender, connection) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
                .await
                .unwrap();
        tokio::spawn(connection);
        Self::H2(sender)
    }

    async fn send(&mut self, port: u16, (path, headers, body): Sent<'_>) -> Reply {
        let host = format!("localhost:{port}");

        let request = match self {
            Self::Http1(_) => hyper::Request::builder().uri(path).header("host", host),
            Self::H2(_) => hyper::Request::builder().uri(format!("http://{host}{path}")),
        };
        let request = headers
            .iter()
            .fold(request, |request, (name, value)| {
                request.header(*name, *value)
            })
            .method(if body.is_empty() { "GET" } else { "POST" })
            .body(Full::new(Bytes::from_static(body)))
            .unwrap();

        let sent = async {
            match self {
                Self::Http1(sender) => {
                    sender.ready().await?;
                    sender.send_request(request).await
                }
                Self::H2(sender) => {
                    sender.ready().await?;
                    sender.send_request(request).await
                }
            }
        };

        into_reply(tokio::time::timeout(TIMEOUT, sent).await).await
    }

    /// The proxy closes an http/1.1 connection behind a refusal, and says so to the balancer, which
    /// opens another one. An h2 connection carries the requests of others: it goes on.
    async fn after_a_refusal(self, endpoint: Endpoint, port: u16) -> Self {
        match self {
            Self::Http1(_) => Self::open(endpoint, port).await,
            Self::H2(_) => self,
        }
    }
}

/// A balancer sends the requests of all its clients through the connections it keeps: each is of
/// its own client, whoever's was the one before it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_request_of_a_connection_of_the_balancer_is_of_its_own_client() {
    my_tls::install_default_crypto_providers();
    crate::cloudflare::the_ipv6_loopback_is_cloudflare_in_tests();

    let through_cloudflare = |visitor: &'static str| {
        vec![
            ("x-forwarded-for", visitor),
            ("cf-connecting-ip", visitor),
            ("x-forwarded-for", CLOUDFLARE_SERVER),
        ]
    };

    let requests = [
        (
            through_cloudflare("198.51.100.4"),
            vec![
                "cf-connecting-ip: 198.51.100.4",
                "x-client: 198.51.100.4",
                "x-forwarded-for: 198.51.100.4, 104.23.227.9",
            ],
        ),
        (
            straight_to_the_balancer("203.0.113.9"),
            vec!["x-client: 203.0.113.9", "x-forwarded-for: 203.0.113.9"],
        ),
        (
            vec![],
            vec!["x-client: 10.255.0.1", "x-forwarded-for: 10.255.0.1"],
        ),
        (
            through_cloudflare("2001:db8::5"),
            vec![
                "cf-connecting-ip: 2001:db8::5",
                "x-client: 2001:db8::5",
                "x-forwarded-for: 2001:db8::5, 104.23.227.9",
            ],
        ),
        (
            straight_to_the_balancer("2001:db8::6"),
            vec!["x-client: 2001:db8::6", "x-forwarded-for: 2001:db8::6"],
        ),
    ];

    for endpoint in HTTP_ENDPOINTS {
        let (upstream, port) = start_behind_the_balancer(endpoint, "", "").await;
        let mut connection = KeptConnection::open(endpoint, port).await;

        for (headers, expected) in &requests {
            let reply = connection.send(port, ("/", headers, b"")).await;
            assert_eq!(reply.status, Some(200), "{endpoint:?}: {reply:?}");

            let request = upstream.requests().pop().unwrap();
            assert_eq!(client_ip_lines(&request), *expected, "{endpoint:?}");
        }
    }
}

/// `load_balancer` is a setting of the endpoint like any other: the connections the balancer has
/// already follow it from their next request on, there and back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connection_the_balancer_keeps_follows_the_setting() {
    my_tls::install_default_crypto_providers();

    for endpoint in HTTP_ENDPOINTS {
        let upstream = Upstream::start().await;
        let port = free_port().await;
        let apply = async |lines: &str| {
            apply_settings(&client_ip_yaml(endpoint, port, upstream.port, lines, "")).await;
        };

        apply("").await;
        serve_for(Peer::Balancer, port);
        let mut connection = KeptConnection::open(endpoint, port).await;

        for (lines, address) in [
            ("", LOAD_BALANCER),
            (behind_the_balancer("").as_str(), "203.0.113.7"),
            ("", LOAD_BALANCER),
        ] {
            apply(lines).await;

            let reply = connection
                .send(port, ("/", &[("x-forwarded-for", "203.0.113.7")], b""))
                .await;
            assert_eq!(reply.status, Some(200), "{endpoint:?}, {lines:?}");

            let request = upstream.requests().pop().unwrap();
            assert_eq!(
                client_ip_lines(&request),
                vec![
                    format!("x-client: {address}"),
                    format!("x-forwarded-for: {address}")
                ],
                "{endpoint:?}, {lines:?}"
            );
        }
    }
}

/// A `load_balancer` which can not be read does not leave the clients behind the address of the
/// balancer: the host is not served, and the error names it and the setting.
#[tokio::test]
async fn a_host_with_a_wrong_load_balancer_is_not_served() {
    for wrong in ["balancer.local", "10.0.0.2;10.0.0.3", "''"] {
        let port = free_port().await;
        let lines = format!("      load_balancer:\n      - 10.0.0.2\n      - {wrong}\n");

        let err = try_apply_settings(&client_ip_yaml(Endpoint::Http, port, 9, &lines, ""))
            .await
            .unwrap_err();
        assert!(
            err.contains(&format!("localhost:{port}")) && err.contains("load_balancer: "),
            "{wrong}: {err}"
        );
    }
}

/// So are the allow-lists: a client which is not let in is refused on the connection a listed one
/// was served on, and is not in the way of the next.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn on_a_connection_of_the_balancer_the_allow_lists_are_of_each_request() {
    my_tls::install_default_crypto_providers();

    for endpoint in HTTP_ENDPOINTS {
        let list_id = unique_id("balancer");
        let (upstream, port) = start_behind_the_balancer(
            endpoint,
            &format!("      whitelisted_ip: {list_id}\n"),
            &format!("ip_white_lists:\n  {list_id}:\n    - 203.0.113.7\n"),
        )
        .await;
        let mut connection = KeptConnection::open(endpoint, port).await;

        for (client, status, served) in [
            ("203.0.113.7", 200, 1),
            ("203.0.113.9", 401, 1),
            ("203.0.113.7", 200, 2),
        ] {
            let reply = connection
                .send(port, ("/", &[("x-forwarded-for", client)], b""))
                .await;
            assert_eq!(
                (reply.status, upstream.requests().len()),
                (Some(status), served),
                "{endpoint:?}, {client}"
            );

            if status == 401 {
                connection = connection.after_a_refusal(endpoint, port).await;
            }
        }
    }
}

/// The endpoint behind a balancer which ends TLS is a plain one, and the pages of the site are
/// `https://` ones: what they post is not taken for the request of another site.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_page_of_the_site_behind_a_balancer_posts_to_it() {
    for endpoint in [Endpoint::Http, Endpoint::Http2] {
        let (_upstream, port) = start_behind_the_balancer(endpoint, "", "").await;
        let own = format!("https://localhost:{port}");

        for (origin, status) in [(own.as_str(), 200), ("https://other.example.com", 403)] {
            let headers = [
                ("origin", origin),
                ("x-forwarded-proto", "https"),
                ("x-forwarded-for", "203.0.113.7"),
            ];

            let reply = KeptConnection::open(endpoint, port)
                .await
                .send(port, ("/", &headers, b"posted"))
                .await;
            assert_eq!(reply.status, Some(status), "{endpoint:?}, {origin}");
        }
    }
}

/// What is refused without a word - the connection closed - is answered on a connection of the
/// balancer: it would take the proxy for a sick one, and an h2 connection carries the requests of
/// others. The upstream sees nothing of it, and over h2 the connection goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_refused_without_a_word_is_answered_to_the_balancer() {
    my_tls::install_default_crypto_providers();
    crate::cloudflare::the_ipv6_loopback_is_cloudflare_in_tests();

    let good = [
        ("cf-connecting-ip", VISITOR),
        ("x-zone-secret", ZONE_SECRET),
        ("x-forwarded-for", CLOUDFLARE_SERVER),
    ];
    let without_the_secret = [good[0], good[2]];
    let without_a_visitor = [good[1], good[2]];
    let of_a_stranger = [good[0], good[1], ("x-forwarded-for", "203.0.113.7")];

    let refused: [(&str, Sent<'_>); 5] = [
        ("a drop location", ("/dropped", &good, b"")),
        (
            "a drop location, a body",
            ("/dropped", &good, &[b'x'; 200_000]),
        ),
        ("no required header", ("/", &without_the_secret, b"")),
        ("no CF-Connecting-IP", ("/", &without_a_visitor, b"")),
        ("not from Cloudflare", ("/", &of_a_stranger, b"")),
    ];

    let lines = format!("      cloudflare: true\n{}", zone_secret_lines());

    for endpoint in HTTP_ENDPOINTS {
        let (upstream, port) = start_behind_the_balancer(endpoint, &lines, "").await;
        let mut connection = KeptConnection::open(endpoint, port).await;

        for (case, request) in refused {
            let reply = connection.send(port, request).await;
            assert_eq!(reply.status, Some(400), "{case}, {endpoint:?}: {reply:?}");
            assert_eq!(upstream.requests().len(), 0, "{case}, {endpoint:?}");

            connection = connection.after_a_refusal(endpoint, port).await;
        }

        let reply = connection.send(port, ("/", &good, b"")).await;
        assert_eq!(reply.status, Some(200), "{endpoint:?}: {reply:?}");
    }
}

/// `requests` as they are, on one plain connection from `peer`, and all which comes back.
async fn raw_answer(peer: Peer, port: u16, request: &str) -> String {
    let mut stream = connect_from(peer, port).await;
    stream.write_all(request.as_bytes()).await.unwrap();

    let mut answer = Vec::new();
    let _ = tokio::time::timeout(TIMEOUT, stream.read_to_end(&mut answer)).await;
    String::from_utf8_lossy(&answer).to_string()
}

/// So are a host nobody serves and a head which is not one of HTTP/1.1: anybody can send one, and
/// a balancer passes it on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_the_h1_pipeline_can_not_serve_is_answered_to_the_balancer() {
    for peer in [Peer::Balancer, Peer::Direct] {
        let upstream = Upstream::start().await;
        let port = free_port().await;

        // Two names: a request which names neither is of no endpoint.
        let host = |name: &str| {
            format!(
                "  {name}:{port}:\n    endpoint:\n      type: http\n{}    locations:\n    - proxy_pass_to: http://127.0.0.1:{}\n",
                behind_the_balancer(""),
                upstream.port
            )
        };
        apply_settings(&format!(
            "hosts:\n{}{}",
            host("one.example.com"),
            host("two.example.com")
        ))
        .await;
        serve_for(peer, port);

        for (case, request) in [
            (
                "an unknown host",
                "GET / HTTP/1.1\r\nHost: other.example.com\r\n\r\n",
            ),
            (
                "two hosts",
                "GET / HTTP/1.1\r\nHost: one.example.com\r\nHost: two.example.com\r\n\r\n",
            ),
            (
                "a line which is no header",
                "GET / HTTP/1.1\r\nHost: one.example.com\r\nno header\r\n\r\n",
            ),
        ] {
            let answer = raw_answer(peer, port, request).await;

            if peer == Peer::Balancer {
                assert!(
                    answer.starts_with("HTTP/1.1 400 Bad Request\r\n")
                        && answer.contains("\r\nConnection: close\r\n"),
                    "{case}: {answer}"
                );
            } else {
                assert_eq!(answer, "", "{case}, not behind a balancer");
            }
        }

        assert!(upstream.requests().is_empty(), "{peer:?}");
    }
}

/// The access log tells of the client of each request - and of the refused ones as well: they are
/// answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_access_log_tells_the_clients_the_balancer_brings() {
    my_tls::install_default_crypto_providers();
    crate::cloudflare::the_ipv6_loopback_is_cloudflare_in_tests();

    let log = TestAccessLog::start().await;

    for endpoint in HTTP_ENDPOINTS {
        let (_upstream, port) =
            start_behind_the_balancer(endpoint, "      cloudflare: true\n", "").await;
        let path = format!("/{}", unique_id("access"));

        for headers in [
            &THROUGH_CLOUDFLARE_AND_THE_BALANCER[..],
            &straight_to_the_balancer("203.0.113.7"),
            &[],
        ] {
            KeptConnection::open(endpoint, port)
                .await
                .send(port, (&path, headers, b""))
                .await;
        }

        // The moment, the client, the host, the request - three words -, the status.
        let mut told: Vec<(String, String, String)> = log
            .lines_with(&path, 3)
            .await
            .iter()
            .map(|line| {
                let words: Vec<&str> = line.split(' ').collect();
                (words[1].into(), words[2].into(), words[6].into())
            })
            .collect();
        told.sort();

        assert_eq!(
            told,
            [
                (LOAD_BALANCER, "localhost", "400"),
                (VISITOR, "localhost", "200"),
                ("203.0.113.7", "localhost", "400"),
            ]
            .map(|(client, host, status)| (client.into(), host.into(), status.into())),
            "{endpoint:?}"
        );
    }
}

/// `rate_limit` is of the client the balancer brings, not of the balancer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn behind_a_balancer_each_client_has_a_rate_of_its_own() {
    my_tls::install_default_crypto_providers();

    for endpoint in HTTP_ENDPOINTS {
        let (_upstream, port) =
            start_behind_the_balancer(endpoint, "      rate_limit: 1/h\n", "").await;

        for (client, status) in [
            ("203.0.113.7", 200),
            ("203.0.113.7", 429),
            ("203.0.113.9", 200),
            ("203.0.113.9", 429),
        ] {
            let mut connection = KeptConnection::open(endpoint, port).await;
            let reply = connection
                .send(port, ("/", &[("x-forwarded-for", client)], b""))
                .await;

            assert_eq!(reply.status, Some(status), "{endpoint:?}, {client}");
        }
    }
}

/// A client which guesses keys is blocked by its own address: the others the balancer brings are
/// served, and so is the balancer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn behind_a_balancer_only_the_client_which_guesses_keys_is_blocked() {
    my_tls::install_default_crypto_providers();

    // Blocked for minutes: each endpoint type has a client of its own, of no other test.
    let guessing = [
        "203.0.113.21",
        "203.0.113.22",
        "203.0.113.23",
        "203.0.113.24",
        "203.0.113.25",
    ];

    for (endpoint, guesser) in HTTP_ENDPOINTS.into_iter().zip(guessing) {
        let keys_id = unique_id("balancer_keys");
        let (_upstream, port) = start_behind_the_balancer(
            endpoint,
            &format!("      api_keys_auth: {keys_id}\n"),
            &format!("api_keys:\n  {keys_id}:\n  - \"{LOCATION_TOKEN}\"\n"),
        )
        .await;

        let status_of = async |client: Option<&str>, key: &str| {
            let mut headers = vec![("x-api-key", key)];
            headers.extend(client.map(|client| ("x-forwarded-for", client)));

            KeptConnection::open(endpoint, port)
                .await
                .send(port, ("/", &headers, b""))
                .await
                .status
        };

        for guess in ["1", "2", "3", "4", "5"] {
            assert_eq!(
                status_of(Some(guesser), guess).await,
                Some(401),
                "{endpoint:?}"
            );
        }

        assert_eq!(
            status_of(Some(guesser), LOCATION_TOKEN).await,
            Some(429),
            "{endpoint:?}"
        );
        assert_eq!(
            status_of(Some("203.0.113.26"), LOCATION_TOKEN).await,
            Some(200),
            "{endpoint:?}"
        );

        // The balancer is not blocked for what comes without the address of a client.
        for guess in ["1", "2", "3", "4", "5", "6"] {
            assert_eq!(status_of(None, guess).await, Some(401), "{endpoint:?}");
        }
        assert_eq!(
            status_of(None, LOCATION_TOKEN).await,
            Some(200),
            "{endpoint:?}: the balancer itself"
        );
    }
}

/// The address of a balancer is not one of a client: neither the IP block-list nor
/// `max_connections_per_ip` hold it. That is so as long as an endpoint names it - and frees it from
/// a block it got before, while it was taken for the client.
#[tokio::test]
async fn the_address_of_a_balancer_is_exempt_from_the_limits_of_a_client() {
    let ip: std::net::IpAddr = "10.255.2.1".parse().unwrap();
    let blocklist = &crate::app::APP_CTX.ip_blocklist;
    let port = free_port().await;
    let is_held = || (blocklist.is_blocked(&ip), !blocklist.exempts(&ip));

    for _ in 0..5 {
        blocklist.register_failure(ip, crate::app::FailureSeverity::Hard);
    }
    assert_eq!(is_held(), (true, true));

    for (lines, expected) in [
        ("      load_balancer: [10.255.2.1]\n", (false, false)),
        ("", (true, true)),
    ] {
        apply_settings(&client_ip_yaml(Endpoint::Http, port, 9, lines, "")).await;
        assert_eq!(is_held(), expected, "{lines:?}");
    }
}

/// A byte bridge reads no request, so nobody tells it who the client is: it goes by the address of
/// the connection - the balancer -, whatever the client sends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_byte_bridge_behind_a_balancer_goes_by_the_address_of_the_connection() {
    my_tls::install_default_crypto_providers();

    for endpoint in [Endpoint::Mcp, Endpoint::Tcp] {
        for (listed, is_served) in [(LOAD_BALANCER, true), ("203.0.113.7", false)] {
            let upstream = Upstream::start().await;
            let port = free_port().await;
            let list_id = unique_id("balancer");

            apply_settings(&format!(
                "hosts:\n  localhost:{port}:\n    endpoint:\n      type: {}\n      whitelisted_ip: {list_id}\n    locations:\n    - proxy_pass_to: {}\nip_white_lists:\n  {list_id}:\n    - \"{listed}\"\n",
                endpoint.type_name(),
                endpoint.proxy_pass_to(upstream.port),
            ))
            .await;
            serve_for(Peer::Balancer, port);

            let reply = send_from(
                Peer::Balancer,
                endpoint.client(),
                port,
                "localhost",
                &format!("localhost:{port}"),
                &[("x-forwarded-for", "203.0.113.7")],
                None,
            )
            .await;

            let outcome = Outcome::new(reply, &upstream).await;
            assert_eq!(
                (outcome.served(), outcome.refused()),
                (is_served, !is_served),
                "{endpoint:?}, {listed} is let in: {outcome:#?}"
            );
        }
    }
}
