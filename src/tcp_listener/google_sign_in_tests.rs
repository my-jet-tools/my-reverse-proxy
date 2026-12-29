//! The pages the proxy answers with itself on an endpoint with `google_auth`, end to end: on `https` -
//! the h1 pipeline - and on `https2`, with an h2 client and with an http/1.1 one - hyper. Google is
//! not asked for anything here.

use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::{TokioExecutor, TokioIo};

use super::location_whitelist_tests::{apply_settings, connect_tls, serve, unique_id};
use crate::{consts::AUTHORIZED_COOKIE_NAME, google_auth::token, test_ports::free_port};

const TIMEOUT: Duration = Duration::from_secs(10);

/// The type of the endpoint, and the protocol of its client.
const ENDPOINTS: [(&str, &[u8]); 3] = [
    ("https", b"http/1.1"),
    ("https2", b"h2"),
    ("https2", b"http/1.1"),
];

const APPLICATION: &str = "<b>the application</b>";

struct Site {
    port: u16,
    g_auth_id: String,
    alpn: &'static [u8],
}

struct Answer {
    status: u16,
    headers: hyper::HeaderMap,
    body: String,
}

impl Answer {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(|value| value.to_str().unwrap())
    }
}

impl Site {
    /// `endpoint_lines`: more lines of the `endpoint` section, as they are written.
    async fn start(endpoint_type: &str, alpn: &'static [u8], endpoint_lines: &str) -> Self {
        my_tls::install_default_crypto_providers();

        let port = free_port().await;
        let g_auth_id = unique_id("sign_in");

        apply_settings(&format!(
            "hosts:\n  localhost:{port}:\n    endpoint:\n      type: {endpoint_type}\n      google_auth: {g_auth_id}\n{endpoint_lines}    locations:\n    - type: static\n      status_code: 200\n      content_type: text/html\n      body: {APPLICATION}\ng_auth:\n  {g_auth_id}:\n    client_id: test&client\n    client_secret: test-client-secret\n    whitelisted_domains: example.com\n"
        ))
        .await;
        serve(port);

        Self {
            port,
            g_auth_id,
            alpn,
        }
    }

    async fn get(&self, target: &str) -> Answer {
        self.request(target, None).await
    }

    /// `GET target` of the browser in which `email` signed in.
    async fn get_as(&self, target: &str, email: &str) -> Answer {
        let sign_in = token::generate(&self.g_auth_id, email);

        self.request(target, Some(format!("{AUTHORIZED_COOKIE_NAME}={sign_in}")))
            .await
    }

    async fn request(&self, target: &str, cookie: Option<String>) -> Answer {
        let stream = connect_tls(self.port, "localhost", self.alpn, None)
            .await
            .unwrap();
        let stream = TokioIo::new(stream);

        let authority = format!("localhost:{}", self.port);
        let mut request = hyper::Request::builder();

        if let Some(cookie) = cookie {
            request = request.header("cookie", cookie);
        }

        let empty = Empty::<Bytes>::new();

        let response = tokio::time::timeout(TIMEOUT, async {
            if self.alpn == b"h2" {
                let (mut sender, connection) =
                    hyper::client::conn::http2::handshake(TokioExecutor::new(), stream).await?;
                tokio::spawn(connection);

                let request = request.uri(format!("https://{authority}{target}"));
                sender.send_request(request.body(empty).unwrap()).await
            } else {
                let (mut sender, connection) =
                    hyper::client::conn::http1::handshake(stream).await?;
                tokio::spawn(connection);

                let request = request.uri(target).header("host", authority);
                sender.send_request(request.body(empty).unwrap()).await
            }
        })
        .await
        .expect("no response in time")
        .unwrap();

        let (parts, body) = response.into_parts();
        let body = body.collect().await.unwrap().to_bytes();

        Answer {
            status: parts.status.as_u16(),
            headers: parts.headers,
            body: String::from_utf8(body.to_vec()).unwrap(),
        }
    }
}

#[tokio::test]
async fn who_is_not_signed_in_gets_the_way_to_google_and_back() {
    for (endpoint_type, alpn) in ENDPOINTS {
        let site = Site::start(endpoint_type, alpn, "").await;

        for target in [
            "/",
            "/script.js?v=1",
            // Google sends the browser back without a code when the sign-in was called off there.
            "/authorized",
            "/authorized?error=access_denied",
        ] {
            let answer = site.get(target).await;

            assert_eq!(answer.status, 200, "{endpoint_type} {target}");
            assert!(
                !answer.body.contains(APPLICATION),
                "{endpoint_type} {target}"
            );

            // The way back is to the host and the port the browser came to.
            let link = format!(
                "&amp;redirect_uri=https%3A%2F%2Flocalhost%3A{}%2Fauthorized&amp;client_id=test%26client\"",
                site.port
            );
            assert!(answer.body.contains(&link), "{endpoint_type} {target}");

            // It is not the script which was asked for: nobody is to keep it as that.
            assert_eq!(answer.header("cache-control"), Some("no-store"));
            assert_eq!(
                answer.header("content-type"),
                Some("text/html; charset=utf-8")
            );
            assert_eq!(answer.header("set-cookie"), None);
        }
    }
}

#[tokio::test]
async fn who_is_signed_in_gets_the_application() {
    for (endpoint_type, alpn) in ENDPOINTS {
        let site = Site::start(endpoint_type, alpn, "").await;

        let answer = site.get_as("/", "someone@example.com").await;
        assert_eq!(answer.status, 200, "{endpoint_type}");
        assert_eq!(answer.body, APPLICATION, "{endpoint_type}");

        // The domain was taken out of the settings since.
        for target in ["/", "/authorized"] {
            let answer = site.get_as(target, "someone@another.com").await;
            assert_eq!(answer.status, 401, "{endpoint_type} {target}");
        }
    }
}

#[tokio::test]
async fn the_email_is_text_in_the_page() {
    for (endpoint_type, alpn) in ENDPOINTS {
        let site = Site::start(endpoint_type, alpn, "").await;

        let answer = site.get_as("/authorized", "\"<b>x</b>\"@example.com").await;

        assert_eq!(answer.status, 200, "{endpoint_type}");
        assert!(
            answer
                .body
                .contains("Authenticated user: &quot;&lt;b&gt;x&lt;/b&gt;&quot;@example.com</h2>"),
            "{endpoint_type}: {}",
            answer.body
        );
    }
}

/// No script sees the cookie of the sign-in, so it is the answer which takes it away.
#[tokio::test]
async fn a_sign_out_takes_the_cookie_away() {
    for (endpoint_type, alpn) in ENDPOINTS {
        for (endpoint_lines, same_site) in [
            ("", "Lax"),
            (
                "      allowed_origins:\n      - https://another-site.example\n",
                "None",
            ),
        ] {
            let site = Site::start(endpoint_type, alpn, endpoint_lines).await;

            let answer = site.get_as("/logout", "someone@example.com").await;

            assert_eq!(answer.status, 200, "{endpoint_type}");
            assert_eq!(
                answer.header("set-cookie").unwrap(),
                format!("x-authorized=; Max-Age=0; Path=/; HttpOnly; Secure; SameSite={same_site}"),
                "{endpoint_type}"
            );
            assert_eq!(answer.header("cache-control"), Some("no-store"));
        }
    }
}
