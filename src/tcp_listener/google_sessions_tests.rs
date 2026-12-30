//! The sign-in with Google which is set over the encrypted API, over the network: the real accept
//! loop and the real request paths - the h1 pipeline for `https`, hyper for `https2` with an h2
//! client and with an http/1.1 one - with an upstream which keeps the head of every request it
//! gets, and a Google of the tests. What is decided about a request, whatever way it came, has its
//! tests in `crate::google_sessions`.

use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};

use super::location_whitelist_tests::{apply_settings, connect_tls, serve, unique_id, Upstream};
use crate::{
    google_auth::test_google::FakeGoogle,
    oauth::{base64_url_encode, parse_form_urlencoded, percent_encode},
    secure::{StoredGoogleAuth, StoredWhitelistedPerson},
    test_ports::free_port,
};

const TIMEOUT: Duration = Duration::from_secs(10);

/// The type of the endpoint, and the protocol of its client.
const ENDPOINTS: [(&str, &[u8]); 3] = [
    ("https", b"http/1.1"),
    ("https2", b"h2"),
    ("https2", b"http/1.1"),
];

const IVAN: &str = "ivan@example.com";

const CLAUDE_CODE: &str = "https://claude.ai/oauth/claude-code-client-metadata";
const CALLBACK: &str = "http://localhost:3118/callback";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

/// An endpoint with two MCP servers, `/jetdev` and `/other`, a web application at `/app`, and
/// nothing else: `/` is a `drop` location.
struct Site {
    port: u16,
    alpn: &'static [u8],
    google_auth_id: String,
    google: FakeGoogle,
    upstream: Upstream,
}

impl Site {
    async fn start(endpoint_type: &str, alpn: &'static [u8]) -> Self {
        my_tls::install_default_crypto_providers();

        let port = free_port().await;
        let google_auth_id = unique_id("google_sessions");
        let upstream = Upstream::start().await;
        let to = format!("http://127.0.0.1:{}", upstream.port);

        apply_settings(&format!(
            "hosts:\n  localhost:{port}:\n    endpoint:\n      type: {endpoint_type}\n      google_auth: {google_auth_id}\n    locations:\n    - path: /jetdev\n      type: mcp\n      proxy_pass_to: {to}/jetdev\n    - path: /other\n      type: mcp\n      proxy_pass_to: {to}/other\n    - path: /app\n      proxy_pass_to: {to}\n    - path: /\n      type: drop\n"
        ))
        .await;
        serve(port);

        Self {
            port,
            alpn,
            google: FakeGoogle::start(&client_id(&google_auth_id)).await,
            google_auth_id,
            upstream,
        }
    }

    /// What a call of the encrypted API does. `whitelist`: the addresses ivan is let in from with
    /// no sign-in.
    fn set_google_auth(&self, whitelist: &[&str]) {
        crate::app::APP_CTX
            .secure
            .google_auths
            .add_for_tests(&StoredGoogleAuth {
                id: self.google_auth_id.clone(),
                client_id: client_id(&self.google_auth_id),
                client_secret: "secret".to_string(),
                emails: vec![IVAN.to_string()],
                domains: Vec::new(),
                same_ip_session_expiration: 10080,
                other_ip_session_expiration: 1440,
                whitelist: whitelist
                    .iter()
                    .map(|ip| StoredWhitelistedPerson {
                        email: IVAN.to_string(),
                        ip: ip.to_string(),
                    })
                    .collect(),
                ip_white_list: None,
            });
    }

    fn base_url(&self) -> String {
        format!("https://localhost:{}", self.port)
    }

    async fn connect(&self) -> Connection {
        let stream = connect_tls(self.port, "localhost", self.alpn, None)
            .await
            .unwrap();
        let stream = TokioIo::new(stream);

        let sender = if self.alpn == b"h2" {
            let (sender, connection) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), stream)
                    .await
                    .unwrap();
            tokio::spawn(connection);
            Sender::Http2(sender)
        } else {
            let (sender, connection) = hyper::client::conn::http1::handshake(stream).await.unwrap();
            tokio::spawn(connection);
            Sender::Http1(sender)
        };

        Connection {
            sender,
            port: self.port,
        }
    }

    /// Signs ivan in by the browser on `connection`, from the request `path` on. Returns the
    /// cookie of the session, and where the browser gets back to.
    async fn sign_in(&self, connection: &mut Connection, path: &str) -> (String, String) {
        let to_google = connection.get(path, &[]).await;
        assert_eq!(to_google.status, 302, "{}", to_google.body);

        let url = to_google.header("location").unwrap();
        assert!(url.starts_with(&self.google.authorize_url()), "{url}");
        assert_eq!(
            parameter_of(url, "redirect_uri"),
            format!("{}/authorized", self.base_url())
        );

        self.google.knows_code("google-code", IVAN, true);

        let back = connection
            .get(
                &format!(
                    "/authorized?code=google-code&state={}",
                    percent_encode(&parameter_of(url, "state"))
                ),
                &[("cookie", &to_google.cookie())],
            )
            .await;
        assert_eq!(back.status, 302, "{}", back.body);

        let location = back
            .header("location")
            .unwrap()
            .strip_prefix(&self.base_url())
            .unwrap()
            .to_string();

        (back.cookie(), location)
    }

    /// Ivan lets the client `client_id` in for `/jetdev`, on the page which has `asks` on it.
    /// Returns the access token the client gets.
    async fn lets_in(
        &self,
        client: &mut Connection,
        browser: &mut Connection,
        client_id: &str,
        asks: &str,
    ) -> String {
        let base_url = self.base_url();

        let request = format!(
            "/claude/auth?response_type=code&client_id={}&redirect_uri={}&code_challenge={}&code_challenge_method=S256&state=st%26te&resource={}&scope=mcp",
            percent_encode(client_id),
            percent_encode(CALLBACK),
            challenge(),
            percent_encode(&format!("{base_url}/jetdev")),
        );

        let (cookie, back) = self.sign_in(browser, &request).await;
        assert!(back.starts_with("/claude/auth?"), "{back}");

        let page = browser.get(&back, &[("cookie", &cookie)]).await;
        assert_eq!(page.status, 200);
        assert!(page.body.contains(asks), "{}", page.body);
        assert_eq!(page.header("x-frame-options"), Some("DENY"));

        // As a browser sends it: with the site the page is of.
        let answer = browser
            .post(
                "/claude/auth",
                &[
                    ("cookie", &cookie),
                    ("origin", &base_url),
                    ("content-type", "application/x-www-form-urlencoded"),
                ],
                &form_of(&page.body),
            )
            .await;
        assert_eq!(answer.status, 302, "{}", answer.body);

        let url = answer.header("location").unwrap();
        assert!(url.starts_with(&format!("{CALLBACK}?code=")), "{url}");
        assert_eq!(parameter_of(url, "state"), "st&te");
        assert_eq!(parameter_of(url, "iss"), base_url);

        let answer = client
            .post(
                "/claude/auth/token",
                &[("content-type", "application/x-www-form-urlencoded")],
                &format!(
                    "grant_type=authorization_code&code={}&client_id={}&code_verifier={VERIFIER}",
                    parameter_of(url, "code"),
                    percent_encode(client_id),
                ),
            )
            .await;
        assert_eq!(answer.status, 200, "{}", answer.body);
        assert_eq!(answer.header("cache-control"), Some("no-store"));

        answer.json()["access_token"].as_str().unwrap().to_string()
    }
}

impl Drop for Site {
    fn drop(&mut self) {
        crate::app::APP_CTX
            .secure
            .google_auths
            .remove_for_tests(&self.google_auth_id);
    }
}

fn client_id(google_auth_id: &str) -> String {
    format!("{google_auth_id}.apps.googleusercontent.com")
}

enum Sender {
    Http1(hyper::client::conn::http1::SendRequest<Full<Bytes>>),
    Http2(hyper::client::conn::http2::SendRequest<Full<Bytes>>),
}

/// One connection of a client: it is the same for all of its requests, so an answer behind which
/// the proxy closes it is seen.
struct Connection {
    sender: Sender,
    port: u16,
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

    /// `name=value` of the cookie the answer sets.
    fn cookie(&self) -> String {
        let cookie = self.header("set-cookie").unwrap();
        cookie.split(';').next().unwrap().to_string()
    }

    fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.body).unwrap()
    }
}

impl Connection {
    async fn get(&mut self, target: &str, headers: &[(&str, &str)]) -> Answer {
        self.send("GET", target, headers, "").await.unwrap()
    }

    async fn post(&mut self, target: &str, headers: &[(&str, &str)], body: &str) -> Answer {
        self.send("POST", target, headers, body).await.unwrap()
    }

    /// An MCP client asks its server something.
    async fn ask_mcp(&mut self, target: &str, headers: &[(&str, &str)]) -> Answer {
        let mut headers = headers.to_vec();
        headers.push(("content-type", "application/json"));

        self.post(
            target,
            &headers,
            r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
        )
        .await
    }

    /// `Err`: the connection was closed with no answer.
    async fn send(
        &mut self,
        method: &str,
        target: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> Result<Answer, hyper::Error> {
        let authority = format!("localhost:{}", self.port);

        let mut request = hyper::Request::builder().method(method);

        request = match &self.sender {
            Sender::Http1(_) => request.uri(target).header("host", authority),
            Sender::Http2(_) => request.uri(format!("https://{authority}{target}")),
        };

        for (name, value) in headers {
            request = request.header(*name, *value);
        }

        let request = request
            .body(Full::new(Bytes::from(body.to_string())))
            .unwrap();

        let response = tokio::time::timeout(TIMEOUT, async {
            match &mut self.sender {
                Sender::Http1(sender) => {
                    sender.ready().await?;
                    sender.send_request(request).await
                }
                Sender::Http2(sender) => {
                    sender.ready().await?;
                    sender.send_request(request).await
                }
            }
        })
        .await
        .expect("no answer in time")?;

        let (parts, body) = response.into_parts();
        let body = body.collect().await?.to_bytes();

        Ok(Answer {
            status: parts.status.as_u16(),
            headers: parts.headers,
            body: String::from_utf8(body.to_vec()).unwrap(),
        })
    }
}

fn parameter_of(url: &str, name: &str) -> String {
    let (_, query) = url.split_once('?').unwrap_or_else(|| panic!("{url}"));

    parse_form_urlencoded(query)
        .remove(name)
        .unwrap_or_else(|| panic!("there is no {name} in {url}"))
}

/// What the upstream was told of one request: the lines of its head with these headers.
fn told_to_upstream(request: &str) -> Vec<&str> {
    request
        .lines()
        .filter(|line| {
            let name = line.split(':').next().unwrap_or_default().to_lowercase();
            name.starts_with("x-forwarded-user") || name == "authorization" || name == "cookie"
        })
        .collect()
}

/// The whole of it, from the first request with no token to the one the MCP server gets.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn claude_code_signs_its_person_in_and_the_mcp_server_is_told_who_it_is() {
    for (endpoint_type, alpn) in ENDPOINTS {
        let site = Site::start(endpoint_type, alpn).await;
        site.set_google_auth(&[]);
        let base_url = site.base_url();

        // One connection for all the requests of the client, and one for the browser.
        let mut client = site.connect().await;
        let mut browser = site.connect().await;

        let answer = client.ask_mcp("/jetdev", &[]).await;
        assert_eq!(answer.status, 401, "{endpoint_type}");
        let document = format!("{base_url}/.well-known/oauth-protected-resource/jetdev");
        assert_eq!(
            answer.header("www-authenticate"),
            Some(format!("Bearer resource_metadata=\"{document}\", scope=\"mcp\"").as_str())
        );

        let answer = client
            .get("/.well-known/oauth-protected-resource/jetdev", &[])
            .await;
        assert_eq!(
            answer.json(),
            serde_json::json!({
                "resource": format!("{base_url}/jetdev"),
                "authorization_servers": [base_url],
                "scopes_supported": ["mcp"],
                "bearer_methods_supported": ["header"],
            })
        );

        let answer = client
            .get("/.well-known/oauth-authorization-server", &[])
            .await;
        assert_eq!(
            answer.json()["authorization_endpoint"],
            format!("{base_url}/claude/auth")
        );
        assert_eq!(
            answer.json()["token_endpoint"],
            format!("{base_url}/claude/auth/token")
        );
        assert_eq!(
            answer.json()["registration_endpoint"],
            format!("{base_url}/claude/auth/register")
        );

        let token = site
            .lets_in(
                &mut client,
                &mut browser,
                CLAUDE_CODE,
                "Claude Code on this computer asks for access",
            )
            .await;
        let bearer = format!("Bearer {token}");

        // What the client says of itself is not taken.
        let answer = client
            .ask_mcp(
                "/jetdev",
                &[
                    ("authorization", &bearer),
                    ("x-forwarded-user", "admin@example.com"),
                ],
            )
            .await;
        assert_eq!(answer.status, 200, "{endpoint_type}: {}", answer.body);

        let requests = site.upstream.requests();
        assert_eq!(requests.len(), 1, "{requests:?}");
        assert!(requests[0].starts_with("POST /jetdev"), "{}", requests[0]);
        assert_eq!(
            told_to_upstream(&requests[0]),
            ["x-forwarded-user: ivan@example.com"],
            "{endpoint_type}"
        );

        // It is the token of that MCP server, and of no other. The connection goes on behind every
        // answer.
        for (target, authorization) in [
            ("/other", bearer.as_str()),
            ("/jetdev", "Bearer mrp_unknown"),
        ] {
            let answer = client
                .ask_mcp(target, &[("authorization", authorization)])
                .await;

            assert_eq!(answer.status, 401, "{endpoint_type} {target}");
            assert!(
                answer
                    .header("www-authenticate")
                    .is_some_and(|value| value.contains(", error=\"invalid_token\"")),
                "{endpoint_type} {target}"
            );
        }

        assert_eq!(site.upstream.requests().len(), 1);
    }
}

/// The proxy does not have to know a client: it says who it is, and its person signs in.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_which_registers_itself_signs_its_person_in() {
    for (endpoint_type, alpn) in ENDPOINTS {
        let site = Site::start(endpoint_type, alpn).await;
        site.set_google_auth(&[]);

        let mut client = site.connect().await;
        let mut browser = site.connect().await;

        let json = [("content-type", "application/json")];
        let register = "/claude/auth/register";

        let refused = client
            .post(
                register,
                &json,
                r#"{"redirect_uris":["https://evil.example.com/callback"]}"#,
            )
            .await;
        assert_eq!(refused.status, 400, "{endpoint_type}");
        assert_eq!(refused.json()["error"], "invalid_redirect_uri");

        // On the same connection.
        let answer = client
            .post(
                register,
                &json,
                &format!(r#"{{"client_name":"Grok","redirect_uris":["{CALLBACK}"]}}"#),
            )
            .await;
        assert_eq!(answer.status, 201, "{endpoint_type}: {}", answer.body);
        assert_eq!(answer.header("content-type"), Some("application/json"));

        let registered = answer.json();
        let client_id = registered["client_id"].as_str().unwrap();

        let token = site
            .lets_in(
                &mut client,
                &mut browser,
                client_id,
                "It calls itself <b>Grok</b>.",
            )
            .await;

        let answer = client
            .ask_mcp("/jetdev", &[("authorization", &format!("Bearer {token}"))])
            .await;
        assert_eq!(answer.status, 200, "{endpoint_type}: {}", answer.body);

        let requests = site.upstream.requests();
        assert_eq!(requests.len(), 1, "{requests:?}");
        assert_eq!(
            told_to_upstream(&requests[0]),
            ["x-forwarded-user: ivan@example.com"],
            "{endpoint_type}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_web_application_is_told_who_has_signed_in() {
    for (endpoint_type, alpn) in ENDPOINTS {
        let site = Site::start(endpoint_type, alpn).await;
        site.set_google_auth(&[]);
        let mut browser = site.connect().await;

        let page = browser.get("/app/report?day=1", &[]).await;
        assert_eq!(page.status, 200, "{endpoint_type}");
        assert!(page.body.contains("Sign in with Google"), "{}", page.body);
        assert_eq!(page.header("cache-control"), Some("no-store"));

        let link = "/authorized?return_to=%2Fapp%2Freport%3Fday%3D1";
        assert!(
            page.body.contains(&format!("href=\"{link}\"")),
            "{}",
            page.body
        );

        let (cookie, back) = site.sign_in(&mut browser, link).await;
        assert_eq!(back, "/app/report?day=1");
        assert!(site.upstream.requests().is_empty(), "{endpoint_type}");

        // The application has an `Authorization` and cookies of its own: they are left alone.
        let cookies = format!("theme=dark; {cookie}; lang=en");
        let headers = [
            ("cookie", cookies.as_str()),
            ("authorization", "Basic YTpi"),
            ("x-forwarded-user", "admin@example.com"),
        ];
        let answer = browser.get(&back, &headers).await;
        assert_eq!(answer.status, 200, "{endpoint_type}");

        let requests = site.upstream.requests();
        assert_eq!(requests.len(), 1);
        let mut told = told_to_upstream(&requests[0]);
        told.sort_unstable();
        assert_eq!(
            told,
            [
                "authorization: Basic YTpi",
                "cookie: theme=dark; lang=en",
                "x-forwarded-user: ivan@example.com",
            ],
            "{endpoint_type}"
        );

        let answer = browser.get("/logout", &[("cookie", &cookie)]).await;
        assert_eq!(answer.status, 200, "{endpoint_type}");
        assert_eq!(answer.cookie(), "__Host-mrp-session=");

        // The cookie is no good even where it was kept.
        let page = browser.get(&back, &headers).await;
        assert!(
            page.body.contains("Your session is over"),
            "{endpoint_type}: {}",
            page.body
        );
        assert_eq!(site.upstream.requests().len(), 1);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_address_of_the_whitelist_needs_no_sign_in() {
    for (endpoint_type, alpn) in ENDPOINTS {
        let site = Site::start(endpoint_type, alpn).await;
        site.set_google_auth(&["127.0.0.1"]);
        let mut client = site.connect().await;

        assert_eq!(client.ask_mcp("/jetdev", &[]).await.status, 200);
        assert_eq!(client.get("/app", &[]).await.status, 200);

        for request in site.upstream.requests() {
            assert_eq!(
                told_to_upstream(&request),
                ["x-forwarded-user: ivan@example.com"],
                "{endpoint_type}"
            );
        }
    }
}

/// The proxy has just started, and nobody has initialized it yet: a client keeps its token, and is
/// served as soon as it has.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn until_it_is_set_nobody_is_let_in_and_nobody_is_told_to_sign_in() {
    for (endpoint_type, alpn) in ENDPOINTS {
        let site = Site::start(endpoint_type, alpn).await;
        let mut client = site.connect().await;

        let answer = client
            .ask_mcp("/jetdev", &[("authorization", "Bearer mrp_1")])
            .await;
        assert_eq!(answer.status, 503, "{endpoint_type}");
        assert_eq!(answer.header("www-authenticate"), None);
        assert_eq!(answer.header("retry-after"), Some("30"));

        for path in [
            "/app",
            "/authorized",
            "/logout",
            "/claude/auth",
            "/claude/auth/token",
            "/claude/auth/register",
            "/.well-known/oauth-authorization-server",
            "/.well-known/oauth-protected-resource/jetdev",
        ] {
            assert_eq!(
                client.get(path, &[]).await.status,
                503,
                "{endpoint_type} {path}"
            );
        }

        assert!(site.upstream.requests().is_empty(), "{endpoint_type}");

        site.set_google_auth(&[]);
        assert_eq!(client.ask_mcp("/jetdev", &[]).await.status, 401);
    }
}

/// `/` is a `drop` location: whatever is no path of a location or of the sign-in gets no word.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_rest_of_the_endpoint_is_silent() {
    for (endpoint_type, alpn) in ENDPOINTS {
        let site = Site::start(endpoint_type, alpn).await;
        site.set_google_auth(&[]);

        for path in ["/", "/claude", "/oauth/authorize", "/.env"] {
            let mut client = site.connect().await;

            assert!(
                client.send("GET", path, &[], "").await.is_err(),
                "{endpoint_type} {path}"
            );
        }
    }
}

/// `oauth:` signs the MCP clients in as well: the two would answer for one another.
#[tokio::test]
async fn an_endpoint_has_one_of_the_two_servers() {
    let settings = |g_auth: &str| {
        crate::settings_compiled::SettingsCompiled::compile_for_tests(&format!(
            "hosts:\n  localhost:8443:\n    endpoint:\n      type: https\n      google_auth: office\n      oauth: claude\n    locations:\n    - path: /\n      type: mcp\n      proxy_pass_to: http://127.0.0.1:9000\noauth:\n  claude:\n    client_id: id\n    client_secret: secret\n    consent_password: password\n    signing_key: 0123456789abcdef0123456789abcdef\n{g_auth}"
        ))
    };

    for (g_auth, refused) in [
        ("", true),
        // A block of the settings is of the browsers alone.
        (
            "g_auth:\n  office:\n    client_id: id\n    client_secret: secret\n    whitelisted_domains: example.com\n",
            false,
        ),
    ] {
        let settings = settings(g_auth);
        let host = settings.hosts.get("localhost:8443").unwrap();

        let compiled = crate::scripts::compile_http_configuration(
            &settings,
            crate::configurations::EndpointHttpHostString::new("localhost:8443".to_string())
                .unwrap(),
            host,
            crate::configurations::ListenHttpEndpointType::Https1,
        )
        .await;

        match compiled {
            Ok(_) => assert!(!refused, "{g_auth}"),
            Err(err) => {
                assert!(refused, "{err}");
                assert!(
                    err.contains("both 'oauth' and 'google_auth: office'"),
                    "{err}"
                );
            }
        }
    }
}

fn challenge() -> String {
    use sha2::{Digest, Sha256};
    base64_url_encode(&Sha256::digest(VERIFIER.as_bytes())[..])
}

/// What the form on the page sends when the person presses "Authorize".
fn form_of(html: &str) -> String {
    let mut fields: Vec<String> = html
        .split(r#"<input type="hidden" name=""#)
        .skip(1)
        .map(|field| {
            let (name, rest) = field.split_once(r#"" value=""#).unwrap();
            let (value, _) = rest.split_once('"').unwrap();
            format!("{name}={}", percent_encode(&value.replace("&amp;", "&")))
        })
        .collect();

    assert!(!fields.is_empty(), "there is no form on {html}");

    fields.push("answer=allow".to_string());
    fields.join("&")
}
