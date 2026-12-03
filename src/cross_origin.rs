//! The `Origin` of a request a browser sends, checked: a request of another site's page - a form
//! it posts, a `fetch` it makes, a websocket it opens - is refused, unless `allowed_origins:` of
//! the endpoint names that site.
//!
//! ```yaml
//! hosts:
//!   sa.example.com:443:
//!     endpoint:
//!       type: https2
//!       client_certificate_ca: admins_ca
//!       allowed_origins:
//!       - https://admin.example.com
//!       - ops.example.com:8443
//! ```
//!
//! A browser sends what it holds for a host - a cookie, a client certificate - with every request
//! to it, with the ones another site's page makes as well. A cookie can be kept back by
//! `SameSite`; a client certificate can not. Such a page does not read the answer, but what the
//! request does is done - and a websocket it opens it reads: the same-origin rule is not of
//! websockets.
//!
//! - Looked at: a request of any method but `GET`, `HEAD` and `OPTIONS` (a CORS preflight), and
//!   the opening of a websocket - `Upgrade: websocket` of http/1.1; the extended `CONNECT` of h2
//!   is of another method anyway.
//! - No `Origin`: not a browser - a browser names the origin of every such request -, it goes on.
//! - The request's own origin goes on: the scheme, the host and the port its `Host` (or
//!   `:authority`) names. The host in any case; a port left out is the one of the scheme. The
//!   scheme is `https` on an endpoint with TLS; on one without, the one `X-Forwarded-Proto` of a
//!   TLS front before it names, else `http`.
//! - Another origin goes on only when `allowed_origins` names it. `null`, an origin which is not
//!   one, and `Origin` more than once never do. Refused: `403`, and nothing of it goes upstream.
//! - `Origin` goes on as it came: the upstream may check it as well.
//!
//! An entry of `allowed_origins` is an origin - `https://admin.example.com`,
//! `http://localhost:3000` -, or a host, with its port if not `443`, of an `https` one:
//! `admin.example.com`. `*` lets every origin in: for an endpoint other sites call on purpose
//! (CORS), which guards itself.
//!
//! A byte bridge (`type: tcp`, `type: mcp`) reads no requests: nothing of it is checked.

use std::sync::LazyLock;

use bytes::Bytes;
use http_body_util::{combinators::BoxBody, BodyExt, Full};

/// The answer to a refused request: one short line.
pub const REFUSAL_TEXT: &str = "Forbidden: cross-site request\n";

/// [`REFUSAL_TEXT`] as the h1 pipeline writes it. The connection is closed after it: the body of
/// the request was not read.
pub static H1_REFUSAL: LazyLock<Vec<u8>> = LazyLock::new(|| {
    let mut headers = crate::h1_utils::Http1HeadersBuilder::new();
    headers.push_response_first_line(403);
    headers.push_header("Content-Type", "text/plain; charset=utf-8");
    headers.push_content_length(REFUSAL_TEXT.len());
    headers.push_header("Connection", "close");
    headers.push_cl_cr();

    let mut result = headers.into_bytes();
    result.extend_from_slice(REFUSAL_TEXT.as_bytes());
    result
});

/// [`REFUSAL_TEXT`] as the hyper path answers it.
pub fn hyper_refusal() -> hyper::Response<BoxBody<Bytes, String>> {
    let body = Full::new(Bytes::from_static(REFUSAL_TEXT.as_bytes()))
        .map_err(crate::to_hyper_error)
        .boxed();

    hyper::Response::builder()
        .status(hyper::StatusCode::FORBIDDEN)
        .header(hyper::header::CONTENT_TYPE, "text/plain; charset=utf-8")
        // An http/1.1 request body is left unread: the connection can not go on.
        .header(hyper::header::CONNECTION, "close")
        .body(body)
        .unwrap()
}

/// An origin: a scheme, a host and a port - each as two origins are told apart by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    /// Lowercase.
    scheme: String,
    /// Lowercase; an IPv6 address in its brackets.
    host: String,
    /// The one written, else the one of the scheme. `None`: neither - a scheme of no known port.
    port: Option<u16>,
}

impl Origin {
    /// An origin as `Origin` carries it: `scheme://host[:port]`. `None`: `null`, or something
    /// which is not an origin - with a path, a user, no host, a port which is not one.
    pub fn parse(value: &[u8]) -> Option<Self> {
        let value = std::str::from_utf8(value.trim_ascii()).ok()?;
        let (scheme, authority) = value.split_once("://")?;

        if !is_scheme(scheme) {
            return None;
        }

        let (host, port) = split_authority(authority)?;
        Some(Self::new(scheme.to_ascii_lowercase(), host, port))
    }

    /// The origin of a request of `scheme` (lowercase) for `host` - its `Host` or `:authority`.
    pub fn of_request(scheme: &str, host: &[u8]) -> Option<Self> {
        let host = std::str::from_utf8(host.trim_ascii()).ok()?;
        let (host, port) = split_authority(host)?;
        Some(Self::new(scheme.to_string(), host, port))
    }

    fn new(scheme: String, host: &str, port: Option<u16>) -> Self {
        let port = port.or_else(|| default_port(&scheme));

        Self {
            scheme,
            host: host.to_ascii_lowercase(),
            port,
        }
    }
}

fn default_port(scheme: &str) -> Option<u16> {
    match scheme {
        "https" | "wss" => Some(443),
        "http" | "ws" => Some(80),
        _ => None,
    }
}

/// A scheme of RFC 3986: a letter, then letters, digits, `+`, `-` and `.`.
fn is_scheme(scheme: &str) -> bool {
    let mut bytes = scheme.bytes();

    bytes.next().is_some_and(|byte| byte.is_ascii_alphabetic())
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || b"+-.".contains(&byte))
}

/// `host[:port]`, an IPv6 host in brackets: the host and the port written. `None`: anything else.
fn split_authority(authority: &str) -> Option<(&str, Option<u16>)> {
    if authority.is_empty()
        || !authority.bytes().all(|byte| byte.is_ascii_graphic())
        || authority.contains(['/', '?', '#', '@', '\\'])
    {
        return None;
    }

    let (host, port) = if authority.starts_with('[') {
        let end = authority.find(']')?;
        let (host, rest) = authority.split_at(end + 1);

        if rest.is_empty() {
            (host, None)
        } else {
            (host, Some(rest.strip_prefix(':')?))
        }
    } else {
        match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        }
    };

    if host.is_empty() || host == "[]" {
        return None;
    }

    let port = match port {
        Some(port) if !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit()) => {
            Some(port.parse::<u16>().ok()?)
        }
        Some(_) => return None,
        None => None,
    };

    Some((host, port))
}

/// Whether an `Upgrade` value asks for a websocket - among the protocols it lists, in any case.
pub fn upgrades_to_websocket(value: &[u8]) -> bool {
    value
        .split(|&byte| byte == b',')
        .any(|protocol| protocol.trim_ascii().eq_ignore_ascii_case(b"websocket"))
}

/// Whether a request of `method` is looked at: one of any method but `GET`, `HEAD` and `OPTIONS`,
/// and the opening of a websocket.
fn is_looked_at(method: &[u8], opens_websocket: bool) -> bool {
    opens_websocket || !matches!(method, b"GET" | b"HEAD" | b"OPTIONS")
}

/// The scheme the client sent a request with: `https` on an endpoint with TLS; on one without, the
/// one the first `X-Forwarded-Proto` names first - a TLS front tells it so -, else `http`.
fn request_scheme(tls: bool, forwarded_proto: Option<&[u8]>) -> &'static str {
    if tls {
        return "https";
    }

    let first = forwarded_proto
        .and_then(|value| value.split(|&byte| byte == b',').next())
        .map(<[u8]>::trim_ascii);

    match first {
        Some(value) if value.eq_ignore_ascii_case(b"https") => "https",
        _ => "http",
    }
}

/// `allowed_origins:` of an endpoint, compiled. Empty: a request of its own origin alone goes on.
#[derive(Debug, Clone, Default)]
pub struct AllowedOrigins {
    /// `*` is among them.
    any: bool,
    origins: Vec<Origin>,
    /// As the settings write them.
    written: Vec<String>,
}

impl AllowedOrigins {
    /// `settings`, with the variables already put in. Refused: an entry which is not an origin,
    /// and `null`.
    pub fn compile(settings: Option<&[String]>) -> Result<Self, String> {
        let mut result = Self::default();

        for entry in settings.into_iter().flatten() {
            let entry = entry.trim();

            if entry == "*" {
                result.any = true;
            } else if entry.eq_ignore_ascii_case("null") {
                return Err(
                    "allowed_origins: 'null' can not be allowed - it is the origin of every \
                     sandboxed frame and of every local file, of any site"
                        .to_string(),
                );
            } else {
                let origin = if entry.contains("://") {
                    Origin::parse(entry.as_bytes())
                } else {
                    Origin::of_request("https", entry.as_bytes())
                };

                let Some(origin) = origin else {
                    return Err(format!(
                        "allowed_origins: '{entry}' is not an origin - write scheme://host[:port] \
                         (no path), or host[:port] for an https one"
                    ));
                };

                if !result.origins.contains(&origin) {
                    result.origins.push(origin);
                }
            }

            result.written.push(entry.to_string());
        }

        Ok(result)
    }

    /// The entries, as the settings write them.
    pub fn as_written(&self) -> &[String] {
        &self.written
    }

    /// Whether a request is refused - see the module. `method` and `opens_websocket` are of the
    /// request, `headers` gives its headers, each as its name and its value - asked for only when
    /// the request is looked at. `host`: its `Host` or `:authority`. `tls`: the endpoint has TLS.
    pub fn refuses<'h, I>(
        &self,
        method: &[u8],
        opens_websocket: bool,
        headers: impl Fn() -> I,
        host: Option<&[u8]>,
        tls: bool,
    ) -> bool
    where
        I: Iterator<Item = (&'h [u8], &'h [u8])>,
    {
        if self.any || !is_looked_at(method, opens_websocket) {
            return false;
        }

        let mut origins = headers()
            .filter(|(name, _)| name.eq_ignore_ascii_case(b"origin"))
            .map(|(_, value)| value);

        let Some(origin) = origins.next() else {
            return false;
        };

        // A browser sends one.
        if origins.next().is_some() {
            return true;
        }

        let Some(origin) = Origin::parse(origin) else {
            return true;
        };

        let forwarded_proto = if tls {
            None
        } else {
            headers()
                .find(|(name, _)| name.eq_ignore_ascii_case(b"x-forwarded-proto"))
                .map(|(_, value)| value)
        };

        let own =
            host.and_then(|host| Origin::of_request(request_scheme(tls, forwarded_proto), host));

        if own.as_ref() == Some(&origin) {
            return false;
        }

        !self.origins.contains(&origin)
    }

    /// [`Self::refuses`] for a request of the hyper path - h2, or http/1.1 on an `https2`
    /// endpoint. `tls`: the endpoint has TLS.
    pub fn refuses_hyper<B>(&self, req: &hyper::Request<B>, tls: bool) -> bool {
        let opens_websocket = req
            .headers()
            .get_all(hyper::header::UPGRADE)
            .iter()
            .any(|value| upgrades_to_websocket(value.as_bytes()));

        let host = req
            .uri()
            .authority()
            .map(|authority| authority.as_str().as_bytes())
            .or_else(|| {
                req.headers()
                    .get(hyper::header::HOST)
                    .map(|value| value.as_bytes())
            });

        self.refuses(
            req.method().as_str().as_bytes(),
            opens_websocket,
            || {
                req.headers()
                    .iter()
                    .map(|(name, value)| (name.as_str().as_bytes(), value.as_bytes()))
            },
            host,
            tls,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: &str = "sa.example.com";

    fn allowed(entries: &[&str]) -> AllowedOrigins {
        let entries: Vec<String> = entries.iter().map(|entry| entry.to_string()).collect();
        AllowedOrigins::compile(Some(&entries)).unwrap()
    }

    /// Whether `allowed` refuses a request of `method` with `headers` for `host`, on an endpoint
    /// with TLS (`tls`) or without.
    fn refuses_with(
        allowed: &AllowedOrigins,
        method: &str,
        headers: &[(&str, &str)],
        host: &str,
        tls: bool,
    ) -> bool {
        let opens_websocket = headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("upgrade") && upgrades_to_websocket(value.as_bytes())
        });

        allowed.refuses(
            method.as_bytes(),
            opens_websocket,
            || {
                headers
                    .iter()
                    .map(|(name, value)| (name.as_bytes(), value.as_bytes()))
            },
            Some(host.as_bytes()),
            tls,
        )
    }

    /// A `POST` with `origin` to [`HOST`] on an endpoint with TLS.
    fn post_refused(allowed: &AllowedOrigins, origin: &str) -> bool {
        refuses_with(allowed, "POST", &[("Origin", origin)], HOST, true)
    }

    #[test]
    fn the_own_origin_goes_on() {
        let none = AllowedOrigins::default();

        assert!(!post_refused(&none, "https://sa.example.com"));
        // The host in any case, on both sides.
        assert!(!post_refused(&none, "https://SA.Example.COM"));
        assert!(!refuses_with(
            &none,
            "POST",
            &[("Origin", "https://sa.example.com")],
            "SA.EXAMPLE.COM",
            true
        ));
        // Whitespace an h1 value comes with.
        assert!(!post_refused(&none, " https://sa.example.com\t"));
    }

    #[test]
    fn a_default_port_written_or_left_out_is_the_same() {
        let none = AllowedOrigins::default();

        assert!(!post_refused(&none, "https://sa.example.com:443"));
        assert!(!refuses_with(
            &none,
            "POST",
            &[("Origin", "https://sa.example.com")],
            "sa.example.com:443",
            true
        ));
        assert!(!refuses_with(
            &none,
            "POST",
            &[("Origin", "http://sa.example.com:80")],
            "sa.example.com",
            false
        ));
        assert!(!refuses_with(
            &none,
            "POST",
            &[("Origin", "https://sa.example.com:8443")],
            "sa.example.com:8443",
            true
        ));
    }

    #[test]
    fn another_host_port_or_scheme_is_refused() {
        let none = AllowedOrigins::default();

        for origin in [
            "https://evil.example.com",
            "https://example.com",
            "https://sa.example.com.evil.net",
            "https://sa.example.com:8443",
            "http://sa.example.com",
            "wss://sa.example.com",
        ] {
            assert!(post_refused(&none, origin), "{origin}");
        }

        // The request names another port than the origin's default.
        assert!(refuses_with(
            &none,
            "POST",
            &[("Origin", "https://sa.example.com")],
            "sa.example.com:8443",
            true
        ));
    }

    #[test]
    fn null_and_what_is_not_an_origin_are_refused() {
        let none = allowed(&["https://admin.example.com"]);

        for origin in [
            "null",
            "",
            "sa.example.com",
            "https://",
            "https://sa.example.com/",
            "https://sa.example.com/path",
            "https://user@sa.example.com",
            "https://sa.example.com:",
            "https://sa.example.com:99999",
            "https://sa.example.com:44x",
            "https://sa example.com",
            "1https://sa.example.com",
        ] {
            assert!(post_refused(&none, origin), "{origin:?}");
        }
    }

    #[test]
    fn origin_more_than_once_is_refused() {
        let none = AllowedOrigins::default();

        assert!(refuses_with(
            &none,
            "POST",
            &[
                ("Origin", "https://sa.example.com"),
                ("origin", "https://sa.example.com")
            ],
            HOST,
            true
        ));
    }

    #[test]
    fn a_request_without_origin_goes_on() {
        let none = AllowedOrigins::default();

        for method in ["POST", "PUT", "PATCH", "DELETE"] {
            assert!(!refuses_with(&none, method, &[], HOST, true), "{method}");
        }

        assert!(!refuses_with(
            &none,
            "GET",
            &[("Upgrade", "websocket")],
            HOST,
            true
        ));
    }

    #[test]
    fn an_origin_of_the_list_goes_on() {
        let list = allowed(&[
            "https://admin.example.com",
            "ops.example.com:8443",
            "http://localhost:3000",
            "chrome-extension://abcdefgh",
        ]);

        for origin in [
            "https://admin.example.com",
            "https://ADMIN.example.com:443",
            "https://ops.example.com:8443",
            "http://localhost:3000",
            "chrome-extension://abcdefgh",
        ] {
            assert!(!post_refused(&list, origin), "{origin}");
        }

        for origin in [
            "http://admin.example.com",
            "https://admin.example.com:8443",
            "https://ops.example.com",
            "https://localhost:3000",
            "http://localhost",
        ] {
            assert!(post_refused(&list, origin), "{origin}");
        }
    }

    #[test]
    fn star_lets_every_origin_in() {
        let every = allowed(&["https://admin.example.com", "*"]);

        for origin in ["https://evil.example.com", "null", "not an origin"] {
            assert!(!post_refused(&every, origin), "{origin}");
        }
    }

    #[test]
    fn get_head_and_options_are_not_looked_at() {
        let none = AllowedOrigins::default();

        for method in ["GET", "HEAD", "OPTIONS"] {
            assert!(
                !refuses_with(
                    &none,
                    method,
                    &[("Origin", "https://evil.example.com")],
                    HOST,
                    true
                ),
                "{method}"
            );
        }

        // Every other method is - in the case it is written in: `get` is not `GET`.
        for method in [
            "POST", "PUT", "PATCH", "DELETE", "CONNECT", "PROPFIND", "get",
        ] {
            assert!(
                refuses_with(
                    &none,
                    method,
                    &[("Origin", "https://evil.example.com")],
                    HOST,
                    true
                ),
                "{method}"
            );
        }
    }

    /// The opening of a websocket with another site's `Origin`: http/1.1 `Upgrade`, and the
    /// extended `CONNECT` of h2.
    #[test]
    fn a_websocket_opened_by_another_site_is_refused() {
        let none = AllowedOrigins::default();

        for upgrade in ["websocket", "WebSocket", "foo, websocket"] {
            assert!(
                refuses_with(
                    &none,
                    "GET",
                    &[("Upgrade", upgrade), ("Origin", "https://evil.example.com")],
                    HOST,
                    true
                ),
                "{upgrade}"
            );
        }

        assert!(!refuses_with(
            &none,
            "GET",
            &[
                ("Upgrade", "websocket"),
                ("Origin", "https://sa.example.com")
            ],
            HOST,
            true
        ));

        let mut connect = hyper::Request::builder()
            .method(hyper::Method::CONNECT)
            .uri("https://sa.example.com/ws")
            .header("origin", "https://evil.example.com")
            .body(())
            .unwrap();
        connect
            .extensions_mut()
            .insert(hyper::ext::Protocol::from_static("websocket"));

        assert!(none.refuses_hyper(&connect, true));

        let own = hyper::Request::builder()
            .method(hyper::Method::CONNECT)
            .uri("https://sa.example.com/ws")
            .header("origin", "https://sa.example.com")
            .body(())
            .unwrap();

        assert!(!none.refuses_hyper(&own, true));
    }

    #[test]
    fn the_hyper_request_is_of_its_authority_or_its_host() {
        let none = AllowedOrigins::default();

        // h2: `:authority`.
        let h2 = hyper::Request::builder()
            .method(hyper::Method::POST)
            .uri("https://sa.example.com:8443/api")
            .header("origin", "https://sa.example.com:8443")
            .body(())
            .unwrap();
        assert!(!none.refuses_hyper(&h2, true));

        // http/1.1: `Host`.
        let h1 = hyper::Request::builder()
            .method(hyper::Method::POST)
            .uri("/api")
            .header("host", "sa.example.com")
            .header("origin", "https://sa.example.com")
            .body(())
            .unwrap();
        assert!(!none.refuses_hyper(&h1, true));

        let foreign = hyper::Request::builder()
            .method(hyper::Method::POST)
            .uri("/api")
            .header("host", "sa.example.com")
            .header("origin", "https://evil.example.com")
            .body(())
            .unwrap();
        assert!(none.refuses_hyper(&foreign, true));
    }

    /// Behind a TLS front an endpoint without TLS gets the requests of an `https` page: the front
    /// tells it so in `X-Forwarded-Proto`. On an endpoint with TLS the header is of no weight.
    #[test]
    fn the_scheme_of_an_endpoint_without_tls_is_the_one_of_its_front() {
        let none = AllowedOrigins::default();
        let https_page = ("Origin", "https://sa.example.com");
        let http_page = ("Origin", "http://sa.example.com");

        assert!(refuses_with(&none, "POST", &[https_page], HOST, false));
        assert!(!refuses_with(&none, "POST", &[http_page], HOST, false));

        for proto in ["https", "HTTPS", "https, http"] {
            let headers = [https_page, ("X-Forwarded-Proto", proto)];
            assert!(
                !refuses_with(&none, "POST", &headers, HOST, false),
                "{proto}"
            );
        }

        let headers = [http_page, ("X-Forwarded-Proto", "https")];
        assert!(refuses_with(&none, "POST", &headers, HOST, false));

        let headers = [http_page, ("X-Forwarded-Proto", "http")];
        assert!(refuses_with(&none, "POST", &headers, HOST, true));
    }

    #[test]
    fn an_ipv6_host_is_compared_with_its_port() {
        let none = AllowedOrigins::default();

        assert!(!refuses_with(
            &none,
            "POST",
            &[("Origin", "https://[::1]:8443")],
            "[::1]:8443",
            true
        ));
        assert!(refuses_with(
            &none,
            "POST",
            &[("Origin", "https://[::1]")],
            "[::1]:8443",
            true
        ));
    }

    #[test]
    fn a_request_without_a_host_goes_on_by_the_list_alone() {
        let list = allowed(&["https://admin.example.com"]);
        let request = |origin: &'static str| {
            let headers = [("Origin", origin)];
            list.refuses(
                b"POST",
                false,
                move || {
                    headers
                        .into_iter()
                        .map(|(name, value)| (name.as_bytes(), value.as_bytes()))
                },
                None,
                true,
            )
        };

        assert!(request("https://sa.example.com"));
        assert!(!request("https://admin.example.com"));
    }

    #[test]
    fn what_is_not_an_origin_does_not_compile() {
        for entry in [
            "null",
            "NULL",
            "",
            "https://",
            "https://admin.example.com/",
            "https://admin.example.com/path",
            "admin.example.com/path",
            "https://admin.example.com:port",
            "https://user@admin.example.com",
        ] {
            let err = AllowedOrigins::compile(Some(&[entry.to_string()]))
                .err()
                .unwrap_or_else(|| panic!("{entry:?} compiled"));
            assert!(err.starts_with("allowed_origins: "), "{entry:?}: {err}");
        }

        let compiled = allowed(&[" https://admin.example.com ", "ops.example.com", "*"]);
        assert_eq!(
            compiled.as_written(),
            ["https://admin.example.com", "ops.example.com", "*"]
        );
    }
}
