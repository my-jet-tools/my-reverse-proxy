use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Body;

use crate::configurations::HttpListenPortConfiguration;
use crate::error_templates::DebugPageSection;
use crate::http_proxy_pass::ProxyPassError;
use crate::types::ConnectionIp;

/// Where `req` to `endpoint`, on a connection from `connection_ip`, came from: from there - or,
/// when that is the endpoint's `load_balancer`, from the address the balancer wrote down. See
/// [`crate::types::LoadBalancer::peer_of_request`].
pub fn peer_of_request<B>(
    endpoint: &crate::configurations::HttpEndpointInfo,
    connection_ip: ConnectionIp,
    req: &hyper::Request<B>,
) -> ConnectionIp {
    endpoint.load_balancer.peer_of_request(connection_ip, || {
        req.headers()
            .iter()
            .map(|(name, value)| (name.as_str().as_bytes(), value.as_bytes()))
    })
}

/// Who `req`, which came from `peer`, is of - see [`crate::cloudflare::client_of_request`] -,
/// when it has the headers of `request_with_header_only` of the endpoint (see
/// [`crate::required_headers`]). `None`: it is to be refused without a word.
pub fn client_of_request(
    endpoint: &crate::configurations::HttpEndpointInfo,
    peer: ConnectionIp,
    req: &hyper::Request<hyper::body::Incoming>,
) -> Option<crate::cloudflare::RequestClient> {
    let host = req.uri().host().map(str::as_bytes).or_else(|| {
        req.headers()
            .get(hyper::header::HOST)
            .map(|value| value.as_bytes())
    });

    let client = cloudflare_client_of_request(endpoint, peer, req, host)?;

    crate::required_headers::request_may_go_on(endpoint, &peer, &client, host, || {
        req.headers()
            .iter()
            .map(|(name, value)| (name.as_str().as_bytes(), value.as_bytes()))
    })
    .then_some(client)
}

fn cloudflare_client_of_request(
    endpoint: &crate::configurations::HttpEndpointInfo,
    peer: ConnectionIp,
    req: &hyper::Request<hyper::body::Incoming>,
    host: Option<&[u8]>,
) -> Option<crate::cloudflare::RequestClient> {
    let cf_connecting_ip = || {
        req.headers()
            .iter()
            .filter(|(name, _)| {
                crate::cloudflare::header_name_is(
                    name.as_str().as_bytes(),
                    crate::cloudflare::CF_CONNECTING_IP,
                )
            })
            .map(|(_, value)| value.as_bytes())
    };

    crate::cloudflare::client_of_request(
        endpoint.as_str(),
        endpoint.cloudflare,
        peer,
        cf_connecting_ip,
        host,
    )
}

/// Refuses a request without a word: its connection is cut, and what is answered here goes to
/// nobody. On a connection of a load balancer it goes to the balancer - an empty `400` -, and the
/// connection goes on: see [`crate::tcp_listener::ConnectionCut::refuse_without_a_word`].
pub async fn refuse_without_a_word(
    cut: &crate::tcp_listener::ConnectionCut,
) -> hyper::Response<BoxBody<Bytes, String>> {
    cut.refuse_without_a_word().await;
    *create_err_response(hyper::StatusCode::BAD_REQUEST, Bytes::new())
}

/// `req` goes to a location of `type: drop` of `endpoint` (see
/// [`crate::configurations::HttpEndpointInfo::drops`]): it is refused without a word, as if
/// nothing were here. `Some`: it is, and this is its answer (see [`refuse_without_a_word`]).
pub async fn drop_if_a_drop_location(
    endpoint: &crate::configurations::HttpEndpointInfo,
    req: &hyper::Request<hyper::body::Incoming>,
    cut: &crate::tcp_listener::ConnectionCut,
) -> Option<RejectedRequest> {
    if !endpoint.drops(req.uri().path()) {
        return None;
    }

    Some(Box::new(refuse_without_a_word(cut).await))
}

/// The answer to a `HEAD` (RFC 9110 §9.3.2): the head of the one a `GET` gets, with the length of its
/// body, and no body. hyper leaves the body out for an http/1.1 client and sends it to an h2 one.
pub fn head_alone(
    response: hyper::Response<BoxBody<Bytes, String>>,
) -> hyper::Response<BoxBody<Bytes, String>> {
    // What an upstream answers to a `HEAD` comes with no body, and with the length the upstream
    // gives.
    if response.body().is_end_stream() {
        return response;
    }

    let (mut parts, body) = response.into_parts();

    if let Some(size) = body.size_hint().exact() {
        parts
            .headers
            .entry(hyper::header::CONTENT_LENGTH)
            .or_insert(size.into());
    }

    hyper::Response::from_parts(parts, Empty::new().map_err(crate::to_hyper_error).boxed())
}

/// A request refused before it reached a location: the response to answer with.
/// Boxed, because the lookup it comes from runs for every request and its `Ok`
/// is a single `Arc`.
pub type RejectedRequest = Box<hyper::Response<BoxBody<Bytes, String>>>;

pub fn create_err_response(
    status_code: hyper::StatusCode,
    content: impl Into<Bytes>,
) -> RejectedRequest {
    let result = hyper::Response::builder()
        .status(status_code)
        .body(
            Full::new(content.into())
                .map_err(crate::to_hyper_error)
                .boxed(),
        )
        .unwrap();

    Box::new(result)
}

fn create_err_response_with_content_type(
    status_code: hyper::StatusCode,
    content_type: &'static str,
    content: impl Into<Bytes>,
) -> RejectedRequest {
    let result = hyper::Response::builder()
        .status(status_code)
        .header(hyper::header::CONTENT_TYPE, content_type)
        .body(
            Full::new(content.into())
                .map_err(crate::to_hyper_error)
                .boxed(),
        )
        .unwrap();

    Box::new(result)
}

/// The host `req` is for: the one its endpoint is looked up by, with everything the endpoint
/// guards. It is `:authority` of an h2 request and the `Host` header of an http/1.1 one.
///
/// The upstream has its own way to find the host - an http/1.1 upstream is told the `Host` header.
/// A request which names two of them would pass the checks of one host and be served as one of the
/// other, so it is refused, as RFC 9113 §8.3.1 and RFC 9112 §3.2 have it.
pub fn host_of_request<B>(req: &hyper::Request<B>) -> Result<&str, BadRequestReason<'static>> {
    let mut host_headers = req.headers().get_all(hyper::header::HOST).iter();
    let host_header = host_headers.next();

    if host_headers.next().is_some() {
        return Err(BadRequestReason::MoreThanOneHost);
    }

    if let Some(authority) = req.uri().authority() {
        if let Some(host_header) = host_header {
            if !names_the_same_host(authority, host_header.as_bytes(), req.uri().scheme_str()) {
                return Err(BadRequestReason::MoreThanOneHost);
            }
        }

        return Ok(authority.host());
    }

    host_header
        .and_then(|host| host.to_str().ok())
        .map(|host| host.split(':').next().unwrap_or(host).trim())
        .filter(|host| !host.is_empty())
        .ok_or(BadRequestReason::HostNotDetected)
}

/// Whether `Host: <host_header>` is the host and the port of `authority`: in any case, and with
/// the default port of `scheme` written or not.
fn names_the_same_host(
    authority: &http::uri::Authority,
    host_header: &[u8],
    scheme: Option<&str>,
) -> bool {
    if host_header.eq_ignore_ascii_case(authority.as_str().as_bytes()) {
        return true;
    }

    let Ok(host_header) = http::uri::Authority::try_from(host_header) else {
        return false;
    };

    let default_port = match scheme {
        Some("https") => Some(443),
        Some("http") => Some(80),
        _ => None,
    };

    !host_header.as_str().contains('@')
        && host_header.host().eq_ignore_ascii_case(authority.host())
        && host_header.port_u16().or(default_port) == authority.port_u16().or(default_port)
}

/// Why a request was refused before an endpoint was resolved for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BadRequestReason<'s> {
    /// Neither the request uri nor the `Host` header names a host.
    HostNotDetected,
    /// The `Host` header is there twice, or it is not the host of the request uri.
    MoreThanOneHost,
    /// No endpoint of this listener is configured for the request's host.
    NoConfigurationForHost(&'s str),
}

/// The answer to a request refused before an endpoint was resolved for it.
///
/// A source listed in `global_settings.debug_ip` gets an HTML page saying what
/// the proxy saw and what it tried to match it against. Everybody else gets a
/// bare `400 Bad Request`, which tells nothing about the proxy or what it
/// serves.
pub fn create_bad_request_response<B>(
    connection_ip: &ConnectionIp,
    req: &hyper::Request<B>,
    listen_port_config: &HttpListenPortConfiguration,
    reason: BadRequestReason,
) -> RejectedRequest {
    let is_debug_ip = crate::app::APP_CTX.debug_ip.is_debug_ip(connection_ip);

    bad_request_response(is_debug_ip, connection_ip, req, listen_port_config, reason)
}

fn bad_request_response<B>(
    is_debug_ip: bool,
    connection_ip: &ConnectionIp,
    req: &hyper::Request<B>,
    listen_port_config: &HttpListenPortConfiguration,
    reason: BadRequestReason,
) -> RejectedRequest {
    if !is_debug_ip {
        return create_err_response_with_content_type(
            hyper::StatusCode::BAD_REQUEST,
            "text/plain",
            "Bad Request",
        );
    }

    let (text, description) = match reason {
        BadRequestReason::HostNotDetected => (
            "Can not detect host",
            "Neither the request uri nor the Host header names a host".to_string(),
        ),
        BadRequestReason::MoreThanOneHost => (
            "More than one host",
            "The Host header is there twice, or it names another host than the request uri"
                .to_string(),
        ),
        BadRequestReason::NoConfigurationForHost(host) => (
            "No configuration found",
            format!("No endpoint of this listener is configured for host '{host}'"),
        ),
    };

    let none = || "(none)".to_string();

    let client_ip = match connection_ip.get_ip_log() {
        Some(ip) => format!("{ip} (listed in global_settings.debug_ip)"),
        None => "unix socket".to_string(),
    };

    let request = DebugPageSection {
        title: "Request",
        rows: vec![
            ("Client ip".to_string(), client_ip),
            ("Method".to_string(), req.method().to_string()),
            ("Uri".to_string(), req.uri().to_string()),
            ("Version".to_string(), format!("{:?}", req.version())),
            (
                "Host in uri".to_string(),
                req.uri().host().map(str::to_string).unwrap_or_else(none),
            ),
            (
                "Host header".to_string(),
                req.headers()
                    .get(hyper::header::HOST)
                    .map(|value| String::from_utf8_lossy(value.as_bytes()).into_owned())
                    .unwrap_or_else(none),
            ),
        ],
    };

    let listener = DebugPageSection {
        title: "Listener",
        rows: vec![
            (
                "Listening on".to_string(),
                listen_port_config.listen_host.to_string(),
            ),
            (
                "Type".to_string(),
                format!("{:?}", listen_port_config.listen_endpoint_type),
            ),
        ],
    };

    let configured_hosts = DebugPageSection {
        title: "Hosts configured on this listener",
        rows: listen_port_config
            .endpoints
            .iter()
            .map(|endpoint| {
                (
                    endpoint.host_endpoint.as_str().to_string(),
                    format!("{:?}", endpoint.listen_endpoint_type),
                )
            })
            .collect(),
    };

    let headers = DebugPageSection {
        title: "Request headers",
        rows: crate::types::HeaderList::new(req.headers(), &listen_port_config.required_headers())
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect(),
    };

    let page = crate::error_templates::generate_debug_page(
        400,
        text,
        description.as_str(),
        &[request, listener, configured_hosts, headers],
    );

    create_err_response_with_content_type(
        hyper::StatusCode::BAD_REQUEST,
        "text/html; charset=utf-8",
        page,
    )
}

pub fn generate_tech_page(
    err: ProxyPassError,
    show_error_description: bool,
) -> hyper::Response<BoxBody<Bytes, String>> {
    // Goes into a page: what is in an error - a path, a header, a host - is escaped.
    let second_line_error = if show_error_description {
        Some(crate::error_templates::html_escape(&format!("{err:?}")).into())
    } else {
        None
    };

    match err {
        ProxyPassError::Timeout => {
            let body: Bytes =
                crate::error_templates::generate_layout_body(504, "Timeout", second_line_error)
                    .into();
            let body = Full::new(body).map_err(crate::to_hyper_error).boxed();
            hyper::Response::builder()
                .status(hyper::StatusCode::GATEWAY_TIMEOUT)
                .body(body)
                .unwrap()
        }
        ProxyPassError::ClientBodyTimeout => {
            let body: Bytes = crate::error_templates::generate_layout_body(
                408,
                "Request Timeout",
                second_line_error,
            )
            .into();
            let body = Full::new(body).map_err(crate::to_hyper_error).boxed();
            hyper::Response::builder()
                .status(hyper::StatusCode::REQUEST_TIMEOUT)
                .header(hyper::header::CONNECTION, "close")
                .body(body)
                .unwrap()
        }
        // The body is left unread: an http/1.1 connection can not go on to a next request.
        ProxyPassError::ClientBodyTooLarge => {
            let body: Bytes = crate::error_templates::generate_layout_body(
                413,
                "Payload Too Large",
                second_line_error,
            )
            .into();
            let body = Full::new(body).map_err(crate::to_hyper_error).boxed();
            hyper::Response::builder()
                .status(hyper::StatusCode::PAYLOAD_TOO_LARGE)
                .header(hyper::header::CONNECTION, "close")
                .body(body)
                .unwrap()
        }
        ProxyPassError::TooManyRequests(retry_after) => {
            let body: Bytes = crate::error_templates::generate_layout_body(
                429,
                "Too Many Requests",
                second_line_error,
            )
            .into();
            let body = Full::new(body).map_err(crate::to_hyper_error).boxed();
            hyper::Response::builder()
                .status(hyper::StatusCode::TOO_MANY_REQUESTS)
                .header(hyper::header::RETRY_AFTER, retry_after.to_string())
                .body(body)
                .unwrap()
        }
        ProxyPassError::BufferedBodiesFull => {
            let body: Bytes = crate::error_templates::generate_layout_body(
                503,
                "Service Temporarily Unavailable",
                second_line_error,
            )
            .into();
            let body = Full::new(body).map_err(crate::to_hyper_error).boxed();
            hyper::Response::builder()
                .status(hyper::StatusCode::SERVICE_UNAVAILABLE)
                .header(hyper::header::CONNECTION, "close")
                .body(body)
                .unwrap()
        }
        ProxyPassError::NoLocationFound => {
            let body: Bytes =
                crate::error_templates::generate_layout_body(404, "Not found", second_line_error)
                    .into();

            hyper::Response::builder()
                .status(hyper::StatusCode::NOT_FOUND)
                .body(Full::from(body).map_err(crate::to_hyper_error).boxed())
                .unwrap()
        }

        ProxyPassError::Unauthorized => hyper::Response::builder()
            .status(hyper::StatusCode::UNAUTHORIZED)
            .body(
                Full::from(crate::error_templates::generate_layout_body(
                    401,
                    crate::error_templates::UNAUTHORIZED_ACCESS,
                    second_line_error,
                ))
                .map_err(crate::to_hyper_error)
                .boxed(),
            )
            .unwrap(),

        ProxyPassError::UserIsForbidden => hyper::Response::builder()
            .status(hyper::StatusCode::FORBIDDEN)
            .body(
                Full::from(crate::error_templates::generate_layout_body(
                    403,
                    "Access is forbidden",
                    second_line_error,
                ))
                .map_err(crate::to_hyper_error)
                .boxed(),
            )
            .unwrap(),

        ProxyPassError::IpRestricted => hyper::Response::builder()
            .status(hyper::StatusCode::UNAUTHORIZED)
            .body(
                Full::from(crate::error_templates::generate_layout_body(
                    401,
                    crate::error_templates::UNAUTHORIZED_ACCESS,
                    second_line_error,
                ))
                .map_err(crate::to_hyper_error)
                .boxed(),
            )
            .unwrap(),
        ProxyPassError::UpstreamUnavailable => hyper::Response::builder()
            .status(hyper::StatusCode::SERVICE_UNAVAILABLE)
            .body(
                Full::from(crate::error_templates::generate_layout_body(
                    503,
                    "Upstream unavailable",
                    second_line_error,
                ))
                .map_err(crate::to_hyper_error)
                .boxed(),
            )
            .unwrap(),
        ProxyPassError::ProxyToHeaderMissing | ProxyPassError::ProxyToHeaderInvalid => {
            hyper::Response::builder()
                .status(hyper::StatusCode::MISDIRECTED_REQUEST)
                .body(
                    Full::from(crate::error_templates::generate_layout_body(
                        421,
                        "Missing or invalid proxy-to header",
                        second_line_error,
                    ))
                    .map_err(crate::to_hyper_error)
                    .boxed(),
                )
                .unwrap()
        }
        // A location with `network_key` answers its refusals as my-http-server does: plain text,
        // which the client - an API client, not a browser - can read.
        ProxyPassError::EncryptedLocation(refusal) => refusal.hyper_response(),
        ProxyPassError::CrossSiteRequest => crate::cross_origin::hyper_refusal(),
        ProxyPassError::ProxyToHostNotAllowed => hyper::Response::builder()
            .status(hyper::StatusCode::FORBIDDEN)
            .body(
                Full::from(crate::error_templates::generate_layout_body(
                    403,
                    "Upstream host not allowed",
                    second_line_error,
                ))
                .map_err(crate::to_hyper_error)
                .boxed(),
            )
            .unwrap(),
        // Upstream transport-level failures: the proxy itself is healthy, the
        // upstream misbehaved — surface them as gateway errors, not 500.
        ProxyPassError::MyHttpClientError(err) => {
            let (status, code, title) =
                if matches!(err, my_http_client::MyHttpClientError::RequestTimeout(_)) {
                    (hyper::StatusCode::GATEWAY_TIMEOUT, 504, "Upstream timeout")
                } else {
                    (hyper::StatusCode::BAD_GATEWAY, 502, "Bad gateway")
                };
            hyper::Response::builder()
                .status(status)
                .body(
                    Full::from(crate::error_templates::generate_layout_body(
                        code,
                        title,
                        second_line_error,
                    ))
                    .map_err(crate::to_hyper_error)
                    .boxed(),
                )
                .unwrap()
        }
        _ => hyper::Response::builder()
            .status(hyper::StatusCode::INTERNAL_SERVER_ERROR)
            .body(
                Full::from(crate::error_templates::generate_layout_body(
                    500,
                    "Internal Server Error",
                    second_line_error,
                ))
                .map_err(crate::to_hyper_error)
                .boxed(),
            )
            .unwrap(),
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use crate::configurations::ListenHttpEndpointType;

    use super::*;

    fn listen_port_config() -> HttpListenPortConfiguration {
        HttpListenPortConfiguration {
            endpoints: vec![],
            listen_endpoint_type: ListenHttpEndpointType::Https2,
            listen_host: "0.0.0.0:443".parse::<SocketAddr>().unwrap().into(),
        }
    }

    fn request() -> hyper::Request<()> {
        hyper::Request::builder()
            .method("GET")
            .uri("/some/path?a=1")
            .header("host", "unknown.example.com")
            .header("x-probe", "<script>alert(1)</script>")
            .body(())
            .unwrap()
    }

    async fn read(response: RejectedRequest) -> (hyper::StatusCode, String, String) {
        let status = response.status();
        let content_type = response
            .headers()
            .get(hyper::header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let body = response.into_body().collect().await.unwrap().to_bytes();

        (
            status,
            content_type,
            String::from_utf8(body.to_vec()).unwrap(),
        )
    }

    fn request_for(uri: &str, hosts: &[&str]) -> hyper::Request<()> {
        let mut request = hyper::Request::builder().uri(uri);

        for host in hosts {
            request = request.header("host", *host);
        }

        request.body(()).unwrap()
    }

    #[test]
    fn a_request_is_for_the_host_of_its_uri_or_of_its_host_header() {
        for (uri, hosts, host) in [
            ("https://a.example.com/", &[][..], "a.example.com"),
            ("https://a.example.com:8443/", &[], "a.example.com"),
            ("/", &["a.example.com"], "a.example.com"),
            ("/", &["a.example.com:8443"], "a.example.com"),
            // The same host, written another way.
            (
                "https://a.example.com/",
                &["a.example.com"],
                "a.example.com",
            ),
            (
                "https://a.example.com/",
                &["A.Example.com"],
                "a.example.com",
            ),
            (
                "https://a.example.com/",
                &["a.example.com:443"],
                "a.example.com",
            ),
            (
                "http://a.example.com:80/",
                &["a.example.com"],
                "a.example.com",
            ),
            (
                "https://a.example.com:8443/",
                &["a.example.com:8443"],
                "a.example.com",
            ),
        ] {
            assert_eq!(
                host_of_request(&request_for(uri, hosts)),
                Ok(host),
                "{uri} {hosts:?}"
            );
        }
    }

    #[test]
    fn a_request_which_names_two_hosts_is_for_none_of_them() {
        for (uri, hosts) in [
            ("https://a.example.com/", &["b.example.com"][..]),
            ("https://a.example.com/", &["a.example.com:8443"]),
            ("https://a.example.com:8443/", &["a.example.com"]),
            ("https://a.example.com/", &["b.example.com@a.example.com"]),
            ("https://a.example.com/", &["a.example.com b.example.com"]),
            ("https://a.example.com/", &[""]),
            (
                "https://a.example.com/",
                &["a.example.com", "a.example.com"],
            ),
            ("/", &["a.example.com", "b.example.com"]),
            ("/", &["a.example.com", "a.example.com"]),
        ] {
            assert_eq!(
                host_of_request(&request_for(uri, hosts)),
                Err(BadRequestReason::MoreThanOneHost),
                "{uri} {hosts:?}"
            );
        }
    }

    #[test]
    fn a_request_without_a_host_is_for_nobody() {
        for hosts in [&[][..], &[""], &[":8443"]] {
            assert_eq!(
                host_of_request(&request_for("/", hosts)),
                Err(BadRequestReason::HostNotDetected),
                "{hosts:?}"
            );
        }
    }

    #[tokio::test]
    async fn everybody_else_gets_a_bare_bad_request() {
        let connection_ip = ConnectionIp::Tcp("10.0.0.5:5000".parse().unwrap());

        let response = bad_request_response(
            false,
            &connection_ip,
            &request(),
            &listen_port_config(),
            BadRequestReason::NoConfigurationForHost("unknown.example.com"),
        );

        let (status, content_type, body) = read(response).await;

        assert_eq!(status, hyper::StatusCode::BAD_REQUEST);
        assert_eq!(content_type, "text/plain");
        assert_eq!(body, "Bad Request");
    }

    #[tokio::test]
    async fn debug_ip_gets_the_details_as_html() {
        let connection_ip = ConnectionIp::Tcp("10.0.0.5:5000".parse().unwrap());

        let response = bad_request_response(
            true,
            &connection_ip,
            &request(),
            &listen_port_config(),
            BadRequestReason::NoConfigurationForHost("unknown.example.com"),
        );

        let (status, content_type, body) = read(response).await;

        assert_eq!(status, hyper::StatusCode::BAD_REQUEST);
        assert_eq!(content_type, "text/html; charset=utf-8");
        // The body is the html document alone — not a raw HTTP response.
        assert!(body.starts_with("<!DOCTYPE html>"), "{body}");
        assert!(body.contains("<h2>No configuration found</h2>"));
        assert!(body.contains("configured for host &#39;unknown.example.com&#39;"));
        assert!(body.contains("10.0.0.5 (listed in global_settings.debug_ip)"));
        assert!(body.contains("<tr><th>Uri</th><td>/some/path?a=1</td></tr>"));
        assert!(body.contains("<tr><th>Listening on</th><td>0.0.0.0:443</td></tr>"));
        assert!(body.contains("<tr><th>Type</th><td>Https2</td></tr>"));
        assert!(body.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(!body.contains("<script>"));
    }

    #[tokio::test]
    async fn debug_ip_is_told_when_the_host_can_not_be_detected() {
        let connection_ip = ConnectionIp::Tcp("10.0.0.5:5000".parse().unwrap());
        let request = hyper::Request::builder().uri("/").body(()).unwrap();

        let response = bad_request_response(
            true,
            &connection_ip,
            &request,
            &listen_port_config(),
            BadRequestReason::HostNotDetected,
        );

        let (status, _, body) = read(response).await;

        assert_eq!(status, hyper::StatusCode::BAD_REQUEST);
        assert!(body.contains("<h2>Can not detect host</h2>"));
        assert!(body.contains("<tr><th>Host header</th><td>(none)</td></tr>"));
    }

    fn an_error_with_markup() -> ProxyPassError {
        ProxyPassError::HttpClientError(crate::http_client_connectors::HttpClientError::Other(
            "<script>alert(1)</script> at 10.0.0.5:8000".to_string(),
        ))
    }

    async fn body_of(response: hyper::Response<BoxBody<Bytes, String>>) -> String {
        let body = response.into_body().collect().await.unwrap().to_bytes();
        String::from_utf8(body.to_vec()).unwrap()
    }

    #[tokio::test]
    async fn a_tech_page_without_the_description_tells_nothing_of_the_error() {
        let response = generate_tech_page(an_error_with_markup(), false);
        assert_eq!(response.status(), hyper::StatusCode::INTERNAL_SERVER_ERROR);

        let body = body_of(response).await;
        assert!(body.contains("Internal Server Error"), "{body}");
        assert!(!body.contains("10.0.0.5"), "{body}");
        assert!(!body.contains("script"), "{body}");
    }

    #[tokio::test]
    async fn the_description_on_a_tech_page_is_escaped() {
        let body = body_of(generate_tech_page(an_error_with_markup(), true)).await;

        assert!(body.contains("10.0.0.5:8000"), "{body}");
        assert!(
            body.contains("&lt;script&gt;alert(1)&lt;/script&gt;"),
            "{body}"
        );
        assert!(!body.contains("<script>"), "{body}");
    }
}
