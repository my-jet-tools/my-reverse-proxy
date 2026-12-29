use crate::configurations::HttpEndpointInfo;
use crate::google_sessions::{answer_own_path, OwnRequest};
use crate::h1_utils::Http1Headers;
use crate::network_stream::*;
use crate::oauth::*;

use super::super::{H1Reader, HttpConnectionInfo, HttpHeadersReader};
use super::encrypted::{WholeBodyRefusal, WholeBodySink};

/// Largest request body the OAuth endpoints will read into memory. A token
/// request is a few hundred bytes; anything near this is not one.
const MAX_OAUTH_BODY: usize = 64 * 1024;

/// What the gate decided about a request on an oauth-enabled endpoint.
pub enum OAuthGateOutcome {
    /// Nothing of it is for the proxy itself, and it may go on: the endpoint has no
    /// `oauth:` block, or the request carries a valid access token of it. The
    /// request body has NOT been touched, so the normal path can stream it to the
    /// upstream.
    Proceed,
    /// The proxy answers this one itself. The head of the request is off the
    /// connection.
    Answered {
        response: Vec<u8>,
        body: OAuthRequestBody,
    },
    /// The body could not be read to the end — the connection is out of sync and
    /// the only safe move is to close it.
    Close,
}

/// What became of the body of a request the gate answered.
pub enum OAuthRequestBody {
    /// It is on the connection, from its start.
    Unread,
    Read,
    /// The next request can not be found behind it.
    ReadInPart,
}

/// The h1 side of the OAuth server.
///
/// Runs before `find_location` on purpose: `/.well-known/…` and `/oauth/…` match
/// no configured location, so anything later in the pipeline would answer them
/// with the 503 "location is not found" page instead.
pub async fn run_oauth_gate<TReadPart: NetworkStreamReadPart + Send + Sync + 'static>(
    h1_reader: &mut H1Reader<TReadPart>,
    endpoint_info: &HttpEndpointInfo,
    http_connection_info: &HttpConnectionInfo,
    request_headers: &Http1Headers,
) -> OAuthGateOutcome {
    if let Some((google_auth_id, request)) = own_sign_in_request(
        h1_reader,
        endpoint_info,
        http_connection_info,
        request_headers,
    ) {
        return answer_own_sign_in_path(
            h1_reader,
            endpoint_info,
            request_headers,
            google_auth_id,
            request,
        )
        .await;
    }

    let Some(oauth_id) = endpoint_info.oauth.as_deref() else {
        return OAuthGateOutcome::Proceed;
    };

    let context = crate::app::APP_CTX
        .current_configuration
        .get(|config| config.oauth_credentials.get(oauth_id))
        .await;

    let Some(context) = context else {
        // The endpoint asked to be gated and the gate is missing — fail closed
        // rather than proxy an unauthenticated request to the MCP server.
        return answer(
            h1_reader,
            http_connection_info,
            request_headers,
            oauth_error_response(
                503,
                ERROR_SERVER_ERROR,
                "The oauth configuration for this endpoint is not loaded",
            ),
        );
    };

    // Everything read out of the request buffer is copied before the body is
    // touched: reading the body needs `&mut h1_reader`, which ends the borrow.
    let request = RequestFacts::read(endpoint_info, request_headers, h1_reader);

    let Some(route) = route_oauth_path(&request.path) else {
        return gate_proxied_request(
            h1_reader,
            http_connection_info,
            request_headers,
            &context,
            &request,
        );
    };

    // An OAuth endpoint: read the body (the token endpoint's parameters live in
    // it) and answer from the core.
    let body = match read_body(h1_reader, endpoint_info, request_headers).await {
        Ok(body) => body,
        Err(outcome) => return outcome,
    };

    let location_paths: Vec<&str> = endpoint_info
        .locations
        .iter()
        .map(|location| location.path.as_str())
        .collect();

    let response = handle_oauth_request(
        &context,
        &OAuthRequest {
            method: OAuthMethod::parse(&request.method),
            route,
            base_url: &request.base_url,
            query: request.query.as_deref(),
            body: &body,
            content_type: request.content_type.as_deref(),
            authorization: request.authorization.as_deref(),
            known_resource_paths: &location_paths,
        },
    );

    register_credential_failure(http_connection_info, &response);

    OAuthGateOutcome::Answered {
        response: response.h1_response(),
        body: OAuthRequestBody::Read,
    }
}

/// A request for one of the paths of the sign-in with Google, all of it but the
/// body, and the id of the way people sign in by. `None`: it is for something else.
/// See [`crate::google_sessions`].
fn own_sign_in_request<'s, TReadPart: NetworkStreamReadPart + Send + Sync + 'static>(
    h1_reader: &H1Reader<TReadPart>,
    endpoint_info: &'s HttpEndpointInfo,
    http_connection_info: &HttpConnectionInfo,
    request_headers: &Http1Headers,
) -> Option<(&'s str, OwnRequest)> {
    let buffer = h1_reader.loop_buffer.get_data();
    let first_line = request_headers.get_first_line(buffer);
    let (method, path, _) = first_line.get_verb_path_and_query();

    let (google_auth_id, own_path) = endpoint_info.own_sign_in_path(path)?;

    let request = OwnRequest::read(
        own_path,
        endpoint_info,
        &http_connection_info.connection_ip,
        method,
        request_headers.find_header_value_str(buffer, b"content-type"),
        &HttpHeadersReader {
            http_headers: request_headers,
            payload: buffer,
        },
    );

    Some((google_auth_id, request))
}

async fn answer_own_sign_in_path<TReadPart: NetworkStreamReadPart + Send + Sync + 'static>(
    h1_reader: &mut H1Reader<TReadPart>,
    endpoint_info: &HttpEndpointInfo,
    request_headers: &Http1Headers,
    google_auth_id: &str,
    mut request: OwnRequest,
) -> OAuthGateOutcome {
    request.body = match read_body(h1_reader, endpoint_info, request_headers).await {
        Ok(body) => body,
        Err(outcome) => return outcome,
    };

    let response = answer_own_path(endpoint_info, google_auth_id, &request).await;

    OAuthGateOutcome::Answered {
        response: response.h1_response(),
        body: OAuthRequestBody::Read,
    }
}

/// Takes the head of the request off the connection, and its body with it. At most
/// `MAX_OAUTH_BODY`, and within the endpoint's `read_timeout` as a whole: a client
/// which sends its form a byte now and then does not hold the connection. `Err`:
/// what the request comes to instead.
async fn read_body<TReadPart: NetworkStreamReadPart + Send + Sync + 'static>(
    h1_reader: &mut H1Reader<TReadPart>,
    endpoint_info: &HttpEndpointInfo,
    request_headers: &Http1Headers,
) -> Result<Vec<u8>, OAuthGateOutcome> {
    h1_reader.loop_buffer.commit_read(request_headers.end);

    let content_length = request_headers.content_length;
    let mut sink = WholeBodySink::new(content_length, MAX_OAUTH_BODY, None);

    let read = tokio::time::timeout(
        endpoint_info.timeouts.read_timeout,
        h1_reader.transfer_body(0, &mut sink, content_length),
    )
    .await;

    match (read, sink.into_body()) {
        (Ok(Ok(_)), Ok(body)) => Ok(body),
        (_, Err(WholeBodyRefusal::TooLarge)) => Err(OAuthGateOutcome::Answered {
            response: oauth_error_response(
                413,
                ERROR_INVALID_REQUEST,
                "The request body is too large for an oauth endpoint",
            )
            .h1_response(),
            body: OAuthRequestBody::ReadInPart,
        }),
        _ => Err(OAuthGateOutcome::Close),
    }
}

/// The bearer gate in front of everything this endpoint proxies.
fn gate_proxied_request<TReadPart: NetworkStreamReadPart + Send + Sync + 'static>(
    h1_reader: &mut H1Reader<TReadPart>,
    http_connection_info: &HttpConnectionInfo,
    request_headers: &Http1Headers,
    context: &OAuthContext,
    request: &RequestFacts,
) -> OAuthGateOutcome {
    let result = check_bearer(
        context,
        &BearerGateRequest {
            authorization: request.authorization.as_deref(),
            base_url: context.base_url(&request.base_url),
            resource_path: &request.resource_path,
        },
    );

    match result {
        // The body is deliberately left alone here — the normal path streams it
        // to the upstream worker.
        BearerGateResult::Allowed => OAuthGateOutcome::Proceed,
        BearerGateResult::Challenge(response) => {
            answer(h1_reader, http_connection_info, request_headers, response)
        }
    }
}

/// An answer to a request whose body nobody needs. The head is still sitting in
/// the loop buffer — the normal path drops it in `compile_headers`, which this
/// one never reaches.
fn answer<TReadPart: NetworkStreamReadPart + Send + Sync + 'static>(
    h1_reader: &mut H1Reader<TReadPart>,
    http_connection_info: &HttpConnectionInfo,
    request_headers: &Http1Headers,
    response: OAuthHttpResponse,
) -> OAuthGateOutcome {
    h1_reader.loop_buffer.commit_read(request_headers.end);

    register_credential_failure(http_connection_info, &response);

    OAuthGateOutcome::Answered {
        response: response.h1_response(),
        body: OAuthRequestBody::Unread,
    }
}

/// The parts of the request the OAuth core needs, copied out of the read buffer.
struct RequestFacts {
    method: String,
    path: String,
    query: Option<String>,
    /// Scheme + `Host`, no trailing slash — this endpoint's own origin.
    base_url: String,
    /// Path of the location the request resolves to, or the request path when it
    /// resolves to none. What the 401 challenge points the client's metadata
    /// lookup at.
    resource_path: String,
    authorization: Option<String>,
    content_type: Option<String>,
}

impl RequestFacts {
    fn read<TReadPart: NetworkStreamReadPart + Send + Sync + 'static>(
        endpoint_info: &HttpEndpointInfo,
        request_headers: &Http1Headers,
        h1_reader: &H1Reader<TReadPart>,
    ) -> Self {
        let buffer = h1_reader.loop_buffer.get_data();

        let first_line = request_headers.get_first_line(buffer);
        let (verb, path_and_query) = first_line.get_verb_and_path();
        let method = verb.to_string();

        let (path, query) = match path_and_query.split_once('?') {
            Some((path, query)) => (path.to_string(), Some(query.to_string())),
            None => (path_and_query.to_string(), None),
        };

        // The endpoint was resolved from this same `Host`, so it names a vhost
        // this proxy serves — which is what makes it safe to build the issuer
        // out of it.
        let host = request_headers
            .find_header_value_str(buffer, b"host")
            .unwrap_or_else(|| endpoint_info.host_endpoint.as_str());

        // The challenge has to name the location, not the exact request path: an
        // MCP client posting to `/mt-risks/messages` must still be sent to the
        // metadata document for `/mt-risks`, whose `resource` is the URL the
        // user typed.
        let resource_path = match endpoint_info.find_location(&path) {
            Some(location) => normalize_resource_path(&location.path),
            None => normalize_resource_path(&path),
        };

        Self {
            method,
            path,
            query,
            base_url: build_base_url(endpoint_info.listen_endpoint_type.is_https_or_mcp(), host),
            resource_path,
            authorization: request_headers
                .find_header_value_str(buffer, b"authorization")
                .map(|value| value.to_string()),
            content_type: request_headers
                .find_header_value_str(buffer, b"content-type")
                .map(|value| value.to_string()),
        }
    }
}

/// A wrong consent password or client secret is credential guessing, so it goes
/// to the existing block-list at the severity that blocks after a handful of
/// attempts.
fn register_credential_failure(
    http_connection_info: &HttpConnectionInfo,
    response: &OAuthHttpResponse,
) {
    if !response.register_ip_failure {
        return;
    }

    if let Some(ip) = http_connection_info.connection_ip.get_ip_addr() {
        crate::app::APP_CTX
            .ip_blocklist
            .register_failure(ip, crate::app::FailureSeverity::Hard);
    }
}
