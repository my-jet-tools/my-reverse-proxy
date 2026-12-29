use hyper::{
    header::{self, HeaderName, HeaderValue},
    HeaderMap, StatusCode,
};

use crate::{
    configurations::ModifyHeadersConfig,
    types::{ConnectionIp, HttpRequestReader},
};

use super::{HttpProxyPass, HttpProxyPassIdentity, HttpProxyPassInner, LocationIndex};

/// Takes away what the upstream says of its own connection: hyper says what there is to say of the
/// one to the client, whose request came over `client_version`. A `101` is left as it is: it is the
/// proxy's own answer to a websocket handshake.
pub fn take_away_connection_headers(
    client_version: hyper::Version,
    status: StatusCode,
    headers: &mut HeaderMap<HeaderValue>,
) {
    if status == StatusCode::SWITCHING_PROTOCOLS {
        return;
    }

    crate::h1_utils::take_away_connection_headers(headers);

    // Keyed on the request's wire version, not the endpoint's configured
    // listen type — they differ on coalesced connections (RFC 7540 §9.1.1).
    let client_is_http1 = super::client_is_http1(client_version);

    if !client_is_http1 {
        headers.remove(header::TRANSFER_ENCODING);
    }

    // A `426` names the protocol it wants with `Upgrade` (RFC 9110 §15.5.22).
    if !client_is_http1 || status != StatusCode::UPGRADE_REQUIRED {
        headers.remove(header::UPGRADE);
    }
}

/// `identity`: who the request is of - what `${CLIENT_CERT_CN}` gives.
pub fn modify_resp_headers(
    proxy_pass: &HttpProxyPass,
    inner: &HttpProxyPassInner,
    req_parts: &hyper::http::request::Parts,
    headers: &mut HeaderMap<HeaderValue>,
    location_index: &LocationIndex,
    identity: Option<&HttpProxyPassIdentity>,
    client_ip: &ConnectionIp,
) {
    let proxy_pass_location = inner.locations.find(location_index);

    modify_headers(
        inner,
        req_parts,
        headers,
        &proxy_pass.endpoint_info.modify_response_headers,
        identity,
        client_ip,
    );

    modify_headers(
        inner,
        req_parts,
        headers,
        &proxy_pass_location.config.modify_response_headers,
        identity,
        client_ip,
    );

    // `hsts` of the endpoint - the same header, on the same condition, as the h1
    // pipeline sends.
    let endpoint_info = &proxy_pass.endpoint_info;
    if endpoint_info.hsts && endpoint_info.listen_endpoint_type.is_https() {
        headers.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static(crate::consts::HSTS_VALUE),
        );
    }
}

fn modify_headers(
    inner: &HttpProxyPassInner,
    req_host_port: &impl HttpRequestReader,
    headers: &mut HeaderMap<hyper::header::HeaderValue>,
    headers_settings: &ModifyHeadersConfig,
    identity: Option<&HttpProxyPassIdentity>,
    client_ip: &ConnectionIp,
) {
    for remove in headers_settings.iter_remove() {
        headers.remove(remove);
    }

    for (header, value) in headers_settings.iter_add() {
        // The one of the upstream goes in any case, and one with nothing in it is not written - as
        // on the h1 pipeline.
        headers.remove(header.as_str());

        let value = inner.populate_value(value, req_host_port, identity, client_ip);
        if value.as_str().is_empty() {
            continue;
        }
        let value = crate::h1_utils::header_value_of(value.as_str());

        // Always one: settings with another do not load.
        if let Ok(name) = HeaderName::from_bytes(header.as_bytes()) {
            headers.insert(name, value);
        }
    }
}
