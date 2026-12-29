use crate::configurations::{HttpEndpointInfo, ProxyPassLocationConfig, ProxyPassToConfig};
use crate::http_content_source::NO_SNIFF;
use crate::http_proxy_pass::HttpProxyPassIdentity;

use super::super::{HttpConnectionInfo, HttpHeadersReader};

/// The headers of a response the proxy makes itself, of a static or a files location - the ones an
/// answer of an upstream gets from the proxy: what `modify_http_headers` of the endpoint and of the
/// location add, with the values filled from the request, `hsts`, and the CORS headers of a site of
/// `allowed_origins`.
pub(super) fn own_response_headers(
    request: HttpHeadersReader<'_>,
    end_point_info: &HttpEndpointInfo,
    location: &ProxyPassLocationConfig,
    http_connection_info: &HttpConnectionInfo,
    identity: &Option<HttpProxyPassIdentity>,
) -> Vec<(String, String)> {
    let mut result = Vec::new();
    let mut push = |name: &str, value: &str| result.push((name.to_string(), value.to_string()));

    // The headers of the endpoint first, as on a proxied response.
    let rules = [
        &end_point_info.modify_response_headers,
        &location.modify_response_headers,
    ];

    let (no_sniff, value) = NO_SNIFF;

    if matches!(location.proxy_pass_to, ProxyPassToConfig::FilesPath(_))
        && !rules.iter().any(|rules| rules.has_to_be_removed(no_sniff))
    {
        push(no_sniff, value);
    }

    for rules in rules {
        for (name, value) in rules.iter_add() {
            let value =
                crate::scripts::populate_value(request, http_connection_info, identity, value);

            if !value.as_str().is_empty() {
                push(name, value.as_str());
            }
        }
    }

    if end_point_info.hsts && end_point_info.listen_endpoint_type.is_https() {
        push("Strict-Transport-Security", crate::consts::HSTS_VALUE);
    }

    if let Some(origin) = http_connection_info.cors_origin.as_deref() {
        push(crate::cross_origin::ALLOW_ORIGIN, origin);
        push(crate::cross_origin::ALLOW_CREDENTIALS, "true");
        push("Vary", "Origin");
    }

    result
}
