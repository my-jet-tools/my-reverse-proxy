use std::sync::Arc;

use crate::{
    configurations::{
        EndpointGoogleAuth, EndpointHttpHostString, HttpEndpointInfo, HttpEndpointInfoParams,
        ListenHttpEndpointType, NotServedReason, ProxyPassLocationConfig,
    },
    settings::HostSettings,
    settings_compiled::SettingsCompiled,
};

pub async fn compile_http_configuration(
    settings_model: &SettingsCompiled,
    host_endpoint: EndpointHttpHostString,
    host_settings: &HostSettings,
    http_type: ListenHttpEndpointType,
) -> Result<HttpEndpointInfo, String> {
    let mut locations = Vec::with_capacity(host_settings.locations.len());

    let endpoint_whitelisted_ip =
        super::get_endpoint_white_listed_ip(settings_model, host_settings).await?;

    let endpoint_whitelisted_country =
        super::get_endpoint_whitelisted_country(settings_model, host_settings)?;

    let allowed_user_list =
        crate::scripts::get_endpoint_users_list(settings_model, host_settings).await?;

    let modify_endpoints_headers =
        crate::scripts::get_endpoint_modify_headers(settings_model, host_settings)?;

    let (g_auth, ssl_cert_id, client_cert_ca) = if http_type.is_https_or_mcp() {
        let ssl_cert_id = super::make_sure_ssl_cert_exists(settings_model, host_settings).await?;

        let client_cert_ca =
            super::make_sure_client_ca_exists(settings_model, host_settings).await?;

        let g_auth = super::get_google_auth_credentials(settings_model, host_settings).await?;

        (g_auth, Some(ssl_cert_id), client_cert_ca)
    } else {
        // A client certificate is presented during a TLS handshake, so on a plain-http endpoint
        // the setting can not be applied at all. Silently dropping it would leave an endpoint the
        // operator believes is mTLS-protected serving everyone - and with no "ca not loaded"
        // badge to hint at it, since the endpoint carries no ca id.
        let client_cert_ca = super::get_from_host_or_templates(
            settings_model,
            host_settings,
            |host_settings| host_settings.endpoint.client_certificate_ca.as_ref(),
            |templates| templates.client_certificate_ca.as_ref(),
        )?;

        if client_cert_ca.is_some() {
            return Err(format!(
                "Endpoint '{}' is 'type: {}', which has no TLS layer, so 'client_certificate_ca' \
             can not be applied to it - the endpoint would serve every client unverified. Use \
             'type: https' / 'type: https2' on the endpoint, or remove 'client_certificate_ca'",
                host_endpoint.as_str(),
                http_type.as_str()
            ));
        }

        (None, None, None::<super::ClientCaRequirement>)
    };

    let not_served_reason = access_settings_the_endpoint_can_not_apply(
        settings_model,
        &host_endpoint,
        host_settings,
        http_type,
        g_auth.is_some(),
        allowed_user_list.is_some(),
    )?;

    // Unlike google_auth this is resolved for plain-http endpoints too: an
    // endpoint behind a TLS-terminating proxy is still reached over https by the
    // client, and `public_url` is there to say so.
    let oauth = super::get_oauth_credentials(settings_model, host_settings).await?;

    // `type: mcp` is a raw byte bridge that never parses HTTP, so there is
    // nothing an authorization server could hook into. Refusing the config is
    // better than starting up and serving the MCP server unauthenticated.
    if oauth.is_some() && matches!(http_type, ListenHttpEndpointType::Mcp) {
        return Err(format!(
            "Endpoint '{}' is 'type: mcp', which is a raw TCP bridge with no HTTP layer, so \
             'oauth' can not be applied to it. Use 'type: https' on the endpoint with a location \
             of 'type: mcp' instead",
            host_endpoint.as_str()
        ));
    }

    let google_auth_of_secure_store = match g_auth.as_ref() {
        Some(EndpointGoogleAuth::OfSecureStore(id)) => Some(id.as_str()),
        Some(EndpointGoogleAuth::OfSettings(_)) | None => None,
    };

    if let Some(id) = google_auth_of_secure_store {
        // Both sign the MCP clients in, each at paths of its own, and both are asked for at the
        // same `/.well-known/`.
        if oauth.is_some() {
            return Err(format!(
                "Endpoint '{}' has both 'oauth' and 'google_auth: {id}', which is no block of \
                 'g_auth' and signs the MCP clients in as well. Remove one of them",
                host_endpoint.as_str()
            ));
        }

        if crate::app::APP_CTX.secure.google_auths.get(id).is_none() {
            println!(
                "Endpoint '{}': google_auth '{id}' is no block of g_auth, and is not set over the encrypted API. The endpoint lets nobody in until it is",
                host_endpoint.as_str()
            );
        }
    }

    if matches!(http_type, ListenHttpEndpointType::Mcp) {
        super::refuse_settings_of_requests(
            host_endpoint.as_str(),
            http_type.as_str(),
            host_settings,
        )?;
    }

    // Timeout cascade: HardCode < Global < Endpoint < Location.
    // Build the global→endpoint layer once, then layer each location on top.
    let global_timeouts = settings_model.get_global_timeouts();
    let endpoint_timeouts = global_timeouts.overriden_by(&host_settings.endpoint.timeouts);

    // MCP timeouts are tunnel-scoped: resolved from the endpoint layer, with the
    // first location allowed to override (an mcp endpoint carries one location).
    let mut mcp_resolved = endpoint_timeouts.resolve();

    // Each location is guarded by it, unless the location names a set of its own, or `none`.
    let endpoint_api_keys_auth = super::get_endpoint_api_keys_auth(settings_model, host_settings)?;

    // The keys of the client side of the endpoint - its own; a location's are of its upstream.
    let endpoint_network_keys = super::get_endpoint_network_keys(host_settings)
        .map_err(|err| format!("Endpoint '{}': {err}", host_endpoint.as_str()))?;

    if !endpoint_network_keys.is_empty() && matches!(http_type, ListenHttpEndpointType::Mcp) {
        return Err(format!(
            "Endpoint '{}' is 'type: mcp', a raw bridge with no HTTP layer, so its 'network_key' \
             has no meaning - there is no body to decrypt. Remove 'network_key'",
            host_endpoint.as_str()
        ));
    }

    let listen_host = host_endpoint.as_str().to_string();
    for (location_index, location_settings) in host_settings.locations.iter().enumerate() {
        let resolved = endpoint_timeouts
            .overriden_by(&location_settings.timeouts)
            .resolve();

        if location_index == 0 {
            mcp_resolved = resolved;
        }

        // A list a location names is loaded the same way as one the endpoint
        // names - and has to be declared just the same. Nothing else loads it.
        if let Some(ip_list_id) = location_settings.whitelisted_ip.as_ref() {
            super::refresh_ip_list_from_settings(settings_model, ip_list_id).await?;
        }

        let mut proxy_pass_to = super::compile_location_proxy_pass_to(
            settings_model,
            location_settings,
            &listen_host,
            &resolved,
            endpoint_api_keys_auth,
        )
        .await?;

        // The token an MCP client comes with is between it and the proxy. The MCP server behind it
        // gets `X-Forwarded-User`.
        if google_auth_of_secure_store.is_some() && proxy_pass_to.proxy_pass_to.is_mcp() {
            proxy_pass_to
                .modify_request_headers
                .add_to_remove("authorization");
        }

        // A location with such a path is a location of no request: its rules are of nobody, and
        // the requests it was written for go to another one. A `type: mcp` endpoint looks for no
        // location by the path.
        if !matches!(http_type, ListenHttpEndpointType::Mcp) {
            if let Some(reason) = crate::types::why_no_request_has_path(&proxy_pass_to.path) {
                return Err(format!(
                    "Endpoint '{}', location '{}': no request gets to it - {}",
                    listen_host, proxy_pass_to.path, reason
                ));
            }
        }

        // MCP never goes through a gateway - not as an mcp location, not as a 'type: mcp'
        // endpoint: such a configuration is refused rather than half supported.
        let is_mcp = proxy_pass_to.proxy_pass_to.is_mcp()
            || matches!(http_type, ListenHttpEndpointType::Mcp);
        if is_mcp && proxy_pass_to.proxy_pass_to.remote_endpoint_kind() == Some("gateway") {
            return Err(format!(
                "Endpoint '{}', location '{}': MCP through a gateway is not supported. Point \
                 proxy_pass_to at the MCP server directly",
                listen_host, proxy_pass_to.path
            ));
        }

        // `mcp-h2` talks h2 to the upstream. An `http` / `https` endpoint gets it there - the
        // h1 pipeline sends to an h2 upstream as well - but a `type: mcp` endpoint is a byte
        // bridge which parses no HTTP: it would relay the client's h1 bytes to an h2 server, and
        // every request to this location would fail. Say it at config time.
        if matches!(http_type, ListenHttpEndpointType::Mcp)
            && matches!(
                proxy_pass_to.proxy_pass_to,
                crate::configurations::ProxyPassToConfig::McpHttp2(_)
            )
        {
            return Err(format!(
                "Endpoint '{}' is 'type: {}', a byte bridge, but its location '{}' is 'type: {}', \
                 which requires an http/2 upstream. Use 'type: {}' here, or move the location to \
                 an endpoint of 'type: http' / 'type: https'",
                listen_host,
                http_type.as_str(),
                proxy_pass_to.path,
                crate::consts::location_type::MCP_H2,
                crate::consts::location_type::MCP,
            ));
        }

        // A `type: mcp` endpoint relays the bytes of a connection to a tcp `host:port`, and has no
        // way to a unix socket: every connection would fail. Said at config time.
        if matches!(http_type, ListenHttpEndpointType::Mcp)
            && sends_to_a_unix_socket(&proxy_pass_to.proxy_pass_to)
        {
            return Err(format!(
                "Endpoint '{}' is 'type: {}', a byte bridge to a tcp host:port, but its location \
                 '{}' sends to a unix socket. Move the location to an endpoint of 'type: http' / \
                 'type: https'",
                listen_host,
                http_type.as_str(),
                proxy_pass_to.path,
            ));
        }

        // Where the request path is not what goes on, `strip_path` has nothing to cut. Refused
        // rather than ignored: the operator expects the upstream to see another path.
        if proxy_pass_to.strip_path {
            if let Some(reason) = strip_path_has_no_meaning(http_type, &proxy_pass_to) {
                return Err(format!(
                    "Endpoint '{}', location '{}': 'strip_path' has no meaning here - {}. Remove \
                     'strip_path'",
                    listen_host, proxy_pass_to.path, reason
                ));
            }
        }

        // A location which can not decrypt what it gets, or encrypt what it answers, refuses
        // `network_key` rather than passing the bodies on as they come: the operator expects them
        // opened here.
        if !proxy_pass_to.network_keys.is_empty() {
            if let Some(reason) = network_key_has_no_meaning(http_type, &proxy_pass_to) {
                return Err(format!(
                    "Endpoint '{}', location '{}': 'network_key' has no meaning here - {}. Remove \
                     'network_key'",
                    listen_host, proxy_pass_to.path, reason
                ));
            }
        }

        // An endpoint with `network_key` encrypts every answer it gives, whole: an mcp location
        // streams its answers.
        if !endpoint_network_keys.is_empty() && proxy_pass_to.proxy_pass_to.is_mcp() {
            return Err(format!(
                "Endpoint '{}' has 'network_key', and encrypts every answer whole, but its location \
                 '{}' is an mcp one, whose answers are streamed. Move the location to an endpoint \
                 without 'network_key'",
                listen_host, proxy_pass_to.path
            ));
        }

        {
            locations.push(Arc::new(proxy_pass_to));
        }
    }

    if matches!(http_type, ListenHttpEndpointType::Mcp) && locations.is_empty() {
        return Err(format!(
            "Endpoint '{listen_host}' is 'type: mcp', a bridge to the upstream of its location, and \
             it has no location"
        ));
    }

    let mcp_settings = crate::configurations::McpEndpointSettings::new(
        mcp_resolved.read_timeout,
        mcp_resolved.write_timeout,
        host_settings.endpoint.get_mcp_buffer_size(),
    );

    // Endpoint-scoped transport read/write timeouts (global → endpoint), applied
    // to every byte pump of this endpoint's connections.
    let endpoint_resolved = endpoint_timeouts.resolve();
    let http_timeouts = crate::types::HttpTimeouts {
        read_timeout: endpoint_resolved.read_timeout,
        write_timeout: endpoint_resolved.write_timeout,
    };

    let dynamic_host = settings_model.is_dynamic_host(host_endpoint.as_str());

    let request_with_header_only = crate::required_headers::RequiredHeaders::compile(
        host_settings.endpoint.request_with_header_only.as_ref(),
    )
    .map_err(|err| format!("Endpoint '{}': {err}", host_endpoint.as_str()))?;

    let allowed_origins = crate::cross_origin::AllowedOrigins::compile(
        host_settings.endpoint.allowed_origins.as_deref(),
    )
    .map_err(|err| format!("Endpoint '{}': {err}", host_endpoint.as_str()))?;

    let load_balancer =
        crate::types::LoadBalancer::compile(host_settings.endpoint.load_balancer.as_deref())
            .map_err(|err| format!("Endpoint '{}': {err}", host_endpoint.as_str()))?;

    let rate_limit = crate::types::RateLimiter::from_settings(
        host_settings.endpoint.rate_limit.as_deref(),
        host_settings.endpoint.rate_limit_burst,
    )
    .map_err(|err| format!("Endpoint '{}': {err}", host_endpoint.as_str()))?;

    let buffered_body_limits = settings_model
        .get_buffered_body_limits(host_settings.endpoint.max_buffered_request_body.as_deref())
        .map_err(|err| format!("Endpoint '{}': {err}", host_endpoint.as_str()))?;

    let max_request_body = settings_model
        .get_max_request_body(host_settings.endpoint.max_request_body.as_deref())
        .map_err(|err| format!("Endpoint '{}': {err}", host_endpoint.as_str()))?;

    let tls_min_version = crate::types::TlsMinVersion::resolve(
        settings_model
            .global_settings
            .as_ref()
            .and_then(|g| g.tls_min_version.as_deref()),
        host_settings.endpoint.tls_min_version.as_deref(),
    )
    .map_err(|err| format!("Endpoint '{}': {err}", host_endpoint.as_str()))?;

    let http_endpoint_info = HttpEndpointInfo::new(HttpEndpointInfoParams {
        host_endpoint,
        listen_endpoint_type: http_type,
        debug: host_settings.endpoint.get_debug(),
        inject_country: host_settings.endpoint.get_inject_country(),
        cloudflare: host_settings.endpoint.get_cloudflare(),
        load_balancer,
        request_with_header_only,
        allowed_origins,
        api_keys_auth: crate::api_keys::resolve_api_keys_auth(None, endpoint_api_keys_auth),
        g_auth,
        oauth,
        ssl_certificate_id: ssl_cert_id,
        client_certificate_unlimited_expiration: client_cert_ca
            .as_ref()
            .map(|itm| itm.unlimited_expiration)
            .unwrap_or(false),
        client_certificate_id: client_cert_ca.map(|itm| itm.id),
        whitelisted_ip_list_id: endpoint_whitelisted_ip,
        whitelisted_country: endpoint_whitelisted_country,
        locations,
        allowed_user_list_id: allowed_user_list,
        modify_headers_settings: modify_endpoints_headers,
        keep_alive: host_settings.endpoint.keep_alive.unwrap_or(true),
        track_metrics_by_all_domains: host_settings
            .endpoint
            .track_metrics_by_all_domains
            .unwrap_or(false),
        hsts: host_settings.endpoint.hsts.unwrap_or(false),
        mcp_settings,
        timeouts: http_timeouts,
        client_timeouts: endpoint_resolved.client,
        buffered_body_limits,
        connection_settings: settings_model.get_connection_settings()?,
        rate_limit,
        max_request_body,
        network_keys: endpoint_network_keys,
        tls_min_version,
        not_served_reason,
        dynamic_host,
    });

    Ok(http_endpoint_info)
}

/// Whether a location sends to a unix socket of this host: `unix+http` / `unix+http2`, or a socket
/// upstream of another type - an `mcp` location to `/var/run/app.sock:/mcp`.
fn sends_to_a_unix_socket(proxy_pass_to: &crate::configurations::ProxyPassToConfig) -> bool {
    use crate::configurations::{MyReverseProxyRemoteEndpoint, ProxyPassToConfig};

    let model = match proxy_pass_to {
        #[cfg(unix)]
        ProxyPassToConfig::UnixHttp1(_) | ProxyPassToConfig::UnixHttp2(_) => return true,
        ProxyPassToConfig::Http1(model)
        | ProxyPassToConfig::Http2(model)
        | ProxyPassToConfig::McpHttp1(model)
        | ProxyPassToConfig::McpHttp2(model) => model,
        _ => return false,
    };

    match &model.remote_host {
        MyReverseProxyRemoteEndpoint::Direct { remote_host } => matches!(
            crate::configurations::upstream_scheme(remote_host),
            rust_extensions::remote_endpoint::Scheme::UnixSocket
        ),
        _ => false,
    }
}

/// Why a location with `network_key` can not have it, if it can not: there is no HTTP layer to
/// decrypt in, no upstream to pass a body on to, or answers which can not be held whole.
fn network_key_has_no_meaning(
    http_type: ListenHttpEndpointType,
    location: &ProxyPassLocationConfig,
) -> Option<&'static str> {
    use crate::configurations::ProxyPassToConfig;

    if matches!(http_type, ListenHttpEndpointType::Mcp) {
        return Some(
            "the endpoint is 'type: mcp', a raw bridge with no HTTP layer, so there is no body to \
             decrypt",
        );
    }

    match &location.proxy_pass_to {
        ProxyPassToConfig::McpHttp1(_) | ProxyPassToConfig::McpHttp2(_) => {
            Some("an mcp location streams its answers, and an answer is encrypted whole")
        }
        ProxyPassToConfig::Static(_) => Some("a static location answers by itself"),
        ProxyPassToConfig::FilesPath(_) => Some("a files location answers by itself"),
        ProxyPassToConfig::Drop => Some("a drop location closes the connection"),
        _ => None,
    }
}

/// Why a location with `strip_path` can not have it, if it can not: the request path is not
/// what its upstream gets, or there is no upstream.
fn strip_path_has_no_meaning(
    http_type: ListenHttpEndpointType,
    location: &ProxyPassLocationConfig,
) -> Option<&'static str> {
    use crate::configurations::ProxyPassToConfig;

    if matches!(http_type, ListenHttpEndpointType::Mcp) {
        return Some(
            "the endpoint is 'type: mcp', a raw bridge with no HTTP layer, so there is no \
             request path to cut",
        );
    }

    let reason = match &location.proxy_pass_to {
        ProxyPassToConfig::McpHttp1(_) | ProxyPassToConfig::McpHttp2(_) => {
            "an mcp location sends every request to the path of its proxy_pass_to"
        }
        ProxyPassToConfig::Static(_) => "a static location answers by itself",
        ProxyPassToConfig::Drop => "a drop location closes the connection",
        _ => {
            // The cut is made in the path as it was received, where the decoded match of the
            // location path ends. When that is not text, the end can fall inside a letter.
            let decoded = crate::types::percent_decode_once(location.path.as_bytes());

            if std::str::from_utf8(&decoded).is_ok() {
                return None;
            }

            "the path of the location, percent-decoded, is not UTF-8 text, so the cut could \
             fall inside a letter"
        }
    };

    Some(reason)
}

/// The access settings of the endpoint which its type has no way to apply. The settings load
/// with them, and the endpoint serves nobody: see [`NotServedReason`].
///
/// - `type: mcp` is a TLS termination and a byte bridge to the first location. It parses no
///   HTTP, so it can check neither a header nor a session: `api_keys_auth` (of the endpoint or of
///   a location), `google_auth`, `allowed_users` and `request_with_header_only` - nor read the
///   client of a request through Cloudflare (`cloudflare`). (`whitelisted_ip` it can check, and does - by the address of the
///   connection.)
/// - `google_auth` is resolved for `https` and `https2` endpoints only: on `http` and `http2`
///   it is not there, and the endpoint would serve everybody.
fn access_settings_the_endpoint_can_not_apply(
    settings_model: &SettingsCompiled,
    host_endpoint: &EndpointHttpHostString,
    host_settings: &HostSettings,
    http_type: ListenHttpEndpointType,
    has_google_auth: bool,
    has_allowed_users: bool,
) -> Result<Option<NotServedReason>, String> {
    let result = match http_type {
        ListenHttpEndpointType::Mcp => {
            let mut settings = Vec::new();

            if super::endpoint_has_api_keys_auth(settings_model, host_settings)? {
                settings.push("api_keys_auth");
            }

            if has_google_auth {
                settings.push("google_auth");
            }

            if has_allowed_users {
                settings.push("allowed_users");
            }

            // The client of a request through Cloudflare is in its `CF-Connecting-IP`, and the
            // bridge reads no header: the allow-lists would be checked against Cloudflare. Not
            // set, it asks nothing of the endpoint: a connection is taken as it came.
            if host_settings.endpoint.get_cloudflare() == crate::cloudflare::CloudflareMode::Always
            {
                settings.push("cloudflare");
            }

            if host_settings.endpoint.request_with_header_only.is_some() {
                settings.push("request_with_header_only");
            }

            NotServedReason::new(
                host_endpoint.as_str(),
                http_type.as_str(),
                &settings,
                "a raw bridge with no HTTP layer",
                "remove the setting, or use 'type: https' on the endpoint with a location of \
                 'type: mcp'",
            )
        }
        ListenHttpEndpointType::Http1 | ListenHttpEndpointType::Http2 => {
            let google_auth = super::get_from_host_or_templates(
                settings_model,
                host_settings,
                |host_settings| host_settings.endpoint.google_auth.as_ref(),
                |templates| templates.google_auth.as_ref(),
            )?;

            let settings: &[&str] = if google_auth.is_some() {
                &["google_auth"]
            } else {
                &[]
            };

            NotServedReason::new(
                host_endpoint.as_str(),
                http_type.as_str(),
                settings,
                "which has no TLS layer",
                "remove 'google_auth', or use 'type: https' / 'type: https2' on the endpoint",
            )
        }
        ListenHttpEndpointType::Https1 | ListenHttpEndpointType::Https2 => None,
    };

    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn compile(endpoint_type: &str, location_type: &str) -> Result<(), String> {
        let host_settings: HostSettings = my_settings_reader::serde_yaml::from_str(&format!(
            "endpoint:\n  type: {endpoint_type}\nlocations:\n- path: /mcp\n  type: {location_type}\n  proxy_pass_to: 'gateway:gw->http://127.0.0.1:8000/mcp'\n"
        ))
        .unwrap();

        let listen_type = match endpoint_type {
            "http" => ListenHttpEndpointType::Http1,
            "http2" => ListenHttpEndpointType::Http2,
            "mcp" => ListenHttpEndpointType::Mcp,
            other => panic!("no endpoint type {other} in these tests"),
        };

        compile_http_configuration(
            &SettingsCompiled::default(),
            EndpointHttpHostString::new("localhost:8000".to_string()).unwrap(),
            &host_settings,
            listen_type,
        )
        .await
        .map(|_| ())
    }

    #[tokio::test]
    async fn mcp_through_a_gateway_is_refused() {
        for (endpoint_type, location_type) in
            [("http", "mcp"), ("http2", "mcp-h2"), ("mcp", "http")]
        {
            let err = compile(endpoint_type, location_type)
                .await
                .expect_err("MCP through a gateway is accepted");
            assert!(
                err.contains("MCP through a gateway is not supported"),
                "{endpoint_type}/{location_type}: {err}"
            );
        }

        // Anything else still goes through a gateway.
        compile("http", "http").await.unwrap();
        compile("http2", "http2").await.unwrap();
    }

    /// The rules of a location no request gets to are of nobody. A byte bridge looks for no
    /// location by a path.
    #[tokio::test]
    async fn a_location_no_request_gets_to_is_refused() {
        for path in ["api/", "/a/../b", "/search?type=x"] {
            let location = format!("- path: {path}\n  proxy_pass_to: 'http://127.0.0.1:8000'\n");

            for endpoint_type in ["http", "http2"] {
                let Err(err) = compile_locations(endpoint_type, &location).await else {
                    panic!("{endpoint_type}: {path} is accepted");
                };
                assert!(
                    err.contains(&format!("location '{path}': no request gets to it")),
                    "{err}"
                );
            }

            compile_locations("mcp", &location).await.unwrap();
        }
    }

    /// A byte bridge sees no requests to count, and must not pass for an endpoint which does.
    #[tokio::test]
    async fn rate_limit_of_a_byte_bridge_is_refused() {
        let location = "- proxy_pass_to: 'http://127.0.0.1:8000'\n  rate_limit: 10/s\n";

        let Err(err) = compile_locations("mcp", location).await else {
            panic!("rate_limit of an mcp endpoint is accepted");
        };
        assert!(
            err.contains("'type: mcp'") && err.contains("'rate_limit'"),
            "{err}"
        );

        compile_locations("http", location).await.unwrap();
    }

    /// `modify_http_headers` of the template goes together with the endpoint's own, and gives way
    /// to it where both add the same header.
    #[tokio::test]
    async fn the_headers_of_a_template_are_applied() {
        let mut settings = SettingsCompiled::default();
        settings.endpoint_templates.insert(
            "guarded".to_string(),
            my_settings_reader::serde_yaml::from_str(
                "modify_http_headers:\n  add:\n    response:\n    - {name: x-one, value: template}\n    - {name: x-two, value: template}\n  remove:\n    request: [x-secret]\n",
            )
            .unwrap(),
        );

        let host_settings: HostSettings = my_settings_reader::serde_yaml::from_str(
            "endpoint:\n  type: http\n  template_id: guarded\n  modify_http_headers:\n    add:\n      response:\n      - {name: x-two, value: endpoint}\nlocations:\n- proxy_pass_to: http://127.0.0.1:8000\n",
        )
        .unwrap();

        let endpoint_info = compile_http_configuration(
            &settings,
            EndpointHttpHostString::new("localhost:8000".to_string()).unwrap(),
            &host_settings,
            ListenHttpEndpointType::Http1,
        )
        .await
        .unwrap();

        let mut added: Vec<(&str, &str)> = endpoint_info
            .modify_response_headers
            .iter_add()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        added.sort();

        assert_eq!(added, [("x-one", "template"), ("x-two", "endpoint")]);
        assert!(endpoint_info
            .modify_request_headers
            .has_to_be_removed("X-Secret"));
    }

    /// The h1 pipeline sends to an h2 upstream, so an `mcp-h2` location is served under an
    /// `http` endpoint. A `type: mcp` endpoint relays bytes and can not serve one.
    #[tokio::test]
    async fn an_mcp_h2_location_is_refused_only_under_a_byte_bridge() {
        let location =
            "- path: /mcp\n  type: mcp-h2\n  proxy_pass_to: 'http://127.0.0.1:8000/mcp'\n";

        compile_locations("http", location).await.unwrap();
        compile_locations("http2", location).await.unwrap();

        let Err(err) = compile_locations("mcp", location).await else {
            panic!("an mcp-h2 location under a byte bridge is accepted");
        };
        assert!(err.contains("requires an http/2 upstream"), "{err}");
    }

    /// `<socket file>:<path>` - an MCP server on a unix socket of this host: the location sends
    /// every request to the path after the socket file, and shows `proxy_pass_to` as written.
    #[cfg(unix)]
    #[tokio::test]
    async fn an_mcp_location_takes_the_path_after_its_socket_file() {
        let upstreams = [
            ("mcp", "/var/run/a.sock:/mcp", "/mcp"),
            (
                "mcp-h2",
                "~/sockets/b.sock:/api/mcp?tenant=1",
                "/api/mcp?tenant=1",
            ),
            ("mcp", "http+unix:///var/run/c.sock:/mcp", "/mcp"),
            // No path: the requests go to `/`, as to `http://host:8000`.
            ("mcp", "/var/run/d.sock", "/"),
        ];

        let locations: String = upstreams
            .iter()
            .enumerate()
            .map(|(index, (location_type, proxy_pass_to, _))| {
                format!(
                    "- path: /service-{index}\n  type: {location_type}\n  proxy_pass_to: '{proxy_pass_to}'\n"
                )
            })
            .collect();

        for endpoint_type in ["http", "http2"] {
            let endpoint_info = compile_locations(endpoint_type, &locations)
                .await
                .unwrap_or_else(|err| panic!("{endpoint_type}: {err}"));

            for (location, (_, proxy_pass_to, path)) in
                endpoint_info.locations.iter().zip(upstreams)
            {
                assert_eq!(
                    crate::h1_remote_connection::mcp_path(&location.proxy_pass_to),
                    Some(path)
                );
                assert_eq!(location.proxy_pass_to.to_string(), proxy_pass_to);
                assert!(
                    sends_to_a_unix_socket(&location.proxy_pass_to),
                    "{proxy_pass_to}"
                );
            }
        }
    }

    /// For a location which sends the client's own path on, the path after the socket file is
    /// what the path of `http://host:8000/path` is to it: not used. The socket is the file alone.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_unix_http_location_takes_a_path_after_its_socket_file() {
        let endpoint_info = compile_locations(
            "http",
            "- path: /\n  type: unix+http\n  proxy_pass_to: '/var/run/app.sock:/api'\n",
        )
        .await
        .unwrap();

        let crate::configurations::ProxyPassToConfig::UnixHttp1(model) =
            &endpoint_info.locations[0].proxy_pass_to
        else {
            panic!("not a unix+http location");
        };

        assert_eq!(model.remote_host.to_string(), "/var/run/app.sock");
        assert_eq!(model.get_path_and_query(), "/api");
    }

    #[tokio::test]
    async fn a_path_after_a_socket_file_which_can_not_be_taken_is_refused() {
        for (location, expected) in [
            (
                "type: mcp\n  proxy_pass_to: '/var/run/app.sock:mcp'",
                "has to start with '/'",
            ),
            (
                "type: mcp\n  proxy_pass_to: '/var/run/app.sock:/m cp'",
                "is not a path of a request",
            ),
            // A socket file through a gateway is the peer's: there is no MCP that way anyway.
            (
                "type: mcp\n  proxy_pass_to: 'gateway:gw->/var/run/app.sock:/mcp'",
                "a unix socket of this host only",
            ),
            (
                "type: http\n  proxy_pass_to: 'ssh:user@10.0.0.1:22->/var/run/app.sock:/api'",
                "a unix socket of this host only",
            ),
            // Without a type the location would be a folder of files.
            (
                "proxy_pass_to: '/var/run/app.sock:/mcp'",
                "give the location its type",
            ),
        ] {
            let Err(err) =
                compile_locations("http", &format!("- path: /mcp\n  {location}\n")).await
            else {
                panic!("accepted: {location}");
            };

            assert!(err.contains(expected), "{location}: {err}");
            assert!(err.contains("location '/mcp'"), "{location}: {err}");
        }
    }

    /// A byte bridge connects to a tcp `host:port` only.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_unix_socket_is_refused_under_a_byte_bridge() {
        for location in [
            "type: mcp\n  proxy_pass_to: '/var/run/app.sock:/mcp'",
            "type: http\n  proxy_pass_to: 'unix+http:///var/run/app.sock'",
            "type: unix+http\n  proxy_pass_to: '/var/run/app.sock'",
        ] {
            let Err(err) = compile_locations("mcp", &format!("- path: /\n  {location}\n")).await
            else {
                panic!("accepted under a byte bridge: {location}");
            };

            assert!(err.contains("sends to a unix socket"), "{location}: {err}");
        }

        compile_locations(
            "mcp",
            "- path: /\n  type: mcp\n  proxy_pass_to: 'http://127.0.0.1:8000/mcp'\n",
        )
        .await
        .unwrap();
    }

    /// There are no unix sockets on Windows: a socket file is refused by the location, with a path
    /// after it or without one, written as a url or as a bare path.
    #[cfg(not(unix))]
    #[tokio::test]
    async fn a_socket_file_is_refused_where_there_are_no_unix_sockets() {
        for proxy_pass_to in [
            "/var/run/app.sock:/mcp",
            "/var/run/app.sock",
            "unix+http:///var/run/app.sock:/mcp",
        ] {
            let Err(err) = compile_locations(
                "http",
                &format!("- path: /mcp\n  type: mcp\n  proxy_pass_to: '{proxy_pass_to}'\n"),
            )
            .await
            else {
                panic!("accepted: {proxy_pass_to}");
            };

            assert!(
                err.contains(crate::consts::UNIX_SOCKETS_NOT_SUPPORTED),
                "{proxy_pass_to}: {err}"
            );
        }
    }

    /// Every connection goes to the location of a byte bridge.
    /// What goes to an upstream behind ssh or a gateway goes as it is. One of `https://` would get its
    /// requests in clear, and nothing would tell so.
    #[tokio::test]
    async fn an_upstream_over_tls_behind_ssh_or_a_gateway_is_refused() {
        for (location_type, proxy_pass_to) in [
            ("http", "ssh:user@127.0.0.1:22->https://127.0.0.1:8000"),
            ("http", "ssh:user@127.0.0.1:22->wss://127.0.0.1:8000"),
            ("http2", "ssh:user@127.0.0.1:22->https://127.0.0.1:8000"),
            ("mcp", "ssh:user@127.0.0.1:22->https://127.0.0.1:8000/mcp"),
            ("http", "gateway:gw->https://127.0.0.1:8000"),
            ("http2", "gateway:gw->https://127.0.0.1:8000"),
        ] {
            let err = refusal_of(location_type, proxy_pass_to).await;
            assert!(err.contains(proxy_pass_to), "{err}");
            assert!(err.contains("in clear"), "{err}");
        }
    }

    #[tokio::test]
    async fn a_unix_socket_behind_ssh_is_refused() {
        for (location_type, proxy_pass_to) in [
            ("unix+http", "ssh:user@127.0.0.1:22->/var/run/app.sock"),
            ("unix+http2", "ssh:user@127.0.0.1:22->/var/run/app.sock"),
            ("unix+http", "ssh:user@127.0.0.1:22->http://127.0.0.1:8000"),
            (
                "http",
                "ssh:user@127.0.0.1:22->unix+http:///var/run/app.sock",
            ),
            ("mcp", "ssh:user@127.0.0.1:22->/var/run/app.sock"),
        ] {
            let err = refusal_of(location_type, proxy_pass_to).await;
            assert!(err.contains("a unix socket"), "{proxy_pass_to}: {err}");
        }
    }

    /// An ssh host which is not one used to take the start of the proxy down with it.
    #[tokio::test]
    async fn an_ssh_host_written_wrong_is_refused() {
        for proxy_pass_to in [
            "ssh:127.0.0.1:22->http://127.0.0.1:8000",
            "ssh:user@127.0.0.1:port->http://127.0.0.1:8000",
        ] {
            let err = refusal_of("http", proxy_pass_to).await;
            assert!(err.contains("ssh:user@host"), "{proxy_pass_to}: {err}");
        }
    }

    /// Why an `http` endpoint with one location, of this type and to this upstream, is not taken.
    async fn refusal_of(location_type: &str, proxy_pass_to: &str) -> String {
        let location =
            format!("- path: /\n  type: {location_type}\n  proxy_pass_to: '{proxy_pass_to}'\n");

        match compile_locations("http", &location).await {
            Ok(_) => panic!("{location_type} to {proxy_pass_to} is taken"),
            Err(err) => err,
        }
    }

    #[tokio::test]
    async fn a_byte_bridge_without_a_location_is_refused() {
        let Err(err) = compile_locations("mcp", "  []\n").await else {
            panic!("accepted");
        };

        assert!(err.contains("it has no location"), "{err}");

        compile_locations("http", "  []\n").await.unwrap();
    }

    /// The answer of a `static` location has the status code as it is written.
    #[tokio::test]
    async fn a_status_code_no_answer_has_is_refused() {
        let location = |status_code: u16| {
            format!(
                "- path: /\n  type: static\n  status_code: {status_code}\n  body: <p>hello</p>\n"
            )
        };

        for status_code in [200, 204, 404, 599] {
            compile_locations("http", &location(status_code))
                .await
                .unwrap();
        }

        for status_code in [0, 99, 100, 101, 1000] {
            let Err(err) = compile_locations("http", &location(status_code)).await else {
                panic!("accepted: {status_code}");
            };

            assert!(err.contains("location '/'"), "{err}");
            assert!(err.contains(&format!("status_code {status_code}")), "{err}");
        }
    }

    /// `locations`: the `locations:` list as a settings file writes it.
    async fn compile_locations(
        endpoint_type: &str,
        locations: &str,
    ) -> Result<HttpEndpointInfo, String> {
        let host_settings: HostSettings = my_settings_reader::serde_yaml::from_str(&format!(
            "endpoint:\n  type: {endpoint_type}\nlocations:\n{locations}"
        ))
        .unwrap();

        let listen_type = match endpoint_type {
            "http" => ListenHttpEndpointType::Http1,
            "http2" => ListenHttpEndpointType::Http2,
            "mcp" => ListenHttpEndpointType::Mcp,
            other => panic!("no endpoint type {other} in these tests"),
        };

        compile_http_configuration(
            &SettingsCompiled::default(),
            EndpointHttpHostString::new("localhost:8000".to_string()).unwrap(),
            &host_settings,
            listen_type,
        )
        .await
    }

    /// A location with `strip_path`, of the type and to the upstream given.
    fn stripped_location(location_type: &str, proxy_pass_to: &str) -> String {
        format!(
            "- path: /prefix/\n  type: {location_type}\n  proxy_pass_to: '{proxy_pass_to}'\n  strip_path: true\n"
        )
    }

    #[tokio::test]
    async fn strip_path_is_taken_by_a_location_which_sends_the_request_on() {
        let mut locations = Vec::new();

        for (location_type, proxy_pass_to) in [
            ("http", "http://127.0.0.1:8000"),
            ("http", "https://127.0.0.1:8000"),
            ("http2", "http://127.0.0.1:8000"),
            ("http", "gateway:gw->http://127.0.0.1:8000"),
            ("http2", "gateway:gw->http://127.0.0.1:8000"),
            ("http", "ssh:user@127.0.0.1:22->http://127.0.0.1:8000"),
            ("http2", "ssh:user@127.0.0.1:22->http://127.0.0.1:8000"),
        ] {
            locations.push(stripped_location(location_type, proxy_pass_to));
        }

        // A folder served under a prefix, and the upstream a client names.
        locations.push(
            "- path: /static/\n  proxy_pass_to: '/srv/www'\n  default_file: index.html\n  strip_path: true\n"
                .to_string(),
        );
        locations.push("- path: /dynamic/\n  type: dynamic\n  strip_path: true\n".to_string());

        #[cfg(unix)]
        {
            locations.push(stripped_location("unix+http", "/var/run/app.sock"));
            locations.push(stripped_location("unix+http2", "/var/run/app.sock"));
        }

        // Escapes in the path of the location are fine as long as it is text, decoded.
        locations.push(
            stripped_location("http", "http://127.0.0.1:8000").replace("/prefix/", "/caf%C3%A9/"),
        );

        for endpoint_type in ["http", "http2"] {
            for location in &locations {
                let endpoint_info = compile_locations(endpoint_type, location)
                    .await
                    .unwrap_or_else(|err| panic!("{endpoint_type}: {location}: {err}"));

                assert!(
                    endpoint_info.locations[0].strip_path,
                    "{endpoint_type}: {location}"
                );
            }
        }

        // Not set, it is off.
        let endpoint_info = compile_locations(
            "http",
            "- path: /prefix/\n  proxy_pass_to: 'http://127.0.0.1:8000'\n",
        )
        .await
        .unwrap();
        assert!(!endpoint_info.locations[0].strip_path);
    }

    #[tokio::test]
    async fn strip_path_is_refused_where_the_request_path_goes_nowhere() {
        for (endpoint_type, location) in [
            (
                "http",
                stripped_location("mcp", "http://127.0.0.1:8000/mcp"),
            ),
            (
                "http2",
                stripped_location("mcp-h2", "http://127.0.0.1:8000/mcp"),
            ),
            (
                "http",
                "- path: /prefix/\n  type: static\n  strip_path: true\n".to_string(),
            ),
            (
                "http2",
                "- path: /prefix/\n  type: static\n  strip_path: true\n".to_string(),
            ),
            (
                "http",
                "- path: /prefix/\n  type: drop\n  strip_path: true\n".to_string(),
            ),
            (
                "http2",
                "- path: /prefix/\n  type: drop\n  strip_path: true\n".to_string(),
            ),
            // A byte bridge: no request path at all.
            ("mcp", stripped_location("http", "http://127.0.0.1:8000")),
            // The second location of a `type: mcp` endpoint is looked at as well.
            (
                "mcp",
                format!(
                    "- path: /\n  type: http\n  proxy_pass_to: 'http://127.0.0.1:8000'\n{}",
                    stripped_location("http", "http://127.0.0.1:8000")
                ),
            ),
            // `%C3` alone is half a letter.
            (
                "http",
                stripped_location("http", "http://127.0.0.1:8000").replace("/prefix/", "/caf%C3"),
            ),
            (
                "http2",
                stripped_location("http", "http://127.0.0.1:8000").replace("/prefix/", "/%FF/"),
            ),
        ] {
            let Err(err) = compile_locations(endpoint_type, &location).await else {
                panic!("{endpoint_type}: {location}: strip_path is accepted");
            };

            assert!(
                err.contains("'strip_path' has no meaning here"),
                "{endpoint_type}: {location}: {err}"
            );
        }

        // Off, it is nothing to refuse.
        compile_locations(
            "http",
            "- path: /prefix/\n  type: static\n  strip_path: false\n",
        )
        .await
        .unwrap();
    }

    /// A location with `network_key`, of the type and to the upstream given.
    fn location_with_network_key(
        location_type: &str,
        proxy_pass_to: &str,
        network_key: &str,
    ) -> String {
        format!(
            "- path: /api/\n  type: {location_type}\n  proxy_pass_to: '{proxy_pass_to}'\n  network_key: {network_key}\n"
        )
    }

    #[tokio::test]
    async fn network_key_is_taken_by_a_location_which_passes_bodies_on() {
        for (endpoint_type, location_type, proxy_pass_to) in [
            ("http", "http", "http://127.0.0.1:8000"),
            ("http", "http2", "http://127.0.0.1:8000"),
            ("http2", "http", "https://127.0.0.1:8000"),
            ("http2", "http2", "gateway:gw->http://127.0.0.1:8000"),
            (
                "http",
                "http",
                "ssh:user@127.0.0.1:22->http://127.0.0.1:8000",
            ),
        ] {
            let location = location_with_network_key(location_type, proxy_pass_to, "orders");

            let endpoint_info = compile_locations(endpoint_type, &location)
                .await
                .unwrap_or_else(|err| panic!("{endpoint_type}: {location}: {err}"));

            assert_eq!(endpoint_info.locations[0].network_keys, ["orders"]);
        }

        // Several ids, in their order, each once; whitespace around an id is not part of it.
        let endpoint_info = compile_locations(
            "http",
            &location_with_network_key("http", "http://127.0.0.1:8000", "[' new ', old, new]"),
        )
        .await
        .unwrap();
        assert_eq!(endpoint_info.locations[0].network_keys, ["new", "old"]);

        // Not set: bodies go on as they come.
        let endpoint_info = compile_locations(
            "http",
            "- path: /api/\n  proxy_pass_to: 'http://127.0.0.1:8000'\n",
        )
        .await
        .unwrap();
        assert!(endpoint_info.locations[0].network_keys.is_empty());
    }

    #[tokio::test]
    async fn network_key_is_refused_where_there_is_nothing_to_decrypt() {
        for (endpoint_type, location) in [
            (
                "http",
                location_with_network_key("mcp", "http://127.0.0.1:8000/mcp", "orders"),
            ),
            (
                "http2",
                location_with_network_key("mcp-h2", "http://127.0.0.1:8000/mcp", "orders"),
            ),
            (
                "http",
                "- path: /api/\n  type: static\n  network_key: orders\n".to_string(),
            ),
            (
                "http",
                "- path: /api/\n  type: drop\n  network_key: orders\n".to_string(),
            ),
            (
                "http2",
                "- path: /api/\n  proxy_pass_to: '/srv/www'\n  network_key: orders\n".to_string(),
            ),
            // A byte bridge: no HTTP layer at all.
            (
                "mcp",
                location_with_network_key("http", "http://127.0.0.1:8000", "orders"),
            ),
        ] {
            let Err(err) = compile_locations(endpoint_type, &location).await else {
                panic!("{endpoint_type}: {location}: network_key is accepted");
            };

            assert!(
                err.contains("'network_key' has no meaning here"),
                "{endpoint_type}: {location}: {err}"
            );
        }

        // An id which is no id, and a list of none.
        for network_key in ["''", "[]", "\"a\\tb\""] {
            let location = location_with_network_key("http", "http://127.0.0.1:8000", network_key);

            let Err(err) = compile_locations("http", &location).await else {
                panic!("{location}: network_key is accepted");
            };

            assert!(err.contains("network_key"), "{location}: {err}");
        }
    }

    /// An endpoint with `network_key` and the given lines of locations.
    async fn compile_with_endpoint_key(
        endpoint_type: &str,
        network_key: &str,
        locations: &str,
    ) -> Result<HttpEndpointInfo, String> {
        let host_settings: HostSettings = my_settings_reader::serde_yaml::from_str(&format!(
            "endpoint:\n  type: {endpoint_type}\n  network_key: {network_key}\nlocations:\n{locations}"
        ))
        .unwrap();

        let listen_type = match endpoint_type {
            "http" => ListenHttpEndpointType::Http1,
            "http2" => ListenHttpEndpointType::Http2,
            "mcp" => ListenHttpEndpointType::Mcp,
            other => panic!("no endpoint type {other} in these tests"),
        };

        compile_http_configuration(
            &SettingsCompiled::default(),
            EndpointHttpHostString::new("localhost:8000".to_string()).unwrap(),
            &host_settings,
            listen_type,
        )
        .await
    }

    /// Two sides, two keys: the endpoint's are of its client side and stay with it, a location's
    /// are of its upstream side alone.
    #[tokio::test]
    async fn the_keys_of_the_endpoint_stay_with_it_and_a_location_has_its_own() {
        let endpoint_info = compile_with_endpoint_key(
            "http",
            "[orders, old-orders]",
            "- path: /a/\n  proxy_pass_to: 'http://127.0.0.1:8000'\n\
             - path: /b/\n  proxy_pass_to: 'http://127.0.0.1:8000'\n  network_key: billing\n\
             - path: /s/\n  type: static\n",
        )
        .await
        .unwrap();

        assert_eq!(endpoint_info.network_keys, ["orders", "old-orders"]);
        assert!(endpoint_info.locations[0].network_keys.is_empty());
        assert_eq!(endpoint_info.locations[1].network_keys, ["billing"]);
        assert!(endpoint_info.locations[2].network_keys.is_empty());

        // `none` is an id like any other now.
        let endpoint_info = compile_with_endpoint_key(
            "http2",
            "none",
            "- path: /a/\n  proxy_pass_to: 'http://127.0.0.1:8000'\n",
        )
        .await
        .unwrap();
        assert_eq!(endpoint_info.network_keys, ["none"]);
    }

    /// An endpoint with keys encrypts every answer it gives whole: an mcp location, whose answers
    /// stream, is not under it - nor is a byte bridge.
    #[tokio::test]
    async fn an_endpoint_with_keys_refuses_an_mcp_location_and_a_byte_bridge() {
        for location in [
            "- path: /mcp\n  type: mcp\n  proxy_pass_to: 'http://127.0.0.1:8000/mcp'\n",
            "- path: /mcp\n  type: mcp-h2\n  proxy_pass_to: 'http://127.0.0.1:8000/mcp'\n",
        ] {
            let Err(err) = compile_with_endpoint_key("http", "orders", location).await else {
                panic!("{location}: an mcp location under an endpoint with keys is accepted");
            };

            assert!(
                err.contains("an mcp one, whose answers are streamed"),
                "{location}: {err}"
            );
        }

        let Err(err) = compile_with_endpoint_key(
            "mcp",
            "orders",
            "- path: /\n  type: http\n  proxy_pass_to: 'http://127.0.0.1:8000'\n",
        )
        .await
        else {
            panic!("a byte bridge takes network_key");
        };
        assert!(err.contains("'network_key' has no meaning"), "{err}");

        let Err(err) = compile_with_endpoint_key(
            "http",
            "[]",
            "- path: /a/\n  proxy_pass_to: 'http://127.0.0.1:8000'\n",
        )
        .await
        else {
            panic!("an empty list is accepted");
        };
        assert!(err.contains("network_key"), "{err}");

        // A static location answers by itself - encrypted for the client like any answer.
        compile_with_endpoint_key("http", "orders", "- path: /s/\n  type: static\n")
            .await
            .unwrap();
    }
}
