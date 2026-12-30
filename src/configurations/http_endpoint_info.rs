use std::sync::Arc;

use crate::{http_proxy_pass::HttpProxyPassIdentity, settings::HttpEndpointModifyHeadersSettings};

use super::*;

pub enum AuthorizationRequired<'s> {
    /// By the `g_auth` block with this id.
    GoogleAuth(&'s str),
    /// By what the secure store has under this id: see [`crate::google_sessions`].
    GoogleSession(&'s str),
    ClientCertificate,
}

/// Cloned only to make the endpoint of a name of `additional_hosts`: see
/// [`HttpEndpointInfo::new_additional_host`].
#[derive(Clone)]
pub struct HttpEndpointInfo {
    pub host_endpoint: EndpointHttpHostString,
    pub debug: bool,
    pub inject_country: bool,
    /// `cloudflare:` - whether the endpoint's requests come through Cloudflare: then the client of
    /// each is its `CF-Connecting-IP`. See [`crate::cloudflare`].
    pub cloudflare: crate::cloudflare::CloudflareMode,
    /// `load_balancer:` - who brings the endpoint the requests of others, and is believed in whose
    /// they are.
    pub load_balancer: crate::types::LoadBalancer,
    /// `request_with_header_only:` - the headers every request to the endpoint has to come with;
    /// a request without them closes its connection without a word. See
    /// [`crate::required_headers`].
    pub request_with_header_only: crate::required_headers::RequiredHeaders,
    /// `allowed_origins:` - the sites besides its own whose pages may send the endpoint a `POST`
    /// or open a websocket of it. See [`crate::cross_origin`].
    pub allowed_origins: crate::cross_origin::AllowedOrigins,
    /// `api_keys_auth` of the endpoint, or of its template - `None`: not set, or `none`. It is
    /// not checked by it: each location carries the set it resolves to (its own, `none`, or this
    /// one) in [`ProxyPassLocationConfig::api_keys_auth`]. Kept for the dashboard, which tells a
    /// location's own set from the endpoint's.
    pub api_keys_auth: Option<String>,
    pub listen_endpoint_type: ListenHttpEndpointType,
    pub g_auth: Option<EndpointGoogleAuth>,
    /// Name of the `oauth:` block gating this endpoint, when it has one. The
    /// endpoint then also answers the OAuth server's own paths itself.
    pub oauth: Option<String>,
    pub ssl_certificate_id: Option<SslCertificateId>,
    pub client_certificate_id: Option<SslCertificateId>,
    /// `unlimited_expiration:` of the client certificate ca this endpoint requires. Kept on the
    /// endpoint rather than on the cached ca, so a change in the settings applies on the next
    /// reload without re-resolving or re-uploading the certificate.
    pub client_certificate_unlimited_expiration: bool,
    pub locations: Vec<Arc<ProxyPassLocationConfig>>,
    pub allowed_user_list_id: Option<String>,
    pub modify_request_headers: ModifyHeadersConfig,
    pub modify_response_headers: ModifyHeadersConfig,
    pub whitelisted_ip_list_id: Option<String>,
    /// `whitelisted_country` of the endpoint, or of its template: see [`Self::address_refusal`].
    pub whitelisted_country: Option<Arc<crate::types::CountryWhiteList>>,
    pub keep_alive: bool,
    pub track_metrics_by_all_domains: bool,
    pub hsts: bool,
    pub mcp_settings: McpEndpointSettings,
    /// Endpoint-scoped transport read/write idle timeouts (resolved cascade,
    /// global → endpoint). Used by every byte pump of this endpoint.
    pub timeouts: crate::types::HttpTimeouts,
    /// How long a client of this endpoint is waited for - its request heads, its TLS handshake,
    /// its h2 PINGs (resolved cascade, global → endpoint).
    pub client_timeouts: crate::types::ClientTimeouts,
    /// What of a request body the endpoint holds in memory before it sends it on - to an upstream
    /// which takes a body in one piece: `max_buffered_request_body` (global → endpoint) and
    /// `max_buffered_request_bodies_total` (global).
    pub buffered_body_limits: crate::types::BufferedBodyLimits,
    /// The limits of a client connection: settings of `global_settings`.
    pub connection_settings: crate::types::ConnectionSettings,
    /// `rate_limit` of the endpoint: the requests one client may make to all its locations.
    pub rate_limit: Option<Arc<crate::types::RateLimiter>>,
    /// `max_request_body` (global → endpoint): the most any request body may take, streamed or
    /// held. `None`: no limit but the ones of [`Self::buffered_body_limits`].
    pub max_request_body: Option<usize>,
    /// `network_key` of the endpoint: the ids of the keys of the pool the client side of the
    /// endpoint is encrypted with - request bodies come encrypted, answers go encrypted. Empty:
    /// none. The keys of a location are of its upstream side alone. See
    /// [`crate::encrypted_location`].
    pub network_keys: Vec<String>,
    /// `tls_min_version` (global → endpoint): the oldest TLS a client may connect with.
    pub tls_min_version: crate::types::TlsMinVersion,
    /// `Some`: the endpoint was given an access setting it can not apply, and serves nobody.
    pub not_served_reason: Option<NotServedReason>,
    /// The host came from a url of `real_time_configurations`, not from a settings file: a read of the urls
    /// replaces it, and never an endpoint of the settings files.
    pub dynamic_host: bool,
    /// `Some`: the endpoint of a name of `additional_hosts` of the host with this id. It is that
    /// host's endpoint under another name - the very same locations, and with them the same
    /// upstream connections. Only the name is its own, and with it its logs and its metrics.
    pub additional_host_of: Option<String>,
}

/// Everything an endpoint is compiled from.
///
/// A struct rather than a positional argument list: seven of these are
/// `Option<String>` and two more are `Option<SslCertificateId>`, so transposing
/// a pair — `g_auth` for `oauth`, the server certificate for the client CA —
/// compiles cleanly and quietly mis-secures the endpoint.
pub struct HttpEndpointInfoParams {
    pub host_endpoint: EndpointHttpHostString,
    pub listen_endpoint_type: ListenHttpEndpointType,
    pub debug: bool,
    pub inject_country: bool,
    pub cloudflare: crate::cloudflare::CloudflareMode,
    pub load_balancer: crate::types::LoadBalancer,
    pub request_with_header_only: crate::required_headers::RequiredHeaders,
    pub allowed_origins: crate::cross_origin::AllowedOrigins,
    pub api_keys_auth: Option<String>,
    pub g_auth: Option<EndpointGoogleAuth>,
    pub oauth: Option<String>,
    pub ssl_certificate_id: Option<SslCertificateId>,
    pub client_certificate_id: Option<SslCertificateId>,
    pub client_certificate_unlimited_expiration: bool,
    pub whitelisted_ip_list_id: Option<String>,
    pub whitelisted_country: Option<Arc<crate::types::CountryWhiteList>>,
    pub locations: Vec<Arc<ProxyPassLocationConfig>>,
    pub allowed_user_list_id: Option<String>,
    pub modify_headers_settings: HttpEndpointModifyHeadersSettings,
    pub keep_alive: bool,
    pub track_metrics_by_all_domains: bool,
    pub hsts: bool,
    pub mcp_settings: McpEndpointSettings,
    pub timeouts: crate::types::HttpTimeouts,
    pub client_timeouts: crate::types::ClientTimeouts,
    pub buffered_body_limits: crate::types::BufferedBodyLimits,
    pub connection_settings: crate::types::ConnectionSettings,
    pub rate_limit: Option<Arc<crate::types::RateLimiter>>,
    pub max_request_body: Option<usize>,
    pub network_keys: Vec<String>,
    pub tls_min_version: crate::types::TlsMinVersion,
    pub not_served_reason: Option<NotServedReason>,
    pub dynamic_host: bool,
}

impl HttpEndpointInfo {
    pub fn new(params: HttpEndpointInfoParams) -> Self {
        let HttpEndpointInfoParams {
            host_endpoint,
            listen_endpoint_type,
            debug,
            inject_country,
            cloudflare,
            load_balancer,
            request_with_header_only,
            allowed_origins,
            api_keys_auth,
            g_auth,
            oauth,
            ssl_certificate_id,
            client_certificate_id,
            client_certificate_unlimited_expiration,
            whitelisted_ip_list_id,
            whitelisted_country,
            locations,
            allowed_user_list_id,
            mut modify_headers_settings,
            keep_alive,
            track_metrics_by_all_domains,
            hsts,
            mcp_settings,
            timeouts,
            client_timeouts,
            buffered_body_limits,
            connection_settings,
            rate_limit,
            max_request_body,
            network_keys,
            tls_min_version,
            not_served_reason,
            dynamic_host,
        } = params;

        if debug {
            println!("Endpoint {} is in debug mode", host_endpoint.as_str());
        }

        let mut modify_request_headers =
            ModifyHeadersConfig::new_request(&mut modify_headers_settings);

        // The access token on an oauth-gated endpoint is one this proxy minted
        // for itself. Stripping it here — at the endpoint level, so it holds for
        // every location of the endpoint — keeps it out of the upstream, which
        // the MCP authorization spec requires.
        if oauth.is_some() {
            modify_request_headers.add_to_remove("authorization");
        }

        Self {
            host_endpoint,
            debug,
            inject_country,
            cloudflare,
            load_balancer,
            request_with_header_only,
            allowed_origins,
            api_keys_auth,
            listen_endpoint_type,
            g_auth,
            oauth,
            client_certificate_id,
            client_certificate_unlimited_expiration,
            locations,
            allowed_user_list_id,
            modify_request_headers,
            modify_response_headers: ModifyHeadersConfig::new_response(
                &mut modify_headers_settings,
            ),
            ssl_certificate_id,
            whitelisted_ip_list_id,
            whitelisted_country,
            keep_alive,
            track_metrics_by_all_domains,
            hsts,
            mcp_settings,
            timeouts,
            client_timeouts,
            buffered_body_limits,
            connection_settings,
            rate_limit,
            max_request_body,
            network_keys,
            tls_min_version,
            not_served_reason,
            dynamic_host,
            additional_host_of: None,
        }
    }

    /// Whether `client` has made too many requests for this one to be looked at: `Some` - it is,
    /// and it may come again in so many seconds (`Retry-After`). It is on the IP block-list - for
    /// the wrong keys and passwords it has tried, or for its garbage - or over `rate_limit` of the
    /// endpoint. A client of a unix socket has no address, and is held to neither.
    ///
    /// Every pipeline asks this for every request, before anything of the endpoint answers it: a
    /// block is about the connections the client already has as well, and behind Cloudflare a
    /// client has none of its own.
    pub fn too_many_requests(&self, client: &crate::types::ConnectionIp) -> Option<u64> {
        let blocked_for = crate::app::APP_CTX
            .ip_blocklist
            .blocked_for(&client.get_ip_addr()?);

        if blocked_for.is_some() {
            return blocked_for;
        }

        self.rate_limit.as_ref()?.refusal(client)
    }

    /// `whitelisted_ip` and `whitelisted_country` of the endpoint, for the client at
    /// `connection_ip`: why it is refused - `None`: it is not. Every pipeline asks this for every
    /// request, by the endpoint the request is routed to: a connection may carry requests for
    /// other hosts than the one it was opened for.
    pub async fn address_refusal(
        &self,
        connection_ip: &crate::types::ConnectionIp,
    ) -> Option<String> {
        client_address_refusal(
            self.whitelisted_ip_list_id.as_deref(),
            self.whitelisted_country.as_deref(),
            connection_ip,
        )
        .await
    }

    /// The endpoint of `host_endpoint`, a name of `additional_hosts` of this endpoint's host: the
    /// same as this one in everything but the name. Nothing is compiled: the locations are the
    /// same `Arc`s, so the name is served by the very upstream connections of the host.
    /// `dynamic_host`: the name came from a url of `real_time_configurations` - the host may be of the files.
    pub fn new_additional_host(
        &self,
        host_endpoint: EndpointHttpHostString,
        dynamic_host: bool,
    ) -> Self {
        debug_assert!(
            self.additional_host_of.is_none(),
            "{} is a name itself",
            self.as_str()
        );

        Self {
            additional_host_of: Some(self.host_endpoint.as_str().to_string()),
            host_endpoint,
            dynamic_host,
            ..self.clone()
        }
    }

    /// Returns `Some(domain)` if this request should emit per-domain metrics,
    /// `None` otherwise. `request_host` is the value parsed from the inbound
    /// `Host:` header (or h2 `:authority`), already stripped of port. Only so
    /// many of them have metrics of their own: see [`crate::app::MetricDomains`].
    pub fn tracked_domain<'a>(&'a self, request_host: Option<&'a str>) -> Option<&'a str> {
        if self.track_metrics_by_all_domains {
            request_host.map(|host| crate::app::APP_CTX.metric_domains.name_of(host))
        } else {
            self.host_endpoint.get_server_name()
        }
    }

    pub fn as_str(&self) -> &str {
        self.host_endpoint.as_str()
    }

    /// `path`: the request target as received - with its query string, if it has one.
    pub fn find_location(&self, path: &str) -> Option<&Arc<ProxyPassLocationConfig>> {
        self.locations
            .iter()
            .find(|location| crate::types::is_path_of_location(path, &location.path))
    }

    /// The MCP server a request for `path` goes to. `None`: it goes to something else.
    pub fn mcp_location(&self, path: &str) -> Option<&Arc<ProxyPassLocationConfig>> {
        self.find_location(path)
            .filter(|location| location.proxy_pass_to.is_mcp())
    }

    /// Scheme and host of the endpoint, as the client names it. `host`: with its port, if there is
    /// one in the request. The endpoint was looked up by it, so it is a name of this endpoint.
    pub fn base_url(&self, host: Option<&str>) -> String {
        crate::oauth::build_base_url(
            self.listen_endpoint_type.is_https_or_mcp(),
            host.unwrap_or(self.host_endpoint.as_str()),
        )
    }

    /// What of the sign-in of [`crate::google_sessions`] is at `path`, and the id of the way
    /// people sign in by. An MCP client has something here only when there is an MCP server.
    ///
    /// `path`: as received, without the query string.
    pub fn own_sign_in_path(&self, path: &str) -> Option<(&str, crate::google_sessions::OwnPath)> {
        use crate::google_sessions::OwnPath;

        let Some(EndpointGoogleAuth::OfSecureStore(id)) = self.g_auth.as_ref() else {
            return None;
        };

        let own_path = OwnPath::of(path)?;

        let is_here = match own_path {
            OwnPath::SignIn | OwnPath::SignOut => true,
            OwnPath::McpRegistration | OwnPath::Mcp(_) => self
                .locations
                .iter()
                .any(|location| location.proxy_pass_to.is_mcp()),
        };

        is_here.then_some((id, own_path))
    }

    /// Whether the path of a request names its resource in more than one way: an upstream may
    /// resolve a segment of it, or read it as a path of another location than the one it picks here.
    /// The rules the request would be held to are not the rules of what it would get, so it is
    /// answered `400` before a location is looked for.
    ///
    /// `path`: the request path as received - not decoded, without the query string.
    pub fn path_is_ambiguous(&self, path: &str) -> bool {
        if crate::types::has_ambiguous_segment(path) {
            return true;
        }

        let other_readings = crate::types::other_readings(path);

        if other_readings.is_empty() {
            return false;
        }

        let picked = self
            .locations
            .iter()
            .position(|location| crate::types::is_path_of_location(path, &location.path));

        other_readings.iter().any(|reading| {
            let picked_by_it = self.locations.iter().position(|location| {
                crate::types::is_decoded_path_of_location(reading, &location.path)
            });

            picked_by_it != picked
        })
    }

    /// Whether a request for `target` goes to a location of `type: drop`: its connection is
    /// closed without a word, as if nothing were behind it. Every pipeline asks this first, as
    /// soon as the request names its endpoint - before `cloudflare`, `request_with_header_only`,
    /// the allow-lists, mTLS, `oauth`, a sign-in and `api_keys_auth`: an answer of any of them
    /// would tell that something is here, worth breaking into.
    ///
    /// The paths of the proxy's own OAuth server, on an endpoint with `oauth:`, and of its sign-in
    /// with Google are of no location: a `drop` location of `/` does not take them.
    ///
    /// `target`: the request target as received - with its query string, if it has one.
    pub fn drops(&self, target: &str) -> bool {
        let Some(location) = self.find_location(target) else {
            return false;
        };

        if !location.proxy_pass_to.is_drop() {
            return false;
        }

        let path = match target.find(['?', '#']) {
            Some(end) => &target[..end],
            None => target,
        };

        if self.oauth.is_some() && crate::oauth::route_oauth_path(path).is_some() {
            return false;
        }

        self.own_sign_in_path(path).is_none()
    }

    /// Guards against HTTP/2 connection coalescing (and any cross-SNI
    /// `Host`/`:authority` reuse): mTLS is enforced only during the TLS
    /// handshake, which is bound to the SNI that opened the connection.
    /// `connection_cert_ca` is the `client_certificate_id` that verified the
    /// connection's client certificate (None — no certificate presented).
    /// Returns `false` when this endpoint requires a client certificate but the
    /// connection has none, OR has one verified by a DIFFERENT CA — presence
    /// alone is not enough: a certificate trusted by another vhost's CA says
    /// nothing about this endpoint's mTLS requirement. The caller answers 421
    /// so the client re-opens a dedicated connection and performs mTLS here.
    pub fn connection_satisfies_client_cert(
        &self,
        connection_cert: Option<&crate::tcp_listener::https::ClientCertificateData>,
    ) -> bool {
        client_cert_satisfies(
            self.client_certificate_id.as_ref().map(|itm| itm.as_str()),
            self.client_certificate_unlimited_expiration,
            connection_cert,
        )
    }

    /// Whether the connection's client-certificate identity (CN) is meaningful
    /// for THIS endpoint: only when the endpoint itself requires a client
    /// certificate from the same CA that verified it. A certificate presented
    /// for another vhost's handshake must not become an identity here — it
    /// would leak into `allowed_users` checks and `${CLIENT_CERT_CN}` headers
    /// for a vhost whose CA never saw that certificate. This also keeps a
    /// coalesced request's outcome identical to a dedicated-connection one
    /// (where a no-mTLS endpoint never asks for a certificate at all).
    pub fn client_cert_identity_applies(
        &self,
        connection_cert: &crate::tcp_listener::https::ClientCertificateData,
    ) -> bool {
        self.connection_satisfies_client_cert(Some(connection_cert))
            && self.client_certificate_id.is_some()
    }

    pub fn must_be_authorized<'s>(&'s self) -> Option<AuthorizationRequired<'s>> {
        match self.g_auth.as_ref() {
            Some(EndpointGoogleAuth::OfSettings(id)) => {
                return Some(AuthorizationRequired::GoogleAuth(id))
            }
            Some(EndpointGoogleAuth::OfSecureStore(id)) => {
                return Some(AuthorizationRequired::GoogleSession(id))
            }
            None => {}
        }

        if self.ssl_certificate_id.is_some() {
            return Some(AuthorizationRequired::ClientCertificate);
        }

        None
    }

    pub async fn user_is_allowed(&self, identity: &Option<HttpProxyPassIdentity>) -> bool {
        let Some(allowed_user_list_id) = self.allowed_user_list_id.as_ref() else {
            return true;
        };

        let Some(identity) = identity else {
            return false;
        };

        crate::app::APP_CTX
            .allowed_users_list
            .is_allowed(allowed_user_list_id, identity.as_str())
            .await
    }
}

/// Whether a connection's client certificate satisfies an endpoint's mTLS requirement.
///
/// `required_ca` is the endpoint's `client_certificate_ca` (None - the endpoint requires none),
/// `endpoint_unlimited_expiration` its `unlimited_expiration` flag, and `connection_cert` what the
/// TLS handshake of the connection actually verified.
fn client_cert_satisfies(
    required_ca: Option<&str>,
    endpoint_unlimited_expiration: bool,
    connection_cert: Option<&crate::tcp_listener::https::ClientCertificateData>,
) -> bool {
    let Some(required_ca) = required_ca else {
        return true;
    };

    let Some(connection_cert) = connection_cert else {
        return false;
    };

    if connection_cert.ca_id != required_ca {
        return false;
    }

    // The certificate may have been accepted past its expiry because the endpoint that opened the
    // connection declares `unlimited_expiration`. That exception belongs to the endpoint that opted
    // into it: one that enforces expiry must not inherit it over a coalesced or reused connection -
    // and the two can differ while a targeted reload has applied a settings change to only one.
    if connection_cert.accepted_outside_validity && !endpoint_unlimited_expiration {
        return false;
    }

    true
}

#[cfg(test)]
mod client_cert_guard_tests {
    use super::client_cert_satisfies;
    use crate::tcp_listener::https::ClientCertificateData;

    fn cert(ca_id: &str, accepted_outside_validity: bool) -> ClientCertificateData {
        ClientCertificateData {
            cn: "client".to_string(),
            serial: "1".to_string(),
            ca_id: ca_id.to_string(),
            accepted_outside_validity,
        }
    }

    #[test]
    fn endpoint_without_mtls_accepts_anything() {
        assert!(client_cert_satisfies(None, false, None));
        assert!(client_cert_satisfies(
            None,
            false,
            Some(&cert("other", true))
        ));
    }

    #[test]
    fn a_certificate_is_required_and_must_come_from_this_ca() {
        assert!(client_cert_satisfies(
            Some("partner"),
            false,
            Some(&cert("partner", false))
        ));
        assert!(!client_cert_satisfies(Some("partner"), false, None));
        assert!(!client_cert_satisfies(
            Some("partner"),
            false,
            Some(&cert("other", false))
        ));
    }

    #[test]
    fn an_expired_certificate_does_not_travel_to_an_endpoint_that_enforces_expiry() {
        // Accepted at an endpoint declaring unlimited_expiration, then reused (h2 coalescing or a
        // keep-alive request for another Host) for an endpoint that does not declare it.
        assert!(client_cert_satisfies(
            Some("partner"),
            true,
            Some(&cert("partner", true))
        ));
        assert!(!client_cert_satisfies(
            Some("partner"),
            false,
            Some(&cert("partner", true))
        ));
    }
}

#[cfg(test)]
mod drop_tests {
    use crate::{
        configurations::{EndpointGoogleAuth, EndpointHttpHostString, ListenHttpEndpointType},
        settings::HostSettings,
        settings_compiled::SettingsCompiled,
    };

    async fn endpoint() -> super::HttpEndpointInfo {
        endpoint_with("http").await
    }

    /// `type_of_api`: of the location `/api`.
    async fn endpoint_with(type_of_api: &str) -> super::HttpEndpointInfo {
        let host_settings: HostSettings = serde_yaml::from_str(
            [
                "endpoint:",
                "  type: http",
                "locations:",
                "- path: /api",
                &format!("  type: {type_of_api}"),
                "  proxy_pass_to: http://127.0.0.1:9000",
                "- path: /",
                "  type: drop",
            ]
            .join("\n")
            .as_str(),
        )
        .unwrap();

        crate::scripts::compile_http_configuration(
            &SettingsCompiled::default(),
            EndpointHttpHostString::new("localhost:8000".to_string()).unwrap(),
            &host_settings,
            ListenHttpEndpointType::Http1,
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn a_request_of_a_drop_location_is_dropped_and_no_other() {
        let endpoint = endpoint().await;

        assert!(endpoint.drops("/"));
        assert!(endpoint.drops("/.env?x=1"));
        assert!(endpoint.drops("/oauth/token"), "no oauth: nothing of it");

        assert!(!endpoint.drops("/api"));
        assert!(!endpoint.drops("/api/v1?drop=/"));
    }

    /// The paths of the proxy's own OAuth server are of no location: a drop location of `/` does
    /// not take them - the clients of the endpoint's other locations sign in through them.
    #[tokio::test]
    async fn the_paths_of_the_oauth_server_are_not_dropped() {
        let mut endpoint = endpoint().await;
        endpoint.oauth = Some("mcp_oauth".to_string());

        for path in [
            "/.well-known/oauth-authorization-server",
            "/.well-known/oauth-protected-resource/api",
            "/.well-known/openid-configuration",
            "/oauth/authorize?client_id=x",
            "/oauth/token",
        ] {
            assert!(!endpoint.drops(path), "{path}");
        }

        assert!(endpoint.drops("/"));
        assert!(endpoint.drops("/oauth/tokens"));
        assert!(endpoint.drops("/.well-known/oauth-authorization-server-evil"));
    }

    /// Nor are the ones of the sign-in with Google. What an MCP client signs in through is there
    /// only when there is an MCP server.
    #[tokio::test]
    async fn the_paths_of_the_sign_in_are_not_dropped() {
        const OF_BROWSERS: [&str; 2] = ["/authorized?code=1&state=2", "/logout"];
        const OF_MCP_CLIENTS: [&str; 5] = [
            "/.well-known/oauth-authorization-server",
            "/.well-known/oauth-protected-resource/api",
            "/claude/auth?client_id=x",
            "/claude/auth/token",
            "/claude/auth/register",
        ];

        let of_settings = EndpointGoogleAuth::OfSettings("office".to_string());
        let of_secure_store = EndpointGoogleAuth::OfSecureStore("office".to_string());

        for (g_auth, type_of_api, of_browsers, of_mcp_clients) in [
            (None, "mcp", true, true),
            (Some(of_settings), "mcp", true, true),
            (Some(of_secure_store.clone()), "http", false, true),
            (Some(of_secure_store.clone()), "mcp", false, false),
            (Some(of_secure_store), "mcp-h2", false, false),
        ] {
            let mut endpoint = endpoint_with(type_of_api).await;
            endpoint.g_auth = g_auth;

            for (paths, dropped) in [
                (&OF_BROWSERS[..], of_browsers),
                (&OF_MCP_CLIENTS[..], of_mcp_clients),
            ] {
                for path in paths {
                    assert_eq!(
                        endpoint.drops(path),
                        dropped,
                        "{path} {type_of_api} {:?}",
                        endpoint.g_auth
                    );
                }
            }

            assert!(endpoint.drops("/"));
            assert!(endpoint.drops("/claude"));
            assert!(!endpoint.drops("/api"));
        }
    }
}
