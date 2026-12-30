use std::{collections::HashMap, sync::Arc};

use my_http_server::macros::MyHttpObjectStructure;
use serde::*;

// Note for the optional fields below: `MyHttpObjectStructure` (0.9.0+) rejects
// `#[serde(skip_serializing_if)]`, so an absent optional is now emitted as an explicit json
// `null` instead of being left out. Consumers must read them as `Option<T>` with
// `#[serde(default)]` - ui/src/models/configuration.rs already does.

use crate::configurations::*;
use crate::upstream_status::UpstreamStatus;

use super::*;

#[derive(MyHttpObjectStructure, Serialize)]
pub struct CurrentConfigurationHttpModel {
    pub ports: Vec<PortConfigurationHttpModel>,
    // `HashMap`, not `BTreeMap`: since my-http-server 0.9.0 the `MyHttpObjectStructure` derive
    // always emits a my-json `JsonValueWriter` impl (it is what serializes the model when it is
    // used as a *request* body), and my-json implements that trait for `HashMap<String, V>` only -
    // a `BTreeMap` field simply does not compile. The response itself is still written by
    // serde_json; the ui restores a stable order by reading these back into a `BTreeMap`.
    pub users: HashMap<String, Vec<String>>,
    pub ip_lists: HashMap<String, Vec<String>>,
    /// The ids of `ip_lists` which are remote: a url of `real_time_configurations` gives them -
    /// their entries, or some of them - by their ids in order. Emptied after a url failed
    /// `FAILED_READS_BEFORE_IP_LISTS_ARE_EMPTIED` reads in a row, a list is still remote.
    pub remote_ip_lists: Vec<String>,
    pub errors: HashMap<String, String>,
    pub remote_connections: HashMap<String, usize>,
    pub ssl_certs: Vec<SslCertificateInfoModel>,
    /// Who is let in now by the ways to sign in with Google of the secure store, and where from: by
    /// the emails in order. Who signs in through a `g_auth` block of the settings is not here: the
    /// proxy keeps nothing of them.
    pub signed_in_users: Vec<SignedInUserHttpModel>,
    pub gateway_server: Option<GatewayServerStatus>,
    pub gateway_clients: Vec<GatewayClientStatus>,
}

#[derive(MyHttpObjectStructure, Serialize)]
pub struct SslCertificateInfoModel {
    pub id: String,
    pub expires_at: String,
    pub days_left: i64,
}

impl CurrentConfigurationHttpModel {
    pub async fn new() -> Self {
        let (mut ports, ip_lists, errors) = crate::app::APP_CTX
            .current_configuration
            .get(|config| {
                let mut ports = Vec::new();

                for (port, listen_port_config) in &config.listen_tcp_endpoints {
                    let item = PortConfigurationHttpModel::new(*port, listen_port_config);
                    ports.push(item);
                }

                for (path, listen_config) in &config.listen_unix_socket_endpoints {
                    let item = PortConfigurationHttpModel::new_unix(path.as_str(), listen_config);
                    ports.push(item);
                }

                let ip_list = config
                    .white_list_ip_list
                    .get_all(|itm| itm.to_list_of_string());

                (ports, ip_list, config.error_configurations.clone())
            })
            .await;

        let mut users = HashMap::new();

        {
            let users_access = crate::app::APP_CTX.allowed_users_list.data.read().await;

            for (id, list) in users_access.iter() {
                users.insert(id.clone(), list.iter().cloned().collect());
            }
        }

        ports.sort_by_key(|a| a.port);

        let ssl_certs = collect_ssl_certs().await;

        // Flag every endpoint that references a real (non self-signed) certificate which is not in
        // the loaded set — these listen but cut TLS until the certificate arrives. The same holds
        // for an endpoint whose client-certificate CA has not been resolved.
        {
            let loaded_cert_ids: std::collections::HashSet<&str> =
                ssl_certs.iter().map(|cert| cert.id.as_str()).collect();

            let loaded_client_ca_ids = crate::app::APP_CTX
                .ssl_certificates_cache
                .read(|cache| cache.client_ca.get_ids())
                .await;

            let loaded_client_ca_ids: std::collections::HashSet<&str> =
                loaded_client_ca_ids.iter().map(|id| id.as_str()).collect();

            for port in ports.iter_mut() {
                for endpoint in port.endpoints.iter_mut() {
                    if let Some(cert_id) = endpoint.ssl_cert_id.as_deref() {
                        if cert_id != crate::self_signed_cert::SELF_SIGNED_CERT_NAME
                            && !loaded_cert_ids.contains(cert_id)
                        {
                            endpoint.ssl_cert_missing = true;
                        }
                    }

                    if let Some(client_cert_id) = endpoint.client_cert_id.as_deref() {
                        if !loaded_client_ca_ids.contains(client_cert_id) {
                            endpoint.client_cert_missing = true;
                        }
                    }
                }
            }
        }

        let mut remote_connections = HashMap::new();

        crate::app::APP_CTX
            .http_over_ssh_clients_pool
            .fill_connections_amount(&mut remote_connections);

        crate::app::APP_CTX
            .http2_over_ssh_clients_pool
            .fill_connections_amount(&mut remote_connections);

        crate::app::APP_CTX
            .http_over_gateway_clients_pool
            .fill_connections_amount(&mut remote_connections);

        crate::app::APP_CTX
            .http2_over_gateway_clients_pool
            .fill_connections_amount(&mut remote_connections);

        for (name, ready, _total) in crate::app::APP_CTX.h1_tcp_pools.snapshot() {
            remote_connections.insert(name, ready);
        }
        for (name, ready, _total) in crate::app::APP_CTX.h1_tls_pools.snapshot() {
            remote_connections.insert(name, ready);
        }
        #[cfg(unix)]
        for (name, ready, _total) in crate::app::APP_CTX.h1_uds_pools.snapshot() {
            remote_connections.insert(name, ready);
        }
        for (name, ready, _total) in crate::app::APP_CTX.h2_tcp_pools.snapshot() {
            remote_connections.insert(name, ready);
        }
        for (name, ready, _total) in crate::app::APP_CTX.h2_tls_pools.snapshot() {
            remote_connections.insert(name, ready);
        }
        #[cfg(unix)]
        for (name, ready, _total) in crate::app::APP_CTX.h2_uds_pools.snapshot() {
            remote_connections.insert(name, ready);
        }

        Self {
            ports,
            users,
            ip_lists: ip_lists.into_iter().collect(),
            remote_ip_lists: match crate::app::APP_CTX.applied_settings.load_full() {
                Some(settings) => remote_ip_lists(&settings),
                None => Vec::new(),
            },
            errors: errors.into_iter().collect(),
            remote_connections,
            ssl_certs,
            signed_in_users: crate::app::APP_CTX
                .secure
                .signed_in_users(&crate::app::APP_CTX.ip_list_users)
                .into_iter()
                .map(SignedInUserHttpModel::new)
                .collect(),
            gateway_server: GatewayServerStatus::new().await,
            gateway_clients: GatewayClientStatus::new().await,
        }
    }
}

/// The ids of the ip lists a url of `real_time_configurations` gives, by their ids in order.
fn remote_ip_lists(settings: &crate::settings_compiled::SettingsCompiled) -> Vec<String> {
    let mut ids: Vec<String> = settings.dynamic_ip_white_lists.keys().cloned().collect();
    ids.sort();
    ids
}

#[cfg(test)]
mod remote_ip_lists_tests {
    use std::sync::Arc;

    use crate::{settings::RealTimeConfigurationModel, settings_compiled::SettingsCompiled};

    fn answer(yaml: &str) -> Arc<RealTimeConfigurationModel> {
        Arc::new(
            RealTimeConfigurationModel::parse(yaml.as_bytes())
                .unwrap()
                .unwrap(),
        )
    }

    /// A list a url gives is remote - also when the files declare it too, and also when the url
    /// failed five reads in a row and the list is emptied: it is still declared, and lets nobody
    /// in.
    #[test]
    fn a_list_a_url_gives_is_remote() {
        let mut settings = SettingsCompiled::default();
        settings
            .ip_white_lists
            .insert("office".to_string(), vec!["10.0.0.1".to_string()]);
        settings
            .ip_white_lists
            .insert("local".to_string(), vec!["127.0.0.1".to_string()]);

        settings.set_real_time_answers(&[answer(
            "ip_white_lists:\n  office:\n  - 10.0.0.0/24\n  vpn:\n  - 10.8.0.1\n",
        )]);
        assert_eq!(super::remote_ip_lists(&settings), ["office", "vpn"]);

        // Emptied: what the url gave is gone, the list stays declared.
        settings.set_real_time_answers(&[answer("ip_white_lists:\n  office: []\n  vpn: []\n")]);
        assert_eq!(super::remote_ip_lists(&settings), ["office", "vpn"]);
        assert_eq!(settings.get_ip_white_list("vpn"), Some(Vec::new()));
        assert_eq!(
            settings.get_ip_white_list("office"),
            Some(vec!["10.0.0.1".to_string()])
        );
        assert!(!crate::types::WhiteListedIpList::new(&[]).is_whitelisted(&"10.8.0.1"));
    }
}

async fn collect_ssl_certs() -> Vec<SslCertificateInfoModel> {
    use rust_extensions::date_time::DateTimeAsMicroseconds;

    let now = DateTimeAsMicroseconds::now();
    crate::app::APP_CTX
        .ssl_certificates_cache
        .read(|cache| {
            cache
                .ssl_certs
                .get_list()
                .into_iter()
                .map(|(id, holder)| {
                    let expires = holder.ssl_cert.get_cert_info().expires;
                    let days_left = expires.duration_since(now).get_full_seconds() / 86_400;
                    SslCertificateInfoModel {
                        id,
                        expires_at: expires.to_rfc3339(),
                        days_left,
                    }
                })
                .collect()
        })
        .await
}

#[derive(MyHttpObjectStructure, Serialize)]
pub struct PortConfigurationHttpModel {
    pub port: u16,
    // Set for unix-socket listeners (host key starting with `/` or `~/`);
    // `port` is 0 in that case.
    pub unix_socket: Option<String>,
    pub r#type: String,
    pub endpoints: Vec<HttpEndpointInfoModel>,
    pub inbound_connections: i64,
}

impl PortConfigurationHttpModel {
    pub fn new(port: u16, listen_config: &ListenConfiguration) -> Self {
        let (r#type, endpoints) = build_type_and_endpoints(listen_config);

        // Live count of inbound TCP connections currently open on this port —
        // maintained by `connection_by_port.inc()/dec()` calls in the listener
        // accept paths (see `tcp_listener::http`, `http2`, `https`).
        let inbound_connections = crate::app::APP_CTX
            .metrics
            .get(|m| m.connection_by_port.get(&port)) as i64;

        Self {
            port,
            unix_socket: None,
            r#type,
            endpoints,
            inbound_connections,
        }
    }

    pub fn new_unix(path: &str, listen_config: &ListenConfiguration) -> Self {
        let (r#type, endpoints) = build_type_and_endpoints(listen_config);

        Self {
            port: 0,
            unix_socket: Some(path.to_string()),
            r#type,
            endpoints,
            // No per-port connection metric for unix sockets; per-endpoint
            // counts are still surfaced inside `endpoints`.
            inbound_connections: 0,
        }
    }
}

fn build_type_and_endpoints(
    listen_config: &ListenConfiguration,
) -> (String, Vec<HttpEndpointInfoModel>) {
    let mut endpoints = Vec::new();

    let r#type = match listen_config {
        ListenConfiguration::Http(config) => {
            for endpoint in &config.endpoints {
                endpoints.push(HttpEndpointInfoModel::from_http_endpoint(endpoint))
            }
            config.listen_endpoint_type.as_str()
        }
        ListenConfiguration::Tcp(config) => {
            endpoints.push(HttpEndpointInfoModel::from_tcp_config(config.as_ref()));
            "tcp"
        }
        ListenConfiguration::Mcp(config) => {
            for endpoint in &config.endpoints {
                endpoints.push(HttpEndpointInfoModel::from_http_endpoint(endpoint))
            }
            config.listen_endpoint_type.as_str()
        }
    };

    (r#type.to_string(), endpoints)
}

#[derive(MyHttpObjectStructure, Serialize)]
pub struct HttpEndpointInfoModel {
    pub host: String,
    #[serde(rename = "type")]
    pub r#type: String,
    pub locations: Vec<HttpProxyPassLocationModel>,
    pub debug: bool,
    pub inbound_connections: i64,
    // IP(s) the endpoint domain currently resolves to (refreshed by
    // `ResolveDomainsIpTimer`). `None` for wildcard hosts, bare IP literals and
    // domains not yet resolved.
    pub resolved_ip: Option<String>,
    pub ip_list: Option<String>,
    pub allowed_user_list_id: Option<String>,
    pub ssl_cert_id: Option<String>,
    // True when this endpoint references a real (non self-signed) SSL certificate that is NOT
    // currently loaded in the cache — the endpoint listens but cuts TLS until the cert arrives.
    pub ssl_cert_missing: bool,
    pub client_cert_id: Option<String>,
    // True when this endpoint requires a client certificate ca that is NOT currently loaded —
    // the endpoint listens but cuts every TLS connection until the ca arrives.
    pub client_cert_missing: bool,
    // True when the endpoint's client certificate ca declares `unlimited_expiration` - the
    // validity dates of client certificates are not enforced on this endpoint.
    pub client_cert_unlimited_expiration: bool,
    pub g_auth: Option<String>,
    // `cloudflare:` as the settings write it. `true`: the endpoint takes connections from
    // Cloudflare only. `false`: no request is served by the rules of Cloudflare. Not set (`null`):
    // a request from the networks of Cloudflare is served by its rules, any other one is not.
    pub cloudflare: Option<bool>,
    // `cloudflare: true`, and the networks of Cloudflare are not read yet: the endpoint takes no
    // connection until they are.
    pub cloudflare_ranges_missing: bool,
    // `load_balancer`: the addresses the load balancer in front of the endpoint connects from, as
    // the settings write them. Empty: there is none. With `cloudflare: true` it stands between
    // Cloudflare and the endpoint.
    pub load_balancer: Vec<String>,
    // `request_with_header_only`: the names of the headers every request has to come with -
    // never their values.
    pub request_with_header_only: Vec<String>,
    // `allowed_origins`: the sites besides its own whose pages may send the endpoint a `POST` or
    // open a websocket of it, as the settings write them. Empty: its own origin alone.
    pub allowed_origins: Vec<String>,
    // `api_keys_auth` of the endpoint (or of its template): the set of keys every location of it
    // requires in `X-Api-Key`, unless the location names its own set or `none`.
    pub api_keys_auth: Option<String>,
    // `whitelisted_country` of the endpoint (or of its template), and the countries of that list:
    // two-letter codes, `*` for every client - empty when the list lets nobody in.
    pub country_list: Option<String>,
    pub country_list_countries: Vec<String>,
}

impl HttpEndpointInfoModel {
    pub fn from_http_endpoint(endpoint: &HttpEndpointInfo) -> Self {
        let host_key = endpoint.host_endpoint.as_str().to_string();
        let inbound_connections = crate::app::APP_CTX
            .metrics
            .get(|m| m.connection_by_endpoint.get(&host_key))
            as i64;

        let debug = crate::app::APP_CTX.debug_flags.is_endpoint_debug(&host_key);

        let resolved_ip = endpoint
            .host_endpoint
            .get_server_name()
            .and_then(|domain| crate::app::APP_CTX.resolved_domain_ips.get_display(domain));

        let (country_list, country_list_countries) =
            country_list_of(endpoint.whitelisted_country.as_deref());

        Self {
            host: host_key,
            r#type: endpoint.listen_endpoint_type.as_str().to_string(),
            debug,
            resolved_ip,
            allowed_user_list_id: endpoint.allowed_user_list_id.clone(),
            ip_list: endpoint.whitelisted_ip_list_id.clone(),
            ssl_cert_id: endpoint
                .ssl_certificate_id
                .as_ref()
                .map(|itm| itm.as_str().to_string()),
            // Filled in a second pass in `CurrentConfigurationHttpModel::new` once the loaded
            // certificate set is known.
            ssl_cert_missing: false,
            client_cert_id: endpoint
                .client_certificate_id
                .as_ref()
                .map(|itm| itm.as_str().to_string()),
            // Same second pass as `ssl_cert_missing`.
            client_cert_missing: false,
            client_cert_unlimited_expiration: endpoint.client_certificate_unlimited_expiration,
            g_auth: endpoint
                .g_auth
                .as_ref()
                .map(|g_auth| g_auth.id().to_string()),
            cloudflare: endpoint.cloudflare.as_setting(),
            cloudflare_ranges_missing: endpoint.cloudflare
                == crate::cloudflare::CloudflareMode::Always
                && !crate::app::APP_CTX.cloudflare_ip_ranges.is_loaded(),
            load_balancer: endpoint.load_balancer.entries(),
            request_with_header_only: endpoint
                .request_with_header_only
                .names()
                .map(|name| name.to_string())
                .collect(),
            allowed_origins: endpoint.allowed_origins.as_written().to_vec(),
            api_keys_auth: endpoint.api_keys_auth.clone(),
            country_list,
            country_list_countries,
            inbound_connections,
            locations: endpoint
                .locations
                .iter()
                .map(HttpProxyPassLocationModel::new)
                .collect(),
        }
    }

    pub fn from_tcp_config(config: &TcpEndpointHostConfig) -> Self {
        let resolved_ip = config
            .host_endpoint
            .get_server_name()
            .and_then(|domain| crate::app::APP_CTX.resolved_domain_ips.get_display(domain));

        let (country_list, country_list_countries) =
            country_list_of(config.country_white_list.as_deref());

        let (location_country_list, location_country_list_countries) =
            country_list_of(config.location_country_white_list.as_deref());

        Self {
            host: config.host_endpoint.as_str().to_string(),
            r#type: "tcp".to_string(),
            debug: config.debug,
            resolved_ip,
            ip_list: config.ip_white_list_id.clone(),
            inbound_connections: 0,
            locations: vec![HttpProxyPassLocationModel {
                path: "".to_string(),
                to: config.remote_host.to_string(),
                r#type: "tcp".to_string(),
                remote_kind: Some(config.remote_host.kind_as_str().to_string()),
                location_id: 0,
                id_string: String::new(),
                debug: false,
                pool_alive: None,
                pool_total: None,
                last_status: None,
                strip_path: false,
                ip_list: config.location_ip_white_list_id.clone(),
                country_list: location_country_list,
                country_list_countries: location_country_list_countries,
                api_keys_auth: None,
            }],
            allowed_user_list_id: None,
            ssl_cert_id: None,
            ssl_cert_missing: false,
            client_cert_id: None,
            client_cert_missing: false,
            client_cert_unlimited_expiration: false,
            g_auth: None,
            cloudflare: None,
            cloudflare_ranges_missing: false,
            load_balancer: Vec::new(),
            request_with_header_only: Vec::new(),
            allowed_origins: Vec::new(),
            api_keys_auth: None,
            country_list,
            country_list_countries,
        }
    }

    /*
    pub fn from_mcp_endpoint(config: &McpEndpointHostConfig) -> Self {
        Self {
            host: config.host_endpoint.as_str().to_string(),
            r#type: "mcp".to_string(),
            debug: config.debug,
            ip_list: None,
            locations: vec![HttpProxyPassLocationModel {
                path: "".to_string(),
                to: config.remote_host.to_string(),
                r#type: "mcp".to_string(),
            }],
            allowed_user_list_id: None,
            ssl_cert_id: None,
            client_cert_id: None,
            g_auth: None,
        }
    }
     */
}

#[derive(MyHttpObjectStructure, Serialize, Debug)]
pub struct HttpProxyPassLocationModel {
    pub path: String,
    pub to: String,
    #[serde(rename = "type")]
    pub r#type: String,
    pub remote_kind: Option<String>,
    pub location_id: i64,
    pub id_string: String,
    pub debug: bool,
    pub pool_alive: Option<usize>,
    pub pool_total: Option<usize>,
    pub last_status: Option<i64>,
    // The location has `strip_path`: its path is cut off the request before it goes upstream.
    pub strip_path: bool,
    // `whitelisted_ip` of the location: applied on top of the endpoint's list.
    pub ip_list: Option<String>,
    // `whitelisted_country` of the location (on top of the endpoint's list), and its countries.
    pub country_list: Option<String>,
    pub country_list_countries: Vec<String>,
    // The set of keys a request to the location has to carry one of in `X-Api-Key`: its own
    // `api_keys_auth`, or else the endpoint's. `None`: the location is open - nothing is set, or
    // `none` is (with the endpoint's set given, `none` is what opened it).
    pub api_keys_auth: Option<String>,
}

impl HttpProxyPassLocationModel {
    pub fn new(src: &Arc<ProxyPassLocationConfig>) -> Self {
        let (pool_alive, pool_total, last_status) = match lookup_pool_state(src.id) {
            Some((a, t, s)) => (Some(a), Some(t), Some(s.as_u8() as i64)),
            None => (None, None, None),
        };

        let (country_list, country_list_countries) =
            country_list_of(src.whitelisted_country.as_deref());

        Self {
            path: src.path.to_string(),
            to: src.get_proxy_pass_to_as_string(),
            r#type: src.proxy_pass_to.get_type_as_str().to_string(),
            remote_kind: src
                .proxy_pass_to
                .remote_endpoint_kind()
                .map(|s| s.to_string()),
            location_id: src.id,
            id_string: src.id_string.clone(),
            debug: crate::app::APP_CTX.debug_flags.is_location_debug(src.id),
            pool_alive,
            pool_total,
            last_status,
            strip_path: src.strip_path,
            ip_list: src.ip_white_list_id.clone(),
            country_list,
            country_list_countries,
            api_keys_auth: src.api_keys_auth.clone(),
        }
    }
}

/// The id of a `whitelisted_country` list and its countries, as the dashboard shows them.
fn country_list_of(
    list: Option<&crate::types::CountryWhiteList>,
) -> (Option<String>, Vec<String>) {
    match list {
        Some(list) => (
            Some(list.id().to_string()),
            list.countries()
                .into_iter()
                .map(|country| country.to_string())
                .collect(),
        ),
        None => (None, Vec::new()),
    }
}

fn lookup_pool_state(location_id: i64) -> Option<(usize, usize, UpstreamStatus)> {
    let ctx = &crate::app::APP_CTX;
    if let Some(p) = ctx.h1_tcp_pools.get(location_id) {
        return Some((p.alive_count(), p.total_count(), p.last_status()));
    }
    if let Some(p) = ctx.h1_tls_pools.get(location_id) {
        return Some((p.alive_count(), p.total_count(), p.last_status()));
    }
    #[cfg(unix)]
    if let Some(p) = ctx.h1_uds_pools.get(location_id) {
        return Some((p.alive_count(), p.total_count(), p.last_status()));
    }
    if let Some(p) = ctx.h2_tcp_pools.get(location_id) {
        return Some((p.alive_count(), p.total_count(), p.last_status()));
    }
    if let Some(p) = ctx.h2_tls_pools.get(location_id) {
        return Some((p.alive_count(), p.total_count(), p.last_status()));
    }
    #[cfg(unix)]
    if let Some(p) = ctx.h2_uds_pools.get(location_id) {
        return Some((p.alive_count(), p.total_count(), p.last_status()));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{settings::HostSettings, settings_compiled::SettingsCompiled};

    #[tokio::test]
    async fn a_location_model_shows_whether_the_location_has_strip_path() {
        let host_settings: HostSettings = serde_yaml::from_str(
            [
                "endpoint:",
                "  type: http",
                "locations:",
                "- path: /stripped/",
                "  proxy_pass_to: http://127.0.0.1:9000",
                "  strip_path: true",
                "- path: /",
                "  proxy_pass_to: http://127.0.0.1:9001",
            ]
            .join("\n")
            .as_str(),
        )
        .unwrap();

        let endpoint_info = crate::scripts::compile_http_configuration(
            &SettingsCompiled::default(),
            EndpointHttpHostString::new("localhost:8000".to_string()).unwrap(),
            &host_settings,
            ListenHttpEndpointType::Http1,
        )
        .await
        .unwrap();

        let locations: Vec<_> = endpoint_info
            .locations
            .iter()
            .map(HttpProxyPassLocationModel::new)
            .collect();

        assert!(locations[0].strip_path);
        assert!(!locations[1].strip_path);

        // The field as the UI reads it.
        let json = serde_json::to_value(&locations[0]).unwrap();
        assert_eq!(json["strip_path"], serde_json::Value::Bool(true));
    }

    #[tokio::test]
    async fn the_models_show_how_the_endpoint_and_each_location_are_guarded() {
        let host_settings: HostSettings = serde_yaml::from_str(
            [
                "endpoint:",
                "  type: http",
                "  cloudflare: true",
                "  load_balancer:",
                "  - 10.0.0.2",
                "  - 10.0.0.0/29",
                "  request_with_header_only:",
                "  - X-Zone-Secret: the-zone-secret-value",
                "  api_keys_auth: dashboard_model_clients",
                "  whitelisted_country: dashboard_model_ua_de",
                "locations:",
                "- path: /health",
                "  proxy_pass_to: http://127.0.0.1:9000",
                "  api_keys_auth: none",
                "- path: /admin",
                "  proxy_pass_to: http://127.0.0.1:9001",
                "  api_keys_auth: dashboard_model_admins",
                "  whitelisted_ip: dashboard_model_office",
                "  whitelisted_country: dashboard_model_ua",
                "- path: /",
                "  proxy_pass_to: http://127.0.0.1:9002",
            ]
            .join("\n")
            .as_str(),
        )
        .unwrap();

        let settings = SettingsCompiled {
            ip_white_lists: [(
                "dashboard_model_office".to_string(),
                vec!["10.0.0.5".to_string()],
            )]
            .into(),
            country_white_lists: [
                (
                    "dashboard_model_ua_de".to_string(),
                    vec!["UKR".to_string(), "de".to_string()],
                ),
                ("dashboard_model_ua".to_string(), vec!["UA".to_string()]),
            ]
            .into(),
            ..Default::default()
        };

        let endpoint_info = crate::scripts::compile_http_configuration(
            &settings,
            EndpointHttpHostString::new("localhost:8000".to_string()).unwrap(),
            &host_settings,
            ListenHttpEndpointType::Http1,
        )
        .await
        .unwrap();

        let endpoint = HttpEndpointInfoModel::from_http_endpoint(&endpoint_info);

        assert_eq!(endpoint.cloudflare, Some(true));
        assert_eq!(endpoint.load_balancer, ["10.0.0.2", "10.0.0.0/29"]);
        assert_eq!(endpoint.request_with_header_only, vec!["x-zone-secret"]);
        assert_eq!(
            endpoint.api_keys_auth.as_deref(),
            Some("dashboard_model_clients")
        );
        assert_eq!(
            endpoint.country_list.as_deref(),
            Some("dashboard_model_ua_de")
        );
        assert_eq!(endpoint.country_list_countries, vec!["DE", "UA"]);

        let [health, admin, root] = endpoint.locations.as_slice() else {
            panic!("three locations are expected");
        };

        // `none` opened it, although the endpoint is guarded.
        assert_eq!(health.api_keys_auth, None);
        assert_eq!(health.ip_list, None);
        assert_eq!(health.country_list, None);

        assert_eq!(
            admin.api_keys_auth.as_deref(),
            Some("dashboard_model_admins")
        );
        assert_eq!(admin.ip_list.as_deref(), Some("dashboard_model_office"));
        assert_eq!(admin.country_list.as_deref(), Some("dashboard_model_ua"));
        assert_eq!(admin.country_list_countries, vec!["UA"]);

        // The endpoint's set; the endpoint's country list is not repeated on the location.
        assert_eq!(
            root.api_keys_auth.as_deref(),
            Some("dashboard_model_clients")
        );
        assert_eq!(root.country_list, None);

        // The value of the required header is a secret: the json the UI gets never has it.
        let json = serde_json::to_string(&endpoint).unwrap();
        assert!(!json.contains("the-zone-secret-value"), "{json}");
    }

    #[tokio::test]
    async fn an_endpoint_open_to_everybody_shows_no_guard() {
        let host_settings: HostSettings = serde_yaml::from_str(
            [
                "endpoint:",
                "  type: http",
                "locations:",
                "- proxy_pass_to: http://127.0.0.1:9000",
            ]
            .join("\n")
            .as_str(),
        )
        .unwrap();

        let endpoint_info = crate::scripts::compile_http_configuration(
            &SettingsCompiled::default(),
            EndpointHttpHostString::new("localhost:8000".to_string()).unwrap(),
            &host_settings,
            ListenHttpEndpointType::Http1,
        )
        .await
        .unwrap();

        let endpoint = HttpEndpointInfoModel::from_http_endpoint(&endpoint_info);

        assert_eq!(endpoint.cloudflare, None);
        assert!(endpoint.load_balancer.is_empty());
        assert!(!endpoint.cloudflare_ranges_missing);
        assert!(endpoint.request_with_header_only.is_empty());
        assert_eq!(endpoint.api_keys_auth, None);
        assert_eq!(endpoint.country_list, None);
        assert_eq!(endpoint.locations[0].api_keys_auth, None);
        assert_eq!(endpoint.locations[0].ip_list, None);
        assert_eq!(endpoint.locations[0].country_list, None);
    }
}
