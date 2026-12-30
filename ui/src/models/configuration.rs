use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};

/// Mirror of `CurrentConfigurationHttpModel` returned by
/// `GET /api/configuration/Current` in `my-reverse-proxy`. Keep field names
/// in sync with the server contract.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CurrentConfigurationModel {
    pub ports: Vec<PortConfigurationModel>,
    pub users: BTreeMap<String, Vec<String>>,
    pub ip_lists: BTreeMap<String, Vec<String>>,
    pub errors: BTreeMap<String, String>,
    pub remote_connections: HashMap<String, usize>,
    pub gateway_server: Option<GatewayServerStatusModel>,
    #[serde(default)]
    pub gateway_clients: Vec<GatewayClientStatusModel>,
    #[serde(default)]
    pub ssl_certs: Vec<SslCertificateInfoModel>,
    #[serde(default)]
    pub signed_in_users: Vec<SignedInUserModel>,
}

/// Mirror of `SignedInUserHttpModel` — somebody who is let in now by their sign-in with Google, or
/// because the address is theirs, and where from. They come by the users in order.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SignedInUserModel {
    pub google_auth: String,
    /// An email, or the name an ip list gives to the user of the address.
    pub user: String,
    pub ip: String,
    /// ISO-3, the name of the file with the flag.
    #[serde(default)]
    pub country: Option<String>,
    /// `None` — never from there: the address is theirs.
    #[serde(default)]
    pub signed_in: Option<String>,
    /// `None` — for as long as the address is theirs: by `ip_list`, or else by the whitelist.
    #[serde(default)]
    pub until: Option<String>,
    /// The ip list which says that the address is theirs.
    #[serde(default)]
    pub ip_list: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SslCertificateInfoModel {
    pub id: String,
    pub expires_at: String,
    pub days_left: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PortConfigurationModel {
    pub port: u16,
    /// Set for unix-socket listeners; `port` is 0 in that case.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unix_socket: Option<String>,
    #[serde(rename = "type")]
    pub r#type: String,
    pub endpoints: Vec<HttpEndpointInfoModel>,
    #[serde(default)]
    pub inbound_connections: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct HttpEndpointInfoModel {
    pub host: String,
    #[serde(rename = "type")]
    pub r#type: String,
    pub locations: Vec<HttpProxyPassLocationModel>,
    pub debug: bool,
    #[serde(default)]
    pub inbound_connections: i64,
    /// IP(s) the endpoint domain currently resolves to, shown next to the host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_list: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_user_list_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssl_cert_id: Option<String>,
    /// True when this endpoint references a real (non self-signed) SSL certificate that is not
    /// currently loaded — the endpoint listens but cuts TLS until the certificate is provided.
    #[serde(default)]
    pub ssl_cert_missing: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_cert_id: Option<String>,
    /// True when this endpoint requires a client certificate ca that is not currently loaded —
    /// the endpoint listens but cuts every TLS connection until the ca is provided.
    #[serde(default)]
    pub client_cert_missing: bool,
    /// The endpoint's client certificate ca declares `unlimited_expiration` — client certificate
    /// validity dates are not enforced here.
    #[serde(default)]
    pub client_cert_unlimited_expiration: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub g_auth: Option<String>,
    /// `cloudflare:` as the settings write it. `true` — the endpoint takes connections from
    /// Cloudflare only; `false` — no request is served by the rules of Cloudflare; not set — a
    /// request from the networks of Cloudflare is served by its rules, any other one is not.
    #[serde(default)]
    pub cloudflare: Option<bool>,
    /// `cloudflare: true`, and the networks of Cloudflare are not read yet — the endpoint takes
    /// no connection until they are.
    #[serde(default)]
    pub cloudflare_ranges_missing: bool,
    /// `request_with_header_only` — the names of the headers every request has to come with.
    /// Their values are secrets and never come here.
    #[serde(default)]
    pub request_with_header_only: Vec<String>,
    /// `api_keys_auth` of the endpoint — the set of keys every location requires in `X-Api-Key`,
    /// unless the location names its own set or `none`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_keys_auth: Option<String>,
    /// `whitelisted_country` of the endpoint, and the countries of the list (empty — nobody).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country_list: Option<String>,
    #[serde(default)]
    pub country_list_countries: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct HttpProxyPassLocationModel {
    pub path: String,
    pub to: String,
    #[serde(rename = "type")]
    pub r#type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_kind: Option<String>,
    pub location_id: i64,
    pub id_string: String,
    #[serde(default)]
    pub debug: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_alive: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_total: Option<usize>,
    /// 0 = unknown, 1 = ok, 2 = error.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_status: Option<i64>,
    /// The location has `strip_path`: its path is cut off the request before it goes upstream.
    #[serde(default)]
    pub strip_path: bool,
    /// `whitelisted_ip` of the location — on top of the endpoint's list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_list: Option<String>,
    /// `whitelisted_country` of the location — on top of the endpoint's list — and its countries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country_list: Option<String>,
    #[serde(default)]
    pub country_list_countries: Vec<String>,
    /// The set of keys a request has to carry one of in `X-Api-Key`: the location's own, or the
    /// endpoint's. `None` — open: nothing is set, or `none` is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_keys_auth: Option<String>,
}

/// Mirror of `GatewayServerStatus` — the local server-side gateway endpoint and
/// the connections currently established to it by remote gateway clients.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct GatewayServerStatusModel {
    #[serde(default)]
    pub connections: Vec<GatewayConnectionModel>,
}

/// Mirror of `GatewayClientStatus` — one configured outbound gateway link and
/// its live connection(s) to the remote gateway server.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct GatewayClientStatusModel {
    pub name: String,
    #[serde(default)]
    pub connections: Vec<GatewayConnectionModel>,
}

/// Mirror of `GatewayConnection` — a single live gateway TCP connection.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct GatewayConnectionModel {
    pub name: String,
    pub forward_connections: usize,
    pub proxy_connections: usize,
    /// Active forward / proxy connections grouped by remote target (route -> count).
    #[serde(default)]
    pub forward_routes: HashMap<String, usize>,
    #[serde(default)]
    pub proxy_routes: HashMap<String, usize>,
    pub ping_time: String,
    pub is_incoming_forward_connection_allowed: bool,
    #[serde(default)]
    pub in_history: Vec<usize>,
    #[serde(default)]
    pub out_history: Vec<usize>,
    pub timestamp: String,
}
