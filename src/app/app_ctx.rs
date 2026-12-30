use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicBool, AtomicI64, Ordering},
        Arc,
    },
};

use super::*;
use my_ssh::SshAsyncChannel;
use my_tls::tokio_rustls::client::TlsStream;
use my_tls::tokio_rustls::rustls::sign::CertifiedKey;
use rust_extensions::AppStates;
use tokio::{net::TcpStream, sync::Mutex};

use crate::{
    configurations::*,
    http2_client_pool::Http2ClientPool,
    http_client_connectors::*,
    http_client_pool::HttpClientPool,
    settings::ConnectionsSettingsModel,
    settings_compiled::SettingsCompiled,
    ssl::CertificatesCache,
    tcp_gateway::{
        client::{TcpGatewayClient, TcpGatewayClientParams},
        forwarded_connection::TcpGatewayProxyForwardStream,
        server::{GatewayServerKeys, TcpGatewayServer, TcpGatewayServerParams},
        TcpGatewayConnection,
    },
    types::ControlPortAddress,
    upstream_h1_pool::H1PoolRegistry,
    upstream_h2_pool::H2PoolRegistry,
};

use super::{ActiveListenPorts, CertPassKeys, Metrics, Prometheus};

pub const APP_NAME: &str = env!("CARGO_PKG_NAME");
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

// Tests start from empty settings rather than the `~/.my-reverse-proxy` of
// whoever runs them, and build the endpoints they need themselves.
// The control port is one of the tests: the default one may be the one of a proxy which runs here.
#[cfg(test)]
pub static APP_CTX: std::sync::LazyLock<AppContext> = std::sync::LazyLock::new(|| {
    let global_settings = format!("http_control_port: {}", crate::test_ports::control_port());

    AppContext::new(SettingsCompiled {
        global_settings: Some(serde_yaml::from_str(&global_settings).unwrap()),
        ..Default::default()
    })
    .unwrap()
});

// The proxy has built it from the settings file in `build_app_ctx`.
#[cfg(not(test))]
pub static APP_CTX: std::sync::LazyLock<AppContext> = std::sync::LazyLock::new(|| {
    BUILT_APP_CTX
        .lock()
        .unwrap()
        .take()
        .expect("APP_CTX is used before build_app_ctx has built it")
});

static BUILT_APP_CTX: std::sync::Mutex<Option<AppContext>> = std::sync::Mutex::new(None);

/// Builds `APP_CTX` from the settings file, before anything uses it. A settings error - a value
/// which does not parse, a key file which is not there, a gateway port which is taken - comes
/// back as an error for the startup to report, where in the initializer of `APP_CTX` it could
/// only panic, and a panic aborts an installed Windows service.
///
/// The lock is held while the context is built: `AppContext::new` spawns the gateway loops, and
/// one which touches `APP_CTX` before the context is in place waits for it here.
pub fn build_app_ctx() -> Result<(), String> {
    let settings_model = SettingsCompiled::load_settings_block()?;

    let mut built = BUILT_APP_CTX.lock().unwrap();
    *built = Some(AppContext::new(settings_model)?);
    drop(built);

    std::sync::LazyLock::force(&APP_CTX);

    Ok(())
}

pub struct AppContext {
    pub http_over_ssh_clients_pool: HttpClientPool<SshAsyncChannel, HttpOverSshConnector>,

    pub http2_over_ssh_clients_pool: Http2ClientPool<SshAsyncChannel, HttpOverSshConnector>,

    pub http_over_gateway_clients_pool:
        HttpClientPool<TcpGatewayProxyForwardStream, HttpOverGatewayConnector>,

    pub http2_over_gateway_clients_pool:
        Http2ClientPool<TcpGatewayProxyForwardStream, HttpOverGatewayConnector>,

    pub h2_tcp_pools: H2PoolRegistry<TcpStream, HttpConnector>,
    pub h2_tls_pools: H2PoolRegistry<TlsStream<TcpStream>, HttpTlsConnector>,
    #[cfg(unix)]
    pub h2_uds_pools: H2PoolRegistry<tokio::net::UnixStream, UnixSocketHttpConnector>,

    pub h1_tcp_pools: H1PoolRegistry<TcpStream, HttpConnector>,
    pub h1_tls_pools: H1PoolRegistry<TlsStream<TcpStream>, HttpTlsConnector>,
    #[cfg(unix)]
    pub h1_uds_pools: H1PoolRegistry<tokio::net::UnixStream, UnixSocketHttpConnector>,

    id: AtomicI64,
    pub connection_settings: ConnectionsSettingsModel,
    pub default_h2_livness_url: Option<String>,
    pub pool_supervisor_interval: std::time::Duration,

    /// Snapshot of the last compiled settings that were actually applied to the
    /// running proxy (set at the end of `load_everything_from_settings`). Lets us
    /// expose the applied configuration without recompiling the files from disk.
    pub applied_settings: arc_swap::ArcSwapOption<SettingsCompiled>,

    /// Held while settings are put into the live configuration - by a reload of the settings
    /// files, of one of their ports, or by a read of the urls of `real_time_configurations`. Each
    /// of them reads what the other one applied, so one is never in the middle of the other.
    pub settings_apply_lock: Mutex<()>,

    /// What each url of `real_time_configurations` answered last.
    pub real_time_configurations: RealTimeConfigurations,

    /// The keys requests to a location guarded by `api_keys_auth` are checked against.
    pub api_keys: crate::api_keys::ApiKeysStore,

    /// What the sign-ins of `google_auth` are sealed with.
    pub sign_in_key: crate::google_auth::SignInKey,
    pub current_configuration: AppConfiguration,
    pub states: Arc<AppStates>,

    pub show_error_description: AtomicBool,
    pub prometheus: Arc<Prometheus>,
    pub metrics: Metrics,
    pub proxy_logs: ProxyLogs,
    pub debug_flags: DebugFlags,
    /// `global_settings.debug_ip`. Filled by `load_everything_from_settings`, so
    /// it follows every settings reload.
    pub debug_ip: DebugIpList,
    pub active_listen_ports: Mutex<ActiveListenPorts>,

    pub ssh_config_list: SshConfigList,

    pub allowed_users_list: AllowedUsersList,

    /// Whose the addresses of the ip lists are.
    pub ip_list_users: IpListUsers,

    pub ssl_certificates_cache: CertificatesCache,

    pub ssh_cert_pass_keys: CertPassKeys,

    /// The gateway server of the settings, or the one of the secure store.
    pub gateway_server: GatewayServerSlot,
    /// The gateway clients of the settings, and those of the connections of the secure store.
    pub gateway_clients: GatewayClients,
    /// The connections to the control port which the gateways have opened for their other ends.
    pub gateway_callers: GatewayCallers,
    /// Where the control port listens. Bound once, at startup.
    pub control_port: ControlPortAddress,
    /// `global_settings.http_control_hosts`: the names the control port is reached under. Read
    /// once, at startup.
    pub http_control_names: crate::http_server::ControlPortNames,
    /// `header_read_timeout` of `global_settings`, for the control port: my-http-server times the
    /// head of an http/1.1 request with it (it is no endpoint, so only the global level applies).
    pub http_control_header_read_timeout: std::time::Duration,

    /// Every ssh session of the proxy is made here, the key of its server checked as
    /// `global_settings.ssh_known_hosts` says.
    pub ssh_sessions_pool: SshSessionsPool,

    pub self_signed_cert: Arc<CertifiedKey>,

    /// The session cache and the ticket keys every https endpoint without a client certificate
    /// resumes TLS sessions from. Made once: a config built per connection would start empty.
    pub tls_session_resumption: crate::tcp_listener::https::TlsSessionResumption,

    pub rps: Arc<RpsAccumulator>,
    /// `track_metrics_by_all_domains`: the names which have metrics of their own.
    pub metric_domains: MetricDomains,

    pub ip_blocklist: IpBlocklist,

    /// The client connections held at once: `max_connections`, `max_connections_per_ip`.
    pub connection_limits: ConnectionLimits,

    /// `access_log`: a line for every request answered. Started by the settings load.
    pub access_log: crate::access_log::AccessLog,

    pub traffic: TrafficAccumulator,

    pub resolved_domain_ips: ResolvedDomainIps,

    /// The networks Cloudflare connects to origins from: who a `cloudflare: true` endpoint takes
    /// connections from, and whose requests an endpoint without `cloudflare:` serves by the rules
    /// of Cloudflare. See [`crate::cloudflare`].
    pub cloudflare_ip_ranges: crate::cloudflare::CloudflareIpRanges,

    /// Every connection closed by the rules of Cloudflare, and every Cloudflare server which
    /// reached a `cloudflare: false` endpoint - written to `$HOME/logs`.
    pub cloudflare_deviations: crate::cloudflare::DeviationJournal,

    /// Whether `POST /api/initialize` has opened the secure store, and the network keys the data
    /// read from services is decrypted with. See [`crate::secure`].
    pub secure: crate::secure::SecureState,

    /// While it is open, the MCP tools which change the proxy work - for the address it was
    /// opened from.
    pub mcp_admin_mode: McpAdminMode,

    /// Where the requests of each MCP session come from.
    pub mcp_session_callers: McpSessionCallers,
}

impl AppContext {
    pub fn new(settings_model: SettingsCompiled) -> Result<Self, String> {
        let control_port = ControlPortAddress {
            addr: settings_model.get_http_control_addr()?,
            unix_socket: settings_model.get_control_unix_socket()?,
        };
        let http_control_names = settings_model.get_http_control_names()?;
        let http_control_header_read_timeout = settings_model
            .get_global_timeouts()
            .resolve()
            .client
            .header_read_timeout;
        let connection_settings = settings_model.get_connections_settings();
        let default_h2_livness_url = settings_model.get_default_h2_livness_url();
        let pool_supervisor_interval = settings_model.get_pool_supervisor_interval();

        let sign_in_key = crate::google_auth::SignInKey::new(
            settings_model.get_session_key().map(|key| key.as_str()),
        );

        // Before the gateway server and clients: the server lets in the keys the store
        // authorizes, and a client which names a private key of the store takes it from here at
        // every connect.
        let secure = crate::secure::SecureState::new();

        let gateway_server = if let Some(gateway_server_settings) =
            settings_model.get_gateway_server()
        {
            let authorized_keys = gateway_server_settings.load_authorized_keys()?;
            let allowed_ip = gateway_server_settings.get_allowed_ip_list()?;
            // A port which can not be bound ends the startup, as the keys above do: a
            // proxy with no gateway listener must not come up.
            Some(TcpGatewayServer::new(TcpGatewayServerParams {
                listen: format!("0.0.0.0:{}", gateway_server_settings.port),
                authorized_keys: GatewayServerKeys::new(
                    authorized_keys,
                    secure.gateway_authorized_keys.clone(),
                ),
                signing_key: gateway_server_settings
                    .get_signing_key(&settings_model.ssh, &secure.private_keys)?,
                allowed_ip,
                debug: gateway_server_settings.is_debug(),
            })?)
        } else {
            None
        };

        let mut gateway_clients = HashMap::new();

        let ssh_registry = &settings_model.ssh;
        for (id, client_settings) in settings_model.gateway_clients.iter() {
            let signing_key =
                client_settings.get_signing_key(id.as_str(), ssh_registry, &secure.private_keys)?;
            let client = TcpGatewayClient::new(TcpGatewayClientParams {
                id: id.to_string(),
                remote_endpoint: client_settings.remote_host.to_string(),
                signing_key,
                server_public_key: client_settings.get_server_public_key(id.as_str())?,
                compression: client_settings.get_compression(id.as_str())?,
                allow_incoming_forward_connections: client_settings
                    .get_allow_incoming_forward_connections(),
                connect_timeout: client_settings.get_connect_timeout(),
                debug: client_settings.is_debug(),
                sync_ssl_certificates: client_settings.get_sync_ssl_certificates(),
            });

            gateway_clients.insert(id.clone(), client);
        }

        let ip_blocklist = IpBlocklist::new();
        ip_blocklist.set_white_list(settings_model.get_ip_blocklist_white_list());

        Ok(Self {
            id: AtomicI64::new(0),
            connection_settings,
            default_h2_livness_url,
            pool_supervisor_interval,
            applied_settings: arc_swap::ArcSwapOption::empty(),
            settings_apply_lock: Mutex::new(()),
            real_time_configurations: RealTimeConfigurations::new(),
            api_keys: crate::api_keys::ApiKeysStore::new(),
            // saved_client_certs: SavedClientCert::new(),
            sign_in_key,
            current_configuration: AppConfiguration::new(),
            states: Arc::new(AppStates::create_initialized()),
            prometheus: Arc::new(Prometheus::new()),
            ssl_certificates_cache: CertificatesCache::new(),
            //local_port_allocator: LocalPortAllocator::new(),
            //ssh_to_http_port_forward_pool: SshToHttpPortForwardPool::new(),
            show_error_description: AtomicBool::new(
                settings_model.get_show_error_description_on_error_page(),
            ),
            metrics: Metrics::new(),
            proxy_logs: ProxyLogs::new(),
            debug_flags: DebugFlags::new(),
            debug_ip: DebugIpList::new(),
            active_listen_ports: Mutex::new(ActiveListenPorts::new()),
            ssh_config_list: SshConfigList::new(),
            allowed_users_list: AllowedUsersList::new(),
            ip_list_users: IpListUsers::new(),
            ssh_cert_pass_keys: CertPassKeys::new(),
            http_over_ssh_clients_pool: HttpClientPool::new(),

            http2_over_ssh_clients_pool: Http2ClientPool::new(),
            http_over_gateway_clients_pool: HttpClientPool::new(),
            http2_over_gateway_clients_pool: Http2ClientPool::new(),
            h2_tcp_pools: H2PoolRegistry::new(),
            h2_tls_pools: H2PoolRegistry::new(),
            #[cfg(unix)]
            h2_uds_pools: H2PoolRegistry::new(),
            h1_tcp_pools: H1PoolRegistry::new(),
            h1_tls_pools: H1PoolRegistry::new(),
            #[cfg(unix)]
            h1_uds_pools: H1PoolRegistry::new(),
            gateway_server: GatewayServerSlot::new(gateway_server),
            gateway_clients: GatewayClients::new(gateway_clients),
            gateway_callers: GatewayCallers::new(),
            control_port,
            http_control_names,
            http_control_header_read_timeout,
            ssh_sessions_pool: SshSessionsPool::new(settings_model.get_ssh_host_key_check()?),
            self_signed_cert: Arc::new(crate::self_signed_cert::generate(
                crate::self_signed_cert::SELF_SIGNED_CERT_NAME.to_string(),
            )?),
            tls_session_resumption: crate::tcp_listener::https::TlsSessionResumption::new(),
            rps: Arc::new(RpsAccumulator::new()),
            metric_domains: MetricDomains::new(),
            ip_blocklist,
            connection_limits: ConnectionLimits::new(settings_model.get_connection_limits()?),
            access_log: crate::access_log::AccessLog::new(),
            traffic: TrafficAccumulator::new(),
            resolved_domain_ips: ResolvedDomainIps::new(),
            cloudflare_ip_ranges: crate::cloudflare::CloudflareIpRanges::new(),
            cloudflare_deviations: crate::cloudflare::DeviationJournal::new(),
            secure,
            mcp_admin_mode: McpAdminMode::new(),
            mcp_session_callers: McpSessionCallers::new(),
        })
    }

    pub fn get_next_id(&self) -> i64 {
        self.id.fetch_add(1, Ordering::SeqCst)
    }

    pub fn get_gateway_by_id_with_next_connection_id(
        &self,
        gateway_id: &str,
    ) -> Option<(Arc<TcpGatewayConnection>, u32)> {
        if let Some(server_gateway) = self.gateway_server.get() {
            if let Some(result) = server_gateway.get_gateway_connection(gateway_id) {
                return Some((result, server_gateway.get_next_connection_id()));
            }
        }

        let gateway_client = self.gateway_clients.get(gateway_id)?;

        let result = gateway_client.get_gateway_connection(gateway_id)?;

        Some((result, gateway_client.get_next_connection_id()))
    }

    pub fn get_gateway_by_id(&self, gateway_id: &str) -> Option<Arc<TcpGatewayConnection>> {
        if let Some(server_gateway) = self.gateway_server.get() {
            if let Some(result) = server_gateway.get_gateway_connection(gateway_id) {
                return Some(result);
            }
        }

        let gateway_client = self.gateway_clients.get(gateway_id)?;

        gateway_client.get_gateway_connection(gateway_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A setting which does not hold is returned, for the startup to report - not a panic, which
    /// would abort an installed Windows service.
    #[test]
    fn a_settings_error_is_returned() {
        let settings = SettingsCompiled {
            global_settings: Some(serde_yaml::from_str("http_control_ip: not-an-ip").unwrap()),
            ..Default::default()
        };
        let Err(err) = AppContext::new(settings) else {
            panic!("a context was built with http_control_ip: not-an-ip");
        };
        assert!(err.contains("not-an-ip"), "{err}");

        let settings = SettingsCompiled {
            gateway_server: Some(
                serde_yaml::from_str("port: 1\nauthorized_keys: [/no/such/key.pub]").unwrap(),
            ),
            ..Default::default()
        };
        let Err(err) = AppContext::new(settings) else {
            panic!("a context was built with an authorized key which is not there");
        };
        assert!(err.contains("/no/such/key.pub"), "{err}");
    }
}
