use std::collections::HashMap;
use std::sync::Arc;

use parking_lot::Mutex;

use crate::configurations::HttpListenPortConfiguration;
use crate::http_proxy_pass::HttpProxyPass;

/// So many hosts of a connection keep their `HttpProxyPass`. An endpoint without a name serves any
/// `:authority` a client makes up; the requests of the hosts past these are served as well, each by
/// an `HttpProxyPass` of its own.
const MAX_HOSTS: usize = 100;

/// Per-connection state shared by the two hyper request handlers (`http.rs` for
/// an `http2` endpoint, `https.rs` for `https2`): the port configuration this
/// connection serves, plus the `HttpProxyPass` built lazily for each request
/// `Host`.
///
/// The two live together because they are invalidated together. A connection is
/// accepted with a snapshot of the port configuration, and an h2 connection
/// (every MCP client keeps one open for hours) would otherwise keep serving that
/// snapshot for its whole life — a `reload_settings` would not reach it, so a
/// changed `api_keys_auth`, upstream or header rule would apply only to clients
/// that happened to reconnect.
pub struct LiveEndpointCache {
    served: Mutex<Served>,
}

/// Under one lock: the requests of an h2 connection run side by side, and none of them may see - or
/// leave behind - one part of it without the others.
struct Served {
    config: Arc<HttpListenPortConfiguration>,
    /// `AppConfiguration::generation` as of `config`.
    generation: u64,
    /// Each built from `config`.
    proxy_passes: HashMap<String, Arc<HttpProxyPass>>,
}

impl LiveEndpointCache {
    pub fn new(listen_port_config: Arc<HttpListenPortConfiguration>) -> Self {
        Self {
            served: Mutex::new(Served {
                config: listen_port_config,
                generation: crate::app::APP_CTX.current_configuration.generation(),
                proxy_passes: HashMap::new(),
            }),
        }
    }

    /// The port configuration to serve this request with, after picking up a
    /// settings reload if one happened since the last request on this
    /// connection. When the configuration was replaced, the per-`Host`
    /// `HttpProxyPass` cache is dropped so the next lookup rebuilds it from the
    /// new endpoint info (new locations, new `api_keys_auth`).
    pub async fn load_current(&self) -> Arc<HttpListenPortConfiguration> {
        let (current, seen_generation) = {
            let served = self.served.lock();
            (served.config.clone(), served.generation)
        };

        let (generation, replaced) = crate::app::APP_CTX
            .current_configuration
            .pick_up_reload(&current.listen_host, &current, seen_generation)
            .await;

        if generation == seen_generation {
            return current;
        }

        let mut served = self.served.lock();

        // Another request may have picked up this reload meanwhile, or a later one.
        if generation > served.generation {
            served.generation = generation;

            if let Some(replaced) = replaced {
                served.config = replaced;

                // Dropped, NOT disposed: `HttpProxyPass::dispose` empties its `inner`,
                // which would fail an in-flight request of this connection at its
                // response-header step. Letting the Arc die with its last request is
                // what makes the swap invisible.
                served.proxy_passes.clear();
            }
        }

        served.config.clone()
    }

    pub fn get(&self, host_key: &str) -> Option<Arc<HttpProxyPass>> {
        self.served.lock().proxy_passes.get(host_key).cloned()
    }

    /// Publishes `proxy_pass` for `host_key`, unless another task built one for
    /// the same host meanwhile — then that one is returned, so a connection
    /// keeps a single `HttpProxyPass` per `Host`.
    ///
    /// `config`: the one `proxy_pass` is built from. When a reload replaced it
    /// meanwhile, `proxy_pass` serves the request it was built for and no other.
    pub fn insert_or_get_existing(
        &self,
        config: &Arc<HttpListenPortConfiguration>,
        host_key: String,
        proxy_pass: Arc<HttpProxyPass>,
    ) -> Arc<HttpProxyPass> {
        let mut served = self.served.lock();

        if !Arc::ptr_eq(&served.config, config) {
            return proxy_pass;
        }

        if let Some(existing) = served.proxy_passes.get(&host_key) {
            return existing.clone();
        }

        if served.proxy_passes.len() < MAX_HOSTS {
            served.proxy_passes.insert(host_key, proxy_pass.clone());
        }

        proxy_pass
    }

    /// Connection teardown: here disposing IS correct — there is no further
    /// request to break.
    pub async fn dispose(&self) {
        let proxy_passes = std::mem::take(&mut self.served.lock().proxy_passes);

        for proxy_pass in proxy_passes.into_values() {
            proxy_pass.dispose().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        configurations::{
            EndpointHttpHostString, HttpEndpointInfo, ListenConfiguration, ListenHttpEndpointType,
        },
        http_proxy_pass::HttpListenPortInfo,
        settings::HostSettings,
        settings_compiled::SettingsCompiled,
    };

    /// A port with one endpoint, as a load of the settings makes it.
    async fn port_config(port: u16) -> Arc<HttpListenPortConfiguration> {
        let host_settings: HostSettings = my_settings_reader::serde_yaml::from_str(
            "endpoint:\n  type: http2\nlocations:\n- path: /\n  type: drop\n",
        )
        .unwrap();

        let endpoint = crate::scripts::compile_http_configuration(
            &SettingsCompiled::default(),
            EndpointHttpHostString::new(port.to_string()).unwrap(),
            &host_settings,
            ListenHttpEndpointType::Http2,
        )
        .await
        .unwrap();

        Arc::new(HttpListenPortConfiguration {
            endpoints: vec![Arc::new(endpoint)],
            listen_endpoint_type: ListenHttpEndpointType::Http2,
            listen_host: std::net::SocketAddr::from(([127, 0, 0, 1], port)).into(),
        })
    }

    async fn publish(port: u16, config: &Arc<HttpListenPortConfiguration>) {
        crate::app::APP_CTX
            .current_configuration
            .write(|inner| {
                inner
                    .listen_tcp_endpoints
                    .insert(port, ListenConfiguration::Http(config.clone()));
            })
            .await;
    }

    async fn proxy_pass_of(config: &HttpListenPortConfiguration) -> Arc<HttpProxyPass> {
        let endpoint: Arc<HttpEndpointInfo> = config.endpoints[0].clone();
        let port_info = HttpListenPortInfo {
            endpoint_type: endpoint.listen_endpoint_type,
        };

        Arc::new(HttpProxyPass::new(endpoint, port_info, None).await)
    }

    /// A request which took the configuration before a reload, and built its `HttpProxyPass` after
    /// another request of the connection picked the reload up, leaves no old rules behind.
    #[tokio::test]
    async fn what_is_built_from_replaced_settings_serves_no_other_request() {
        let port = crate::test_ports::free_port().await;
        let before = port_config(port).await;
        publish(port, &before).await;

        let cache = LiveEndpointCache::new(before.clone());
        let taken = cache.load_current().await;
        assert!(Arc::ptr_eq(&taken, &before));

        let after = port_config(port).await;
        publish(port, &after).await;
        assert!(Arc::ptr_eq(&cache.load_current().await, &after));

        let old = proxy_pass_of(&taken).await;
        let served_by = cache.insert_or_get_existing(&taken, "host".to_string(), old.clone());
        assert!(Arc::ptr_eq(&served_by, &old));
        assert!(cache.get("host").is_none());

        let new = proxy_pass_of(&after).await;
        cache.insert_or_get_existing(&after, "host".to_string(), new.clone());
        assert!(Arc::ptr_eq(&cache.get("host").unwrap(), &new));
    }

    #[tokio::test]
    async fn a_connection_keeps_so_many_hosts_and_no_more() {
        let config = port_config(crate::test_ports::free_port().await).await;
        let cache = LiveEndpointCache::new(config.clone());
        let proxy_pass = proxy_pass_of(&config).await;

        for host in 0..MAX_HOSTS + 10 {
            cache.insert_or_get_existing(&config, host.to_string(), proxy_pass.clone());
        }

        assert_eq!(cache.served.lock().proxy_passes.len(), MAX_HOSTS);
        assert!(cache.get("0").is_some());
    }
}
