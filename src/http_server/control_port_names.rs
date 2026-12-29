use std::net::Ipv4Addr;

use crate::{
    configurations::{
        AppConfigurationInner, HttpEndpointInfo, ListenConfiguration, MyReverseProxyRemoteEndpoint,
        ProxyPassToConfig,
    },
    cross_origin::Origin,
    types::ControlPortAddress,
};

/// The zones which are not in the public DNS: a name of one is of this host or of its network.
const PRIVATE_ZONES: [&str; 4] = [".localhost", ".local", ".internal", ".home.arpa"];

pub const FOREIGN_HOST: &str = "Forbidden: the control port is not known under this name. Reach it by its address, or write the name into global_settings.http_control_hosts";
pub const FOREIGN_ORIGIN: &str = "Forbidden: a request of a page of another site";

/// The names the control port is reached under, and the pages it takes requests of.
///
/// Nothing on the control port asks for a login - whoever reaches it runs the proxy -, and the
/// browser of the operator reaches it: over the loopback, in the network. A page of any site the
/// operator opens can make it send requests here, two ways, and each is told by a header which no
/// page writes itself:
///
/// - The name of that site points at the address of the control port: for the browser the two are
///   one site then, and the page reads the answers. The name is in `Host`, so `Host` has to be
///   one nobody outside points here: an address, a name with no dot (`localhost`, a container), a
///   name of a private zone (`.local`, `.internal`), a host of the settings which leads to the
///   control port, or one of `global_settings.http_control_hosts`. What comes through a gateway
///   is taken under any: the name is one of the proxy on the other end, which has let it in by it.
/// - The page calls this address as it is. `Origin` is the site of the page then: it has to be the
///   one the request came to.
///
/// A request with neither is not of a browser, and goes on.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ControlPortNames {
    /// `*` is among them.
    any: bool,
    /// Lowercase.
    names: Vec<String>,
}

impl ControlPortNames {
    /// `global_settings.http_control_hosts`: names, with no scheme and no port, or `*`.
    pub fn compile(settings: Option<&[String]>) -> Result<Self, String> {
        let mut result = Self::default();

        for entry in settings.into_iter().flatten() {
            let entry = entry.trim();

            if entry == "*" {
                result.any = true;
                continue;
            }

            // A port would be the one of `http`, had it been written.
            let name = Origin::of_request("", entry.as_bytes())
                .filter(|origin| origin.port().is_none() && !entry.contains('*'));

            let Some(name) = name else {
                return Err(format!(
                    "global_settings.http_control_hosts: '{entry}' is not a name of a host - write \
                     admin.example.com, with no scheme and no port, or * for any name"
                ));
            };

            result.names.push(name.host().to_string());
        }

        Ok(result)
    }

    /// Why a request with this `Host` and this `Origin` is refused. `is_name_of_a_front`: a proxy
    /// in front serves the control port under the name - this one, by a host of its settings, or
    /// the one on the other end of a gateway.
    pub fn refusal(
        &self,
        host: Option<&str>,
        origin: Option<&[u8]>,
        is_name_of_a_front: impl FnOnce(&str) -> bool,
    ) -> Option<&'static str> {
        if let Some(host) = host {
            let Some(host) = Origin::of_request("", host.as_bytes()) else {
                return Some(FOREIGN_HOST);
            };

            if !self.any
                && !is_private_name(host.host())
                && !self.has(host.host())
                && !is_name_of_a_front(host.host())
            {
                return Some(FOREIGN_HOST);
            }
        }

        match origin {
            Some(origin) if !self.takes_origin(origin, host) => Some(FOREIGN_ORIGIN),
            _ => None,
        }
    }

    fn takes_origin(&self, origin: &[u8], host: Option<&str>) -> bool {
        // `null` is among the ones which are not an origin: a sandboxed frame of any site.
        let Some(origin) = Origin::parse(origin) else {
            return false;
        };

        // An app which is not a page of a site: `vscode-file://vscode-app`. No page has such an
        // origin.
        if !matches!(origin.scheme(), "http" | "https") {
            return true;
        }

        // The scheme is the one of the page: the control port may be behind a TLS front.
        let own = host.and_then(|host| Origin::of_request(origin.scheme(), host.as_bytes()));

        own.as_ref() == Some(&origin) || self.has(origin.host())
    }

    fn has(&self, name: &str) -> bool {
        let name = name.strip_suffix('.').unwrap_or(name);
        self.names.iter().any(|own| own == name)
    }
}

/// `name`, lowercase, is one which nobody outside can point at this address.
fn is_private_name(name: &str) -> bool {
    let name = name.strip_suffix('.').unwrap_or(name);

    name.starts_with('[')
        || name.parse::<Ipv4Addr>().is_ok()
        || !name.contains('.')
        || PRIVATE_ZONES.iter().any(|zone| name.ends_with(zone))
}

/// Whether a host of the settings of this name - not one of `additional_hosts`, which may be the
/// names of others - has a location which leads to the control port: the proxy itself serves the
/// control port under it, after the guards of that endpoint.
pub fn is_host_which_leads_to_the_control_port(
    config: &AppConfigurationInner,
    name: &str,
    control_port: &ControlPortAddress,
) -> bool {
    let name = name.strip_suffix('.').unwrap_or(name);

    let leads_here = |endpoint: &HttpEndpointInfo| {
        endpoint.additional_host_of.is_none()
            && endpoint
                .host_endpoint
                .get_server_name()
                .is_some_and(|own| own.eq_ignore_ascii_case(name))
            && endpoint
                .locations
                .iter()
                .any(|location| is_control_port(&location.proxy_pass_to, control_port))
    };

    config
        .listen_tcp_endpoints
        .values()
        .any(|listen| match listen {
            ListenConfiguration::Http(port) | ListenConfiguration::Mcp(port) => {
                port.endpoints.iter().any(|endpoint| leads_here(endpoint))
            }
            ListenConfiguration::Tcp(_) => false,
        })
}

fn is_control_port(proxy_pass_to: &ProxyPassToConfig, control_port: &ControlPortAddress) -> bool {
    let upstream = match proxy_pass_to {
        ProxyPassToConfig::Http1(upstream)
        | ProxyPassToConfig::Http2(upstream)
        | ProxyPassToConfig::McpHttp1(upstream)
        | ProxyPassToConfig::McpHttp2(upstream) => upstream,
        #[cfg(unix)]
        ProxyPassToConfig::UnixHttp1(upstream) | ProxyPassToConfig::UnixHttp2(upstream) => upstream,
        ProxyPassToConfig::FilesPath(_)
        | ProxyPassToConfig::Static(_)
        | ProxyPassToConfig::Drop
        | ProxyPassToConfig::DynamicProxy(_) => return false,
    };

    // Over ssh or through a gateway: the port of another machine.
    let MyReverseProxyRemoteEndpoint::Direct { remote_host } = &upstream.remote_host else {
        return false;
    };

    // Its address may be written many ways - `localhost`, a name of the container: the port tells.
    if remote_host.get_port() == Some(control_port.addr.port()) {
        return true;
    }

    control_port.unix_socket.as_deref().is_some_and(|socket| {
        let written = remote_host.as_str();
        written.ends_with(socket)
            || crate::settings::expand_home(written).is_ok_and(|path| path == socket)
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::configurations::{HttpListenPortConfiguration, ListenHttpEndpointType};

    fn names(names: &[&str]) -> ControlPortNames {
        let names: Vec<String> = names.iter().map(|name| name.to_string()).collect();
        ControlPortNames::compile(Some(&names)).unwrap()
    }

    fn refusal(names: &ControlPortNames, host: &str, origin: Option<&str>) -> Option<&'static str> {
        names.refusal(Some(host), origin.map(str::as_bytes), |_| false)
    }

    #[test]
    fn a_name_nobody_outside_points_here_is_taken() {
        for host in [
            "127.0.0.1:8000",
            "10.0.0.5",
            "[::1]:8000",
            "[2001:db8::7]",
            "localhost:8000",
            "LocalHost",
            "localhost.:8000",
            "my-reverse-proxy:8000",
            "proxy.local",
            "host.docker.internal:8000",
            "Proxy.Home.Arpa",
            "app.localhost:8000",
        ] {
            assert_eq!(refusal(&names(&[]), host, None), None, "{host}");
        }

        // Not a browser.
        assert_eq!(names(&[]).refusal(None, None, |_| false), None);
    }

    #[test]
    fn a_public_name_is_taken_when_the_settings_have_it() {
        for host in [
            "example.com:8000",
            "admin.example.com",
            "127.0.0.1.example.com",
            "example.notlocal",
            // Not a name at all.
            "a b",
            "",
        ] {
            assert_eq!(
                refusal(&names(&[]), host, None),
                Some(FOREIGN_HOST),
                "{host}"
            );
        }

        let own = names(&["Admin.example.com"]);
        for host in [
            "admin.example.com",
            "ADMIN.example.com:8000",
            "admin.example.com.",
        ] {
            assert_eq!(refusal(&own, host, None), None, "{host}");
        }
        assert_eq!(refusal(&own, "example.com", None), Some(FOREIGN_HOST));

        assert_eq!(refusal(&names(&["*"]), "example.com", None), None);
    }

    #[test]
    fn a_page_of_another_site_is_refused() {
        let own = names(&["admin.example.com"]);

        for (host, origin) in [
            ("127.0.0.1:8000", "http://127.0.0.1:8000"),
            ("localhost:8000", "http://LOCALHOST:8000"),
            // Behind the proxy, which holds the TLS.
            ("admin.example.com", "https://admin.example.com"),
            ("admin.example.com:443", "https://admin.example.com"),
            // A front which writes a `Host` of its own.
            ("127.0.0.1:8000", "https://admin.example.com"),
            // Not a page of a site.
            ("127.0.0.1:8000", "vscode-file://vscode-app"),
        ] {
            assert_eq!(refusal(&own, host, Some(origin)), None, "{host} {origin}");
        }

        for (host, origin) in [
            ("127.0.0.1:8000", "https://example.com"),
            ("127.0.0.1:8000", "http://127.0.0.1:3000"),
            ("127.0.0.1:8000", "http://127.0.0.1"),
            ("localhost:8000", "http://127.0.0.1:8000"),
            ("127.0.0.1:8000", "null"),
            ("127.0.0.1:8000", "file://"),
            ("127.0.0.1:8000", ""),
        ] {
            assert_eq!(
                refusal(&own, host, Some(origin)),
                Some(FOREIGN_ORIGIN),
                "{host} {origin}"
            );
        }

        // Any name - but the page still has to be of the name it calls.
        assert_eq!(
            refusal(
                &names(&["*"]),
                "example.com",
                Some("https://another.example")
            ),
            Some(FOREIGN_ORIGIN)
        );
    }

    #[test]
    fn what_is_not_a_name_is_refused_by_the_settings() {
        for entry in [
            "https://admin.example.com",
            "admin.example.com:8000",
            "admin.example.com/ui",
            "*.example.com",
            "",
        ] {
            let error = ControlPortNames::compile(Some(&[entry.to_string()])).unwrap_err();
            assert!(error.contains("http_control_hosts"), "{error}");
        }
    }

    async fn endpoint(host: &str, locations: &str) -> HttpEndpointInfo {
        let settings: crate::settings::HostSettings =
            serde_yaml::from_str(&format!("endpoint:\n  type: http\nlocations:\n{locations}"))
                .unwrap();

        crate::scripts::compile_http_configuration(
            &crate::settings_compiled::SettingsCompiled::default(),
            crate::configurations::EndpointHttpHostString::new(format!("{host}:18443")).unwrap(),
            &settings,
            ListenHttpEndpointType::Http1,
        )
        .await
        .unwrap()
    }

    /// The proxy serves the control port under a name of its own: the name is known from the hosts
    /// of the settings.
    #[tokio::test]
    async fn a_host_of_the_settings_which_leads_to_the_control_port_is_its_name() {
        let admin = "- path: /\n  proxy_pass_to: http://localhost:9000\n";

        let mut endpoints = vec![
            endpoint("admin.example.com", admin).await,
            endpoint(
                "mcp.example.com",
                "- path: /\n  type: drop\n- path: /mcp\n  type: mcp\n  proxy_pass_to: http://127.0.0.1:9000/mcp\n",
            )
            .await,
            endpoint(
                "site.example.com",
                "- path: /\n  proxy_pass_to: http://localhost:9001\n",
            )
            .await,
        ];

        #[cfg(unix)]
        endpoints.push(
            endpoint(
                "socket.example.com",
                "- path: /\n  proxy_pass_to: unix+http:///var/run/control.sock\n",
            )
            .await,
        );

        // A name of `additional_hosts`, of the host which leads to the control port.
        let mut additional = endpoint("customer.example.net", admin).await;
        additional.additional_host_of = Some("admin.example.com:18443".to_string());
        endpoints.push(additional);

        let mut config = AppConfigurationInner::new();
        config.listen_tcp_endpoints.insert(
            18443,
            ListenConfiguration::Http(Arc::new(HttpListenPortConfiguration {
                endpoints: endpoints.into_iter().map(Arc::new).collect(),
                listen_endpoint_type: ListenHttpEndpointType::Http1,
                listen_host: crate::types::ListenHost::Tcp(([0, 0, 0, 0], 18443).into()),
            })),
        );

        let control_port = ControlPortAddress {
            addr: ([127, 0, 0, 1], 9000).into(),
            unix_socket: Some("/var/run/control.sock".to_string()),
        };

        let is_known =
            |name: &str| is_host_which_leads_to_the_control_port(&config, name, &control_port);

        for name in ["admin.example.com", "ADMIN.example.com", "mcp.example.com"] {
            assert!(is_known(name), "{name}");
        }
        assert_eq!(is_known("socket.example.com"), cfg!(unix));

        for name in ["site.example.com", "customer.example.net", "example.com"] {
            assert!(!is_known(name), "{name}");
        }
    }
}
