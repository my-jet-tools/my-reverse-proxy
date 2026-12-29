use rust_extensions::remote_endpoint::{RemoteEndpointOwned, Scheme};

use crate::types::{AllowedHosts, HostAccess};

/// Why a request to a `dynamic` location goes nowhere.
#[derive(Debug, PartialEq, Eq)]
pub enum DynamicUpstreamRefusal {
    /// `proxy-to` is not the url of a host.
    Invalid,
    /// `allowed_hosts` of the location does not name the host.
    HostNotAllowed,
}

/// The upstream of a request to a `dynamic` location: the one its `proxy-to` header names.
#[derive(Debug)]
pub struct DynamicUpstream {
    pub endpoint: RemoteEndpointOwned,
    /// `allowed_hosts` of the location has the host with this very port, so it may be the control
    /// port of this proxy too. Else it may not - which is seen only once it is connected to: any
    /// name may lead there.
    pub may_be_control_port: bool,
}

/// `allowed_hosts`: the one of the location.
pub fn dynamic_upstream(
    proxy_to: &str,
    allowed_hosts: &AllowedHosts,
) -> Result<DynamicUpstream, DynamicUpstreamRefusal> {
    let endpoint = RemoteEndpointOwned::try_parse(proxy_to.to_string())
        .map_err(|_| DynamicUpstreamRefusal::Invalid)?;

    if !is_url_of_a_host(&endpoint) {
        return Err(DynamicUpstreamRefusal::Invalid);
    }

    let access = allowed_hosts.access(endpoint.get_host_port().as_str());

    if access == HostAccess::Refused {
        return Err(DynamicUpstreamRefusal::HostNotAllowed);
    }

    Ok(DynamicUpstream {
        endpoint,
        may_be_control_port: access == HostAccess::Named,
    })
}

fn is_url_of_a_host(upstream: &RemoteEndpointOwned) -> bool {
    /// What `get_host_port` holds: it panics on more. The name of a host is of 253 characters at
    /// the most.
    const MAX_HOST_AND_PORT_LEN: usize = 255;

    let scheme_is_known = matches!(
        upstream.get_scheme(),
        Some(Scheme::Http | Scheme::Https | Scheme::Ws | Scheme::Wss)
    );

    let host_len = upstream.get_host().len();
    let port_len = upstream.get_port_str().map_or("443".len(), str::len);

    scheme_is_known
        && host_len > 0
        && host_len + ":".len() + port_len <= MAX_HOST_AND_PORT_LEN
        && upstream.get_port().is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_url_of_a_host_is_an_upstream() {
        for (proxy_to, host_port) in [
            ("http://api.example.com", "api.example.com:80"),
            ("https://api.example.com/", "api.example.com:443"),
            ("ws://api.example.com:8080", "api.example.com:8080"),
            ("wss://127.0.0.1", "127.0.0.1:443"),
            ("https://[::1]:8443", "[::1]:8443"),
        ] {
            let upstream = dynamic_upstream(proxy_to, &AllowedHosts::default()).unwrap();
            assert_eq!(upstream.endpoint.get_host_port().as_str(), host_port);
            assert!(!upstream.may_be_control_port);
        }
    }

    #[test]
    fn anything_else_is_refused() {
        let long_name = format!("http://{}", "a".repeat(252));
        let long_port = format!("http://{}:{}80", "a".repeat(200), "0".repeat(60));

        for proxy_to in [
            "",
            "api.example.com",
            "api.example.com:80",
            "ftp://api.example.com",
            "http+unix:///var/run/app.sock",
            "/var/run/app.sock",
            "http://",
            "http://:8080",
            "http://api.example.com:",
            "http://api.example.com:port",
            "http://api.example.com:70000",
            &long_name,
            &long_port,
        ] {
            let refusal = dynamic_upstream(proxy_to, &AllowedHosts::default()).err();
            assert_eq!(refusal, Some(DynamicUpstreamRefusal::Invalid), "{proxy_to}");
        }
    }

    #[test]
    fn the_host_is_one_of_the_allowed() {
        let allowed_hosts = |hosts: &[&str]| {
            let hosts: Vec<String> = hosts.iter().map(|host| host.to_string()).collect();
            AllowedHosts::new(Some(&hosts)).unwrap()
        };

        let allowed = allowed_hosts(&["api.example.com", "[::1]:8443", "10.0.0.5:80"]);

        for (proxy_to, may_be_control_port) in [
            ("http://API.example.com:81/x", false),
            ("https://[::1]:8443/x", true),
            // The port which is not written is the one of the scheme.
            ("http://10.0.0.5", true),
        ] {
            let upstream = dynamic_upstream(proxy_to, &allowed).unwrap();
            assert_eq!(
                upstream.may_be_control_port, may_be_control_port,
                "{proxy_to}"
            );
        }

        for (proxy_to, allowed) in [
            ("http://api.example.com.evil", &allowed),
            ("http://evil/api.example.com", &allowed),
            ("https://10.0.0.5", &allowed),
            ("http://api.example.com", &allowed_hosts(&[])),
        ] {
            let refusal = dynamic_upstream(proxy_to, allowed).err();
            assert_eq!(
                refusal,
                Some(DynamicUpstreamRefusal::HostNotAllowed),
                "{proxy_to}"
            );
        }
    }
}
