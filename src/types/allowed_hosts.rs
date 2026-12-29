use std::net::Ipv6Addr;

use crate::cross_origin::Origin;

/// `allowed_hosts` of a `dynamic` location: where its requests may go.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AllowedHosts {
    /// `None` - the settings have no list.
    hosts: Option<Vec<AllowedHost>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AllowedHost {
    /// Lowercase, an IPv6 address in its brackets.
    name: String,
    /// `None` - at any port.
    port: Option<u16>,
}

/// Whether a request may go to a host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HostAccess {
    /// The list does not have it.
    Refused,
    /// There is no list, or the list has the host at any port. Neither means the control port of
    /// this proxy: see [`super::ControlPortAddress`].
    Allowed,
    /// The list has the host with this very port: whatever is there.
    Named,
}

impl AllowedHosts {
    /// `settings`: hosts, with a port or without; `None` - there is no list.
    pub fn new(settings: Option<&[String]>) -> Result<Self, String> {
        let hosts = settings
            .map(|entries| {
                entries
                    .iter()
                    .map(|entry| AllowedHost::parse(entry.trim()))
                    .collect()
            })
            .transpose()
            .map_err(|err: String| format!("allowed_hosts: {err}"))?;

        Ok(Self { hosts })
    }

    /// `target`: `host:port`. The host is compared as it is written, letter case aside: what it
    /// resolves to is not looked at.
    pub fn access(&self, target: &str) -> HostAccess {
        let Some(hosts) = self.hosts.as_ref() else {
            return HostAccess::Allowed;
        };

        let Some(asked) = Origin::of_request("", target.as_bytes()) else {
            return HostAccess::Refused;
        };

        hosts
            .iter()
            .filter(|host| host.name == asked.host())
            .map(|host| match host.port {
                None => HostAccess::Allowed,
                port if port == asked.port() => HostAccess::Named,
                _ => HostAccess::Refused,
            })
            .max()
            .unwrap_or(HostAccess::Refused)
    }
}

impl AllowedHost {
    fn parse(entry: &str) -> Result<Self, String> {
        let host = Origin::of_request("", entry.as_bytes())
            .filter(|host| is_name_or_address(host.host()) && host.port() != Some(0));

        match host {
            Some(host) => Ok(Self {
                name: host.host().to_string(),
                port: host.port(),
            }),
            None => Err(format!(
                "'{entry}' is not a host: write api.example.com for any port of it, \
                 api.example.com:8443 for one, [::1]:8443 for an IPv6 address"
            )),
        }
    }
}

fn is_name_or_address(host: &str) -> bool {
    match host.strip_prefix('[').and_then(|ip| ip.strip_suffix(']')) {
        Some(ip) => ip.parse::<Ipv6Addr>().is_ok(),
        None => host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._".contains(&byte)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(entries: &[&str]) -> Vec<String> {
        entries.iter().map(|entry| entry.to_string()).collect()
    }

    fn allowed(entries: &[&str]) -> AllowedHosts {
        AllowedHosts::new(Some(&strings(entries))).unwrap()
    }

    #[test]
    fn a_host_is_allowed_at_any_port_or_named_with_one() {
        let hosts = allowed(&[
            "API.example.com",
            " db.internal:5432 ",
            "10.0.0.5",
            "[::1]:8443",
            "app_1",
            "both.example.com",
            "both.example.com:81",
        ]);

        for (target, access) in [
            ("api.example.com:80", HostAccess::Allowed),
            ("Api.Example.com:8443", HostAccess::Allowed),
            ("db.internal:5432", HostAccess::Named),
            ("db.internal:5433", HostAccess::Refused),
            ("10.0.0.5:1", HostAccess::Allowed),
            ("[::1]:8443", HostAccess::Named),
            ("[::1]:80", HostAccess::Refused),
            ("app_1:80", HostAccess::Allowed),
            ("both.example.com:80", HostAccess::Allowed),
            ("both.example.com:81", HostAccess::Named),
            ("www.api.example.com:80", HostAccess::Refused),
            ("api.example.com.evil:80", HostAccess::Refused),
            ("10.0.0.50:1", HostAccess::Refused),
            ("127.0.0.1:80", HostAccess::Refused),
            ("/run/app.sock", HostAccess::Refused),
            ("", HostAccess::Refused),
        ] {
            assert_eq!(hosts.access(target), access, "{target}");
        }
    }

    #[test]
    fn with_no_list_any_host_is_allowed_and_with_an_empty_one_none() {
        for target in ["127.0.0.1:8000", "api.example.com:80"] {
            let no_list = AllowedHosts::new(None).unwrap();
            assert_eq!(no_list, AllowedHosts::default());
            assert_eq!(no_list.access(target), HostAccess::Allowed, "{target}");
            assert_eq!(allowed(&[]).access(target), HostAccess::Refused, "{target}");
        }
    }

    #[test]
    fn an_entry_which_is_not_a_host_is_refused() {
        for entry in [
            "",
            "*",
            "*.example.com",
            "http://api.example.com",
            "api.example.com/x",
            "api.example.com:",
            "api.example.com:port",
            "api.example.com:0",
            "api.example.com:70000",
            "a,b",
            "10.0.0.0/8",
            "::1",
            "[::1",
            "[api.example.com]",
            // A request names no unix socket.
            "/run/app.sock",
        ] {
            let err = AllowedHosts::new(Some(&strings(&["a.example.com", entry]))).unwrap_err();
            assert!(
                err.starts_with(&format!("allowed_hosts: '{entry}'")),
                "{err}"
            );
        }
    }
}
