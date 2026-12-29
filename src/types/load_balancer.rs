use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::cloudflare::IpCidr;

use super::ConnectionIp;

const X_FORWARDED_FOR: &[u8] = b"x-forwarded-for";

/// `load_balancer:` of an endpoint: the addresses the load balancer in front of it connects from.
/// Empty: there is none.
///
/// The address of a connection of the balancer tells nothing of the client. The balancer writes
/// down who connected to it, as the last address of `X-Forwarded-For`, and every request on the
/// connection is served as if it had come from that address itself: when it is one of Cloudflare,
/// the client is the one of `CF-Connecting-IP`; any other is the client. See
/// [`crate::cloudflare`].
///
/// The balancer itself is never counted nor blocked by the IP block-list, `max_connections_per_ip`
/// does not hold it, and a request which is refused without a word is answered on its connection,
/// which carries the requests of others. That goes for the balancers of all the endpoints: see
/// [`crate::configurations::AppConfiguration::load_balancers`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LoadBalancer {
    networks: Vec<IpCidr>,
}

impl LoadBalancer {
    /// Each entry is an address, `10.0.0.2`, or a network, `10.0.0.0/29`. One which is neither is
    /// refused: a typo does not leave the clients of the endpoint behind the address of the
    /// balancer.
    pub fn compile(setting: Option<&[String]>) -> Result<Self, String> {
        let networks = setting
            .unwrap_or_default()
            .iter()
            .map(|entry| IpCidr::parse_or_address(entry))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|err| {
                format!(
                    "load_balancer: {err}. Each entry is an address the balancer connects from, \
                     10.0.0.2, or a network of them, 10.0.0.0/29"
                )
            })?;

        Ok(Self { networks })
    }

    /// The balancers of all of `endpoints` as one.
    pub fn of_all<'s>(endpoints: impl Iterator<Item = &'s Self>) -> Self {
        let mut networks: Vec<IpCidr> = Vec::new();

        for network in endpoints.flat_map(|endpoint| endpoint.networks.iter()) {
            if !networks.contains(network) {
                networks.push(*network);
            }
        }

        Self { networks }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        self.networks.iter().any(|network| network.contains(ip))
    }

    /// The entries, as the settings write them.
    pub fn entries(&self) -> Vec<String> {
        self.networks
            .iter()
            .map(|network| match *network {
                IpCidr::V4 {
                    network,
                    prefix: 32,
                } => Ipv4Addr::from(network).to_string(),
                IpCidr::V6 {
                    network,
                    prefix: 128,
                } => Ipv6Addr::from(network).to_string(),
                network => network.to_string(),
            })
            .collect()
    }

    /// Whether a connection from `peer` is of the balancer. A unix socket never is.
    pub fn is_it(&self, peer: &ConnectionIp) -> bool {
        peer.get_ip_addr().is_some_and(|ip| self.contains(ip))
    }

    /// Where a request on a connection from `peer` came from. On a connection of the balancer: the
    /// last address of the last `X-Forwarded-For` - the one the balancer wrote itself, whatever
    /// the client sent under the name before it. Without an address there the request is of the
    /// balancer itself: its health check.
    ///
    /// `headers` gives the headers of the request - each as its name and its value, in the order
    /// they came -, and is asked only on a connection of the balancer: on any other the header is
    /// the client's own word.
    pub fn peer_of_request<'h, I>(
        &self,
        peer: ConnectionIp,
        headers: impl FnOnce() -> I,
    ) -> ConnectionIp
    where
        I: Iterator<Item = (&'h [u8], &'h [u8])>,
    {
        if !self.is_it(&peer) {
            return peer;
        }

        let written_by_the_balancer = headers()
            .filter(|(name, _)| name.eq_ignore_ascii_case(X_FORWARDED_FOR))
            .last()
            .and_then(|(_, value)| last_address(value));

        match written_by_the_balancer {
            // Nothing reads the port of a client: the address is all there is of it.
            Some(ip) => ConnectionIp::Tcp(SocketAddr::new(ip, 0)),
            None => peer,
        }
    }
}

/// The last entry of a value of `X-Forwarded-For`, when it is an address - with a port, too: there
/// are balancers which write `203.0.113.7:51034`.
fn last_address(x_forwarded_for: &[u8]) -> Option<IpAddr> {
    let last = x_forwarded_for.rsplit(|&byte| byte == b',').next()?;
    let last = std::str::from_utf8(last.trim_ascii()).ok()?;

    last.parse::<IpAddr>()
        .or_else(|_| last.parse::<SocketAddr>().map(|address| address.ip()))
        .ok()
        .map(|ip| ip.to_canonical())
}

#[cfg(test)]
mod tests {
    use super::*;

    const BALANCER: &str = "10.0.0.2:41000";
    const STRANGER: &str = "203.0.113.7:5000";

    fn compile(entries: &[&str]) -> Result<LoadBalancer, String> {
        let entries: Vec<String> = entries.iter().map(|entry| entry.to_string()).collect();
        LoadBalancer::compile(Some(&entries))
    }

    fn load_balancer() -> LoadBalancer {
        compile(&["10.0.0.2", "fd00:1::/64"]).unwrap()
    }

    fn peer(src: &str) -> ConnectionIp {
        ConnectionIp::Tcp(src.parse().unwrap())
    }

    /// The address a request on a connection from `from`, with `headers`, came from.
    fn request_from(from: &str, headers: &[(&str, &str)]) -> String {
        load_balancer()
            .peer_of_request(peer(from), || {
                headers
                    .iter()
                    .map(|(name, value)| (name.as_bytes(), value.as_bytes()))
            })
            .get_ip_addr()
            .unwrap()
            .to_string()
    }

    #[test]
    fn each_entry_is_an_address_or_a_network() {
        for entries in [
            &["10.0.0.2"][..],
            &["10.0.0.2", "10.0.0.3"],
            &["10.0.0.0/29", "fd00::2"],
            &["fd00:1::/64"],
        ] {
            assert_eq!(compile(entries).unwrap().entries(), entries);
        }

        assert_eq!(compile(&[" 10.0.0.2 "]).unwrap().entries(), ["10.0.0.2"]);

        let two = compile(&["10.0.0.2", "10.0.0.3"]).unwrap();
        assert!(two.is_it(&peer(BALANCER)) && two.is_it(&peer("10.0.0.3:41000")));
        assert!(!two.is_it(&peer("10.0.0.4:41000")));
    }

    /// One wrong entry refuses the setting, whatever the others are.
    #[test]
    fn what_is_neither_an_address_nor_a_network_is_refused() {
        for wrong in [
            "balancer.local",
            "*",
            "10.0.0.2;10.0.0.3",
            "10.0.0.2,10.0.0.3",
            "10.0.0.1-10.0.0.5",
            "10.0.0.2:80",
            "10.0.0.7/29",
            "",
        ] {
            let err = compile(&["10.0.0.2", wrong]).unwrap_err();
            assert!(
                err.starts_with("load_balancer: ") && err.contains(&format!("'{wrong}'")),
                "'{wrong}': {err}"
            );
        }
    }

    #[test]
    fn without_the_setting_nobody_is_the_balancer() {
        for nobody in [LoadBalancer::compile(None).unwrap(), compile(&[]).unwrap()] {
            assert!(!nobody.is_it(&peer(BALANCER)));
            assert!(!nobody.is_it(&peer(STRANGER)));
            assert!(nobody.entries().is_empty());
        }
    }

    /// What a balancer sends of a request which came to it from Cloudflare: Cloudflare names the
    /// client in a header of its own, and the balancer adds a second one with the server of
    /// Cloudflare.
    #[test]
    fn a_request_of_the_balancer_came_from_the_address_it_wrote_last() {
        assert_eq!(
            request_from(
                BALANCER,
                &[
                    ("x-forwarded-for", "198.51.100.4"),
                    ("cf-connecting-ip", "198.51.100.4"),
                    ("x-forwarded-proto", "https"),
                    ("x-forwarded-for", "104.23.227.9"),
                ]
            ),
            "104.23.227.9"
        );
    }

    #[test]
    fn the_last_entry_is_taken_however_the_header_is_written() {
        for (value, address) in [
            ("203.0.113.7", "203.0.113.7"),
            ("8.8.8.8, 203.0.113.7", "203.0.113.7"),
            ("8.8.8.8,203.0.113.7 ", "203.0.113.7"),
            ("nobody, \t203.0.113.7", "203.0.113.7"),
            ("203.0.113.7:51034", "203.0.113.7"),
            ("8.8.8.8, 2001:db8::7", "2001:db8::7"),
            ("[2001:db8::7]:51034", "2001:db8::7"),
            ("::ffff:203.0.113.7", "203.0.113.7"),
        ] {
            assert_eq!(
                request_from(BALANCER, &[("X-Forwarded-For", value)]),
                address,
                "{value}"
            );
        }
    }

    /// A client which sends the header in another spelling, or another header of the kind, does
    /// not get in front of what the balancer wrote.
    #[test]
    fn only_the_header_itself_is_read() {
        assert_eq!(
            request_from(
                BALANCER,
                &[
                    ("X-FORWARDED-FOR", "203.0.113.7"),
                    ("x_forwarded_for", "8.8.8.8"),
                    ("forwarded", "for=8.8.8.8"),
                    ("x-real-ip", "8.8.8.8"),
                ]
            ),
            "203.0.113.7"
        );
    }

    #[test]
    fn without_an_address_from_the_balancer_the_request_is_its_own() {
        for headers in [
            &[][..],
            &[("x-real-ip", "8.8.8.8")],
            &[("x-forwarded-for", "")],
            &[("x-forwarded-for", "unknown")],
            &[("x-forwarded-for", "8.8.8.8,")],
            &[("x-forwarded-for", "8.8.8.8"), ("x-forwarded-for", "-")],
        ] {
            assert_eq!(request_from(BALANCER, headers), "10.0.0.2", "{headers:?}");
        }
    }

    #[test]
    fn the_header_of_anybody_else_is_not_even_read() {
        let headers_of_a_stranger =
            || -> std::iter::Empty<(&[u8], &[u8])> { panic!("the headers of a stranger are read") };

        let request = load_balancer().peer_of_request(peer(STRANGER), headers_of_a_stranger);
        assert_eq!(request.get_ip_addr(), peer(STRANGER).get_ip_addr());

        #[cfg(unix)]
        assert!(!load_balancer().is_it(&ConnectionIp::UnixSocket));
    }

    #[test]
    fn the_balancer_is_known_by_its_network_and_on_a_dual_stack_socket() {
        for from in ["[fd00:1::9]:41000", "[::ffff:10.0.0.2]:41000"] {
            assert_eq!(
                request_from(from, &[("x-forwarded-for", "203.0.113.7")]),
                "203.0.113.7",
                "{from}"
            );
        }
    }

    #[test]
    fn the_balancers_of_all_the_endpoints_are_put_together() {
        let endpoints = [
            &["10.0.0.2", "10.0.0.3"][..],
            &[],
            &["10.0.0.3", "10.1.0.0/24"],
        ]
        .map(|entries| compile(entries).unwrap());

        assert_eq!(
            LoadBalancer::of_all(endpoints.iter()).entries(),
            ["10.0.0.2", "10.0.0.3", "10.1.0.0/24"]
        );
        assert_eq!(LoadBalancer::of_all([].iter()), LoadBalancer::default());
    }
}
