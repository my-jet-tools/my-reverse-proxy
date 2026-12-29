use std::net::{IpAddr, Ipv4Addr};

use crate::types::ClientKey;

/// Where Anthropic connects from: a connector of claude.ai comes to an MCP server from here, for
/// every one of its users. <https://platform.claude.com/docs/en/api/ip-addresses>, 2026-12-29.
const NETWORKS: [(Ipv4Addr, u32); 2] = [
    (Ipv4Addr::new(160, 79, 104, 0), 21),
    (Ipv4Addr::new(153, 61, 208, 0), 20),
];

/// Whether `ip` is one Anthropic connects from. Many people come from it at once, so it tells
/// nobody from anybody.
pub fn is_anthropic(ip: IpAddr) -> bool {
    let IpAddr::V4(ip) = ip.to_canonical() else {
        return false;
    };

    NETWORKS.iter().any(|(network, prefix)| {
        let mask = u32::MAX << (32 - prefix);
        u32::from(ip) & mask == u32::from(*network)
    })
}

/// The address a sign-in is remembered by. The ones of Anthropic are all the same one: a connector
/// comes from another of them every time.
pub(super) fn sign_in_address(ip: IpAddr) -> ClientKey {
    ClientKey::of(if is_anthropic(ip) {
        IpAddr::V4(NETWORKS[0].0)
    } else {
        ip
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_connector_is_at_one_address_wherever_it_comes_from() {
        let address = |ip: &str| sign_in_address(ip.parse().unwrap());

        assert_eq!(address("160.79.106.7"), address("153.61.216.1"));
        assert_ne!(address("160.79.106.7"), address("203.0.113.5"));
        assert_ne!(address("203.0.113.5"), address("203.0.113.6"));
        assert_eq!(address("203.0.113.5"), address("::ffff:203.0.113.5"));
    }

    #[test]
    fn the_networks_of_anthropic_end_where_they_end() {
        for ip in [
            "160.79.104.0",
            "160.79.106.7",
            "160.79.111.255",
            "153.61.208.0",
            "153.61.216.1",
            "153.61.223.255",
            "::ffff:160.79.106.7",
        ] {
            assert!(is_anthropic(ip.parse().unwrap()), "{ip}");
        }

        for ip in [
            "160.79.103.255",
            "160.79.112.0",
            "153.61.207.255",
            "153.61.224.0",
            "203.0.113.5",
            "2001:db8::1",
        ] {
            assert!(!is_anthropic(ip.parse().unwrap()), "{ip}");
        }
    }
}
