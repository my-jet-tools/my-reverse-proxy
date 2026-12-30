use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

/// A client, as the tables which count by address know it: its IPv4 address, or the /64 network
/// of its IPv6 one - what one subscriber gets, and could otherwise walk through for a new count
/// with every request.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum ClientKey {
    V4([u8; 4]),
    /// The /64 network.
    V6([u8; 8]),
}

impl ClientKey {
    pub fn of(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(ip) => Self::V4(ip.octets()),
            IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
                Some(ip) => Self::V4(ip.octets()),
                None => {
                    let octets = ip.octets();
                    let mut network = [0u8; 8];
                    network.copy_from_slice(&octets[..8]);
                    Self::V6(network)
                }
            },
        }
    }

    /// Its address - the first one of the network of an IPv6 client.
    pub fn first_ip(&self) -> IpAddr {
        match self {
            Self::V4(octets) => IpAddr::V4(Ipv4Addr::from(*octets)),
            Self::V6(network) => {
                let mut octets = [0u8; 16];
                octets[..8].copy_from_slice(network);
                IpAddr::V6(Ipv6Addr::from(octets))
            }
        }
    }

    /// The bytes a file keeps it as.
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::V4(octets) => octets,
            Self::V6(network) => network,
        }
    }

    /// What [`Self::as_bytes`] was of. `None`: these are no such bytes.
    pub fn of_bytes(bytes: &[u8]) -> Option<Self> {
        match bytes.len() {
            4 => Some(Self::V4(bytes.try_into().ok()?)),
            8 => Some(Self::V6(bytes.try_into().ok()?)),
            _ => None,
        }
    }
}

impl fmt::Display for ClientKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4(_) => write!(f, "{}", self.first_ip()),
            Self::V6(_) => write!(f, "{}/64", self.first_ip()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(ip: &str) -> ClientKey {
        ClientKey::of(ip.parse().unwrap())
    }

    #[test]
    fn an_ipv6_client_is_its_64_network() {
        assert_eq!(key("2001:db8:1:2::1"), key("2001:db8:1:2:ffff::ffff"));
        assert_ne!(key("2001:db8:1:2::1"), key("2001:db8:1:3::1"));
        assert_eq!(key("2001:db8:1:2::1").to_string(), "2001:db8:1:2::/64");
        assert_eq!(
            key("2001:db8:1:2::1").first_ip().to_string(),
            "2001:db8:1:2::"
        );
    }

    #[test]
    fn a_client_is_the_same_after_a_file() {
        for ip in ["192.0.2.7", "2001:db8:1:2::1"] {
            assert_eq!(ClientKey::of_bytes(key(ip).as_bytes()), Some(key(ip)));
        }

        assert_eq!(ClientKey::of_bytes(&[1, 2, 3]), None);
    }

    #[test]
    fn an_ipv4_client_is_its_address_mapped_into_ipv6_too() {
        assert_eq!(key("192.0.2.7"), key("::ffff:192.0.2.7"));
        assert_ne!(key("192.0.2.7"), key("192.0.2.8"));
        assert_eq!(key("::ffff:192.0.2.7").to_string(), "192.0.2.7");
    }
}
