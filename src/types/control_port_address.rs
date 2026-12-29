use std::net::{IpAddr, SocketAddr, UdpSocket};

use tokio::net::TcpStream;

/// Where the control port of this proxy listens.
///
/// Nothing on it asks for a login: whoever reaches it runs the proxy. A connection which the proxy
/// opens because a request to a `dynamic` location asks it to comes to it from this very host, so an
/// address nobody outside gets to does not guard it there: such a connection goes to it only when
/// the settings name it for that. See [`super::AllowedHosts`].
///
/// The other end of a gateway is not one of those: a gateway is there to reach everything on this
/// side, the control port too.
#[derive(Debug, Clone)]
pub struct ControlPortAddress {
    /// `global_settings.http_control_port` and `http_control_ip`, `127.0.0.1:8000` by default.
    pub addr: SocketAddr,
    /// `global_settings.control_unix_socket`: it is served on this unix socket too.
    pub unix_socket: Option<String>,
}

impl ControlPortAddress {
    /// Whether `stream` is a connection to the control port. The address it got to tells, not the
    /// name it was asked for: any name may lead there.
    pub fn is_other_end_of(&self, stream: &TcpStream) -> bool {
        // No address: the connection is closed already, and goes nowhere.
        stream.peer_addr().is_ok_and(|peer| self.is_at(peer))
    }

    fn is_at(&self, addr: SocketAddr) -> bool {
        if addr.port() != self.addr.port() {
            return false;
        }

        let own_ip = self.addr.ip().to_canonical();

        // `0.0.0.0` and `[::]`: at every address of this host.
        if own_ip.is_unspecified() {
            is_address_of_this_host(addr)
        } else {
            addr.ip().to_canonical() == own_ip
        }
    }
}

/// A socket can be bound to an address of this host only.
fn is_address_of_this_host(mut addr: SocketAddr) -> bool {
    if let ip @ IpAddr::V4(_) = addr.ip().to_canonical() {
        addr.set_ip(ip);
    }

    addr.set_port(0);

    match UdpSocket::bind(addr) {
        Ok(_) => true,
        // Anything else says nothing of the address.
        Err(err) => err.kind() != std::io::ErrorKind::AddrNotAvailable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn control_port(addr: &str) -> ControlPortAddress {
        ControlPortAddress {
            addr: addr.parse().unwrap(),
            unix_socket: None,
        }
    }

    #[test]
    fn a_control_port_is_at_its_address_alone() {
        for (own, there, elsewhere) in [
            (
                "127.0.0.1:8000",
                ["127.0.0.1:8000", "[::ffff:127.0.0.1]:8000"],
                ["127.0.0.1:8001", "127.0.0.2:8000", "[::1]:8000"],
            ),
            (
                "10.0.0.5:8000",
                ["10.0.0.5:8000", "[::ffff:10.0.0.5]:8000"],
                ["10.0.0.5:80", "10.0.0.6:8000", "127.0.0.1:8000"],
            ),
            (
                "[::1]:8000",
                ["[::1]:8000", "[0:0:0:0:0:0:0:1]:8000"],
                ["[::1]:80", "[::2]:8000", "127.0.0.1:8000"],
            ),
        ] {
            for addr in there {
                assert!(control_port(own).is_at(addr.parse().unwrap()), "{addr}");
            }

            for addr in elsewhere {
                assert!(!control_port(own).is_at(addr.parse().unwrap()), "{addr}");
            }
        }
    }

    /// `0.0.0.0` and `[::]`: the address of a network card is the control port as well, and one of
    /// another host is not.
    #[test]
    fn a_control_port_at_every_address_is_at_the_ones_of_this_host() {
        let mut own = vec![
            "127.0.0.1:8000".parse().unwrap(),
            "[::ffff:127.0.0.1]:8000".parse().unwrap(),
        ];

        // No packet is sent: the socket is only given the address it would send from.
        let probe = UdpSocket::bind("0.0.0.0:0").unwrap();
        if probe.connect("192.0.2.1:9").is_ok() {
            own.push(SocketAddr::new(probe.local_addr().unwrap().ip(), 8000));
        }

        for control in ["0.0.0.0:8000", "[::]:8000"] {
            for addr in &own {
                assert!(control_port(control).is_at(*addr), "{addr}");
            }

            // 192.0.2.0/24 is of the documentation: no host has an address of it.
            for addr in ["192.0.2.1:8000", "127.0.0.1:8001"] {
                assert!(
                    !control_port(control).is_at(addr.parse().unwrap()),
                    "{addr}"
                );
            }
        }
    }

    #[tokio::test]
    async fn a_connection_to_the_control_port_is_known_by_where_it_got_to() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        // By a name, and by the address which stands for this host.
        for host in ["127.0.0.1", "localhost", "0.0.0.0"] {
            let stream = TcpStream::connect((host, port)).await.unwrap();

            assert!(control_port(&format!("127.0.0.1:{port}")).is_other_end_of(&stream));
            assert!(!control_port("127.0.0.1:1").is_other_end_of(&stream));
        }
    }
}
