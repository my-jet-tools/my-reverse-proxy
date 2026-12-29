use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

use parking_lot::Mutex;
use tokio::net::TcpStream;

use crate::types::ControlPortAddress;

/// The connections to the control port which the gateways of this proxy have opened for their other
/// ends.
///
/// The proxy on the other end serves the control port of this one under a name of its own, which
/// nothing here knows: a request which comes over such a connection is taken under any name, with
/// nothing to set for it. See [`crate::http_server::ControlPortNames`].
pub struct GatewayCallers {
    callers: Arc<Mutex<Vec<Caller>>>,
}

/// The address a connection comes from, as the control port sees it, whichever form an IPv4 one is
/// written in.
type Caller = (IpAddr, u16);

/// A connection of [`GatewayCallers`]: it is one of them until this is dropped.
pub struct GatewayCaller {
    caller: Caller,
    callers: Arc<Mutex<Vec<Caller>>>,
}

impl GatewayCallers {
    pub fn new() -> Self {
        Self {
            callers: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Writes down `stream`, which a gateway has opened, when it is one to the control port.
    pub fn note(
        &self,
        stream: &TcpStream,
        control_port: &ControlPortAddress,
    ) -> Option<GatewayCaller> {
        if !control_port.is_other_end_of(stream) {
            return None;
        }

        let caller = caller_of(stream.local_addr().ok()?);
        self.callers.lock().push(caller);

        Some(GatewayCaller {
            caller,
            callers: self.callers.clone(),
        })
    }

    /// Whether the connection which comes to the control port from `peer` is one of them.
    pub fn has(&self, peer: SocketAddr) -> bool {
        self.callers.lock().contains(&caller_of(peer))
    }
}

impl Drop for GatewayCaller {
    fn drop(&mut self) {
        let mut callers = self.callers.lock();

        // One of them: the port may be the one of a newer connection already.
        if let Some(index) = callers.iter().position(|caller| *caller == self.caller) {
            callers.swap_remove(index);
        }
    }
}

fn caller_of(addr: SocketAddr) -> Caller {
    (addr.ip().to_canonical(), addr.port())
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn listener() -> (tokio::net::TcpListener, ControlPortAddress) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let control_port = ControlPortAddress {
            addr,
            unix_socket: None,
        };

        (listener, control_port)
    }

    /// It is known by the address the control port accepts it from, for as long as it is held.
    #[tokio::test]
    async fn a_connection_to_the_control_port_is_known_while_it_lasts() {
        let (listener, control_port) = listener().await;
        let callers = GatewayCallers::new();

        let stream = TcpStream::connect(control_port.addr).await.unwrap();
        let (_accepted, peer) = listener.accept().await.unwrap();
        assert!(!callers.has(peer));

        let caller = callers.note(&stream, &control_port);
        assert!(caller.is_some());
        assert!(callers.has(peer));

        // The way a control port which listens at `[::]` sees it.
        let IpAddr::V4(ip) = peer.ip() else {
            panic!("{peer}");
        };
        let mapped = SocketAddr::from((ip.to_ipv6_mapped(), peer.port()));
        assert!(callers.has(mapped));

        // Another connection of this host.
        let _other = TcpStream::connect(control_port.addr).await.unwrap();
        let (_accepted, other_peer) = listener.accept().await.unwrap();
        assert!(!callers.has(other_peer));

        drop(caller);
        assert!(!callers.has(peer));
    }

    /// The port of a connection which is over is given to a new one, while the first is let go of.
    #[tokio::test]
    async fn a_connection_of_the_same_address_stays_known() {
        let (listener, control_port) = listener().await;
        let callers = GatewayCallers::new();

        let stream = TcpStream::connect(control_port.addr).await.unwrap();
        let (_accepted, peer) = listener.accept().await.unwrap();

        let first = callers.note(&stream, &control_port);
        let second = callers.note(&stream, &control_port);

        drop(first);
        assert!(callers.has(peer));

        drop(second);
        assert!(!callers.has(peer));
    }

    #[tokio::test]
    async fn a_connection_to_anything_else_is_not_written_down() {
        let (listener, _) = listener().await;
        let (_other_listener, control_port) = self::listener().await;
        let callers = GatewayCallers::new();

        let stream = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();

        assert!(callers.note(&stream, &control_port).is_none());
        assert!(!callers.has(stream.local_addr().unwrap()));
    }
}
