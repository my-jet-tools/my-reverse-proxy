//! A gateway is there to reach everything on the other machine, as if from that machine itself:
//! nothing on the way asks what may be reached.

use std::net::SocketAddr;

use super::*;
use crate::{
    app::APP_CTX,
    test_ports::{control_port, CONTROL_PORT_ANSWER},
};

/// The control port listens on the loopback and asks for no login. It is reached all the same: this
/// is how the proxy of the other machine is run from here. It knows the connection for one of a
/// gateway for as long as it lasts, and takes it under whatever name it has here.
#[tokio::test]
async fn the_control_port_is_reached_from_either_end() {
    let gateway = Gateway::start("control-port", false).await;
    let port = control_port();

    for connection in [
        gateway.connect_from_client(port).await,
        gateway.connect_from_server(port).await,
    ] {
        let (mut reader, mut writer) = split(connection);
        writer
            .write_to_socket(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();

        let mut answer = Vec::new();
        let mut buffer = [0u8; 1024];
        while !answer.ends_with(CONTROL_PORT_ANSWER.as_bytes()) {
            let size = reader.read_from_socket(&mut buffer).await.unwrap();
            assert!(size > 0, "the connection is closed");
            answer.extend_from_slice(&buffer[..size]);
        }

        let answer = String::from_utf8(answer).unwrap();
        let peer: SocketAddr = answer
            .lines()
            .find_map(|line| line.strip_prefix("Peer: "))
            .unwrap()
            .parse()
            .unwrap();
        assert!(APP_CTX.gateway_callers.has(peer));

        drop((reader, writer));
        wait_until(|| !APP_CTX.gateway_callers.has(peer)).await;
    }
}
