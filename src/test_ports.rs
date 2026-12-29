//! The ports the tests serve on, and publish configurations for.
//!
//! The tests of this binary share one live configuration - `APP_CTX.current_configuration` - and
//! what a test publishes there for a port stays after the test: nothing takes it away. A port the
//! system hands out again would meet that configuration in another test. Linux picks the port of
//! a `bind` to port 0 at random, so it hands a port out again soon after it is free; macOS counts
//! the ports up, so it does not within a run - which is why a run there never showed it.
//! [`free_port`] never hands out a port twice in a run: every proxy listener of a test harness
//! takes its port from it - `start_endpoint_with_settings` among them. An upstream fixture may bind
//! port 0: no configuration is looked up by its port.

use std::{
    collections::BTreeSet,
    io::{Read, Write},
    sync::{LazyLock, Mutex},
};

static HANDED_OUT: Mutex<BTreeSet<u16>> = Mutex::new(BTreeSet::new());

/// What is served at [`control_port`], whatever the request is.
pub const CONTROL_PORT_ANSWER: &str = "the control port";

/// The control port of the `APP_CTX` of the tests: listened at, on the loopback, for the whole run.
/// Threads of its own serve it - the tasks of a test end with the runtime of the test. The control
/// port server itself is started by the tests of it, each on a port of its own.
pub fn control_port() -> u16 {
    static PORT: LazyLock<u16> = LazyLock::new(|| {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        std::thread::spawn(move || {
            for connection in listener.incoming().flatten() {
                std::thread::spawn(move || answer_requests(connection));
            }
        });

        port
    });

    *PORT
}

/// Requests with no body, one after another, till the client leaves. `Peer` of an answer is the
/// address the connection comes from.
fn answer_requests(mut connection: std::net::TcpStream) {
    let Ok(peer) = connection.peer_addr() else {
        return;
    };

    let answer = format!(
        "HTTP/1.1 200 OK\r\nPeer: {peer}\r\nContent-Length: {}\r\n\r\n{CONTROL_PORT_ANSWER}",
        CONTROL_PORT_ANSWER.len()
    );

    let mut head = Vec::new();
    let mut buffer = [0u8; 1024];

    while let Ok(size @ 1..) = connection.read(&mut buffer) {
        head.extend_from_slice(&buffer[..size]);

        if head.ends_with(b"\r\n\r\n") {
            head.clear();

            if connection.write_all(answer.as_bytes()).is_err() {
                return;
            }
        }
    }
}

/// A port nothing listens on now, on either loopback, which no test of this run was handed before.
pub async fn free_port() -> u16 {
    loop {
        let port = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap()
            .port();

        if !is_taken_on_ipv6(port).await && HANDED_OUT.lock().unwrap().insert(port) {
            return port;
        }
    }
}

/// The system looks for a port which is free on `127.0.0.1` alone. Some tests listen on `[::1]`,
/// where another program of this machine may have it - an emulator, say.
///
/// Where there is no IPv6 loopback nothing is taken on it.
async fn is_taken_on_ipv6(port: u16) -> bool {
    tokio::net::TcpListener::bind(("::1", port))
        .await
        .is_err_and(|err| err.kind() == std::io::ErrorKind::AddrInUse)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_port_is_handed_out_once() {
        let mut ports = BTreeSet::new();

        for _ in 0..200 {
            assert!(ports.insert(free_port().await));
        }
    }

    #[tokio::test]
    async fn a_port_of_another_program_on_the_ipv6_loopback_is_taken() {
        let Ok(another_program) = tokio::net::TcpListener::bind("[::1]:0").await else {
            println!("no IPv6 loopback here");
            return;
        };

        let port = another_program.local_addr().unwrap().port();
        assert!(is_taken_on_ipv6(port).await);
    }
}
