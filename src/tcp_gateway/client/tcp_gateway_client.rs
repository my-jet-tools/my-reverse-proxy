use std::{
    sync::{atomic::AtomicU32, Arc},
    time::Duration,
};

use ed25519_dalek::VerifyingKey;
use rust_extensions::date_time::DateTimeAsMicroseconds;
use tokio::net::TcpStream;

use crate::tcp_gateway::handshake::{
    perform_client_handshake, ClientHandshakeOutcome, HANDSHAKE_TIMEOUT,
};
use crate::tcp_gateway::session::CompressionLevel;
use crate::tcp_gateway::{client::*, *};

/// Pause between a connection ending and the next connect. A lost connection is noticed at
/// once, so without it two clients misconfigured with the same gateway name - each displacing
/// the other's registration on the server - would reconnect in a tight loop.
const RECONNECT_DELAY: Duration = Duration::from_secs(1);

pub struct TcpGatewayClientParams {
    pub id: String,
    pub remote_endpoint: String,
    /// The key the handshake is signed with, or where it is taken from at every connect.
    pub signing_key: GatewaySigningKey,
    /// The key the server has to hold; `None` - the client connects to whoever answers.
    pub server_public_key: Option<VerifyingKey>,
    /// What the batches of the gateway connection are packed with, in both directions: the
    /// server packs what it sends with the level its client asks for in its handshake.
    pub compression: CompressionLevel,
    pub allow_incoming_forward_connections: bool,
    pub connect_timeout: Duration,
    pub debug: bool,
    pub sync_ssl_certificates: Vec<String>,
}

pub struct TcpGatewayClient {
    inner: Arc<TcpGatewayInner>,
    next_connection_id: AtomicU32,
}

impl TcpGatewayClient {
    pub fn new(params: TcpGatewayClientParams) -> Self {
        let connect_timeout = params.connect_timeout;
        let debug = params.debug;

        let inner = Arc::new(TcpGatewayInner::new_client(params));
        let result = Self {
            inner: inner.clone(),
            next_connection_id: AtomicU32::new(0),
        };

        // Plain tokio::spawn here (not spawn_named): this runs inside
        // `AppContext::new`, and `APP_CTX` is not there until it has returned.
        // spawn_named touches APP_CTX (prometheus counter), and that deref
        // would wait for the context being built - forever, so the reconnect
        // loop would never be scheduled.
        tokio::spawn(connection_loop(inner.clone(), connect_timeout, debug));

        result
    }

    /// Ids of the connections a client opens never carry [`SERVER_CONNECTION_ID_FLAG`] - that
    /// bit marks the ones the server opens over the same gateway connection.
    pub fn get_next_connection_id(&self) -> u32 {
        let id = self
            .next_connection_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        id & !SERVER_CONNECTION_ID_FLAG
    }

    pub fn get_gateway_connection(&self, gateway_id: &str) -> Option<Arc<TcpGatewayConnection>> {
        self.inner.get_gateway_connection(gateway_id)
    }

    pub fn get_gateway_connections(&self) -> Vec<Arc<TcpGatewayConnection>> {
        self.inner.get_gateway_connections()
    }

    pub async fn timer_1s(&self) {
        for connection in self.get_gateway_connections() {
            connection.one_second_timer_tick();
        }
    }

    pub fn get_sync_ssl_certificates(&self) -> &[String] {
        self.inner.sync_ssl_certificates.as_slice()
    }

    /// Stops the client for good: it connects no more, and its gateway connection - with
    /// everything tunnelled through it - is closed now, not when it breaks some day.
    pub fn shutdown(&self) {
        // The flag first: a connection the loop registers after the look below sees it, and
        // closes itself.
        self.inner.stop();

        for connection in self.inner.get_gateway_connections() {
            connection.disconnect_gateway();
        }
    }

    /// Whether the client still connects: `false` once it is shut down or dropped.
    #[cfg(test)]
    pub fn is_running(&self) -> bool {
        self.inner.is_running()
    }
}

impl Drop for TcpGatewayClient {
    fn drop(&mut self) {
        self.inner.stop();
    }
}

/// How often a client whose key the secure store does not have yet looks again.
const KEY_WAIT_DELAY: Duration = Duration::from_secs(1);

async fn connection_loop(inner: Arc<TcpGatewayInner>, connect_timeout: Duration, debug: bool) {
    let signing_key_source = inner
        .signing_key
        .clone()
        .expect("Gateway client missing signing_key");

    // Said once each time the key goes missing, not at every look.
    let mut told_key_is_missing = false;
    // The key of the server which is not checked, as the log has told of it last.
    let mut told_server_key = None;

    while inner.is_running() {
        // The key first: without it there is nothing to connect with. A key of the secure store
        // comes after initialize and its installation; until then the client waits.
        let Some(signing_key) = signing_key_source.resolve() else {
            if !told_key_is_missing {
                println!(
                    "Gateway:[{}] does not connect to '{}' yet: it waits for {}",
                    inner.get_gateway_id(),
                    inner.gateway_host.as_str(),
                    signing_key_source.describe_missing()
                );
                told_key_is_missing = true;
            }

            tokio::time::sleep(KEY_WAIT_DELAY).await;
            continue;
        };

        told_key_is_missing = false;

        println!(
            "Gateway:[{}] Connecting to remote gateway with host '{}' and with timeout: {:?}",
            inner.get_gateway_id(),
            inner.gateway_host.as_str(),
            connect_timeout
        );
        let connect_feature = TcpStream::connect(inner.gateway_host.as_str());

        let connect_result = tokio::time::timeout(connect_timeout, connect_feature).await;

        if connect_result.is_err() {
            println!(
                "Gateway:[{}] Can not connect to Gateway Server with host '{}'. Timeout: {:?}",
                inner.get_gateway_id(),
                inner.gateway_host.as_str(),
                connect_timeout
            );
            tokio::time::sleep(Duration::from_secs(5)).await;
            continue;
        }

        let mut tcp_stream = match connect_result.unwrap() {
            Ok(tcp_stream) => {
                // Every frame is written whole: there is nothing for the kernel to wait for.
                let _ = tcp_stream.set_nodelay(true);
                tcp_stream
            }
            Err(err) => {
                println!(
                    "Gateway[{}]. Can not connect. Err: {:?}",
                    inner.get_gateway_id(),
                    err
                );
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
        };

        let handshake = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            perform_client_handshake(
                &mut tcp_stream,
                &signing_key,
                inner.gateway_id.as_str(),
                inner.compression,
                inner.server_public_key.as_ref(),
            ),
        );

        let handshake = tokio::select! {
            // Its place on the server is of the client which is started instead of it.
            _ = inner.stopped() => break,
            handshake = handshake => handshake,
        };

        let ClientHandshakeOutcome {
            session_keys,
            server_key,
        } = match handshake {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(err)) => {
                eprintln!(
                    "Gateway:[{}] handshake to '{}' failed: {err}",
                    inner.get_gateway_id(),
                    inner.gateway_host.as_str(),
                );
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
            Err(_) => {
                eprintln!(
                    "Gateway:[{}] handshake to '{}' timed out after {:?}",
                    inner.get_gateway_id(),
                    inner.gateway_host.as_str(),
                    HANDSHAKE_TIMEOUT
                );
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
        };

        if inner.server_public_key.is_none() && told_server_key != Some(server_key) {
            tell_server_is_not_checked(&inner, server_key.as_ref());
            told_server_key = Some(server_key);
        }

        let (read, write) = tcp_stream.into_split();
        let (sealer, opener) = session_keys.into_client_ends();

        let gateway_connection = TcpGatewayConnection::new(
            inner.gateway_host.clone(),
            write.into(),
            sealer,
            inner.compression,
            inner.allow_incoming_forward_connections,
        );

        let gateway_connection = Arc::new(gateway_connection);
        let now = DateTimeAsMicroseconds::now();
        gateway_connection.set_connection_timestamp(now);
        gateway_connection.set_gateway_id(inner.gateway_id.as_str());

        // The previous connection is closed before the loop comes round again, so nothing
        // should be displaced - closing it anyway keeps one live connection per client.
        if let Some(displaced) =
            inner.register_gateway_connection(&inner.gateway_id, gateway_connection.clone())
        {
            displaced.disconnect_gateway();
        }

        // Shut down while it connected: what it connected is closed. `shutdown` stops the client
        // before it closes what is registered, so a connection registered after that look is
        // closed here.
        if !inner.is_running() {
            gateway_connection.disconnect_gateway();
            inner.remove_gateway_connection(&inner.gateway_id, &gateway_connection);
            break;
        }

        crate::app::spawn_named(
            "tcp_gateway_client_read_loop",
            crate::tcp_gateway::gateway_read_loop(
                inner.clone(),
                read,
                opener,
                gateway_connection.clone(),
                TcpGatewayClientPacketHandler::new(debug),
                debug,
            ),
        );

        let sync_ids: Vec<&str> = inner
            .sync_ssl_certificates
            .iter()
            .map(|s| s.as_str())
            .collect();
        if !sync_ids.is_empty() {
            let request = TcpGatewayContract::SyncSslCertificatesRequest { cert_ids: sync_ids };
            gateway_connection.send_payload(&request);
        }

        super::gateway_ping_loop(gateway_connection.clone(), debug).await;

        // Whatever ended the ping loop, this connection is finished. Closing it ends its read
        // loop too - even one blocked on a socket whose peer vanished - which unregisters the
        // connection and closes everything tunnelled through it.
        gateway_connection.disconnect_gateway();
        inner.remove_gateway_connection(&inner.gateway_id, &gateway_connection);

        tokio::time::sleep(RECONNECT_DELAY).await;
    }
}

/// Says that the client takes whoever answers for its server, and what to write in the settings to
/// have it checked.
fn tell_server_is_not_checked(inner: &TcpGatewayInner, server_key: Option<&VerifyingKey>) {
    let what_to_do = match server_key {
        Some(server_key) => format!(
            "The one which has answered holds the key '{}': once you have made sure that it is the key of your server, name it in server_public_key of this client",
            crate::secure::openssh_verifying_key(server_key)
        ),
        None => "The one which has answered has no key: give the server one - private_key or ssh_credentials of its gateway_server - and name its public half in server_public_key of this client".to_string(),
    };

    println!(
        "Gateway:[{}] It is not checked that '{}' is the gateway server this client is to connect to. {what_to_do}",
        inner.get_gateway_id(),
        inner.gateway_host.as_str(),
    );
}
