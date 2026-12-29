use std::net::IpAddr;
use std::sync::atomic::AtomicU32;
use std::sync::Arc;

use rust_extensions::date_time::DateTimeAsMicroseconds;
use tokio::net::{TcpListener, TcpStream};

use super::super::*;
use super::*;
use crate::consts::ACCEPT_ERROR_DELAY;
use crate::tcp_gateway::handshake::{perform_server_handshake, HANDSHAKE_TIMEOUT};
use crate::types::WhiteListedIpList;

pub struct TcpGatewayServerParams {
    /// The address to listen at: `0.0.0.0:<port>`.
    pub listen: String,
    /// Who is let in.
    pub authorized_keys: GatewayServerKeys,
    /// Where the server takes the key its clients know it by; `None` - it has none.
    pub signing_key: Option<GatewaySigningKey>,
    /// Who may connect at all, before the handshake; `None` - anybody.
    pub allowed_ip: Option<WhiteListedIpList>,
    pub debug: bool,
}

pub struct TcpGatewayServer {
    inner: Arc<TcpGatewayInner>,
    next_connection_id: AtomicU32,
    /// The accept loop: it owns the listener, which is closed when the loop is aborted.
    listener_task: tokio::task::AbortHandle,
    /// The same task, to wait for its end: the port is free again only once it is over.
    listener_ended: parking_lot::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl TcpGatewayServer {
    /// Listens by the time it returns. A port which can not be had is the error of this call - the
    /// startup ends on it - and not a panic of the accept loop's task, which would end the task
    /// alone and leave the process running with no gateway listener.
    pub fn new(mut params: TcpGatewayServerParams) -> Result<Self, String> {
        let allowed_ip = params.allowed_ip.take();
        let debug = params.debug;

        println!("Starting TCP Gateway Server at address: {}", params.listen);

        let listener = bind(params.listen.as_str())?;

        println!("GATEWAY bind happened to {}", params.listen);

        let inner = Arc::new(TcpGatewayInner::new_server(
            "ServerGateway".to_string(),
            params,
        ));
        println!("GATEWAY spawning {}", inner.gateway_host.as_str(),);
        println!(
            "Gateway server at {}: {}",
            inner.gateway_host,
            describe_key(inner.signing_key.as_ref())
        );

        // Plain tokio::spawn here (not spawn_named): this runs inside
        // `AppContext::new`, and `APP_CTX` is not there until it has returned.
        // spawn_named touches APP_CTX (prometheus counter), and that deref
        // would wait for the context being built - forever, so the accept
        // loop would never be scheduled.
        let listener_ended =
            tokio::spawn(connection_loop(inner.clone(), listener, allowed_ip, debug));
        let listener_task = listener_ended.abort_handle();

        Ok(Self {
            inner,
            next_connection_id: AtomicU32::new(0),
            listener_task,
            listener_ended: parking_lot::Mutex::new(Some(listener_ended)),
        })
    }

    /// The address it listens at: `0.0.0.0:<port>`.
    pub fn listen_addr(&self) -> &str {
        self.inner.gateway_host.as_str()
    }

    /// The public half of the key its clients know the server by: a line for their
    /// `server_public_key`. `None` - it has none, or the store does not have it yet.
    pub fn public_key(&self) -> Option<String> {
        let key = self.inner.signing_key.as_ref()?.resolve()?;
        Some(crate::secure::openssh_public_key(&key))
    }

    /// Stops the server for good, and returns once its port is closed - another server may listen
    /// at it then. The connections of its clients, and everything tunnelled through them, are
    /// closed; a client which is in the middle of its handshake is not let in.
    pub async fn shutdown(&self) {
        println!(
            "Stopping TCP Gateway Server at address: {}",
            self.inner.gateway_host
        );

        // First: a connection registered after the look below sees it, and closes itself.
        self.inner.stop();
        self.listener_task.abort();

        let listener_ended = self.listener_ended.lock().take();

        if let Some(listener_ended) = listener_ended {
            // Cancelled: the listener is dropped with the task.
            let _ = listener_ended.await;
        }

        for connection in self.inner.get_gateway_connections() {
            connection.disconnect_gateway();
        }
    }

    /// Ids of the connections the server opens carry [`SERVER_CONNECTION_ID_FLAG`], so they
    /// never collide with the ids a client gives the connections it opens.
    pub fn get_next_connection_id(&self) -> u32 {
        let id = self
            .next_connection_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        SERVER_CONNECTION_ID_FLAG | (id & !SERVER_CONNECTION_ID_FLAG)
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
}

impl Drop for TcpGatewayServer {
    fn drop(&mut self) {
        println!(
            "Stopping TCP Gateway Server at address: {}",
            self.inner.gateway_host
        );
        self.inner.stop();

        // A server which is gone takes no connection: the port is closed, not left accepting
        // connections nothing will serve.
        self.listener_task.abort();
    }
}

/// `TcpListener::bind` without the `await`: [`TcpGatewayServer::new`] runs inside the `APP_CTX`
/// initializer, which is not async. Nothing here waits - `listen` is a literal address, so
/// nothing is resolved - and the socket is the one tokio's bind makes: on unix std sets
/// `SO_REUSEADDR` (on Windows neither of them does), and the same backlog. Like the
/// `tokio::spawn` next to it, it needs the runtime entered.
fn bind(listen: &str) -> Result<TcpListener, String> {
    std::net::TcpListener::bind(listen)
        .and_then(|listener| {
            // `from_std` takes the socket as it is, and a blocking one would park a runtime
            // thread in `accept`.
            listener.set_nonblocking(true)?;
            TcpListener::from_std(listener)
        })
        .map_err(|err| format!("Gateway server: can not listen at '{listen}': {err}"))
}

async fn connection_loop(
    tcp_gateway: Arc<TcpGatewayInner>,
    listener: TcpListener,
    allowed_ip: Option<WhiteListedIpList>,
    debug: bool,
) {
    while tcp_gateway.is_running() {
        let accept_result = listener.accept().await;

        let (tcp_stream, socket_addr) = match accept_result {
            Ok(value) => value,
            Err(err) => {
                println!(
                    "Failed to accept connection at {} for. Err: {:?}",
                    tcp_gateway.gateway_host.as_str(),
                    err
                );
                tokio::time::sleep(ACCEPT_ERROR_DELAY).await;
                continue;
            }
        };

        if let Some(allowed_ip) = allowed_ip.as_ref() {
            if !is_ip_allowed(allowed_ip, socket_addr.ip()) {
                println!(
                    "Rejected GATEWAY connection from host: {} on {}: the IP is not in allowed_ip",
                    socket_addr,
                    tcp_gateway.get_gateway_id()
                );
                // Dropping the stream closes it.
                continue;
            }
        }

        // Always log accepted inbound connections (not gated by debug) so the
        // operator can confirm the gateway is reachable.
        println!(
            "Accepted GATEWAY connection from host: {} on {}",
            socket_addr,
            tcp_gateway.get_gateway_id()
        );

        let tcp_gateway_clone = tcp_gateway.clone();
        crate::app::spawn_named(
            "tcp_gateway_server_inbound_handshake",
            handle_inbound(tcp_gateway_clone, tcp_stream, socket_addr.ip(), debug),
        );
    }
}

/// What the log says of the key of a server which starts.
fn describe_key(signing_key: Option<&GatewaySigningKey>) -> String {
    let Some(signing_key) = signing_key else {
        return "it has no key of its own - private_key or ssh_credentials - so its clients can not check that they are connected to it".to_string();
    };

    match signing_key.resolve() {
        Some(key) => format!(
            "its clients know it by the key '{}' - their server_public_key",
            crate::secure::openssh_public_key(&key)
        ),
        None => format!(
            "the clients which check its key do not connect yet: it waits for {}",
            signing_key.describe_missing()
        ),
    }
}

/// `allowed_ip` holds IPv4 addresses and ranges; an IPv6 peer passes only as an IPv4-mapped
/// address.
pub fn is_ip_allowed(allowed_ip: &WhiteListedIpList, ip: IpAddr) -> bool {
    let ip = match ip {
        IpAddr::V4(ip) => ip,
        IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
            Some(ip) => ip,
            None => return false,
        },
    };

    allowed_ip.is_whitelisted(&ip)
}

async fn handle_inbound(
    tcp_gateway: Arc<TcpGatewayInner>,
    mut stream: TcpStream,
    peer_ip: IpAddr,
    debug: bool,
) {
    // Every frame is written whole: there is nothing for the kernel to wait for.
    let _ = stream.set_nodelay(true);

    // The keys of the store as they are now: one set or removed a moment ago counts.
    let authorized_keys = match tcp_gateway.authorized_keys.as_ref() {
        Some(keys) => keys.current(),
        None => {
            eprintln!("Gateway server: no authorized_keys configured, dropping inbound");
            return;
        }
    };

    // The same with its own key. One the store does not have yet keeps nobody out but the clients
    // which check it.
    let signing_key = tcp_gateway
        .signing_key
        .as_ref()
        .and_then(|signing_key| signing_key.resolve());

    let handshake = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        perform_server_handshake(
            &mut stream,
            authorized_keys.as_slice(),
            signing_key.as_deref(),
            peer_ip,
        ),
    );

    let handshake = tokio::select! {
        // The server is stopped, and the keys the handshake is checked against are of the past.
        _ = tcp_gateway.stopped() => return,
        handshake = handshake => handshake,
    };

    let outcome = match handshake {
        Ok(Ok(outcome)) => outcome,
        Ok(Err(err)) => {
            eprintln!(
                "Gateway server handshake with {peer_ip} failed at {}: {err}",
                tcp_gateway.gateway_host.as_str()
            );
            return;
        }
        Err(_) => {
            eprintln!(
                "Gateway server handshake at {} timed out after {:?}",
                tcp_gateway.gateway_host.as_str(),
                HANDSHAKE_TIMEOUT
            );
            return;
        }
    };

    if debug {
        println!(
            "Gateway server handshake ok with client '{}' (timestamp_us={}, compress={}: {})",
            outcome.gateway_name,
            outcome.timestamp_us,
            outcome.compression.as_u8(),
            outcome.compression
        );
    }

    let (read, write) = stream.into_split();
    let (sealer, opener) = outcome.session_keys.into_server_ends();

    // Packed with the level the client has asked for: compression is the client's setting, and
    // it is the same in both directions.
    let gateway_connection = TcpGatewayConnection::new(
        tcp_gateway.gateway_host.clone(),
        write.into(),
        sealer,
        outcome.compression,
        true,
    );

    let gateway_connection = Arc::new(gateway_connection);
    let timestamp = DateTimeAsMicroseconds::new(outcome.timestamp_us);
    gateway_connection.set_connection_timestamp(timestamp);
    gateway_connection.set_gateway_id(outcome.gateway_name.as_str());

    let displaced = tcp_gateway
        .register_gateway_connection(outcome.gateway_name.as_str(), gateway_connection.clone());

    // The client reconnected while its previous connection is still around - typically one the
    // client already gave up on, which this side has not noticed yet. Nothing routes to it any
    // more, so it goes, together with whatever was tunnelled through it.
    if let Some(displaced) = displaced {
        println!(
            "Gateway server: client '{}' reconnected - closing its previous connection",
            outcome.gateway_name
        );
        displaced.disconnect_gateway();
    }

    // Stopped while the connection was being registered: `shutdown` may have looked at the
    // connections before it was there.
    if !tcp_gateway.is_running() {
        gateway_connection.disconnect_gateway();
        tcp_gateway.remove_gateway_connection(outcome.gateway_name.as_str(), &gateway_connection);
        return;
    }

    crate::app::spawn_named(
        "tcp_gateway_server_read_loop",
        crate::tcp_gateway::gateway_read_loop(
            tcp_gateway,
            read,
            opener,
            gateway_connection,
            TcpGatewayServerPacketHandler,
            debug,
        ),
    );
}
