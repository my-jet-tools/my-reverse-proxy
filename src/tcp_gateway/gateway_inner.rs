use std::{collections::HashMap, sync::Arc};

use ed25519_dalek::VerifyingKey;
use parking_lot::Mutex;
use tokio_util::sync::CancellationToken;

use super::{
    client::TcpGatewayClientParams,
    server::{GatewayServerKeys, TcpGatewayServerParams},
    session::CompressionLevel,
    GatewaySigningKey, TcpGatewayConnection,
};

pub struct TcpGatewayInner {
    pub gateway_id: Arc<String>,
    pub gateway_host: Arc<String>,
    /// Cancelled when the server or the client is stopped, for good.
    stopped: CancellationToken,
    connection: Mutex<HashMap<String, Arc<TcpGatewayConnection>>>,
    pub allow_incoming_forward_connections: bool,
    /// A client: the certificates it asks its server for, and all it takes.
    pub sync_ssl_certificates: Vec<String>,
    /// A server: who it lets in.
    pub authorized_keys: Option<Arc<GatewayServerKeys>>,
    /// Where this end takes the key it proves who it is with, at every handshake. A client always
    /// has one, a server may go without.
    pub signing_key: Option<GatewaySigningKey>,
    /// A client: the key its server has to hold, when it is checked.
    pub server_public_key: Option<VerifyingKey>,
    /// A client: what the batches of its gateway connection are packed with, in both directions -
    /// it says so in its handshake. A server has no say of its own: it packs with the level each
    /// of its clients asks for.
    pub compression: CompressionLevel,
}

impl TcpGatewayInner {
    pub fn new_server(gateway_id: String, params: TcpGatewayServerParams) -> Self {
        Self {
            gateway_id: Arc::new(gateway_id),
            gateway_host: Arc::new(params.listen),
            stopped: CancellationToken::new(),
            connection: Mutex::default(),
            allow_incoming_forward_connections: true,
            sync_ssl_certificates: Vec::new(),
            authorized_keys: Some(Arc::new(params.authorized_keys)),
            signing_key: params.signing_key,
            server_public_key: None,
            compression: CompressionLevel::OFF,
        }
    }

    pub fn new_client(params: TcpGatewayClientParams) -> Self {
        Self {
            gateway_id: Arc::new(params.id),
            gateway_host: Arc::new(params.remote_endpoint),
            stopped: CancellationToken::new(),
            connection: Mutex::default(),
            allow_incoming_forward_connections: params.allow_incoming_forward_connections,
            sync_ssl_certificates: params.sync_ssl_certificates,
            authorized_keys: None,
            signing_key: Some(params.signing_key),
            server_public_key: params.server_public_key,
            compression: params.compression,
        }
    }

    /// Registers `connection` under `id` and returns the connection it displaced, which the
    /// caller closes: a peer that reconnected leaves its previous connection behind.
    pub fn register_gateway_connection(
        &self,
        id: &str,
        connection: Arc<TcpGatewayConnection>,
    ) -> Option<Arc<TcpGatewayConnection>> {
        let displaced = {
            let mut connection_access = self.connection.lock();
            connection_access.insert(id.to_string(), connection.clone())
        };

        displaced.filter(|itm| !Arc::ptr_eq(itm, &connection))
    }

    /// Unregisters `connection` - and only it. An old connection is often torn down after a
    /// reconnect has already registered the new one under the same id, and removing by id
    /// alone would leave a live connection that no route can find.
    pub fn remove_gateway_connection(&self, id: &str, connection: &Arc<TcpGatewayConnection>) {
        let mut connection_access = self.connection.lock();

        let is_registered = connection_access
            .get(id)
            .is_some_and(|registered| Arc::ptr_eq(registered, connection));

        if is_registered {
            connection_access.remove(id);
        }
    }

    pub fn get_gateway_connection(&self, id: &str) -> Option<Arc<TcpGatewayConnection>> {
        let connection_access = self.connection.lock();
        connection_access.get(id).cloned()
    }

    pub fn get_gateway_connections(&self) -> Vec<Arc<TcpGatewayConnection>> {
        let connection_access = self.connection.lock();
        connection_access.values().cloned().collect()
    }

    pub fn get_gateway_id(&self) -> &str {
        &self.gateway_id
    }

    pub fn stop(&self) {
        self.stopped.cancel();
    }

    pub fn is_running(&self) -> bool {
        !self.stopped.is_cancelled()
    }

    /// Returns once the server or the client is stopped.
    pub async fn stopped(&self) {
        self.stopped.cancelled().await
    }
}
