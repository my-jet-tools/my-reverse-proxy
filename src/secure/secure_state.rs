use std::{collections::HashMap, sync::Arc};

use arc_swap::ArcSwapOption;
use ed25519_dalek::{SigningKey, VerifyingKey};

use super::*;
use crate::{
    configurations::IpListUsers,
    google_sessions::{GoogleSessions, SignedInUser},
    oauth::now_unix_seconds,
};

/// The secure side of the proxy: whether it is initialized, the store it opened, the network keys
/// and the private keys. See docs/secure-parameters.md.
///
/// The network keys are one pool, by their ids ([`NetworkKeyPool`]): the snapshot `/api/initialize`
/// gives, and what the encrypted API changes since. Sources are read with all of them, a location
/// names any of them with `network_key:`, and the encrypted calls of the control port take the one
/// with the id `default` ([`NetworkKeys`]).
pub struct SecureState {
    /// Held by whatever writes the store - an initialize, a private key installed or removed - one
    /// at a time.
    write_lock: tokio::sync::Mutex<()>,
    opened: ArcSwapOption<OpenedStore>,
    pub network_keys: NetworkKeys,
    /// The private keys of the store. An `Arc` of its own: a gateway client takes its key from here
    /// at every connect.
    pub private_keys: Arc<PrivateKeys>,
    /// The public keys of the store the gateway server lets in. An `Arc` of its own: the server
    /// looks at them at every handshake.
    pub gateway_authorized_keys: Arc<AuthorizedKeys>,
    /// The pool of network keys: sources are read with them, and a location with `network_key:`
    /// decrypts the request bodies it passes on with them. Read at every such read and request.
    pub network_key_pool: Arc<NetworkKeyPool>,
    /// The ways people sign in with Google. Read at every request of an endpoint which names one.
    pub google_auths: Arc<GoogleAuths>,
    /// Who has signed in by them: an encrypted file next to the store.
    pub google_sessions: Arc<GoogleSessions>,
}

/// What the name of the file with the sessions adds to the one of the store.
const SESSIONS_FILE_END: &str = ".sessions";

/// The store `POST /api/initialize` opened, and the files key it opened it with: kept in memory
/// until the process stops, and written nowhere. `model` is what the file holds now.
struct OpenedStore {
    path: String,
    files_key: SecureKey,
    model: parking_lot::Mutex<SecureStoreModel>,
}

/// Why the store was not changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecureStoreError {
    /// `POST /api/initialize` has not opened the store yet.
    NotInitialized,
    /// The id is taken: by a key of the store, or by a gateway client of the settings.
    Conflict(String),
    /// The call names what the store does not have - a connection, the private key which is not
    /// there - or gives what can not work.
    Invalid(String),
    /// The store can not be written: the message says which file and why.
    Failed(String),
}

impl SecureStoreError {
    /// What the caller is told.
    pub fn message(&self) -> String {
        match self {
            Self::NotInitialized => {
                "The proxy is not initialized: POST /api/initialize first".to_string()
            }
            Self::Conflict(reason) | Self::Invalid(reason) | Self::Failed(reason) => reason.clone(),
        }
    }
}

/// What an initialize did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitializeOutcome {
    /// There was no store: it is created, encrypted with this key.
    Created,
    /// The store opened with this key - or it already was, with this same key.
    Initialized,
}

impl InitializeOutcome {
    /// The word the caller is answered with.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Created => "Created",
            Self::Initialized => "Initialized",
        }
    }
}

/// Why an initialize did not happen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InitializeError {
    /// A key which is not base64 of 32 bytes, or an empty list of network keys.
    BadRequest(String),
    /// The store is there and this key does not open it, or the proxy is already initialized with
    /// another key. Nothing changed.
    InvalidKey,
    /// The store can not be read or written: the message says which file and why.
    Failed(String),
}

impl SecureState {
    pub fn new() -> Self {
        Self {
            write_lock: tokio::sync::Mutex::new(()),
            opened: ArcSwapOption::empty(),
            network_keys: NetworkKeys::new(),
            private_keys: Arc::new(PrivateKeys::new()),
            gateway_authorized_keys: Arc::new(AuthorizedKeys::new()),
            network_key_pool: Arc::new(NetworkKeyPool::new()),
            google_auths: Arc::new(GoogleAuths::new()),
            google_sessions: Arc::new(GoogleSessions::new()),
        }
    }

    /// What a source gave - a file, an answer with `content_encoding` - read with every key of the
    /// pool of network keys. Whichever key opens it, it is read; see [`read_source`].
    pub fn read_source(
        &self,
        body: Vec<u8>,
        content_encoding: Option<&str>,
    ) -> Result<Vec<u8>, String> {
        read_source(
            body,
            content_encoding,
            self.network_key_pool.count(),
            |body| self.network_key_pool.try_open(body),
        )
    }

    /// Whether `POST /api/initialize` has succeeded since the proxy started.
    pub fn is_initialized(&self) -> bool {
        self.opened.load().is_some()
    }

    /// `POST /api/initialize`: opens the store at `store_file` with `key` - or creates it, if
    /// there is none - and takes its network keys. `network_keys`, when given, is the snapshot of
    /// the pool - `{id, key}` each - which replaces the whole pool: a key it does not list is gone.
    /// Without it the pool stays as the store keeps it.
    ///
    /// Once initialized, the store stays where it was opened: the same key answers `Initialized`
    /// (and may give a new snapshot), any other is `InvalidKey`.
    pub async fn initialize(
        &self,
        store_file: &str,
        key: &str,
        network_keys: Option<&[GivenNetworkKey]>,
    ) -> Result<InitializeOutcome, InitializeError> {
        let files_key = parse_secure_key(key, "key").map_err(InitializeError::BadRequest)?;

        let snapshot = match network_keys {
            Some(list) => Some(parse_network_keys(list)?),
            None => None,
        };

        let _writing = self.write_lock.lock().await;

        if let Some(opened) = self.opened.load_full() {
            if !same_secure_key(&opened.files_key, &files_key) {
                return Err(InitializeError::InvalidKey);
            }

            if let Some(snapshot) = snapshot {
                // Everything else the store holds stays as it is.
                let mut model = opened.model.lock().clone();
                model.network_key_pool = stored_pool(snapshot);
                let pool = network_key_pool_of(&opened.path, &model.network_key_pool)
                    .map_err(InitializeError::Failed)?;
                write_store(opened.path.clone(), files_key, model.clone())
                    .await
                    .map_err(InitializeError::Failed)?;
                *opened.model.lock() = model;
                self.set_network_keys(pool);
            }

            return Ok(InitializeOutcome::Initialized);
        }

        let path = crate::settings::expand_home(store_file).map_err(InitializeError::Failed)?;

        let lookup = {
            let path = path.clone();
            let files_key = files_key.clone();
            tokio::task::spawn_blocking(move || read_secure_store(&path, &files_key))
                .await
                .map_err(|err| {
                    InitializeError::Failed(format!("reading the secure store did not end: {err}"))
                })?
                .map_err(InitializeError::Failed)?
        };

        let (outcome, model) = match lookup {
            SecureStoreLookup::WrongKey => return Err(InitializeError::InvalidKey),
            SecureStoreLookup::Missing => {
                let model = SecureStoreModel {
                    network_key_pool: stored_pool(snapshot.unwrap_or_default()),
                    ..Default::default()
                };
                write_store(path.clone(), files_key.clone(), model.clone())
                    .await
                    .map_err(InitializeError::Failed)?;
                (InitializeOutcome::Created, model)
            }
            SecureStoreLookup::Opened(model) => {
                let mut model = *model;
                if let Some(snapshot) = snapshot {
                    model.network_key_pool = stored_pool(snapshot);
                    write_store(path.clone(), files_key.clone(), model.clone())
                        .await
                        .map_err(InitializeError::Failed)?;
                }
                (InitializeOutcome::Initialized, model)
            }
        };

        let pool =
            network_key_pool_of(&path, &model.network_key_pool).map_err(InitializeError::Failed)?;
        let private_keys =
            private_keys_of(&path, &model.private_keys).map_err(InitializeError::Failed)?;
        let authorized_keys = authorized_keys_of(&path, &model.gateway_authorized_keys)
            .map_err(InitializeError::Failed)?;
        let google_auths =
            google_auths_of(&path, &model.google_auths).map_err(InitializeError::Failed)?;

        // The sessions go first: with the ways to sign in there, a request which shows a session
        // is told that it is over when it is not found.
        self.google_sessions
            .open(format!("{path}{SESSIONS_FILE_END}"), files_key.clone())
            .await;

        self.set_network_keys(pool);
        self.private_keys.set_all(private_keys);
        self.gateway_authorized_keys.set_all(authorized_keys);
        self.google_auths.set_all(google_auths);
        self.clean_up_google_sessions().await;
        self.opened.store(Some(Arc::new(OpenedStore {
            path,
            files_key,
            model: parking_lot::Mutex::new(model),
        })));

        Ok(outcome)
    }

    /// Takes away the sessions of the sign-ins with Google which let nobody in any more: their time
    /// is out, or the person is not let in. Before initialize there are none.
    pub async fn clean_up_google_sessions(&self) {
        self.google_sessions
            .clean_up(&self.google_auths, now_unix_seconds())
            .await;
    }

    /// Who is let in now by the ways to sign in with Google of the store, and from where: by the
    /// users in order. Nobody before initialize.
    pub fn signed_in_users(&self, ip_list_users: &IpListUsers) -> Vec<SignedInUser> {
        self.google_sessions
            .signed_in_users(&self.google_auths, ip_list_users, now_unix_seconds())
    }

    /// The keys of the pool in memory: all of them for reading and the locations, `default` for the
    /// control port.
    fn set_network_keys(&self, pool: Vec<(String, SecureKey)>) {
        let control = pool
            .iter()
            .filter(|(id, _)| id == DEFAULT_NETWORK_KEY_ID)
            .cloned()
            .collect();

        self.network_keys.set(control);
        self.network_key_pool.set_all(pool);
    }

    /// Installs `key` under `id` - in place of the key the id had, if it had one - and writes the
    /// store. A gateway client which names `id` signs its next connect with it.
    pub async fn set_private_key(&self, id: &str, key: SigningKey) -> Result<(), SecureStoreError> {
        self.change_store(|model| {
            model.private_keys.retain(|itm| itm.id != id);
            model.private_keys.push(StoredPrivateKey {
                id: id.to_string(),
                ed25519: key.to_bytes().to_vec(),
            });
            model.private_keys.sort_by(|a, b| a.id.cmp(&b.id));
            Ok(true)
        })
        .await
        .map(|_| ())
    }

    /// A new Ed25519 key under `id`, and the store written; its public half is returned. An id
    /// which has a key is refused: the clients which sign with that key would be cut off.
    pub async fn generate_private_key(&self, id: &str) -> Result<VerifyingKey, SecureStoreError> {
        let key = generate_signing_key();
        let public = key.verifying_key();

        self.change_store(|model| {
            if model.private_keys.iter().any(|itm| itm.id == id) {
                return Err(SecureStoreError::Conflict(format!(
                    "There is a private key '{id}' already: delete it first, or take another id"
                )));
            }

            model.private_keys.push(StoredPrivateKey {
                id: id.to_string(),
                ed25519: key.to_bytes().to_vec(),
            });
            model.private_keys.sort_by(|a, b| a.id.cmp(&b.id));
            Ok(true)
        })
        .await?;

        Ok(public)
    }

    /// Removes the key `id` and writes the store. `false`: there was no such key, and nothing is
    /// written.
    pub async fn delete_private_key(&self, id: &str) -> Result<bool, SecureStoreError> {
        self.change_store(|model| {
            let before = model.private_keys.len();
            model.private_keys.retain(|itm| itm.id != id);
            Ok(model.private_keys.len() != before)
        })
        .await
    }

    /// Installs `key` in the pool under `id` - in place of the key the id had, if it had one - and
    /// writes the store. Sources are read with it, and the locations which name `id` decrypt with
    /// it, from the next request on; under `default` the encrypted control API takes it from the
    /// next call on.
    ///
    /// A key the pool has under another id is refused: a key is kept under one id, the one a
    /// location names.
    pub async fn set_network_key(&self, id: &str, key: SecureKey) -> Result<(), SecureStoreError> {
        self.change_store(|model| {
            if let Some(other) = model
                .network_key_pool
                .iter()
                .find(|itm| itm.id != id && same_stored_key(&itm.key, &key))
            {
                return Err(SecureStoreError::Conflict(format!(
                    "This key is in the store already, as the network key '{}': a key is kept under one id",
                    other.id
                )));
            }

            model.network_key_pool.retain(|itm| itm.id != id);
            model.network_key_pool.push(StoredNetworkKey {
                id: id.to_string(),
                key: key.to_vec(),
            });
            model.network_key_pool.sort_by(|a, b| a.id.cmp(&b.id));
            Ok(true)
        })
        .await
        .map(|_| ())
    }

    /// A new random key in the pool under `id`, and the store written. An id which has a key is
    /// refused: the clients which encrypt with that key would be cut off.
    pub async fn generate_network_key(&self, id: &str) -> Result<(), SecureStoreError> {
        let key = generate_secure_key();

        self.change_store(|model| {
            if model.network_key_pool.iter().any(|itm| itm.id == id) {
                return Err(SecureStoreError::Conflict(format!(
                    "There is a network key '{id}' already: delete it first, or take another id"
                )));
            }

            model.network_key_pool.push(StoredNetworkKey {
                id: id.to_string(),
                key: key.to_vec(),
            });
            model.network_key_pool.sort_by(|a, b| a.id.cmp(&b.id));
            Ok(true)
        })
        .await
        .map(|_| ())
    }

    /// Removes the key `id` from the pool and writes the store. `false`: there was no such key, and
    /// nothing is written. `default` is not removed here: the encrypted control API - this very
    /// call - is encrypted with it, and would take no call after; a snapshot of initialize replaces
    /// it.
    pub async fn delete_network_key(&self, id: &str) -> Result<bool, SecureStoreError> {
        self.change_store(|model| {
            if id == DEFAULT_NETWORK_KEY_ID {
                return Err(SecureStoreError::Conflict(format!(
                    "'{DEFAULT_NETWORK_KEY_ID}' is the key of the encrypted control API: replace it with /api/network-keys/v1/set, or give a snapshot to POST /api/initialize"
                )));
            }

            let before = model.network_key_pool.len();
            model.network_key_pool.retain(|itm| itm.id != id);
            Ok(model.network_key_pool.len() != before)
        })
        .await
    }

    /// The ids of the keys of the pool, in order: none before initialize.
    pub fn network_key_ids(&self) -> Vec<String> {
        match self.opened.load().as_ref() {
            Some(opened) => opened
                .model
                .lock()
                .network_key_pool
                .iter()
                .map(|itm| itm.id.clone())
                .collect(),
            None => Vec::new(),
        }
    }

    /// The key `id` of the pool, as standard base64 - what a client is configured with. `None`:
    /// the pool has no such key, or the store is not opened.
    pub fn network_key_base64(&self, id: &str) -> Option<zeroize::Zeroizing<String>> {
        use base64::Engine;

        let opened = self.opened.load_full()?;
        let model = opened.model.lock();
        let stored = model.network_key_pool.iter().find(|itm| itm.id == id)?;

        Some(zeroize::Zeroizing::new(
            base64::engine::general_purpose::STANDARD.encode(&stored.key),
        ))
    }

    /// The connections to gateways of the store, by their ids in order: none before initialize.
    pub fn gateway_connections(&self) -> Vec<StoredGatewayConnection> {
        match self.opened.load().as_ref() {
            Some(opened) => opened.model.lock().gateway_connections.clone(),
            None => Vec::new(),
        }
    }

    /// Keeps `connection` in the store, in place of the one of its id. The private key it names
    /// has to be in the store: a connection with no key would wait for it in silence.
    pub async fn set_gateway_connection(
        &self,
        connection: StoredGatewayConnection,
    ) -> Result<(), SecureStoreError> {
        self.change_store(|model| {
            check_private_key_is_there(model, &connection.private_key)?;

            if model.gateway_connections.contains(&connection) {
                return Ok(false);
            }

            model
                .gateway_connections
                .retain(|itm| itm.id != connection.id);
            model.gateway_connections.push(connection);
            model.gateway_connections.sort_by(|a, b| a.id.cmp(&b.id));
            Ok(true)
        })
        .await
        .map(|_| ())
    }

    /// Removes the connection `id` and writes the store. `false`: there was no such connection.
    pub async fn delete_gateway_connection(&self, id: &str) -> Result<bool, SecureStoreError> {
        self.change_store(|model| {
            let before = model.gateway_connections.len();
            model.gateway_connections.retain(|itm| itm.id != id);
            Ok(model.gateway_connections.len() != before)
        })
        .await
    }

    /// The ways people sign in with Google, by their ids in order: none before initialize.
    pub fn stored_google_auths(&self) -> Vec<StoredGoogleAuth> {
        match self.opened.load().as_ref() {
            Some(opened) => opened.model.lock().google_auths.clone(),
            None => Vec::new(),
        }
    }

    /// Keeps `google_auth` - as [`GoogleAuthInput::check`] leaves it - in the store, in place of
    /// the one of its id. With no secret in it, the one which is kept for this OAuth client stays.
    /// The next request is let in by it, and the sessions of who is not are over.
    pub async fn set_google_auth(
        &self,
        mut google_auth: StoredGoogleAuth,
    ) -> Result<(), SecureStoreError> {
        let changed = self
            .change_store(|model| {
                let kept = model
                    .google_auths
                    .iter()
                    .find(|itm| itm.id == google_auth.id);

                if google_auth.client_secret.is_empty() {
                    let kept = kept
                        .filter(|kept| kept.client_id == google_auth.client_id)
                        .ok_or_else(|| {
                            SecureStoreError::Invalid(
                                "client_secret is needed: none is kept for this client_id"
                                    .to_string(),
                            )
                        })?;

                    google_auth.client_secret = kept.client_secret.clone();
                }

                if kept == Some(&google_auth) {
                    return Ok(false);
                }

                model.google_auths.retain(|itm| itm.id != google_auth.id);
                model.google_auths.push(google_auth);
                model.google_auths.sort_by(|a, b| a.id.cmp(&b.id));
                Ok(true)
            })
            .await?;

        if changed {
            self.clean_up_google_sessions().await;
        }

        Ok(())
    }

    /// Removes the way `id` to sign in, and ends the sessions made by it: the endpoints which name
    /// it let nobody in. `false`: there was no such way.
    pub async fn delete_google_auth(&self, id: &str) -> Result<bool, SecureStoreError> {
        let deleted = self
            .change_store(|model| {
                let before = model.google_auths.len();
                model.google_auths.retain(|itm| itm.id != id);
                Ok(model.google_auths.len() != before)
            })
            .await?;

        if deleted {
            self.clean_up_google_sessions().await;
        }

        Ok(deleted)
    }

    /// The secure settings document of the store: none before initialize, or when it is blank.
    pub fn secure_settings(&self) -> Option<String> {
        let opened = self.opened.load();
        let opened = opened.as_ref()?;
        let model = opened.model.lock();

        if crate::settings::SettingsModel::is_blank_content(model.settings_yaml.as_bytes()) {
            return None;
        }

        Some(model.settings_yaml.clone())
    }

    /// Keeps `content` as the secure settings document - in place of the one there was; a blank
    /// one removes it.
    pub async fn set_secure_settings(&self, content: String) -> Result<(), SecureStoreError> {
        self.change_store(|model| {
            if model.settings_yaml == content {
                return Ok(false);
            }

            model.settings_yaml = content;
            Ok(true)
        })
        .await
        .map(|_| ())
    }

    /// The addresses MCP sessions read the secure settings from without admin mode: none before
    /// initialize.
    pub fn admin_read_mode_ip_whitelist(&self) -> Vec<String> {
        let opened = self.opened.load();

        match opened.as_ref() {
            Some(opened) => opened.model.lock().admin_read_mode_ip_whitelist.clone(),
            None => Vec::new(),
        }
    }

    /// Keeps `ip_whitelist` - checked with [`check_admin_read_mode_ip_whitelist`] - in place of the list
    /// there was.
    pub async fn set_admin_read_mode_ip_whitelist(
        &self,
        ip_whitelist: Vec<String>,
    ) -> Result<(), SecureStoreError> {
        self.change_store(|model| {
            if model.admin_read_mode_ip_whitelist == ip_whitelist {
                return Ok(false);
            }

            model.admin_read_mode_ip_whitelist = ip_whitelist;
            Ok(true)
        })
        .await
        .map(|_| ())
    }

    /// The gateway server of the store: none before initialize, or when none is set.
    pub fn gateway_server(&self) -> Option<StoredGatewayServer> {
        let opened = self.opened.load();
        let opened = opened.as_ref()?;
        let model = opened.model.lock();
        model.gateway_server.clone()
    }

    /// Whether the store can keep `server`: it is opened, and the private key `server` names - when
    /// it names one - is in it.
    pub fn check_gateway_server(
        &self,
        server: &StoredGatewayServer,
    ) -> Result<(), SecureStoreError> {
        let opened = self.opened.load();
        let opened = opened.as_ref().ok_or(SecureStoreError::NotInitialized)?;
        let model = opened.model.lock();
        check_private_key_of_server(&model, server)
    }

    /// Keeps `server` in the store, in place of the one there was. It has to pass
    /// [`Self::check_gateway_server`].
    pub async fn set_gateway_server(
        &self,
        server: StoredGatewayServer,
    ) -> Result<(), SecureStoreError> {
        self.change_store(|model| {
            check_private_key_of_server(model, &server)?;

            if model.gateway_server.as_ref() == Some(&server) {
                return Ok(false);
            }

            model.gateway_server = Some(server);
            Ok(true)
        })
        .await
        .map(|_| ())
    }

    /// Removes the gateway server from the store. `false`: there was none.
    pub async fn delete_gateway_server(&self) -> Result<bool, SecureStoreError> {
        self.change_store(|model| Ok(model.gateway_server.take().is_some()))
            .await
    }

    /// Lets a client which signs with `key` in through the gateway server under the gateway name
    /// `id`, from the addresses of `ip_white_list` - in place of what the id had - and writes the
    /// store. The next handshake takes it.
    pub async fn set_gateway_authorized_key(
        &self,
        id: &str,
        key: VerifyingKey,
        ip_white_list: Vec<String>,
    ) -> Result<(), SecureStoreError> {
        self.change_store(|model| {
            model.gateway_authorized_keys.retain(|itm| itm.id != id);
            model.gateway_authorized_keys.push(StoredAuthorizedKey {
                id: id.to_string(),
                ed25519_public: key.to_bytes().to_vec(),
                ip_white_list,
            });
            model
                .gateway_authorized_keys
                .sort_by(|a, b| a.id.cmp(&b.id));
            Ok(true)
        })
        .await
        .map(|_| ())
    }

    /// Stops letting the key `id` in, and writes the store. A gateway connection it let in stays
    /// up; the next handshake with it is refused. `false`: there was no such key.
    pub async fn delete_gateway_authorized_key(&self, id: &str) -> Result<bool, SecureStoreError> {
        self.change_store(|model| {
            let before = model.gateway_authorized_keys.len();
            model.gateway_authorized_keys.retain(|itm| itm.id != id);
            Ok(model.gateway_authorized_keys.len() != before)
        })
        .await
    }

    /// `change` the model the store holds; when it says it changed something, the store is
    /// written, and only then are the keys in memory replaced. What `change` refuses is the error,
    /// and nothing is written.
    async fn change_store(
        &self,
        change: impl FnOnce(&mut SecureStoreModel) -> Result<bool, SecureStoreError>,
    ) -> Result<bool, SecureStoreError> {
        let _writing = self.write_lock.lock().await;

        let opened = self
            .opened
            .load_full()
            .ok_or(SecureStoreError::NotInitialized)?;

        let mut model = opened.model.lock().clone();

        if !change(&mut model)? {
            return Ok(false);
        }

        let private_keys =
            private_keys_of(&opened.path, &model.private_keys).map_err(SecureStoreError::Failed)?;
        let authorized_keys = authorized_keys_of(&opened.path, &model.gateway_authorized_keys)
            .map_err(SecureStoreError::Failed)?;
        let pool = network_key_pool_of(&opened.path, &model.network_key_pool)
            .map_err(SecureStoreError::Failed)?;
        let google_auths =
            google_auths_of(&opened.path, &model.google_auths).map_err(SecureStoreError::Failed)?;

        write_store(opened.path.clone(), opened.files_key.clone(), model.clone())
            .await
            .map_err(SecureStoreError::Failed)?;

        *opened.model.lock() = model;
        self.private_keys.set_all(private_keys);
        self.gateway_authorized_keys.set_all(authorized_keys);
        self.set_network_keys(pool);
        self.google_auths.set_all(google_auths);

        Ok(true)
    }
}

/// The admin-read-mode-ip-whitelist: the addresses from which MCP sessions read, without admin
/// mode, everything admin mode guards. Entries of `ip_white_lists` - IPv4 addresses, `from-to`
/// ranges, subnets - and never `*`, which would let the whole internet read it. Whitespace around an entry is not part of it; an empty list is
/// nobody.
pub fn check_admin_read_mode_ip_whitelist(ip_whitelist: &[String]) -> Result<Vec<String>, String> {
    ip_whitelist
        .iter()
        .map(|entry| {
            let entry = entry.trim();

            if entry == crate::types::WHITE_LIST_EVERYBODY {
                return Err(
                    "ip_whitelist: `*` would let anybody read what admin mode guards - name the addresses"
                        .to_string(),
                );
            }

            crate::types::check_ip_white_list_entry(entry)
                .map_err(|err| format!("ip_whitelist: {err}"))?;

            Ok(entry.to_string())
        })
        .collect()
}

/// What names a private key names one which is there: another one would be waited for in silence.
fn check_private_key_is_there(model: &SecureStoreModel, id: &str) -> Result<(), SecureStoreError> {
    if model.private_keys.iter().any(|itm| itm.id == id) {
        return Ok(());
    }

    Err(SecureStoreError::Invalid(format!(
        "There is no private key '{id}' in the secure store: generate or set it first"
    )))
}

fn check_private_key_of_server(
    model: &SecureStoreModel,
    server: &StoredGatewayServer,
) -> Result<(), SecureStoreError> {
    if server.private_key.is_empty() {
        return Ok(());
    }

    check_private_key_is_there(model, &server.private_key)
}

/// The private keys of the store as signing keys, by their ids.
fn private_keys_of(
    path: &str,
    keys: &[StoredPrivateKey],
) -> Result<HashMap<String, Arc<SigningKey>>, String> {
    keys.iter()
        .map(|itm| {
            let bytes: [u8; 32] = itm.ed25519.as_slice().try_into().map_err(|_| {
                format!(
                    "the secure store {path} has a private key '{}' of {} bytes",
                    itm.id,
                    itm.ed25519.len()
                )
            })?;
            Ok((itm.id.clone(), Arc::new(SigningKey::from_bytes(&bytes))))
        })
        .collect()
}

/// The public keys the gateway server lets in, by their ids.
fn authorized_keys_of(
    path: &str,
    keys: &[StoredAuthorizedKey],
) -> Result<Vec<AuthorizedKey>, String> {
    keys.iter()
        .map(|itm| {
            let bytes: [u8; 32] = itm.ed25519_public.as_slice().try_into().map_err(|_| {
                format!(
                    "the secure store {path} has an authorized key '{}' of {} bytes",
                    itm.id,
                    itm.ed25519_public.len()
                )
            })?;

            let key = VerifyingKey::from_bytes(&bytes).map_err(|err| {
                format!(
                    "the secure store {path} has an authorized key '{}' which is not an Ed25519 key: {err}",
                    itm.id
                )
            })?;

            Ok(AuthorizedKey::new(
                itm.id.clone(),
                key,
                itm.ip_white_list.clone(),
            ))
        })
        .collect()
}

/// The ways to sign in of the store, ready for the requests.
fn google_auths_of(
    path: &str,
    google_auths: &[StoredGoogleAuth],
) -> Result<Vec<GoogleAuth>, String> {
    google_auths
        .iter()
        .map(|itm| {
            GoogleAuth::of_stored(itm).map_err(|err| {
                format!(
                    "the secure store {path} has a google_auth '{}' which can not be used: {err}",
                    itm.id
                )
            })
        })
        .collect()
}

/// The keys of the pool of the store, by their ids.
fn network_key_pool_of(
    path: &str,
    keys: &[StoredNetworkKey],
) -> Result<Vec<(String, SecureKey)>, String> {
    keys.iter()
        .map(|itm| {
            let bytes: [u8; SECURE_KEY_LEN] = itm.key.as_slice().try_into().map_err(|_| {
                format!(
                    "the secure store {path} has a network key '{}' of {} bytes",
                    itm.id,
                    itm.key.len()
                )
            })?;
            Ok((itm.id.clone(), zeroize::Zeroizing::new(bytes)))
        })
        .collect()
}

/// A snapshot of `/api/initialize`, checked, as the store keeps the pool: by the ids in order.
fn stored_pool(snapshot: Vec<(String, SecureKey)>) -> Vec<StoredNetworkKey> {
    let mut pool: Vec<StoredNetworkKey> = snapshot
        .into_iter()
        .map(|(id, key)| StoredNetworkKey {
            id,
            key: key.to_vec(),
        })
        .collect();

    pool.sort_by(|a, b| a.id.cmp(&b.id));
    pool
}

/// Whether the bytes the store keeps are `key`.
fn same_stored_key(stored: &[u8], key: &SecureKey) -> bool {
    match <&[u8; SECURE_KEY_LEN]>::try_from(stored) {
        Ok(stored) => same_secure_key(stored, key),
        Err(_) => false,
    }
}

/// A new key of 32 random bytes, out of the random source of the operating system.
fn generate_secure_key() -> SecureKey {
    let mut key = zeroize::Zeroizing::new([0u8; SECURE_KEY_LEN]);
    getrandom::fill(&mut *key).expect("the system gives random bytes");
    key
}

/// The snapshot of the request: at least one key, each `{id, key}` - an id of the rules of the
/// pool, given once, and a key of base64 of 32 bytes, given once.
fn parse_network_keys(
    list: &[GivenNetworkKey],
) -> Result<Vec<(String, SecureKey)>, InitializeError> {
    if list.is_empty() {
        return Err(InitializeError::BadRequest(
            "network_keys is an empty list: leave it out to keep the network keys the store has, or give at least the key 'default' of the encrypted control API"
                .to_string(),
        ));
    }

    let mut result: Vec<(String, SecureKey)> = Vec::with_capacity(list.len());

    for (index, given) in list.iter().enumerate() {
        let id = check_network_key_id(&given.id)
            .map_err(|err| InitializeError::BadRequest(format!("network_keys[{index}]: {err}")))?;

        let key = parse_secure_key(&given.key, &format!("network_keys[{index}].key"))
            .map_err(InitializeError::BadRequest)?;

        if result.iter().any(|(known, _)| known == id) {
            return Err(InitializeError::BadRequest(format!(
                "network_keys[{index}]: the id '{id}' is given twice"
            )));
        }

        if let Some((other, _)) = result
            .iter()
            .find(|(_, known)| same_secure_key(known, &key))
        {
            return Err(InitializeError::BadRequest(format!(
                "network_keys[{index}]: the key of '{other}' is given again - a key is kept under one id"
            )));
        }

        result.push((id.to_string(), key));
    }

    Ok(result)
}

async fn write_store(
    path: String,
    files_key: SecureKey,
    model: SecureStoreModel,
) -> Result<(), String> {
    tokio::task::spawn_blocking(move || write_secure_store(&path, &files_key, &model))
        .await
        .map_err(|err| format!("writing the secure store did not end: {err}"))?
}

#[cfg(test)]
mod tests {
    use base64::Engine;

    use super::*;

    fn text(byte: u8) -> String {
        base64::engine::general_purpose::STANDARD.encode([byte; SECURE_KEY_LEN])
    }

    /// The network key of `byte` under `id`, as the snapshot of `/api/initialize` takes it.
    fn named(id: &str, byte: u8) -> GivenNetworkKey {
        GivenNetworkKey {
            id: id.to_string(),
            key: text(byte),
        }
    }

    /// The network key of `byte` under the id `key-<byte>`.
    fn given(byte: u8) -> GivenNetworkKey {
        named(&format!("key-{byte}"), byte)
    }

    /// The network key of `byte` under `default`: the key of the encrypted control API.
    fn control(byte: u8) -> GivenNetworkKey {
        named(DEFAULT_NETWORK_KEY_ID, byte)
    }

    fn temporary_path(name: &str) -> String {
        std::env::temp_dir()
            .join(format!(
                "my-reverse-proxy-secure-state-{name}-{}",
                std::process::id()
            ))
            .to_str()
            .unwrap()
            .to_string()
    }

    fn opens_with(state: &SecureState, byte: u8) -> bool {
        let body = encrypt_for_tests(&[byte; SECURE_KEY_LEN], b"data");
        state.network_keys.try_open(&body).is_some()
    }

    #[tokio::test]
    async fn the_first_initialize_creates_the_store_and_the_next_ones_open_it() {
        let path = temporary_path("lifecycle");
        let _ = std::fs::remove_file(&path);

        let state = SecureState::new();
        assert!(!state.is_initialized());

        let outcome = state
            .initialize(&path, &text(1), Some(&[control(10), given(11)]))
            .await
            .unwrap();
        assert_eq!(outcome, InitializeOutcome::Created);
        assert!(state.is_initialized());
        // The control port takes `default` alone; the pool has both.
        assert!(opens_with(&state, 10) && !opens_with(&state, 11));
        assert_eq!(state.network_key_ids(), ["default", "key-11"]);

        // The same key again changes nothing; another one is refused.
        assert_eq!(
            state.initialize(&path, &text(1), None).await,
            Ok(InitializeOutcome::Initialized)
        );
        assert_eq!(
            state.initialize(&path, &text(2), None).await,
            Err(InitializeError::InvalidKey)
        );
        assert!(opens_with(&state, 10));

        // After a restart: the store opens with its key, and the network keys come out of it.
        let restarted = SecureState::new();
        assert_eq!(
            restarted.initialize(&path, &text(2), None).await,
            Err(InitializeError::InvalidKey)
        );
        assert!(!restarted.is_initialized());

        assert_eq!(
            restarted.initialize(&path, &text(1), None).await,
            Ok(InitializeOutcome::Initialized)
        );
        assert!(opens_with(&restarted, 10));
        assert_eq!(restarted.network_key_ids(), ["default", "key-11"]);

        // A snapshot replaces the whole pool, and the store keeps it.
        restarted
            .initialize(&path, &text(1), Some(&[control(12)]))
            .await
            .unwrap();
        assert!(opens_with(&restarted, 12) && !opens_with(&restarted, 10));
        assert_eq!(restarted.network_key_ids(), ["default"]);

        let again = SecureState::new();
        again.initialize(&path, &text(1), None).await.unwrap();

        std::fs::remove_file(&path).unwrap();

        assert!(opens_with(&again, 12) && !opens_with(&again, 10));
        assert_eq!(again.network_key_ids(), ["default"]);
    }

    /// The private keys are kept by the store: a restart opens them, and new network keys given
    /// to initialize leave them as they are.
    #[tokio::test]
    async fn the_private_keys_are_kept_by_the_store() {
        let path = temporary_path("private-keys");
        let _ = std::fs::remove_file(&path);

        let state = SecureState::new();

        // Nothing is installed before the store is open.
        assert_eq!(
            state
                .set_private_key("london", SigningKey::from_bytes(&[7; 32]))
                .await,
            Err(SecureStoreError::NotInitialized)
        );

        state
            .initialize(&path, &text(1), Some(&[control(10)]))
            .await
            .unwrap();

        state
            .set_private_key("london", SigningKey::from_bytes(&[7; 32]))
            .await
            .unwrap();
        state
            .set_private_key("berlin", SigningKey::from_bytes(&[8; 32]))
            .await
            .unwrap();
        assert!(!state.delete_private_key("paris").await.unwrap());

        // A new snapshot of network keys: the private keys stay.
        state
            .initialize(&path, &text(1), Some(&[control(11)]))
            .await
            .unwrap();

        let restarted = SecureState::new();
        restarted.initialize(&path, &text(1), None).await.unwrap();

        let ids: Vec<String> = restarted
            .private_keys
            .list()
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        assert_eq!(ids, ["berlin", "london"]);
        assert_eq!(
            restarted.private_keys.get("london").unwrap().to_bytes(),
            [7; 32]
        );
        assert!(opens_with(&restarted, 11) && !opens_with(&restarted, 10));

        assert!(restarted.delete_private_key("london").await.unwrap());

        let again = SecureState::new();
        again.initialize(&path, &text(1), None).await.unwrap();

        std::fs::remove_file(&path).unwrap();

        assert!(again.private_keys.get("london").is_none());
        assert!(again.private_keys.get("berlin").is_some());
    }

    /// A generated key is kept like an installed one, and an id which has a key is refused.
    #[tokio::test]
    async fn a_generated_key_is_kept_and_never_replaces_one() {
        let path = temporary_path("generate");
        let _ = std::fs::remove_file(&path);

        let state = SecureState::new();

        assert_eq!(
            state.generate_private_key("london").await,
            Err(SecureStoreError::NotInitialized)
        );

        state.initialize(&path, &text(1), None).await.unwrap();

        let public = state.generate_private_key("london").await.unwrap();
        assert_eq!(
            state.private_keys.get("london").unwrap().verifying_key(),
            public
        );

        let refused = state.generate_private_key("london").await.unwrap_err();
        assert!(
            matches!(refused, SecureStoreError::Conflict(_)),
            "{refused:?}"
        );
        assert_eq!(
            state.private_keys.get("london").unwrap().verifying_key(),
            public
        );

        let restarted = SecureState::new();
        restarted.initialize(&path, &text(1), None).await.unwrap();

        std::fs::remove_file(&path).unwrap();

        assert_eq!(
            restarted
                .private_keys
                .get("london")
                .unwrap()
                .verifying_key(),
            public
        );
    }

    /// The connections to gateways and the keys the gateway server lets in are kept by the store.
    #[tokio::test]
    async fn the_gateway_connections_and_authorized_keys_are_kept_by_the_store() {
        let path = temporary_path("gateway");
        let _ = std::fs::remove_file(&path);

        let state = SecureState::new();
        assert!(state.gateway_connections().is_empty());

        state.initialize(&path, &text(1), None).await.unwrap();

        let connection = StoredGatewayConnection {
            id: "london".to_string(),
            remote_host: "10.0.0.1:9000".to_string(),
            private_key: "to-london".to_string(),
            ..Default::default()
        };

        // The key it names has to be there first.
        let refused = state
            .set_gateway_connection(connection.clone())
            .await
            .unwrap_err();
        assert!(
            matches!(refused, SecureStoreError::Invalid(_)),
            "{refused:?}"
        );
        assert!(state.gateway_connections().is_empty());

        state.generate_private_key("to-london").await.unwrap();
        state
            .set_gateway_connection(connection.clone())
            .await
            .unwrap();

        // Set again under its id, it replaces the one there was.
        let changed = StoredGatewayConnection {
            compress: 1,
            ..connection.clone()
        };
        state.set_gateway_connection(changed.clone()).await.unwrap();
        assert_eq!(state.gateway_connections(), std::slice::from_ref(&changed));

        let paris = SigningKey::from_bytes(&[9; 32]).verifying_key();
        state
            .set_gateway_authorized_key("paris", paris, vec!["10.0.0.0/24".to_string()])
            .await
            .unwrap();
        assert!(!state.delete_gateway_authorized_key("rome").await.unwrap());

        let restarted = SecureState::new();
        restarted.initialize(&path, &text(1), None).await.unwrap();

        assert_eq!(restarted.gateway_connections(), [changed]);
        let authorized = restarted.gateway_authorized_keys.list();
        assert_eq!(authorized.len(), 1);
        assert_eq!(
            (authorized[0].id.as_str(), authorized[0].key),
            ("paris", paris)
        );
        assert_eq!(authorized[0].ip_white_list, ["10.0.0.0/24"]);
        assert!(authorized[0].allowed_ip.is_whitelisted(&"10.0.0.7"));

        let server = StoredGatewayServer {
            port: 30000,
            allowed_ip: vec!["10.0.0.0/24".to_string()],
            debug: true,
            private_key: "to-london".to_string(),
        };
        assert_eq!(restarted.gateway_server(), None);

        // The key it names has to be there first, as the one of a connection.
        let of_no_key = StoredGatewayServer {
            private_key: "of-server".to_string(),
            ..server.clone()
        };
        for refused in [
            restarted.check_gateway_server(&of_no_key),
            restarted.set_gateway_server(of_no_key.clone()).await,
        ] {
            assert!(
                matches!(refused, Err(SecureStoreError::Invalid(_))),
                "{refused:?}"
            );
        }
        assert_eq!(restarted.gateway_server(), None);

        restarted.check_gateway_server(&server).unwrap();
        restarted.set_gateway_server(server.clone()).await.unwrap();

        assert_eq!(restarted.secure_settings(), None);
        let document = "hosts:\n  example.com:443:\n    endpoint:\n      type: https\n".to_string();
        restarted
            .set_secure_settings(document.clone())
            .await
            .unwrap();

        let reopened = SecureState::new();
        reopened.initialize(&path, &text(1), None).await.unwrap();
        assert_eq!(reopened.gateway_server(), Some(server));
        assert_eq!(reopened.secure_settings(), Some(document));

        // A blank document is none.
        restarted
            .set_secure_settings(" \n".to_string())
            .await
            .unwrap();
        assert_eq!(restarted.secure_settings(), None);

        assert!(restarted.delete_gateway_server().await.unwrap());
        assert!(!restarted.delete_gateway_server().await.unwrap());
        assert_eq!(restarted.gateway_server(), None);

        assert!(restarted.delete_gateway_connection("london").await.unwrap());
        assert!(!restarted.delete_gateway_connection("london").await.unwrap());
        assert!(restarted
            .delete_gateway_authorized_key("paris")
            .await
            .unwrap());

        let again = SecureState::new();
        again.initialize(&path, &text(1), None).await.unwrap();

        std::fs::remove_file(&path).unwrap();

        assert!(again.gateway_connections().is_empty());
        assert!(again.gateway_authorized_keys.list().is_empty());
        assert_eq!(again.gateway_server(), None);
        assert!(again.private_keys.get("to-london").is_some());
    }

    const IVAN: &str = "ivan@example.com";
    const PETR: &str = "petr@example.com";

    /// A way to sign in as a call of the encrypted API leaves it. `client_secret`: empty - the call
    /// gave none.
    fn google_auth(emails: &[&str], client_secret: &str) -> StoredGoogleAuth {
        StoredGoogleAuth {
            id: "office".to_string(),
            client_id: "1-a.apps.googleusercontent.com".to_string(),
            client_secret: client_secret.to_string(),
            emails: emails.iter().map(|email| email.to_string()).collect(),
            same_ip_session_expiration: 10080,
            other_ip_session_expiration: 1440,
            ..Default::default()
        }
    }

    /// The secret is given once: the calls which change something else leave it out. It is never
    /// taken over to another OAuth client.
    #[tokio::test]
    async fn the_ways_to_sign_in_are_kept_by_the_store_and_so_is_their_secret() {
        let path = temporary_path("google-auth");
        let _ = std::fs::remove_file(&path);

        let secret_of = |state: &SecureState| {
            state
                .google_auths
                .get("office")
                .map(|google_auth| google_auth.client_secret.as_str().to_string())
        };

        let state = SecureState::new();
        assert!(state.stored_google_auths().is_empty());
        assert_eq!(
            state.set_google_auth(google_auth(&[IVAN], "first")).await,
            Err(SecureStoreError::NotInitialized)
        );
        assert_eq!(
            state.delete_google_auth("office").await,
            Err(SecureStoreError::NotInitialized)
        );

        state.initialize(&path, &text(1), None).await.unwrap();

        // There is none to keep yet.
        let refused = state.set_google_auth(google_auth(&[IVAN], "")).await;
        assert!(
            matches!(refused, Err(SecureStoreError::Invalid(_))),
            "{refused:?}"
        );
        assert!(state.google_auths.get("office").is_none());

        state
            .set_google_auth(google_auth(&[IVAN], "first"))
            .await
            .unwrap();
        assert_eq!(secret_of(&state).as_deref(), Some("first"));

        state
            .set_google_auth(google_auth(&[IVAN, PETR], ""))
            .await
            .unwrap();
        assert_eq!(secret_of(&state).as_deref(), Some("first"));
        assert!(state.google_auths.get("office").unwrap().lets_in(PETR));

        let of_another_client = StoredGoogleAuth {
            client_id: "2-b.apps.googleusercontent.com".to_string(),
            ..google_auth(&[IVAN], "")
        };
        let refused = state.set_google_auth(of_another_client).await;
        assert!(
            matches!(refused, Err(SecureStoreError::Invalid(_))),
            "{refused:?}"
        );

        state
            .set_google_auth(google_auth(&[IVAN], "second"))
            .await
            .unwrap();

        let restarted = SecureState::new();
        restarted.initialize(&path, &text(1), None).await.unwrap();
        assert_eq!(secret_of(&restarted).as_deref(), Some("second"));
        assert!(!restarted.google_auths.get("office").unwrap().lets_in(PETR));
        assert_eq!(
            restarted.stored_google_auths(),
            [google_auth(&[IVAN], "second")]
        );

        assert!(restarted.delete_google_auth("office").await.unwrap());
        assert!(!restarted.delete_google_auth("office").await.unwrap());
        assert!(restarted.google_auths.get("office").is_none());

        let again = SecureState::new();
        again.initialize(&path, &text(1), None).await.unwrap();

        std::fs::remove_file(&path).unwrap();
        let _ = std::fs::remove_file(format!("{path}.sessions"));

        assert!(again.google_auths.get("office").is_none());
        assert!(again.stored_google_auths().is_empty());
    }

    /// Whoever has signed in stays signed in over a restart. Taken out of the ones who are let in -
    /// or with the way they signed in by removed - they are signed out, and do not come back with
    /// it.
    #[tokio::test]
    async fn who_has_signed_in_is_known_after_a_restart_until_let_in_no_more() {
        let path = temporary_path("google-sessions");
        let sessions_file = format!("{path}.sessions");
        for file in [&path, &sessions_file] {
            let _ = std::fs::remove_file(file);
        }

        let state = SecureState::new();
        state.initialize(&path, &text(1), None).await.unwrap();
        state
            .set_google_auth(google_auth(&[IVAN, PETR], "secret"))
            .await
            .unwrap();

        let issue = |email: &'static str| {
            let sessions = state.google_sessions.clone();

            async move {
                let now = now_unix_seconds();

                sessions
                    .issue(
                        crate::google_sessions::NewSession {
                            google_auth: "office",
                            email: &crate::types::Email::new(email.to_string()),
                            holder: crate::google_sessions::SessionHolder::Browser,
                            signed_in: now,
                            ip: None,
                            instead_of: None,
                        },
                        now,
                    )
                    .await
            }
        };
        let of_ivan = issue(IVAN).await;
        let of_petr = issue(PETR).await;

        let is_there =
            |state: &SecureState, token: &str| state.google_sessions.find(token).is_some();

        let restarted = SecureState::new();
        restarted.initialize(&path, &text(1), None).await.unwrap();
        assert!(is_there(&restarted, &of_ivan) && is_there(&restarted, &of_petr));

        restarted
            .set_google_auth(google_auth(&[IVAN], ""))
            .await
            .unwrap();
        assert!(is_there(&restarted, &of_ivan) && !is_there(&restarted, &of_petr));

        restarted
            .set_google_auth(google_auth(&[IVAN, PETR], ""))
            .await
            .unwrap();
        assert!(!is_there(&restarted, &of_petr));

        assert!(restarted.delete_google_auth("office").await.unwrap());
        restarted
            .set_google_auth(google_auth(&[IVAN, PETR], "secret"))
            .await
            .unwrap();

        let again = SecureState::new();
        again.initialize(&path, &text(1), None).await.unwrap();

        std::fs::remove_file(&path).unwrap();
        std::fs::remove_file(&sessions_file).unwrap();

        assert!(!is_there(&again, &of_ivan) && !is_there(&again, &of_petr));
    }

    #[tokio::test]
    async fn the_admin_read_mode_ip_whitelist_is_kept_by_the_store() {
        let path = temporary_path("admin-read-mode");
        let _ = std::fs::remove_file(&path);

        let state = SecureState::new();
        assert!(state.admin_read_mode_ip_whitelist().is_empty());
        assert_eq!(
            state
                .set_admin_read_mode_ip_whitelist(vec!["203.0.113.7".to_string()])
                .await,
            Err(SecureStoreError::NotInitialized)
        );

        state.initialize(&path, &text(1), None).await.unwrap();

        let ip_whitelist = check_admin_read_mode_ip_whitelist(&[
            " 203.0.113.7 ".to_string(),
            "198.51.100.0/24".to_string(),
        ])
        .unwrap();
        state
            .set_admin_read_mode_ip_whitelist(ip_whitelist)
            .await
            .unwrap();

        let restarted = SecureState::new();
        restarted.initialize(&path, &text(1), None).await.unwrap();

        std::fs::remove_file(&path).unwrap();

        assert_eq!(
            restarted.admin_read_mode_ip_whitelist(),
            ["203.0.113.7", "198.51.100.0/24"]
        );
    }

    #[test]
    fn an_admin_read_mode_ip_whitelist_entry_is_an_address_a_range_or_a_subnet_never_everybody() {
        assert_eq!(check_admin_read_mode_ip_whitelist(&[]), Ok(vec![]));
        assert!(check_admin_read_mode_ip_whitelist(&["10.0.0.1-10.0.0.9".to_string()]).is_ok());

        for entry in ["*", " * ", "office", "10.0.0.0/33", ""] {
            let err = check_admin_read_mode_ip_whitelist(&[entry.to_string()]).unwrap_err();
            assert!(err.starts_with("ip_whitelist"), "{entry}: {err}");
        }
    }

    #[tokio::test]
    async fn a_store_is_created_without_network_keys_too() {
        let path = temporary_path("no-network-keys");
        let _ = std::fs::remove_file(&path);

        let state = SecureState::new();
        let outcome = state.initialize(&path, &text(1), None).await;

        std::fs::remove_file(&path).unwrap();

        assert_eq!(outcome, Ok(InitializeOutcome::Created));
        assert_eq!(state.network_keys.count(), 0);
    }

    #[tokio::test]
    async fn a_request_which_can_not_work_changes_nothing() {
        let path = temporary_path("bad-request");
        let _ = std::fs::remove_file(&path);

        let state = SecureState::new();

        let with_key = |id: &str, key: String| GivenNetworkKey {
            id: id.to_string(),
            key,
        };

        for (key, network_keys) in [
            ("not a key".to_string(), None),
            (text(1), Some(vec![])),
            (
                text(1),
                Some(vec![given(2), with_key("short", "AAAA".to_string())]),
            ),
            // An id given twice, a key given twice, an id which is no id.
            (text(1), Some(vec![given(2), with_key("key-2", text(3))])),
            (text(1), Some(vec![given(2), with_key("other", text(2))])),
            (text(1), Some(vec![with_key(" ", text(2))])),
        ] {
            let result = state.initialize(&path, &key, network_keys.as_deref()).await;
            assert!(
                matches!(result, Err(InitializeError::BadRequest(_))),
                "{result:?}"
            );
        }

        assert!(!state.is_initialized());
        assert!(!std::path::Path::new(&path).exists());
    }

    /// One pool, by the ids: the snapshot of initialize and the keys loaded since are kept in the
    /// store and given back after a restart, a key is kept under one id, every one of them reads a
    /// source - and the control port takes `default` alone.
    #[tokio::test]
    async fn the_network_keys_are_one_pool_by_their_ids() {
        let path = temporary_path("network-key-pool");
        let _ = std::fs::remove_file(&path);

        let key = |byte: u8| zeroize::Zeroizing::new([byte; SECURE_KEY_LEN]);

        let state = SecureState::new();
        assert_eq!(
            state.set_network_key("orders", key(3)).await,
            Err(SecureStoreError::NotInitialized)
        );

        state
            .initialize(&path, &text(1), Some(&[control(10)]))
            .await
            .unwrap();

        state.set_network_key("orders", key(3)).await.unwrap();
        state.generate_network_key("billing").await.unwrap();
        assert!(matches!(
            state.generate_network_key("billing").await,
            Err(SecureStoreError::Conflict(_))
        ));
        // A key is kept under one id - the key of `default` too.
        assert!(matches!(
            state.set_network_key("other", key(3)).await,
            Err(SecureStoreError::Conflict(_))
        ));
        assert!(matches!(
            state.set_network_key("other", key(10)).await,
            Err(SecureStoreError::Conflict(_))
        ));
        // `default` is not removed: the control API would take no call after.
        assert!(matches!(
            state.delete_network_key("default").await,
            Err(SecureStoreError::Conflict(_))
        ));
        // An id takes a new key in place of its old one.
        state.set_network_key("orders", key(4)).await.unwrap();

        assert_eq!(state.network_key_ids(), ["billing", "default", "orders"]);
        assert_eq!(
            state.network_key_base64("orders").unwrap().as_str(),
            text(4)
        );
        assert!(state.network_key_base64("missing").is_none());

        // Every key of the pool reads a source.
        for (byte, plain) in [(4u8, &b"by id"[..]), (10, b"default")] {
            let body = encrypt_for_tests(&[byte; SECURE_KEY_LEN], plain);
            assert_eq!(
                state.read_source(body.clone(), Some("aes128gcm")).unwrap(),
                plain
            );
            assert_eq!(state.read_source(body, None).unwrap(), plain);
        }

        let err = state
            .read_source(
                encrypt_for_tests(&[9; SECURE_KEY_LEN], b"x"),
                Some("aes128gcm"),
            )
            .unwrap_err();
        assert!(err.contains("none of the 3 network keys"), "{err}");

        // The old key of an id opens nothing any more.
        assert!(state
            .read_source(
                encrypt_for_tests(&[3; SECURE_KEY_LEN], b"x"),
                Some("aes128gcm")
            )
            .is_err());

        // The control port takes `default` alone - and its new key once it is replaced.
        assert!(opens_with(&state, 10) && !opens_with(&state, 4));
        state.set_network_key("default", key(5)).await.unwrap();
        assert!(opens_with(&state, 5) && !opens_with(&state, 10));

        // After a restart the store gives them back.
        let restarted = SecureState::new();
        restarted.initialize(&path, &text(1), None).await.unwrap();
        assert_eq!(
            restarted.network_key_ids(),
            ["billing", "default", "orders"]
        );
        assert!(opens_with(&restarted, 5));

        assert!(restarted.delete_network_key("orders").await.unwrap());
        assert!(!restarted.delete_network_key("orders").await.unwrap());
        assert!(restarted.network_key_pool.get("orders").is_none());

        // A snapshot replaces all of it.
        restarted
            .initialize(&path, &text(1), Some(&[control(6), named("orders", 7)]))
            .await
            .unwrap();
        assert_eq!(restarted.network_key_ids(), ["default", "orders"]);
        assert!(restarted.network_key_pool.get("billing").is_none());
        assert!(opens_with(&restarted, 6));

        let _ = std::fs::remove_file(&path);
    }
}
