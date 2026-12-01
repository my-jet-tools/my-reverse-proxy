use std::{collections::HashMap, sync::Arc};

use arc_swap::ArcSwapOption;
use ed25519_dalek::{SigningKey, VerifyingKey};

use super::*;

/// The secure side of the proxy: whether it is initialized, the store it opened, the network keys
/// and the private keys. See docs/secure-parameters.md.
///
/// The network keys are one pool, by their ids ([`NetworkKeyPool`]): the default ones given with
/// `/api/initialize` - the encrypted calls of the control port take them alone ([`NetworkKeys`]) -
/// and the ones loaded over the encrypted API. Sources are read with all of them, and a location
/// names any of them with `network_key:`.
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
    /// The pool of network keys, the default ones too: sources are read with them, and a location
    /// with `network_key:` decrypts the request bodies it passes on with them. Read at every such
    /// read and request.
    pub network_key_pool: Arc<NetworkKeyPool>,
}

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
        }
    }

    /// What a source gave - a file, an answer with `content_encoding` - read with every key of the
    /// pool of network keys: the default ones of `/api/initialize` and those loaded by id. Whichever
    /// key opens it, it is read; see [`read_source`].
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
    /// there is none - and takes its network keys. `network_keys`, when given, are the default
    /// keys from now on - `{id, key}` each - in place of the default keys the pool had (and of a
    /// key of the pool under one of their ids); the keys loaded by id stay.
    ///
    /// Once initialized, the store stays where it was opened: the same key answers `Initialized`
    /// (and may change the default keys), any other is `InvalidKey`.
    pub async fn initialize(
        &self,
        store_file: &str,
        key: &str,
        network_keys: Option<&[GivenNetworkKey]>,
    ) -> Result<InitializeOutcome, InitializeError> {
        let files_key = parse_secure_key(key, "key").map_err(InitializeError::BadRequest)?;

        let network_keys = match network_keys {
            Some(list) => Some(parse_network_keys(list)?),
            None => None,
        };

        let _writing = self.write_lock.lock().await;

        if let Some(opened) = self.opened.load_full() {
            if !same_secure_key(&opened.files_key, &files_key) {
                return Err(InitializeError::InvalidKey);
            }

            if let Some(network_keys) = network_keys {
                // Everything else the store holds stays as it is.
                let mut model = opened.model.lock().clone();
                take_default_network_keys(&mut model, &network_keys)?;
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
                let mut model = SecureStoreModel::default();
                if let Some(network_keys) = network_keys.as_ref() {
                    take_default_network_keys(&mut model, network_keys)?;
                }
                write_store(path.clone(), files_key.clone(), model.clone())
                    .await
                    .map_err(InitializeError::Failed)?;
                (InitializeOutcome::Created, model)
            }
            SecureStoreLookup::Opened(mut model) => {
                let mut changed = move_keys_without_ids_into_the_pool(&mut model);
                if let Some(network_keys) = network_keys.as_ref() {
                    take_default_network_keys(&mut model, network_keys)?;
                    changed = true;
                }
                if changed {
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

        self.set_network_keys(pool);
        self.private_keys.set_all(private_keys);
        self.gateway_authorized_keys.set_all(authorized_keys);
        self.opened.store(Some(Arc::new(OpenedStore {
            path,
            files_key,
            model: parking_lot::Mutex::new(model),
        })));

        Ok(outcome)
    }

    /// The keys of the pool in memory: all of them for reading and the locations, the default ones
    /// for the control port.
    fn set_network_keys(&self, pool: Vec<PoolKey>) {
        let defaults = pool
            .iter()
            .filter(|key| key.is_default)
            .map(|key| (key.id.clone(), key.key.clone()))
            .collect();

        self.network_keys.set(defaults);
        self.network_key_pool
            .set_all(pool.into_iter().map(|key| (key.id, key.key)).collect());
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
    /// it, from the next request on.
    ///
    /// A default key - given with `/api/initialize` - is not replaced here, and a key the pool has
    /// under another id is refused: a key is kept under one id, the one a location names.
    pub async fn set_network_key(&self, id: &str, key: SecureKey) -> Result<(), SecureStoreError> {
        self.change_store(|model| {
            if model
                .network_key_pool
                .iter()
                .any(|itm| itm.id == id && itm.is_default)
            {
                return Err(default_key_is_given_with_initialize(id));
            }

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
                is_default: false,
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
                is_default: false,
            });
            model.network_key_pool.sort_by(|a, b| a.id.cmp(&b.id));
            Ok(true)
        })
        .await
        .map(|_| ())
    }

    /// Removes the key `id` from the pool and writes the store. `false`: there was no such key, and
    /// nothing is written. A default key is not removed here: `/api/initialize` gives them.
    pub async fn delete_network_key(&self, id: &str) -> Result<bool, SecureStoreError> {
        self.change_store(|model| {
            if model
                .network_key_pool
                .iter()
                .any(|itm| itm.id == id && itm.is_default)
            {
                return Err(default_key_is_given_with_initialize(id));
            }

            let before = model.network_key_pool.len();
            model.network_key_pool.retain(|itm| itm.id != id);
            Ok(model.network_key_pool.len() != before)
        })
        .await
    }

    /// The keys of the pool - their ids, and whether each is a default one - in order: none before
    /// initialize.
    pub fn network_key_list(&self) -> Vec<(String, bool)> {
        match self.opened.load().as_ref() {
            Some(opened) => opened
                .model
                .lock()
                .network_key_pool
                .iter()
                .map(|itm| (itm.id.clone(), itm.is_default))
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
            if !model
                .private_keys
                .iter()
                .any(|itm| itm.id == connection.private_key)
            {
                return Err(SecureStoreError::Invalid(format!(
                    "There is no private key '{}' in the secure store: generate or set it first",
                    connection.private_key
                )));
            }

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

    /// The gateway server of the store: none before initialize, or when none is set.
    pub fn gateway_server(&self) -> Option<StoredGatewayServer> {
        let opened = self.opened.load();
        let opened = opened.as_ref()?;
        let model = opened.model.lock();
        model.gateway_server.clone()
    }

    /// Keeps `server` in the store, in place of the one there was.
    pub async fn set_gateway_server(
        &self,
        server: StoredGatewayServer,
    ) -> Result<(), SecureStoreError> {
        self.change_store(|model| {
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

        write_store(opened.path.clone(), opened.files_key.clone(), model.clone())
            .await
            .map_err(SecureStoreError::Failed)?;

        *opened.model.lock() = model;
        self.private_keys.set_all(private_keys);
        self.gateway_authorized_keys.set_all(authorized_keys);
        self.set_network_keys(pool);

        Ok(true)
    }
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

/// A key of the pool, read from the store.
struct PoolKey {
    id: String,
    key: SecureKey,
    is_default: bool,
}

/// The keys of the pool of the store, by their ids.
fn network_key_pool_of(path: &str, keys: &[StoredNetworkKey]) -> Result<Vec<PoolKey>, String> {
    keys.iter()
        .map(|itm| {
            let bytes: [u8; SECURE_KEY_LEN] = itm.key.as_slice().try_into().map_err(|_| {
                format!(
                    "the secure store {path} has a network key '{}' of {} bytes",
                    itm.id,
                    itm.key.len()
                )
            })?;
            Ok(PoolKey {
                id: itm.id.clone(),
                key: zeroize::Zeroizing::new(bytes),
                is_default: itm.is_default,
            })
        })
        .collect()
}

/// `network_keys` of `/api/initialize` - checked - as the default keys of the pool: in place of
/// the default keys it had, and of a key under one of their ids. A key the pool keeps under
/// another id is refused: a key is kept under one id. Nothing is written here.
fn take_default_network_keys(
    model: &mut SecureStoreModel,
    given: &[(String, SecureKey)],
) -> Result<(), InitializeError> {
    model
        .network_key_pool
        .retain(|itm| !itm.is_default && !given.iter().any(|(id, _)| *id == itm.id));

    if let Some(other) = model
        .network_key_pool
        .iter()
        .find(|itm| given.iter().any(|(_, key)| same_stored_key(&itm.key, key)))
    {
        return Err(InitializeError::BadRequest(format!(
            "network_keys: a key given is in the store already, as the network key '{}' - a key is kept under one id",
            other.id
        )));
    }

    model
        .network_key_pool
        .extend(given.iter().map(|(id, key)| StoredNetworkKey {
            id: id.clone(),
            key: key.to_vec(),
            is_default: true,
        }));
    model.network_key_pool.sort_by(|a, b| a.id.cmp(&b.id));

    // A store written before the keys had ids: its keys are replaced as well.
    model.network_keys.clear();

    Ok(())
}

/// The network keys of a store written before the keys had ids: moved into the pool as default
/// keys - `default`, `default-2`, ... - skipping an id or a key the pool has already. `true`: the
/// model changed, and is to be written.
fn move_keys_without_ids_into_the_pool(model: &mut SecureStoreModel) -> bool {
    if model.network_keys.is_empty() {
        return false;
    }

    for (index, key) in std::mem::take(&mut model.network_keys)
        .into_iter()
        .enumerate()
    {
        let id = match index {
            0 => "default".to_string(),
            index => format!("default-{}", index + 1),
        };

        if model
            .network_key_pool
            .iter()
            .any(|itm| itm.id == id || itm.key == key)
        {
            continue;
        }

        model.network_key_pool.push(StoredNetworkKey {
            id,
            key,
            is_default: true,
        });
    }

    model.network_key_pool.sort_by(|a, b| a.id.cmp(&b.id));
    true
}

/// A default key is given with `/api/initialize`: the API of the pool neither replaces nor removes
/// one.
fn default_key_is_given_with_initialize(id: &str) -> SecureStoreError {
    SecureStoreError::Conflict(format!(
        "'{id}' is a default network key: the default keys are given with POST /api/initialize"
    ))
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
    use rand_core::RngCore;

    let mut key = zeroize::Zeroizing::new([0u8; SECURE_KEY_LEN]);
    rand_core::OsRng.fill_bytes(&mut *key);
    key
}

/// `network_keys` of the request: at least one, each `{id, key}` - an id of the rules of the pool,
/// given once, and a key of base64 of 32 bytes, given once.
fn parse_network_keys(
    list: &[GivenNetworkKey],
) -> Result<Vec<(String, SecureKey)>, InitializeError> {
    if list.is_empty() {
        return Err(InitializeError::BadRequest(
            "network_keys is an empty list: leave it out to keep the network keys the store has"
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

    /// The network key of `byte`, as `/api/initialize` takes it: under the id `key-<byte>`.
    fn given(byte: u8) -> GivenNetworkKey {
        GivenNetworkKey {
            id: format!("key-{byte}"),
            key: text(byte),
        }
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
            .initialize(&path, &text(1), Some(&[given(10), given(11)]))
            .await
            .unwrap();
        assert_eq!(outcome, InitializeOutcome::Created);
        assert!(state.is_initialized());
        assert!(opens_with(&state, 10) && opens_with(&state, 11));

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
        assert!(opens_with(&restarted, 10) && opens_with(&restarted, 11));

        // network_keys replaces the whole list, and the store keeps the new one.
        restarted
            .initialize(&path, &text(1), Some(&[given(12)]))
            .await
            .unwrap();
        assert!(opens_with(&restarted, 12) && !opens_with(&restarted, 10));

        let again = SecureState::new();
        again.initialize(&path, &text(1), None).await.unwrap();

        std::fs::remove_file(&path).unwrap();

        assert!(opens_with(&again, 12) && !opens_with(&again, 11));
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
            .initialize(&path, &text(1), Some(&[given(10)]))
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

        // New network keys: the private keys stay.
        state
            .initialize(&path, &text(1), Some(&[given(11)]))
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
        };
        assert_eq!(restarted.gateway_server(), None);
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

    /// One pool: the default keys of initialize and the keys loaded by id are kept in the store
    /// and given back after a restart, a key is kept under one id - and every one of them reads a
    /// source. The control port takes the default ones alone.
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
            .initialize(&path, &text(1), Some(&[given(10)]))
            .await
            .unwrap();

        state.set_network_key("orders", key(3)).await.unwrap();
        state.generate_network_key("billing").await.unwrap();
        assert!(matches!(
            state.generate_network_key("billing").await,
            Err(SecureStoreError::Conflict(_))
        ));
        // A key is kept under one id - a default key's too.
        assert!(matches!(
            state.set_network_key("other", key(3)).await,
            Err(SecureStoreError::Conflict(_))
        ));
        assert!(matches!(
            state.set_network_key("other", key(10)).await,
            Err(SecureStoreError::Conflict(_))
        ));
        // A default key is neither replaced nor removed by the API of the pool.
        assert!(matches!(
            state.set_network_key("key-10", key(5)).await,
            Err(SecureStoreError::Conflict(_))
        ));
        assert!(matches!(
            state.delete_network_key("key-10").await,
            Err(SecureStoreError::Conflict(_))
        ));
        // An id takes a new key in place of its old one.
        state.set_network_key("orders", key(4)).await.unwrap();

        assert_eq!(
            state.network_key_list(),
            vec![
                ("billing".to_string(), false),
                ("key-10".to_string(), true),
                ("orders".to_string(), false),
            ]
        );
        assert_eq!(
            state.network_key_base64("orders").unwrap().as_str(),
            text(4)
        );
        assert_eq!(
            state.network_key_base64("key-10").unwrap().as_str(),
            text(10)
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

        // The control port takes the default keys alone.
        assert!(opens_with(&state, 10));
        assert!(!opens_with(&state, 4));

        // New default keys replace the default ones; the keys by id stay.
        state
            .initialize(&path, &text(1), Some(&[given(11)]))
            .await
            .unwrap();
        assert!(opens_with(&state, 11) && !opens_with(&state, 10));
        assert!(state.network_key_pool.get("orders").is_some());
        assert!(state.network_key_pool.get("key-10").is_none());

        // ... and a default key may not be a key the pool has by id.
        let refused = state
            .initialize(
                &path,
                &text(1),
                Some(&[GivenNetworkKey {
                    id: "control".to_string(),
                    key: text(4),
                }]),
            )
            .await;
        assert!(
            matches!(refused, Err(InitializeError::BadRequest(_))),
            "{refused:?}"
        );

        // After a restart the store gives them back.
        let restarted = SecureState::new();
        restarted.initialize(&path, &text(1), None).await.unwrap();
        assert_eq!(
            restarted.network_key_list(),
            vec![
                ("billing".to_string(), false),
                ("key-11".to_string(), true),
                ("orders".to_string(), false),
            ]
        );
        assert!(opens_with(&restarted, 11));

        assert!(restarted.delete_network_key("orders").await.unwrap());
        assert!(!restarted.delete_network_key("orders").await.unwrap());
        assert!(restarted.network_key_pool.get("orders").is_none());

        let _ = std::fs::remove_file(&path);
    }

    /// A store written before the keys had ids: its keys are default keys of the pool from the
    /// first initialize on - `default`, `default-2` - and the store is written so.
    #[tokio::test]
    async fn the_keys_of_a_store_without_ids_become_default_keys() {
        let path = temporary_path("keys-without-ids");
        let _ = std::fs::remove_file(&path);

        let files_key = [1u8; SECURE_KEY_LEN];
        write_secure_store(
            &path,
            &files_key,
            &SecureStoreModel {
                network_keys: vec![vec![10u8; 32], vec![11u8; 32]],
                ..Default::default()
            },
        )
        .unwrap();

        let state = SecureState::new();
        state.initialize(&path, &text(1), None).await.unwrap();

        assert_eq!(
            state.network_key_list(),
            vec![
                ("default".to_string(), true),
                ("default-2".to_string(), true),
            ]
        );
        assert!(opens_with(&state, 10) && opens_with(&state, 11));

        let SecureStoreLookup::Opened(model) = read_secure_store(&path, &files_key).unwrap() else {
            panic!("the store does not open");
        };

        std::fs::remove_file(&path).unwrap();

        assert!(model.network_keys.is_empty());
        assert_eq!(model.network_key_pool.len(), 2);
    }
}
