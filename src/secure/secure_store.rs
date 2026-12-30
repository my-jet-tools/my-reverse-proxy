use ed25519_dalek::VerifyingKey;

use super::{SealedFile, SealedFileLookup, SECURE_KEY_LEN};

const STORE_FILE: SealedFile = SealedFile {
    name: "secure store",
    magic: b"MRPS",
    version: 1,
    key_info: b"my-reverse-proxy/secure-store/v1",
};

/// What the secure store holds. Protobuf, encrypted with the files key.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct SecureStoreModel {
    /// The private keys installed over the encrypted API, by their ids in order.
    #[prost(message, repeated, tag = "2")]
    pub private_keys: Vec<StoredPrivateKey>,
    /// The connections to gateways set over the encrypted API or MCP, by their ids in order: a
    /// gateway client each, from initialize on.
    #[prost(message, repeated, tag = "3")]
    pub gateway_connections: Vec<StoredGatewayConnection>,
    /// The public keys the gateway server of this proxy lets in besides those of its
    /// `authorized_keys` files, by their ids in order.
    #[prost(message, repeated, tag = "4")]
    pub gateway_authorized_keys: Vec<StoredAuthorizedKey>,
    /// The gateway server set over the encrypted API: started from initialize on.
    #[prost(message, optional, tag = "5")]
    pub gateway_server: Option<StoredGatewayServer>,
    /// The secure settings: a YAML document of the schema of the settings file - hosts with their
    /// endpoints and locations, variables, lists - merged with the settings files like the dynamic
    /// settings file, from initialize on. Empty - none.
    #[prost(string, tag = "6")]
    pub settings_yaml: String,
    /// The pool of network keys, by their ids in order: the snapshot `/api/initialize` gives, and
    /// what the encrypted API changes since. Sources are read with all of them, a location names
    /// any of them with `network_key:`, and the one with the id `default` opens the encrypted
    /// control API.
    #[prost(message, repeated, tag = "7")]
    pub network_key_pool: Vec<StoredNetworkKey>,
    /// The addresses MCP sessions read the secure settings from without admin mode: entries of
    /// `ip_white_lists` - addresses, ranges, subnets - but `*`. Empty - only in admin mode.
    #[prost(string, repeated, tag = "8")]
    pub admin_read_mode_ip_whitelist: Vec<String>,
    /// The ways to sign in with Google set over the encrypted API or MCP, by their ids in order:
    /// what an endpoint names with `google_auth:` when `g_auth` of the settings does not have the id.
    #[prost(message, repeated, tag = "9")]
    pub google_auths: Vec<StoredGoogleAuth>,
}

/// A way to sign in with Google: who is let in by it, and for how long. See
/// [`crate::google_sessions`].
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct StoredGoogleAuth {
    /// What `google_auth:` of an endpoint names.
    #[prost(string, tag = "1")]
    pub id: String,
    /// The OAuth client of Google the people sign in through.
    #[prost(string, tag = "2")]
    pub client_id: String,
    #[prost(string, tag = "3")]
    pub client_secret: String,
    /// The accounts which are let in, in lowercase.
    #[prost(string, repeated, tag = "4")]
    pub emails: Vec<String>,
    /// The domains every account of is let in, in lowercase.
    #[prost(string, repeated, tag = "5")]
    pub domains: Vec<String>,
    /// How many minutes a sign-in lasts at the address it was made from.
    #[prost(uint32, tag = "6")]
    pub same_ip_session_expiration: u32,
    /// How many minutes a session lasts at any other address.
    #[prost(uint32, tag = "7")]
    pub other_ip_session_expiration: u32,
    /// The addresses which need no sign-in, each of one person.
    #[prost(message, repeated, tag = "8")]
    pub whitelist: Vec<StoredWhitelistedPerson>,
    /// The id of an ip list, whose entries may say whose their addresses are: these need no
    /// sign-in either.
    #[prost(string, optional, tag = "9")]
    pub ip_white_list: Option<String>,
}

/// Whoever comes from `ip` is `email`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct StoredWhitelistedPerson {
    #[prost(string, tag = "1")]
    pub email: String,
    #[prost(string, tag = "2")]
    pub ip: String,
}

/// A network key of the pool.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct StoredNetworkKey {
    #[prost(string, tag = "1")]
    pub id: String,
    /// The 32 bytes of the key: what `openssl rand -base64 32` writes, decoded.
    #[prost(bytes = "vec", tag = "2")]
    pub key: Vec<u8>,
}

/// A gateway server: what `gateway_server` of the settings says, with no `authorized_keys`
/// files - it lets in the keys the store authorizes.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct StoredGatewayServer {
    /// It listens at `0.0.0.0:<port>`.
    #[prost(uint32, tag = "1")]
    pub port: u32,
    /// Who may connect at all, before the handshake: entries of `ip_white_lists`. No entry -
    /// anybody.
    #[prost(string, repeated, tag = "2")]
    pub allowed_ip: Vec<String>,
    #[prost(bool, tag = "3")]
    pub debug: bool,
    /// The id of the private key of the store the clients know the server by. Empty - it has none.
    #[prost(string, tag = "4")]
    pub private_key: String,
}

/// A private key of the store: what a gateway client names with `private_key:`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct StoredPrivateKey {
    #[prost(string, tag = "1")]
    pub id: String,
    /// The 32 bytes of the Ed25519 private key.
    #[prost(bytes = "vec", tag = "2")]
    pub ed25519: Vec<u8>,
}

/// A connection to a gateway: what an entry of `gateway_clients` of the settings says, with the
/// handshake signed by a private key of the store.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct StoredGatewayConnection {
    /// The gateway id: what the routes name (`gateway:<id>->...`), and the name the client gives
    /// the server in its handshake.
    #[prost(string, tag = "1")]
    pub id: String,
    /// `host:port` of the gateway server.
    #[prost(string, tag = "2")]
    pub remote_host: String,
    /// The id of the private key of the store the handshake is signed with.
    #[prost(string, tag = "3")]
    pub private_key: String,
    /// The compression level: 0 - off.
    #[prost(uint32, tag = "4")]
    pub compress: u32,
    /// The connect timeout in milliseconds: 0 - the default one.
    #[prost(uint64, tag = "5")]
    pub connect_timeout_ms: u64,
    #[prost(bool, tag = "6")]
    pub allow_incoming_forward_connections: bool,
    #[prost(string, repeated, tag = "7")]
    pub sync_ssl_certificates: Vec<String>,
    #[prost(bool, tag = "8")]
    pub debug: bool,
    /// The 32 bytes of the Ed25519 public key the gateway server has to hold. Empty - it is not
    /// checked.
    #[prost(bytes = "vec", tag = "9")]
    pub server_public_key: Vec<u8>,
}

impl StoredGatewayConnection {
    /// The key the gateway server has to hold; `None` - it is not checked. An error: what is kept
    /// is no key.
    pub fn get_server_public_key(&self) -> Result<Option<VerifyingKey>, String> {
        if self.server_public_key.is_empty() {
            return Ok(None);
        }

        VerifyingKey::try_from(self.server_public_key.as_slice())
            .map(Some)
            .map_err(|err| format!("server_public_key is not a valid Ed25519 key: {err}"))
    }

    /// The same as a line of OpenSSH, `ssh-ed25519 AAAA...`: what tells of the connection shows.
    pub fn server_public_key_line(&self) -> Option<String> {
        let key = self.get_server_public_key().ok()??;
        Some(super::openssh_verifying_key(&key))
    }
}

/// A public key the gateway server lets in: under one gateway name - its id - and from the
/// addresses of its white list.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct StoredAuthorizedKey {
    /// The gateway name a client which signs with the key comes in under.
    #[prost(string, tag = "1")]
    pub id: String,
    /// The 32 bytes of the Ed25519 public key.
    #[prost(bytes = "vec", tag = "2")]
    pub ed25519_public: Vec<u8>,
    /// Where it comes from: entries of `ip_white_lists` - addresses, ranges, subnets, `*`. No
    /// entry - from nowhere.
    #[prost(string, repeated, tag = "3")]
    pub ip_white_list: Vec<String>,
}

/// What reading the store with a files key found.
pub enum SecureStoreLookup {
    /// There is no file: the store is created by the first initialize.
    Missing,
    Opened(Box<SecureStoreModel>),
    /// The file is a store, and this key does not open it - or it is damaged, which AES-GCM can
    /// not tell from another key.
    WrongKey,
}

/// The store at `path`, opened with `files_key`. An error is a file which can not be read, or
/// which is not a store of my-reverse-proxy at all.
pub fn read_secure_store(
    path: &str,
    files_key: &[u8; SECURE_KEY_LEN],
) -> Result<SecureStoreLookup, String> {
    let content = match STORE_FILE.read(path, files_key)? {
        SealedFileLookup::Missing => return Ok(SecureStoreLookup::Missing),
        SealedFileLookup::WrongKey => return Ok(SecureStoreLookup::WrongKey),
        SealedFileLookup::Opened(content) => content,
    };

    let model: SecureStoreModel = prost::Message::decode(&content[..]).map_err(|err| {
        format!("the secure store {path} opens, and what is in it can not be read: {err}")
    })?;

    Ok(SecureStoreLookup::Opened(Box::new(model)))
}

/// Writes `model` to `path`, encrypted with `files_key`: into a file next to it first, which then
/// takes its place, so a store is never half written. The file is the owner's only (`0600`).
pub fn write_secure_store(
    path: &str,
    files_key: &[u8; SECURE_KEY_LEN],
    model: &SecureStoreModel,
) -> Result<(), String> {
    STORE_FILE.write(path, files_key, prost::Message::encode_to_vec(model))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temporary_path(name: &str) -> String {
        std::env::temp_dir()
            .join(format!(
                "my-reverse-proxy-secure-store-{name}-{}",
                std::process::id()
            ))
            .to_str()
            .unwrap()
            .to_string()
    }

    fn model() -> SecureStoreModel {
        SecureStoreModel {
            private_keys: vec![StoredPrivateKey {
                id: "london".to_string(),
                ed25519: vec![3u8; 32],
            }],
            gateway_connections: vec![StoredGatewayConnection {
                id: "london".to_string(),
                remote_host: "10.0.0.1:9000".to_string(),
                private_key: "london".to_string(),
                compress: 1,
                sync_ssl_certificates: vec!["cert".to_string()],
                server_public_key: vec![9u8; 32],
                ..Default::default()
            }],
            gateway_authorized_keys: vec![StoredAuthorizedKey {
                id: "paris".to_string(),
                ed25519_public: vec![4u8; 32],
                ip_white_list: vec!["10.0.0.0/24".to_string()],
            }],
            gateway_server: Some(StoredGatewayServer {
                port: 30000,
                allowed_ip: vec!["10.0.0.0/24".to_string()],
                debug: false,
                private_key: "london".to_string(),
            }),
            settings_yaml: "hosts: {}\n".to_string(),
            admin_read_mode_ip_whitelist: vec!["203.0.113.7".to_string()],
            google_auths: vec![StoredGoogleAuth {
                id: "office".to_string(),
                client_id: "1-a.apps.googleusercontent.com".to_string(),
                client_secret: "the secret of the client".to_string(),
                emails: vec!["ivan@gmail.com".to_string()],
                domains: vec!["example.com".to_string()],
                same_ip_session_expiration: 10080,
                other_ip_session_expiration: 1440,
                whitelist: vec![StoredWhitelistedPerson {
                    email: "ivan@gmail.com".to_string(),
                    ip: "203.0.113.5".to_string(),
                }],
                ip_white_list: Some("ip_whitelister".to_string()),
            }],
            network_key_pool: vec![
                StoredNetworkKey {
                    id: "default".to_string(),
                    key: vec![6u8; 32],
                },
                StoredNetworkKey {
                    id: "orders-clients".to_string(),
                    key: vec![5u8; 32],
                },
            ],
        }
    }

    #[test]
    fn what_is_written_opens_with_the_same_key() {
        let path = temporary_path("roundtrip");
        let key = [7u8; 32];

        assert!(matches!(
            read_secure_store(&path, &key).unwrap(),
            SecureStoreLookup::Missing
        ));

        write_secure_store(&path, &key, &model()).unwrap();

        let lookup = read_secure_store(&path, &key).unwrap();
        let content = std::fs::read(&path).unwrap();

        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777
        };

        std::fs::remove_file(&path).unwrap();

        let SecureStoreLookup::Opened(opened) = lookup else {
            panic!("the store does not open with its key");
        };
        assert_eq!(*opened, model());

        // Nothing of what is in it is to be seen in the file.
        assert!(!content.windows(32).any(|window| window == [1u8; 32]));

        #[cfg(unix)]
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn another_key_or_a_damaged_file_does_not_open_the_store() {
        let path = temporary_path("wrong-key");
        write_secure_store(&path, &[7u8; 32], &model()).unwrap();

        let wrong_key = read_secure_store(&path, &[8u8; 32]).unwrap();

        let mut content = std::fs::read(&path).unwrap();
        let last = content.len() - 1;
        content[last] ^= 1;
        std::fs::write(&path, &content).unwrap();
        let damaged = read_secure_store(&path, &[7u8; 32]).unwrap();

        std::fs::remove_file(&path).unwrap();

        assert!(matches!(wrong_key, SecureStoreLookup::WrongKey));
        assert!(matches!(damaged, SecureStoreLookup::WrongKey));
    }

    #[test]
    fn a_file_which_is_not_a_store_is_an_error() {
        let path = temporary_path("not-a-store");
        std::fs::write(&path, b"hosts: {}\n and more of a settings file").unwrap();

        let result = read_secure_store(&path, &[7u8; 32]);

        std::fs::remove_file(&path).unwrap();

        let err = result.err().unwrap();
        assert!(err.contains("is not a secure store"), "{err}");
    }

    #[test]
    fn a_missing_folder_is_created() {
        let folder = temporary_path("folder");
        let path = format!("{folder}/nested/store");

        write_secure_store(&path, &[7u8; 32], &model()).unwrap();
        let lookup = read_secure_store(&path, &[7u8; 32]).unwrap();

        std::fs::remove_dir_all(&folder).unwrap();

        assert!(matches!(lookup, SecureStoreLookup::Opened(_)));
    }
}
