use std::{collections::HashMap, sync::Arc, time::Duration};

use ed25519_dalek::VerifyingKey;
use serde::*;

use crate::tcp_gateway::{session::CompressionLevel, GatewaySigningKey};

use super::SshConfigSettings;

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct GatewayClientSettings {
    pub remote_host: String,
    /// An entry of `ssh:` whose `private_key_file` the handshake is signed with. Either this or
    /// `private_key`.
    pub ssh_credentials: Option<String>,
    /// A private key of the secure store, by its id: installed over the encrypted API
    /// (`POST /api/private-keys/v1/set`) and taken at every connect - the client waits for it.
    /// Either this or `ssh_credentials`.
    pub private_key: Option<String>,
    /// The public key of the gateway server, `ssh-ed25519 AAAA...`: the client connects to the one
    /// which proves to hold it, and to no other. Left out - to whoever answers at `remote_host`.
    pub server_public_key: Option<String>,
    /// The compression level of the gateway connection: 0 or nothing - off, from 1 on - a row
    /// of the table in docs/gateway-compression.md.
    pub compress: Option<u8>,

    pub debug: Option<bool>,
    pub allow_incoming_forward_connections: Option<bool>,
    /// Connect timeout for the gateway-client link, in milliseconds.
    pub connect_timeout: Option<u64>,
    pub sync_ssl_certificates: Option<Vec<String>>,
}

impl GatewayClientSettings {
    pub fn is_debug(&self) -> bool {
        self.debug.unwrap_or(false)
    }

    pub fn get_compression(&self, client_id: &str) -> Result<CompressionLevel, String> {
        CompressionLevel::new(self.compress.unwrap_or(0))
            .map_err(|err| format!("Gateway client '{client_id}': compress: {err}"))
    }

    pub fn get_allow_incoming_forward_connections(&self) -> bool {
        self.allow_incoming_forward_connections.unwrap_or(false)
    }

    pub fn get_connect_timeout(&self) -> Duration {
        match self.connect_timeout {
            Some(value) => Duration::from_millis(value),
            None => crate::consts::DEFAULT_GATEWAY_CONNECT_TIMEOUT,
        }
    }

    pub fn get_sync_ssl_certificates(&self) -> Vec<String> {
        self.sync_ssl_certificates.clone().unwrap_or_default()
    }

    /// Where the client takes the key of its handshake: the private key of the secure store
    /// `private_key` names, or the file of the `ssh:` entry `ssh_credentials` names - read now.
    pub fn get_signing_key(
        &self,
        client_id: &str,
        ssh_registry: &HashMap<String, SshConfigSettings>,
        private_keys: &Arc<crate::secure::PrivateKeys>,
    ) -> Result<GatewaySigningKey, String> {
        let end = format!("Gateway client '{client_id}'");

        super::get_gateway_signing_key(
            &end,
            self.ssh_credentials.as_deref(),
            self.private_key.as_deref(),
            ssh_registry,
            private_keys,
        )?
        .ok_or_else(|| {
            format!(
                "{end}: neither ssh_credentials nor private_key is given - one of them names the key of its handshake"
            )
        })
    }

    /// The key the gateway server has to hold; `None` - it is not checked.
    pub fn get_server_public_key(&self, client_id: &str) -> Result<Option<VerifyingKey>, String> {
        self.server_public_key
            .as_deref()
            .map(|line| crate::secure::parse_openssh_ed25519_public("server_public_key", line))
            .transpose()
            .map_err(|err| format!("Gateway client '{client_id}': {err}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The settings of a client as they are in the file, with `compress` the way it is given.
    fn client(compress: &str) -> Result<GatewayClientSettings, serde_yaml::Error> {
        serde_yaml::from_str(&format!(
            "remote_host: 10.0.0.1:30000\nssh_credentials: gateway\n{compress}"
        ))
    }

    #[test]
    fn compress_is_the_compression_level() {
        let level_of = |compress: &str| client(compress).unwrap().get_compression("london");

        assert_eq!(level_of(""), Ok(CompressionLevel::OFF));
        assert_eq!(level_of("compress: 0"), Ok(CompressionLevel::OFF));

        for level in 1..=CompressionLevel::MAX {
            let compression = level_of(&format!("compress: {level}")).unwrap();
            assert_eq!(compression.as_u8(), level);
            assert!(compression.is_on());
        }

        // A level the table has no row for: said with the name of the client it is set for.
        let err = level_of(&format!("compress: {}", CompressionLevel::MAX + 1)).unwrap_err();
        assert!(err.contains("Gateway client 'london': compress:"), "{err}");
        assert!(err.contains("is not known"), "{err}");
    }

    /// `private_key` names a key of the secure store; `ssh_credentials` the file of an `ssh:` entry.
    /// Exactly one of them.
    #[test]
    fn a_client_names_its_key_one_way() {
        let private_keys = std::sync::Arc::new(crate::secure::PrivateKeys::new());
        let ssh = std::collections::HashMap::new();

        let settings: GatewayClientSettings =
            serde_yaml::from_str("remote_host: 10.0.0.1:30000\nprivate_key: london\n").unwrap();
        let key = settings
            .get_signing_key("london", &ssh, &private_keys)
            .unwrap();
        assert!(matches!(key, GatewaySigningKey::Stored { ref id, .. } if id == "london"));

        for yaml in [
            "remote_host: 10.0.0.1:30000\nprivate_key: london\nssh_credentials: gateway\n",
            "remote_host: 10.0.0.1:30000\n",
            "remote_host: 10.0.0.1:30000\nprivate_key: ' '\n",
        ] {
            let settings: GatewayClientSettings = serde_yaml::from_str(yaml).unwrap();
            let err = settings
                .get_signing_key("london", &ssh, &private_keys)
                .err()
                .unwrap_or_else(|| panic!("{yaml}"));
            assert!(err.contains("Gateway client 'london'"), "{err}");
        }

        // An ssh entry which is not there is an error of its own.
        let settings: GatewayClientSettings =
            serde_yaml::from_str("remote_host: 10.0.0.1:30000\nssh_credentials: gateway\n")
                .unwrap();
        let err = settings
            .get_signing_key("london", &ssh, &private_keys)
            .err()
            .unwrap();
        assert!(err.contains("not found in 'ssh:' registry"), "{err}");
    }

    /// A wrong key is an error of the settings: the client would go to any server otherwise.
    #[test]
    fn the_key_of_the_server_is_a_line_of_its_public_key() {
        let key = ed25519_dalek::SigningKey::from_bytes(&[5; 32]).verifying_key();
        let line = crate::secure::openssh_verifying_key(&key);

        let key_of = |line: &str| {
            client(line)
                .unwrap()
                .get_server_public_key("london")
                .map(|key| key.map(|key| key.to_bytes()))
        };

        assert_eq!(key_of(""), Ok(None));
        assert_eq!(
            key_of(&format!("server_public_key: {line} gateway-london")),
            Ok(Some(key.to_bytes()))
        );

        for line in ["''", "gateway.pub", "ssh-ed25519 AAAA"] {
            let err = key_of(&format!("server_public_key: {line}")).unwrap_err();
            assert!(
                err.starts_with("Gateway client 'london': server_public_key"),
                "{err}"
            );
        }
    }

    /// It was a yes or a no before the levels: neither is a level, and the settings which
    /// still say so are not read as some level nobody chose.
    #[test]
    fn compress_which_is_not_a_level_is_not_read() {
        for compress in [
            "compress: true",
            "compress: false",
            "compress: -1",
            "compress: 300",
        ] {
            assert!(client(compress).is_err(), "{compress}");
        }
    }
}
