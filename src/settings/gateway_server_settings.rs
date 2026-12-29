use std::{collections::HashMap, sync::Arc};

use ed25519_dalek::VerifyingKey;
use serde::*;
use ssh_key::PublicKey;

use crate::{tcp_gateway::GatewaySigningKey, types::WhiteListedIpList};

use super::SshConfigSettings;

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct GatewayServerSettings {
    pub port: u16,
    /// Files of OpenSSH public keys: who the server lets in, besides the keys the secure store
    /// authorizes (`/api/gateway-authorized-keys/v1/...`). May be left out: then only those.
    #[serde(default)]
    pub authorized_keys: Vec<String>,
    /// An entry of `ssh:` whose `private_key_file` is the key of the server: its clients know the
    /// server by the public half - their `server_public_key`. Either this or `private_key`; neither
    /// of them - the server has no key, and no client can check that this is the server it wants.
    pub ssh_credentials: Option<String>,
    /// A private key of the secure store, by its id: in place of `ssh_credentials`. It is taken at
    /// every handshake; until the store has it the server goes on without a key.
    pub private_key: Option<String>,
    pub allowed_ip: Option<Vec<String>>,
    pub debug: Option<bool>,
}

impl GatewayServerSettings {
    pub fn is_debug(&self) -> bool {
        self.debug.unwrap_or(false)
    }

    /// Where the server takes the key its clients know it by; `None` - it has none.
    pub fn get_signing_key(
        &self,
        ssh_registry: &HashMap<String, SshConfigSettings>,
        private_keys: &Arc<crate::secure::PrivateKeys>,
    ) -> Result<Option<GatewaySigningKey>, String> {
        super::get_gateway_signing_key(
            "Gateway server",
            self.ssh_credentials.as_deref(),
            self.private_key.as_deref(),
            ssh_registry,
            private_keys,
        )
    }

    /// The keys of the files of `authorized_keys`. None is no error: the server lets in the keys
    /// the secure store authorizes then - nobody until it is initialized.
    pub fn load_authorized_keys(&self) -> Result<Vec<VerifyingKey>, String> {
        if self.authorized_keys.is_empty() {
            println!(
                "Gateway server: no authorized_keys files - it lets in only the keys the secure store authorizes"
            );
        }

        let mut keys = Vec::with_capacity(self.authorized_keys.len());
        for path in &self.authorized_keys {
            let resolved =
                super::expand_home(path).map_err(|err| format!("Gateway server: {err}"))?;
            let content = std::fs::read_to_string(resolved.as_str()).map_err(|err| {
                format!("Gateway server: cannot read pubkey file '{resolved}': {err}")
            })?;

            let pub_key = PublicKey::from_openssh(content.trim()).map_err(|err| {
                format!("Gateway server: cannot parse pubkey '{resolved}': {err}")
            })?;

            let ed25519 = pub_key
                .key_data()
                .ed25519()
                .ok_or_else(|| format!("Gateway server: pubkey '{resolved}' is not Ed25519"))?;

            let verifying = VerifyingKey::from_bytes(&ed25519.0).map_err(|err| {
                format!("Gateway server: invalid Ed25519 pubkey in '{resolved}': {err}")
            })?;

            keys.push(verifying);
        }

        Ok(keys)
    }

    /// `allowed_ip` as a whitelist, `None` when it is not set. Entries are IPv4 addresses,
    /// `from-to` ranges and subnets (`10.0.0.0/24`), the same as in `ip_white_lists`; an empty
    /// list restricts nothing.
    pub fn get_allowed_ip_list(&self) -> Result<Option<WhiteListedIpList>, String> {
        // Unlike a list of `ip_white_lists`, which lets nobody in when it is empty.
        let Some(items) = self.allowed_ip.as_ref().filter(|items| !items.is_empty()) else {
            return Ok(None);
        };

        // A wrong entry fails the startup with a message saying which one it is.
        for itm in items {
            crate::types::check_ip_white_list_entry(itm)
                .map_err(|err| format!("Gateway server: invalid allowed_ip entry: {err}"))?;
        }

        Ok(Some(WhiteListedIpList::new(items)))
    }
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey;

    use super::*;

    fn key_of(
        lines: &str,
        ssh: &HashMap<String, SshConfigSettings>,
    ) -> Result<Option<GatewaySigningKey>, String> {
        let settings: GatewayServerSettings =
            serde_yaml::from_str(&format!("port: 30000\n{lines}")).unwrap();

        settings.get_signing_key(ssh, &Arc::new(crate::secure::PrivateKeys::new()))
    }

    /// Without a key the server works as well - and one which is named wrong is not going without.
    #[test]
    fn a_server_may_have_a_key_and_names_it_one_way() {
        let path = std::env::temp_dir().join(format!("mrp-gateway-server-{}", std::process::id()));
        let key = SigningKey::from_bytes(&[5; 32]);
        std::fs::write(&path, &*crate::secure::openssh_private_key(&key, "server")).unwrap();

        let ssh = HashMap::from([(
            "of-server".to_string(),
            SshConfigSettings {
                password: None,
                private_key_file: Some(path.to_str().unwrap().to_string()),
                passphrase: None,
            },
        )]);

        let from_file = key_of("ssh_credentials: of-server\n", &ssh);
        std::fs::remove_file(&path).unwrap();
        assert_eq!(
            from_file.unwrap().unwrap().resolve().unwrap().to_bytes(),
            key.to_bytes()
        );

        assert!(key_of("", &ssh).unwrap().is_none());
        assert!(matches!(
            key_of("private_key: of-server\n", &ssh),
            Ok(Some(GatewaySigningKey::Stored { id, .. })) if id == "of-server"
        ));

        for lines in [
            "private_key: ''\n",
            "ssh_credentials: unknown\n",
            "ssh_credentials: of-server\nprivate_key: of-server\n",
            // Its file is gone.
            "ssh_credentials: of-server\n",
        ] {
            let err = key_of(lines, &ssh)
                .err()
                .unwrap_or_else(|| panic!("{lines}"));
            assert!(err.starts_with("Gateway server: "), "{err}");
        }
    }
}
