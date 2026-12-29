use std::{collections::HashMap, sync::Arc};

use ed25519_dalek::SigningKey;
use ssh_key::{private::Ed25519Keypair, PrivateKey};

use crate::tcp_gateway::GatewaySigningKey;

use super::SshConfigSettings;

/// Where an end of a gateway takes its key: the private key of the secure store `private_key`
/// names, or the file of the `ssh:` entry `ssh_credentials` names - read now. `None` - neither of
/// them is given. `end` is what every error begins with: `Gateway client 'london'`.
pub fn get_gateway_signing_key(
    end: &str,
    ssh_credentials: Option<&str>,
    private_key: Option<&str>,
    ssh_registry: &HashMap<String, SshConfigSettings>,
    private_keys: &Arc<crate::secure::PrivateKeys>,
) -> Result<Option<GatewaySigningKey>, String> {
    let is_given = ssh_credentials.is_some() || private_key.is_some();
    let not_empty = |value: Option<&'_ str>| {
        value
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
    };

    match (not_empty(ssh_credentials), not_empty(private_key)) {
        (Some(ssh_credentials), None) => {
            load_signing_key(end, &ssh_credentials, ssh_registry).map(|key| Some(key.into()))
        }
        (None, Some(id)) => Ok(Some(GatewaySigningKey::Stored {
            id,
            keys: private_keys.clone(),
        })),
        (Some(_), Some(_)) => Err(format!(
            "{end}: both ssh_credentials and private_key are given - keep one of them"
        )),
        // An empty name is not a wish to go without a key.
        (None, None) if is_given => Err(format!(
            "{end}: ssh_credentials or private_key is given, and names nothing"
        )),
        (None, None) => Ok(None),
    }
}

fn load_signing_key(
    end: &str,
    ssh_credentials: &str,
    ssh_registry: &HashMap<String, SshConfigSettings>,
) -> Result<SigningKey, String> {
    let ssh_entry = ssh_registry.get(ssh_credentials).ok_or_else(|| {
        format!("{end}: ssh_credentials '{ssh_credentials}' not found in 'ssh:' registry")
    })?;

    let key_path = ssh_entry.private_key_file.as_deref().ok_or_else(|| {
        format!(
            "{end}: ssh entry '{ssh_credentials}' has no private_key_file — gateway requires a private key, password-only entries are not supported"
        )
    })?;

    let resolved = super::expand_home(key_path).map_err(|err| format!("{end}: {err}"))?;

    let raw = std::fs::read(resolved.as_str())
        .map_err(|err| format!("{end}: cannot read private_key_file '{resolved}': {err}"))?;

    // The OpenSSH PEM parser is strict about boundaries: a stray trailing
    // newline (e.g. an extra blank line left by an editor) makes it fail
    // with `PreEncapsulationBoundary`. Trim trailing whitespace so a benign
    // edit to the key file doesn't break the gateway link.
    let private = PrivateKey::from_openssh(raw.trim_ascii_end())
        .map_err(|err| format!("{end}: cannot parse OpenSSH private key '{resolved}': {err}"))?;

    let unlocked = if private.is_encrypted() {
        let phrase = ssh_entry
            .passphrase
            .as_ref()
            .map(|phrase| phrase.as_str())
            .ok_or_else(|| {
                format!(
                    "{end}: private key '{resolved}' is encrypted but ssh entry has no passphrase"
                )
            })?;
        private.decrypt(phrase.as_bytes()).map_err(|err| {
            format!("{end}: failed to decrypt private key '{resolved}' with passphrase: {err}")
        })?
    } else {
        private
    };

    let keypair: &Ed25519Keypair = unlocked
        .key_data()
        .ed25519()
        .ok_or_else(|| format!("{end}: private key '{resolved}' is not Ed25519"))?;

    Ok(SigningKey::from_bytes(&keypair.private.to_bytes()))
}
