//! The pool of network keys over the encrypted API: sources are read with its keys, and a location
//! with `network_key:` decrypts the request bodies it passes on with them. Every call is encrypted
//! with a default network key - one given with `/api/initialize` - and answered encrypted with the
//! same key. See docs/secure-parameters.md.

use super::{key_of_encrypted_request, parse_call, store_refusal, EncryptedJsonHttpInput};

mod set_network_key_action;
pub use set_network_key_action::*;
mod generate_network_key_action;
pub use generate_network_key_action::*;
mod download_network_key_action;
pub use download_network_key_action::*;
mod delete_network_key_action;
pub use delete_network_key_action::*;
mod list_network_keys_action;
pub use list_network_keys_action::*;

/// A network key as the API tells of it: its id - never the key.
#[derive(serde::Serialize)]
pub struct NetworkKeyHttpModel {
    pub id: String,
}

/// The call which names a key by its id.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct NetworkKeyIdCall {
    id: String,
}
