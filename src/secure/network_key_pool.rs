use std::sync::Arc;

use my_http_server::{
    BodyEncryptionKey, BodyEncryptionKeys, HttpBodyDecryptError, OpenedRequestBody,
    RequestBodyRefusal,
};

use super::SecureKey;

/// The pool of network keys, by their ids: the snapshot `POST /api/initialize` gives - an array
/// of `{id, key}` which replaces the whole pool - and what the encrypted API of the control port
/// (`/api/network-keys/v1/...`) changes since. Kept in the secure store, and here from initialize
/// on.
///
/// - Sources are read with all of them: whichever opens the data, it is read.
/// - A location names any of them with `network_key:`: it decrypts the request bodies it passes on
///   with them (`Content-Encoding: aes128gcm`, RFC 8188), and encrypts the answers to them.
/// - The one with the id [`DEFAULT_NETWORK_KEY_ID`] opens the encrypted calls of the control port
///   ([`super::NetworkKeys`]); no other key does: a client which holds one calls the locations
///   which name it, and nothing of the proxy itself.
///
/// One list of my-http-server for all of them, and so one replay guard: a body one location
/// accepted is a replay to every other. The opening and the replay check are my-http-server's
/// (`BodyEncryptionKeys::open_request_body`): a body is accepted and refused exactly as a service
/// on my-http-server would do it.
pub struct NetworkKeyPool {
    keys: Arc<BodyEncryptionKeys>,
}

impl NetworkKeyPool {
    pub fn new() -> Self {
        Self {
            keys: Arc::new(BodyEncryptionKeys::new(Vec::new())),
        }
    }

    pub fn get(&self, id: &str) -> Option<BodyEncryptionKey> {
        self.keys.get_by_id(id)
    }

    pub fn count(&self) -> usize {
        self.keys.len()
    }

    /// A plain aes128gcm body - the answer of a source - decrypted with the first key which opens
    /// it.
    pub fn try_open(&self, body: &[u8]) -> Option<Vec<u8>> {
        self.keys.decrypt(body).ok()
    }

    /// The first of `ids` the pool has: the key a location answers a request which brought no
    /// encrypted body with.
    pub fn first_of(&self, ids: &[String]) -> Option<BodyEncryptionKey> {
        ids.iter().find_map(|id| self.get(id))
    }

    /// A request body which came to a location of `ids` with `Content-Encoding: aes128gcm`: opened,
    /// checked for a replay, and taken only if a key of `ids` opened it. `bytes` are not empty.
    ///
    /// A body which a key of another location opens is refused as one no key opens: a location
    /// does not tell which keys the proxy has. Its salt is remembered all the same - it is a body
    /// of the network, and a copy of it is a replay anywhere.
    pub fn open_request_body(
        &self,
        ids: &[String],
        bytes: &[u8],
    ) -> Result<OpenedRequestBody, RequestBodyRefusal> {
        let opened = self.keys.open_request_body(bytes)?;

        let opened_by = opened.encryption_info.key.get_id();

        if !ids.iter().any(|id| id == opened_by) {
            return Err(RequestBodyRefusal::DoesNotOpen(
                HttpBodyDecryptError::WrongKeyOrDamaged,
            ));
        }

        Ok(opened)
    }

    /// Replaces every key: `(id, key)`. The store keeps a key under one id only, so the key which
    /// opens a body names its id.
    pub(super) fn set_all(&self, keys: Vec<(String, SecureKey)>) {
        let keys = keys
            .into_iter()
            .map(|(id, key)| {
                BodyEncryptionKey::from_bytes(id, &key[..]).expect("a network key is 32 bytes")
            })
            .collect();

        self.keys.set(keys);
    }
}

/// The id of the network key of the pool the encrypted control API takes.
pub const DEFAULT_NETWORK_KEY_ID: &str = "default";

/// A network key of the snapshot `POST /api/initialize` gives: `{"id": "default", "key": "<base64
/// of 32 bytes>"}`. No `Debug`: the key is a secret.
#[derive(serde::Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct GivenNetworkKey {
    pub id: String,
    pub key: String,
}

/// What `network_key:` says for no key at all: a location of an endpoint with a key which passes
/// its bodies on as they come, or an endpoint which takes away the key of its template.
pub const NO_NETWORK_KEY: &str = "none";

/// Whether `value` is [`NO_NETWORK_KEY`].
pub fn is_no_network_key(value: &str) -> bool {
    value.trim().eq_ignore_ascii_case(NO_NETWORK_KEY)
}

/// The id of a network key of the pool: what `network_key:` of a location names. The rules of the
/// ids of private keys - up to 64 characters, no control characters, not empty; whitespace around
/// it is not part of it - and not `none`, which `network_key:` says for no key.
pub fn check_network_key_id(id: &str) -> Result<&str, String> {
    let id = super::check_private_key_id(id)?;

    if is_no_network_key(id) {
        return Err(format!(
            "id '{NO_NETWORK_KEY}' is what network_key says for no key: take another id"
        ));
    }

    Ok(id)
}

/// The network keys the tests install: [`super::use_test_network_key`]. The keys of the proxy are
/// shared by the tests which run at the same time, so every test which installs keys installs all
/// of these - `default`, the one of the control port, first.
#[cfg(test)]
pub const TEST_POOL_NETWORK_KEYS: [(&str, [u8; super::SECURE_KEY_LEN]); 3] = [
    (DEFAULT_NETWORK_KEY_ID, super::TEST_NETWORK_KEY),
    ("orders", [0x11; super::SECURE_KEY_LEN]),
    ("billing", [0x22; super::SECURE_KEY_LEN]),
];

#[cfg(test)]
mod tests {
    use my_http_server::{EncryptedBody, HttpBodyEncryptionKey};
    use rust_extensions::date_time::DateTimeAsMicroseconds;
    use zeroize::Zeroizing;

    use super::*;

    fn secure_key(byte: u8) -> SecureKey {
        Zeroizing::new([byte; 32])
    }

    fn keys() -> NetworkKeyPool {
        let keys = NetworkKeyPool::new();
        keys.set_all(vec![
            ("orders".to_string(), secure_key(1)),
            ("billing".to_string(), secure_key(2)),
        ]);
        keys
    }

    fn body_of(byte: u8, body: &[u8]) -> Vec<u8> {
        EncryptedBody {
            salt: EncryptedBody::random_salt(),
            timestamp: DateTimeAsMicroseconds::now(),
            body: body.to_vec(),
        }
        .encrypt(&HttpBodyEncryptionKey::from_bytes(&[byte; 32]).unwrap())
    }

    fn ids(list: &[&str]) -> Vec<String> {
        list.iter().map(|id| id.to_string()).collect()
    }

    #[test]
    fn a_body_opens_with_a_key_of_the_location() {
        let keys = keys();

        let opened = keys
            .open_request_body(&ids(&["orders"]), &body_of(1, b"{}"))
            .unwrap();

        assert_eq!(opened.body, b"{}");
        assert_eq!(opened.encryption_info.key.get_id(), "orders");

        // Two keys of a location while one is rotated: either opens.
        let opened = keys
            .open_request_body(&ids(&["orders", "billing"]), &body_of(2, b"{}"))
            .unwrap();
        assert_eq!(opened.encryption_info.key.get_id(), "billing");
    }

    #[test]
    fn a_body_of_another_location_does_not_open() {
        let keys = keys();

        assert_eq!(
            keys.open_request_body(&ids(&["orders"]), &body_of(2, b"{}"))
                .unwrap_err(),
            RequestBodyRefusal::DoesNotOpen(HttpBodyDecryptError::WrongKeyOrDamaged)
        );

        // A key the pool does not have.
        assert_eq!(
            keys.open_request_body(&ids(&["orders"]), &body_of(9, b"{}"))
                .unwrap_err(),
            RequestBodyRefusal::DoesNotOpen(HttpBodyDecryptError::WrongKeyOrDamaged)
        );
    }

    #[test]
    fn a_body_is_accepted_once_whichever_location_it_comes_to() {
        let keys = keys();
        let body = body_of(1, b"{}");

        keys.open_request_body(&ids(&["orders"]), &body).unwrap();

        assert_eq!(
            keys.open_request_body(&ids(&["orders"]), &body)
                .unwrap_err(),
            RequestBodyRefusal::SaltSeen
        );
        assert_eq!(
            keys.open_request_body(&ids(&["orders", "billing"]), &body)
                .unwrap_err(),
            RequestBodyRefusal::SaltSeen
        );
    }

    #[test]
    fn the_answer_key_is_the_first_of_the_location_the_pool_has() {
        let keys = keys();

        assert_eq!(
            keys.first_of(&ids(&["missing", "billing", "orders"]))
                .unwrap()
                .get_id(),
            "billing"
        );
        assert!(keys.first_of(&ids(&["missing"])).is_none());
        assert!(keys.first_of(&[]).is_none());

        // A source is read with any key of the pool.
        let answer = HttpBodyEncryptionKey::from_bytes(&[2; 32])
            .unwrap()
            .encrypt(b"hosts: {}\n");
        assert_eq!(keys.try_open(&answer).unwrap(), b"hosts: {}\n");
        assert_eq!(keys.count(), 2);

        keys.set_all(Vec::new());
        assert!(keys.get("orders").is_none());
        assert_eq!(keys.try_open(&answer), None);
    }
}
