use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN};
use sha2::Sha256;
use zeroize::Zeroizing;

/// The key is derived from `session_key`, which is a text of any length, not cut out of it.
const SIGN_IN_KEY_INFO: &[u8] = b"my-reverse-proxy/google-sign-in/v1";

const KEY_LEN: usize = 32;

/// A `session_key` which is shorter than this is too easy to guess to keep anything.
const MIN_SESSION_KEY_LEN: usize = 16;

/// What the sign-ins of `google_auth` are sealed with: AES-256-GCM, so a token which was not
/// sealed with this key, or was changed since, does not open.
pub struct SignInKey {
    cipher: LessSafeKey,
}

impl SignInKey {
    /// The key of `session_key` (`global_settings.connection_settings`). With none, or with one
    /// too short to be a key, it is a random one: a sign-in lasts until the proxy restarts.
    pub fn new(session_key: Option<&str>) -> Self {
        let session_key = session_key.filter(|session_key| !session_key.is_empty());

        if let Some(session_key) = session_key {
            if session_key.len() >= MIN_SESSION_KEY_LEN {
                return Self::derived_from(session_key.as_bytes());
            }

            println!(
                "session_key of global_settings.connection_settings is shorter than {MIN_SESSION_KEY_LEN} characters and is not used: Google sign-ins end when the proxy restarts. A key can be made with `openssl rand -base64 32`"
            );
        }

        Self::derived_from(&Zeroizing::new(crate::oauth::random_bytes(KEY_LEN)))
    }

    fn derived_from(secret: &[u8]) -> Self {
        let mut key = Zeroizing::new([0u8; KEY_LEN]);

        hkdf::Hkdf::<Sha256>::new(None, secret)
            .expand(SIGN_IN_KEY_INFO, &mut key[..])
            .expect("32 bytes are within what HKDF-SHA256 gives");

        Self {
            cipher: LessSafeKey::new(
                UnboundKey::new(&AES_256_GCM, &key[..]).expect("the key is of AES-256"),
            ),
        }
    }

    /// `content` sealed for `g_auth_id`: the nonce, then the content encrypted with its tag, as
    /// base64url - it goes into a cookie as it is.
    pub fn seal(&self, g_auth_id: &str, mut content: Vec<u8>) -> String {
        let nonce: [u8; NONCE_LEN] = crate::oauth::random_bytes(NONCE_LEN)
            .try_into()
            .expect("as many bytes come as were asked for");

        self.cipher
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(g_auth_id.as_bytes()),
                &mut content,
            )
            .expect("a sign-in is far shorter than what AES-GCM takes");

        let mut result = nonce.to_vec();
        result.extend_from_slice(&content);

        crate::oauth::base64_url_encode(&result)
    }

    /// What was sealed into `token` for the very same `g_auth_id`. `None`: it was sealed for
    /// another one, or with another key, or it is not a token of this proxy at all.
    pub fn open(&self, g_auth_id: &str, token: &str) -> Option<Vec<u8>> {
        let token = crate::oauth::base64_url_decode(token).ok()?;
        let (nonce, sealed) = token.split_first_chunk::<NONCE_LEN>()?;
        let mut sealed = sealed.to_vec();

        let content = self
            .cipher
            .open_in_place(
                Nonce::assume_unique_for_key(*nonce),
                Aad::from(g_auth_id.as_bytes()),
                &mut sealed,
            )
            .ok()?;

        Some(content.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SESSION_KEY: &str = "a session key which is long enough";

    #[test]
    fn what_was_sealed_opens_with_the_same_key_after_a_restart() {
        let token = SignInKey::new(Some(SESSION_KEY)).seal("g_auth", b"content".to_vec());

        let restarted = SignInKey::new(Some(SESSION_KEY));

        assert_eq!(
            restarted.open("g_auth", &token).as_deref(),
            Some(&b"content"[..])
        );
    }

    #[test]
    fn every_byte_of_a_token_counts() {
        let key = SignInKey::new(Some(SESSION_KEY));
        let token = crate::oauth::base64_url_decode(&key.seal("g_auth", b"content".to_vec()))
            .expect("a token is base64url");

        for index in 0..token.len() {
            let mut changed = token.clone();
            changed[index] ^= 1;

            assert_eq!(
                key.open("g_auth", &crate::oauth::base64_url_encode(&changed)),
                None,
                "the byte {index} was changed and nobody noticed"
            );
        }

        for len in 0..token.len() {
            assert_eq!(
                key.open("g_auth", &crate::oauth::base64_url_encode(&token[..len])),
                None,
                "the token was cut to {len} bytes and nobody noticed"
            );
        }
    }

    #[test]
    fn a_token_is_of_the_google_auth_block_it_was_made_for() {
        let key = SignInKey::new(Some(SESSION_KEY));
        let token = key.seal("g_auth", b"content".to_vec());

        assert_eq!(key.open("another_g_auth", &token), None);
    }

    #[test]
    fn the_same_sign_in_is_never_sealed_the_same_way_twice() {
        let key = SignInKey::new(Some(SESSION_KEY));

        assert_ne!(
            key.seal("g_auth", b"content".to_vec()),
            key.seal("g_auth", b"content".to_vec())
        );
    }

    #[test]
    fn without_a_session_key_or_with_a_short_one_the_key_is_random() {
        for session_key in [None, Some(""), Some("short")] {
            let token = SignInKey::new(session_key).seal("g_auth", b"content".to_vec());

            assert_eq!(
                SignInKey::new(session_key).open("g_auth", &token),
                None,
                "{session_key:?} makes the same key every time"
            );
        }
    }

    #[test]
    fn a_text_which_is_no_token_is_refused() {
        let key = SignInKey::new(Some(SESSION_KEY));

        for token in ["", "x", "not a token", "AAAA", &"A".repeat(200)] {
            assert_eq!(key.open("g_auth", token), None, "{token:?}");
        }
    }
}
