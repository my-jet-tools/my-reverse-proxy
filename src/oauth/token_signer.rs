use serde::{Deserialize, Serialize};

use super::{
    base64_url_decode, base64_url_encode, constant_time_eq, hmac_sha256, now_unix_seconds,
};

const VERSION: &str = "v1";

pub const DEFAULT_ACCESS_TOKEN_TTL_SEC: i64 = 60 * 60;
pub const DEFAULT_REFRESH_TOKEN_TTL_SEC: i64 = 30 * 24 * 60 * 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenKind {
    Access,
    Refresh,
}

impl TokenKind {
    fn as_str(&self) -> &'static str {
        match self {
            TokenKind::Access => "a",
            TokenKind::Refresh => "r",
        }
    }

    fn parse(src: &str) -> Option<Self> {
        match src {
            "a" => Some(TokenKind::Access),
            "r" => Some(TokenKind::Refresh),
            _ => None,
        }
    }
}

/// What a token grants, recovered from its own claims once the signature checks
/// out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedToken {
    pub scope: String,
    /// What the token opens: the RFC 8707 resource the client asked for, or the
    /// endpoint which issued it. `None`: a token issued by a proxy which did not
    /// put it into every one.
    pub audience: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct TokenPayload {
    /// Kind — an access token must never be accepted where a refresh token is
    /// expected, or the other way round.
    k: String,
    /// Expiry, unix seconds.
    exp: i64,
    /// Granted scope.
    sc: String,
    /// Audience: see [`VerifiedToken::audience`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    aud: Option<String>,
    /// The `oauth:` block which issued it. `None`, as in `aud`: an older token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    blk: Option<String>,
}

/// Mints and verifies the tokens handed to the connector.
///
/// The tokens carry their own claims and a signature, so nothing has to be
/// stored server-side to validate one. That is what lets the connector keep
/// working across a restart: with the signing key persisted, a token minted
/// before the restart still verifies afterwards, and there is no token table to
/// reload or to grow without bound.
///
/// A token is of the block which issued it, and says so: two blocks may have one
/// key - the same `signing_key` or `signing_key_file` written in both -, and a
/// client of one of them is no client of the other.
pub struct TokenSigner {
    oauth_id: String,
    key: Vec<u8>,
}

impl TokenSigner {
    pub fn new(oauth_id: &str, key: Vec<u8>) -> Self {
        Self {
            oauth_id: oauth_id.to_string(),
            key,
        }
    }

    pub fn has_key(&self, key: &[u8]) -> bool {
        self.key == key
    }

    pub fn mint(
        &self,
        kind: TokenKind,
        scope: &str,
        audience: &str,
        ttl_sec: i64,
    ) -> Result<String, String> {
        self.sign(&TokenPayload {
            k: kind.as_str().to_string(),
            exp: now_unix_seconds() + ttl_sec,
            sc: scope.to_string(),
            aud: Some(audience.to_string()),
            blk: Some(self.oauth_id.clone()),
        })
    }

    fn sign(&self, payload: &TokenPayload) -> Result<String, String> {
        let payload = serde_json::to_vec(payload)
            .map_err(|err| format!("Can not serialize the token. Err: {}", err))?;

        let body = format!("{}.{}", VERSION, base64_url_encode(&payload));
        let signature = hmac_sha256(&self.key, body.as_bytes());

        Ok(format!("{}.{}", body, base64_url_encode(&signature)))
    }

    /// Returns what was granted when the token is genuine, of the expected kind,
    /// and unexpired.
    pub fn verify(&self, token: &str, expected: TokenKind) -> Option<VerifiedToken> {
        let (body, signature) = token.rsplit_once('.')?;

        if !body.starts_with(VERSION) {
            return None;
        }

        let presented = base64_url_decode(signature).ok()?;

        // Checked before the payload is even parsed, so nothing unsigned is ever
        // acted upon.
        if !constant_time_eq(&hmac_sha256(&self.key, body.as_bytes()), &presented) {
            return None;
        }

        let payload = body.split_once('.')?.1;
        let payload: TokenPayload =
            serde_json::from_slice(&base64_url_decode(payload).ok()?).ok()?;

        if TokenKind::parse(&payload.k)? != expected {
            return None;
        }

        if payload.exp <= now_unix_seconds() {
            return None;
        }

        if payload.blk.is_some_and(|block| block != self.oauth_id) {
            return None;
        }

        Some(VerifiedToken {
            scope: payload.sc,
            audience: payload.aud,
        })
    }
}

/// A token as it was issued before the block and the endpoint were put into every one.
#[cfg(test)]
pub fn older_token(signer: &TokenSigner, kind: TokenKind) -> String {
    signer
        .sign(&TokenPayload {
            k: kind.as_str().to_string(),
            exp: now_unix_seconds() + DEFAULT_REFRESH_TOKEN_TTL_SEC,
            sc: "mcp offline_access".to_string(),
            aud: None,
            blk: None,
        })
        .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENDPOINT: &str = "https://mcp-home.jetdev.eu";

    fn signer() -> TokenSigner {
        TokenSigner::new("claude", b"a-test-signing-key".to_vec())
    }

    #[test]
    fn a_minted_token_verifies_and_carries_its_scope() {
        let signer = signer();

        let token = signer
            .mint(
                TokenKind::Access,
                "mcp",
                ENDPOINT,
                DEFAULT_ACCESS_TOKEN_TTL_SEC,
            )
            .unwrap();

        assert_eq!(
            signer.verify(&token, TokenKind::Access),
            Some(VerifiedToken {
                scope: "mcp".to_string(),
                audience: Some(ENDPOINT.to_string()),
            })
        );
    }

    #[test]
    fn an_access_token_is_not_accepted_as_a_refresh_token() {
        let signer = signer();

        let access = signer
            .mint(
                TokenKind::Access,
                "mcp",
                ENDPOINT,
                DEFAULT_ACCESS_TOKEN_TTL_SEC,
            )
            .unwrap();
        let refresh = signer
            .mint(
                TokenKind::Refresh,
                "mcp",
                ENDPOINT,
                DEFAULT_REFRESH_TOKEN_TTL_SEC,
            )
            .unwrap();

        assert!(signer.verify(&access, TokenKind::Refresh).is_none());
        assert!(signer.verify(&refresh, TokenKind::Access).is_none());
    }

    #[test]
    fn a_token_signed_with_another_key_is_refused() {
        let token = signer()
            .mint(
                TokenKind::Access,
                "mcp",
                ENDPOINT,
                DEFAULT_ACCESS_TOKEN_TTL_SEC,
            )
            .unwrap();

        let other = TokenSigner::new("claude", b"a-different-key".to_vec());

        assert!(other.verify(&token, TokenKind::Access).is_none());
    }

    /// Whatever is written in the settings: one `signing_key` for both, or one file.
    #[test]
    fn a_token_of_another_block_with_the_same_key_is_refused() {
        let other = TokenSigner::new("cursor", b"a-test-signing-key".to_vec());

        for kind in [TokenKind::Access, TokenKind::Refresh] {
            let token = signer().mint(kind, "mcp", ENDPOINT, 3600).unwrap();

            assert!(signer().verify(&token, kind).is_some());
            assert!(other.verify(&token, kind).is_none());
        }
    }

    /// Issued before the block and the endpoint were put into every token: what to do with it is
    /// for the callers.
    #[test]
    fn an_older_token_verifies_and_says_that_it_is_of_no_audience() {
        let token = older_token(&signer(), TokenKind::Refresh);

        assert_eq!(
            signer().verify(&token, TokenKind::Refresh),
            Some(VerifiedToken {
                scope: "mcp offline_access".to_string(),
                audience: None,
            })
        );
    }

    #[test]
    fn a_tampered_payload_is_refused() {
        let signer = signer();
        let token = signer
            .mint(
                TokenKind::Access,
                "mcp",
                ENDPOINT,
                DEFAULT_ACCESS_TOKEN_TTL_SEC,
            )
            .unwrap();

        // Re-encode the payload with a far-future expiry, keeping the original
        // signature — the classic forgery attempt.
        let forged_payload = base64_url_encode(
            &serde_json::to_vec(&TokenPayload {
                k: "a".to_string(),
                exp: 99_999_999_999,
                sc: "mcp".to_string(),
                aud: None,
                blk: None,
            })
            .unwrap(),
        );

        let signature = token.rsplit_once('.').unwrap().1;
        let forged = format!("{}.{}.{}", VERSION, forged_payload, signature);

        assert!(signer.verify(&forged, TokenKind::Access).is_none());
    }

    #[test]
    fn an_expired_token_is_refused() {
        let signer = signer();

        let token = signer.mint(TokenKind::Access, "mcp", ENDPOINT, -1).unwrap();

        assert!(signer.verify(&token, TokenKind::Access).is_none());
    }

    #[test]
    fn nonsense_is_refused_without_panicking() {
        let signer = signer();

        for token in ["", ".", "v1", "v1.x", "not-a-token", "v1.!!!.!!!"] {
            assert!(
                signer.verify(token, TokenKind::Access).is_none(),
                "{}",
                token
            );
        }
    }
}
