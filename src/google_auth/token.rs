use std::time::Duration;

use rust_extensions::date_time::DateTimeAsMicroseconds;

use crate::types::*;

const SIGN_IN_LASTS: Duration = Duration::from_secs(60 * 60 * 24);

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct AuthToken {
    #[prost(string, tag = "1")]
    pub email: String,
    #[prost(int64, tag = "2")]
    pub expires: i64,
}

/// The token of a sign-in of `email` through the `g_auth` block `g_auth_id`.
pub fn generate(g_auth_id: &str, email: &str) -> String {
    let auth_token = AuthToken {
        email: email.to_string(),
        expires: DateTimeAsMicroseconds::now()
            .add(SIGN_IN_LASTS)
            .unix_microseconds,
    };

    crate::app::APP_CTX
        .sign_in_key
        .seal(g_auth_id, prost::Message::encode_to_vec(&auth_token))
}

/// Who signed in. `None`: the token is not of a sign-in through the `g_auth` block `g_auth_id`
/// of this proxy, or it has expired.
pub fn resolve(g_auth_id: &str, token: &str) -> Option<Email> {
    let content = crate::app::APP_CTX.sign_in_key.open(g_auth_id, token)?;

    let result: AuthToken = prost::Message::decode(content.as_slice()).ok()?;

    if result.expires < DateTimeAsMicroseconds::now().unix_microseconds {
        return None;
    }

    Some(Email::new(result.email))
}

#[cfg(test)]
mod tests {
    use super::*;

    const EMAIL: &str = "someone@example.com";

    #[test]
    fn a_sign_in_tells_who_signed_in() {
        let email = resolve("g_auth", &generate("g_auth", EMAIL)).expect("a fresh sign-in is good");

        assert_eq!(email.as_str(), EMAIL);
    }

    #[test]
    fn a_sign_in_through_another_google_auth_block_is_none_of_this_one() {
        assert!(resolve("another_g_auth", &generate("g_auth", EMAIL)).is_none());
    }

    #[test]
    fn an_expired_sign_in_is_refused() {
        let expired = AuthToken {
            email: EMAIL.to_string(),
            expires: DateTimeAsMicroseconds::now().unix_microseconds - 1,
        };

        let token = crate::app::APP_CTX
            .sign_in_key
            .seal("g_auth", prost::Message::encode_to_vec(&expired));

        assert!(resolve("g_auth", &token).is_none());
    }
}
