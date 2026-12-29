use flurl::{body::HttpRequestBody, FlUrl, FlUrlError, FlUrlResponse};
use serde::*;

use super::{GoogleEndpoints, GOOGLE_REQUEST_TIMEOUT};
use crate::types::{Email, ProtectedString};

/// The most an answer of Google - a token, the user info - is read into memory. Both are a few
/// hundred bytes.
const MAX_GOOGLE_RESPONSE_SIZE: usize = 1024 * 1024;

/// The OAuth client of Google people sign in through.
pub struct GoogleClient<'s> {
    pub client_id: &'s str,
    pub client_secret: &'s ProtectedString,
}

/// The email of the one who signed in at Google, by the `code` Google sent the browser back with.
/// `redirect_uri`: where the browser was sent back to - Google takes the code with no other.
/// `Err`: why there is none, for the page the browser gets.
pub async fn resolve_email(
    client: &GoogleClient<'_>,
    code: &str,
    redirect_uri: String,
) -> Result<Email, String> {
    let endpoints = GoogleEndpoints::of_client(client.client_id);

    let body = HttpRequestBody::as_json(&TokenRequest {
        code: code.to_string(),
        client_id: client.client_id.to_string(),
        client_secret: client.client_secret.clone(),
        redirect_uri,
        grant_type: "authorization_code".to_string(),
    });

    let answer = FlUrl::new(endpoints.token_url.as_str())
        .set_timeout(GOOGLE_REQUEST_TIMEOUT)
        .do_not_reuse_connection()
        .post(body)
        .await;

    let access_token = get_access_token(&read_answer(answer).await?)?;

    let answer = FlUrl::new(endpoints.user_info_url.as_str())
        .set_timeout(GOOGLE_REQUEST_TIMEOUT)
        .do_not_reuse_connection()
        .with_header("Authorization", format!("Bearer {access_token}"))
        .get()
        .await;

    get_verified_email(&read_answer(answer).await?)
}

async fn read_answer(answer: Result<FlUrlResponse, FlUrlError>) -> Result<Vec<u8>, String> {
    let read = async { answer?.get_body()?.into_vec(MAX_GOOGLE_RESPONSE_SIZE).await };

    read.await
        .map_err(|err| format!("no answer of Google: {err}"))
}

/// An answer without a token says what is wrong instead: a `code` which was used already, a
/// `redirect_uri` which is not registered, a wrong `client_secret`.
fn get_access_token(answer: &[u8]) -> Result<String, String> {
    let answer: TokenAnswer = from_json(answer)?;

    answer.access_token.ok_or_else(|| {
        let reasons = [answer.error, answer.error_description];
        let reasons: Vec<String> = reasons.into_iter().flatten().collect();

        format!("Google refused it: {}", reasons.join(", "))
    })
}

/// An email is taken for the one of the user only when Google has checked that it is.
fn get_verified_email(answer: &[u8]) -> Result<Email, String> {
    let user: GoogleUserInfo = from_json(answer)?;

    match user.email {
        Some(email) if user.verified_email => Ok(Email::new(email)),
        Some(_) => Err("the email of the account is not verified by Google".to_string()),
        None => Err("Google does not tell the email of the account".to_string()),
    }
}

/// The error does not quote the answer: there may be a token in it.
fn from_json<'s, T: Deserialize<'s>>(answer: &'s [u8]) -> Result<T, String> {
    serde_json::from_slice(answer).map_err(|_| "the answer of Google can not be read".to_string())
}

#[derive(Serialize)]
struct TokenRequest {
    code: String,
    client_id: String,
    /// Serialized as it is - into the request to Google; `{:?}` writes `***`.
    client_secret: ProtectedString,
    redirect_uri: String,
    grant_type: String,
}

#[derive(Deserialize)]
struct TokenAnswer {
    access_token: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

#[derive(Deserialize)]
struct GoogleUserInfo {
    email: Option<String>,
    #[serde(default)]
    verified_email: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_answer_with_a_token_is_a_sign_in_and_one_without_says_why_not() {
        assert_eq!(
            get_access_token(br#"{"access_token": "ya29.token", "expires_in": 3599}"#).unwrap(),
            "ya29.token"
        );

        for (answer, reason) in [
            (
                r#"{"error": "invalid_grant", "error_description": "Bad Request"}"#,
                "Google refused it: invalid_grant, Bad Request",
            ),
            (
                r#"{"error": "invalid_client"}"#,
                "Google refused it: invalid_client",
            ),
            ("<html></html>", "the answer of Google can not be read"),
            ("", "the answer of Google can not be read"),
        ] {
            assert_eq!(
                get_access_token(answer.as_bytes()).unwrap_err(),
                reason,
                "{answer}"
            );
        }
    }

    #[test]
    fn only_a_verified_email_is_the_one_of_the_user() {
        let email = get_verified_email(
            br#"{"id": "1", "email": "someone@example.com", "verified_email": true, "hd": "example.com"}"#,
        );
        assert_eq!(email.unwrap().as_str(), "someone@example.com");

        for answer in [
            r#"{"id": "1", "email": "someone@example.com", "verified_email": false}"#,
            r#"{"id": "1", "email": "someone@example.com"}"#,
            r#"{"id": "1", "verified_email": true}"#,
            r#"{"error": {"code": 401, "status": "UNAUTHENTICATED"}}"#,
            "someone@example.com",
        ] {
            assert!(get_verified_email(answer.as_bytes()).is_err(), "{answer}");
        }
    }
}
