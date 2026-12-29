use my_http_server::{macros::MyHttpInput, BodyEncryptionKey, HttpContext, HttpFailResult};

use crate::secure::SecureStoreError;

/// The body of a call of the encrypted API: my-http-server has decrypted it before the action
/// runs, and the action gets the JSON.
#[derive(MyHttpInput)]
pub struct EncryptedJsonHttpInput {
    #[http_body_raw(
        description = "JSON, encrypted with a network key (Content-Encoding: aes128gcm): FlUrl's encrypted(&key), or bin/encrypted_call. A first line `POST <path of the request>` before the JSON says which route the call is for: a call for another route is refused with 400"
    )]
    pub body: Vec<u8>,
}

/// A call of the encrypted API, once my-http-server has decrypted its body.
pub struct EncryptedCall<'s> {
    /// The key the call came encrypted with - what the answer is encrypted with.
    pub key: BodyEncryptionKey,
    /// What the call says: its JSON - or the YAML of the secure settings.
    pub content: &'s [u8],
    /// The sender wrote inside the encryption which route the call is for, and it is this one.
    names_its_route: bool,
}

impl<'s> EncryptedCall<'s> {
    /// The call of the request with this decrypted `body`. Only an encrypted request reads or
    /// changes the secure store, or opens the admin mode of MCP: a plain one, or an empty one,
    /// which carries no encryption, is refused with `415`.
    ///
    /// The route of a request is outside its encryption, so the sender writes it inside too, as
    /// the first line: `POST /api/private-keys/v1/delete`, then the JSON. A call which names
    /// another route is refused. One without the line is taken: a client may not know of it.
    pub fn open(ctx: &HttpContext, body: &'s [u8]) -> Result<Self, HttpFailResult> {
        let key = key_of_encrypted_request(ctx)?;

        let (content, names_its_route) = content_of_call(ctx.request.get_path().as_str(), body)
            .map_err(HttpFailResult::as_validation_error)?;

        Ok(Self {
            key,
            content,
            names_its_route,
        })
    }

    /// Refuses a call which does not name its route. For a call which changes something and
    /// says nothing of it: `{}` is the body of a list as well, and that one would do here.
    pub fn check_names_its_route(&self) -> Result<(), HttpFailResult> {
        if self.names_its_route {
            return Ok(());
        }

        Err(HttpFailResult::as_validation_error(
            "This call says nothing of what it changes, so it has to name its route: the first line of the encrypted body is POST and the path of the request, and the JSON goes after it. bin/encrypted_call writes it".to_string(),
        ))
    }
}

fn key_of_encrypted_request(ctx: &HttpContext) -> Result<BodyEncryptionKey, HttpFailResult> {
    ctx.request
        .get_encryption_info()
        .map(|info| info.key.clone())
        .ok_or_else(|| {
            HttpFailResult::from((
                415u16,
                "The body has to come encrypted with a network key (Content-Encoding: aes128gcm): FlUrl's encrypted(&key), or bin/encrypted_call".to_string(),
            ))
        })
}

/// `body` without the line which names the route of the call, and whether it had one. `Err`: it
/// names another route than `path`, the one the request came to.
fn content_of_call<'s>(path: &str, body: &'s [u8]) -> Result<(&'s [u8], bool), String> {
    // Neither JSON nor the YAML of settings starts so.
    let Some(line_and_content) = body.strip_prefix(b"POST ") else {
        return Ok((body, false));
    };

    let line_end = line_and_content
        .iter()
        .position(|byte| *byte == b'\n')
        .unwrap_or(line_and_content.len());

    let (route, content) = line_and_content.split_at(line_end);

    // The routes are matched so by my-http-server: any letter case, a slash at the end or none.
    let route = route.trim_ascii();
    let route = route.strip_suffix(b"/").unwrap_or(route);
    if !route.eq_ignore_ascii_case(path.trim_end_matches('/').as_bytes()) {
        return Err(format!(
            "The body is encrypted for another route than {path}: its first line names the one it is for"
        ));
    }

    let content = content.strip_prefix(b"\n").unwrap_or_default();
    if content.is_empty() {
        return Err(
            "There is nothing after the line with the route: a call which takes nothing says {}"
                .to_string(),
        );
    }

    Ok((content, true))
}

/// The JSON of a call, or why it is refused - without a word of what it holds: serde quotes a
/// value of the wrong type, and a value here may be a private key. Only a field missing or
/// unknown, which names nothing but the field, is told as serde tells it.
pub fn parse_call<T: serde::de::DeserializeOwned>(
    body: &[u8],
    expected: &str,
) -> Result<T, HttpFailResult> {
    serde_json::from_slice(body).map_err(|err| {
        let text = err.to_string();

        let reason = if text.starts_with("missing field") || text.starts_with("unknown field") {
            format!("The body is not {expected}: {text}")
        } else if err.classify() == serde_json::error::Category::Data {
            format!(
                "The body is not {expected}: a value is of another type, at line {} column {}",
                err.line(),
                err.column()
            )
        } else {
            format!(
                "The body is not JSON: at line {} column {}",
                err.line(),
                err.column()
            )
        };

        HttpFailResult::as_validation_error(reason)
    })
}

/// Why the secure store was not changed, as the answer: `503` - not initialized, `409` - the id is
/// taken, `400` - what the call names is not there, `500` - the store can not be written.
pub fn store_refusal(err: SecureStoreError) -> HttpFailResult {
    match err {
        SecureStoreError::NotInitialized => HttpFailResult::from((503u16, err.message())),
        SecureStoreError::Conflict(reason) => HttpFailResult::from((409u16, reason)),
        SecureStoreError::Invalid(reason) => HttpFailResult::as_validation_error(reason),
        SecureStoreError::Failed(reason) => HttpFailResult::as_fatal_error(reason),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(serde::Deserialize, Debug)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct Call {
        id: String,
        private_key: String,
    }

    /// A private key put where another type is expected is not quoted back.
    #[test]
    fn a_refused_call_is_not_quoted() {
        let secret = "-----BEGIN OPENSSH PRIVATE KEY-----secret";

        for body in [
            format!(r#"{{"id": ["{secret}"], "private_key": "x"}}"#),
            format!(r#"{{"id": "x", "private_key": 5, "other": "{secret}"}}"#),
            format!(r#"{{"id": "x", "private_key": "{secret}""#),
        ] {
            let refused = parse_call::<Call>(body.as_bytes(), "{...}").unwrap_err();
            let text = format!("{:?}", refused.output);
            assert!(!text.contains("secret"), "{text}");
        }
    }

    const PATH: &str = "/api/private-keys/v1/delete";

    #[test]
    fn a_call_which_names_its_route_is_what_goes_after_the_line() {
        for body in [
            &b"POST /api/private-keys/v1/delete\n{\"id\": \"x\"}"[..],
            b"POST /api/private-keys/v1/delete\r\n{\"id\": \"x\"}",
            b"POST /API/private-keys/v1/Delete/\n{\"id\": \"x\"}",
        ] {
            let read = content_of_call(PATH, body);
            assert_eq!(read, Ok((&b"{\"id\": \"x\"}"[..], true)));
        }

        // A blank document removes the secure settings: the line break after the line stays.
        let read = content_of_call(PATH, b"POST /api/private-keys/v1/delete\n\n");
        assert_eq!(read, Ok((&b"\n"[..], true)));
    }

    #[test]
    fn a_call_which_names_no_route_is_taken_as_it_is() {
        for body in [&b"{\"id\": \"x\"}"[..], b"{}", b"\n", b"hosts:\n  a: 1"] {
            assert_eq!(content_of_call(PATH, body), Ok((body, false)));
        }
    }

    #[test]
    fn a_call_which_names_another_route_is_refused() {
        for body in [
            &b"POST /api/private-keys/v1/download\n{\"id\": \"x\"}"[..],
            b"POST /api/private-keys/v1/delete/x\n{\"id\": \"x\"}",
            b"POST /api/private-keys/v1/delete{\"id\": \"x\"}",
            b"POST \n{\"id\": \"x\"}",
        ] {
            let refused = content_of_call(PATH, body).unwrap_err();
            assert!(refused.contains("another route"), "{refused}");
        }

        // The line alone says nothing of what to do.
        for body in [
            &b"POST /api/private-keys/v1/delete"[..],
            b"POST /api/private-keys/v1/delete\n",
        ] {
            assert!(content_of_call(PATH, body).is_err());
        }
    }
}
