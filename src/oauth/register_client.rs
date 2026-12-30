use serde::{Deserialize, Serialize};

use super::{
    client_id_of_name, OAuthHttpResponse, OAuthRefusal, ReturnAddress,
    ERROR_INVALID_CLIENT_METADATA, ERROR_INVALID_REDIRECT_URI, MCP_SCOPE,
};

/// What of a client is looked at when it registers itself (RFC 7591, 2). The rest it
/// sends is left out, and it is told what it gets in the place of that.
#[derive(Deserialize)]
struct ClientMetadata {
    client_name: Option<String>,
    redirect_uris: Option<Vec<String>>,
}

/// What a client is registered with (RFC 7591, 3.2.1).
#[derive(Serialize)]
struct RegisteredClient<'s> {
    client_id: &'s str,
    client_name: &'s str,
    redirect_uris: Vec<&'s str>,
    grant_types: [&'static str; 1],
    response_types: [&'static str; 1],
    token_endpoint_auth_method: &'static str,
    scope: &'static str,
}

/// Registers a client which has no document about itself to come with: `body` is what it
/// says of itself (RFC 7591). `Err`: why it is not registered.
///
/// Nothing is kept, so there is nothing for strangers to fill up, and a client goes on
/// after a restart: its `client_id` is its name. It lets nobody in - whoever comes with
/// it is a [`super::McpClient`] like any other, and its person is asked.
pub fn register_client(body: &[u8]) -> Result<OAuthHttpResponse, OAuthRefusal> {
    let metadata: ClientMetadata = serde_json::from_slice(body).map_err(|_| OAuthRefusal {
        error: ERROR_INVALID_CLIENT_METADATA,
        description: "The request body has to be JSON with client_name and redirect_uris",
    })?;

    // A client may have several, and go by the first which it is let to.
    let asked_for = metadata.redirect_uris.unwrap_or_default();
    let redirect_uris: Vec<&str> = asked_for
        .iter()
        .map(String::as_str)
        .filter(|redirect_uri| ReturnAddress::of(redirect_uri).is_some())
        .collect();

    if redirect_uris.is_empty() {
        return Err(OAuthRefusal {
            error: ERROR_INVALID_REDIRECT_URI,
            description: "None of redirect_uris is of a program on the computer of the person - http://localhost:<port>/<path> - or of a site which is known here",
        });
    }

    let client_id = client_id_of_name(metadata.client_name.as_deref().unwrap_or_default());

    let client = RegisteredClient {
        client_id: &client_id,
        client_name: &client_id,
        redirect_uris,
        grant_types: ["authorization_code"],
        response_types: ["code"],
        token_endpoint_auth_method: "none",
        scope: MCP_SCOPE,
    };

    let body = serde_json::to_vec(&client).unwrap_or_else(|_| {
        super::error_body(super::ERROR_SERVER_ERROR, "Can not build the registration")
    });

    Ok(OAuthHttpResponse::json(201, body))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn register(metadata: serde_json::Value) -> serde_json::Value {
        let response = register_client(metadata.to_string().as_bytes())
            .unwrap_or_else(|refusal| panic!("{metadata}: {}", refusal.description));
        assert_eq!(response.status_code, 201);

        serde_json::from_slice(&response.body).unwrap()
    }

    #[test]
    fn a_client_is_told_what_it_is_registered_with() {
        // As Grok Build asks for it: there are no refresh tokens here.
        let answer = register(serde_json::json!({
            "client_name": "Grok",
            "redirect_uris": ["http://127.0.0.1:52311/callback"],
            "grant_types": ["authorization_code", "refresh_token"],
            "token_endpoint_auth_method": "none",
            "response_types": ["code"],
            "scope": "mcp",
            "application_type": "native",
        }));

        assert_eq!(
            answer,
            serde_json::json!({
                "client_id": "Grok",
                "client_name": "Grok",
                "redirect_uris": ["http://127.0.0.1:52311/callback"],
                "grant_types": ["authorization_code"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "none",
                "scope": "mcp",
            })
        );
    }

    #[test]
    fn a_client_with_several_addresses_gets_the_ones_it_may_be_answered_at() {
        for (asked_for, given) in [
            // VS Code.
            (
                &[
                    "https://insiders.vscode.dev/redirect",
                    "https://vscode.dev/redirect",
                    "http://127.0.0.1/",
                    "http://127.0.0.1:33418/",
                ][..],
                &["http://127.0.0.1/", "http://127.0.0.1:33418/"][..],
            ),
            // The desktop application of Grok Build.
            (
                &[
                    "http://localhost:8787/callback",
                    "https://www.cursor.com/agents/mcp/oauth/callback",
                ],
                &[
                    "http://localhost:8787/callback",
                    "https://www.cursor.com/agents/mcp/oauth/callback",
                ],
            ),
        ] {
            let answer = register(serde_json::json!({ "redirect_uris": asked_for }));

            assert_eq!(answer["redirect_uris"], serde_json::json!(given));
            assert_eq!(answer["client_id"], "mcp-client");
        }
    }

    #[test]
    fn who_can_not_be_answered_is_not_registered() {
        for (body, error) in [
            ("", ERROR_INVALID_CLIENT_METADATA),
            ("client_name=Grok", ERROR_INVALID_CLIENT_METADATA),
            ("[]", ERROR_INVALID_CLIENT_METADATA),
            (
                r#"{"redirect_uris": "http://localhost/callback"}"#,
                ERROR_INVALID_CLIENT_METADATA,
            ),
            ("{}", ERROR_INVALID_REDIRECT_URI),
            (r#"{"redirect_uris": null}"#, ERROR_INVALID_REDIRECT_URI),
            (r#"{"redirect_uris": []}"#, ERROR_INVALID_REDIRECT_URI),
            (
                r#"{"redirect_uris": ["https://evil.example/callback", ""]}"#,
                ERROR_INVALID_REDIRECT_URI,
            ),
        ] {
            let refusal = register_client(body.as_bytes()).err().unwrap();
            assert_eq!(refusal.error, error, "{body}");
        }
    }
}
