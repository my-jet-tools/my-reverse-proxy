use std::collections::HashMap;

use super::{NewSession, OwnPathContext, SessionHolder};
use crate::{
    oauth::{
        audience_allows, method_not_allowed, no_token_request, oauth_error_response,
        path_on_endpoint, token_response_body, verify_s256, McpClient, MintedTokens,
        OAuthHttpResponse, OAuthMethod, OAuthRefusal, ERROR_INVALID_CLIENT, ERROR_INVALID_GRANT,
        ERROR_INVALID_REQUEST, ERROR_INVALID_TARGET, ERROR_UNSUPPORTED_GRANT_TYPE, MCP_SCOPE,
    },
    types::Email,
};

/// Ten years. Claude Code stops sending a token once this is over, and asks its person to sign in
/// for every MCP server anew - while here a token which was over is good again after one sign-in
/// from its address. So the client is told no term, and hears of the end of a session by a `401`.
const EXPIRES_IN_SEC: i64 = 10 * 365 * 24 * 60 * 60;

/// What a person has let a client have. The client comes for it with the code it was given.
pub struct CodeGrant {
    /// The id of the way the person signed in by.
    pub google_auth: String,
    pub email: Email,
    pub client: &'static McpClient,
    /// Where the code was sent to.
    pub redirect_uri: String,
    pub code_challenge: String,
    /// What the token opens.
    pub resource: String,
    /// When the person signed in with Google.
    pub signed_in: i64,
}

/// `/claude/auth/token`: a client comes with its code for an access token.
pub(super) async fn claude_token(context: &OwnPathContext<'_>) -> OAuthHttpResponse {
    let request = context.request;

    if request.method != OAuthMethod::Post {
        return method_not_allowed("POST");
    }

    let parameters = request.parameters();

    if parameters.is_empty() {
        return no_token_request(request.content_type.as_deref());
    }

    let grant = match redeem(context, &parameters) {
        Ok(grant) => grant,
        Err(refusal) => {
            context.log(format!(
                "An MCP client was given no token: {}",
                refusal.description
            ));

            let status = if refusal.error == ERROR_INVALID_CLIENT {
                401
            } else {
                400
            };

            return oauth_error_response(status, refusal.error, refusal.description);
        }
    };

    let access_token = context
        .sessions
        .issue(
            NewSession {
                google_auth: &grant.google_auth,
                email: &grant.email,
                holder: SessionHolder::McpClient {
                    client_id: grant.client.client_id.to_string(),
                    resource: grant.resource,
                },
                signed_in: grant.signed_in,
                ip: request.ip,
                instead_of: None,
            },
            context.now,
        )
        .await;

    context.log(format!(
        "{} has a token of {}",
        grant.client.name,
        grant.email.as_str()
    ));

    OAuthHttpResponse::json(
        200,
        token_response_body(MintedTokens {
            access_token,
            refresh_token: None,
            expires_in: EXPIRES_IN_SEC,
            scope: MCP_SCOPE.to_string(),
        }),
    )
}

/// First what can be told without the code, then the code: from there on whatever does not fit
/// spends it. In the wrong hands it gets one try, and nobody has signed in as the person.
fn redeem(
    context: &OwnPathContext<'_>,
    parameters: &HashMap<String, String>,
) -> Result<CodeGrant, OAuthRefusal> {
    let get = |name: &str| {
        parameters
            .get(name)
            .map(String::as_str)
            .filter(|value| !value.is_empty())
    };

    if get("grant_type") != Some("authorization_code") {
        return Err(OAuthRefusal {
            error: ERROR_UNSUPPORTED_GRANT_TYPE,
            description: "grant_type has to be authorization_code",
        });
    }

    let client = get("client_id")
        .and_then(McpClient::find)
        .ok_or(OAuthRefusal {
            error: ERROR_INVALID_CLIENT,
            description: "client_id is not one which is let in here",
        })?;

    let resource = get("resource");

    if resource.is_some_and(|resource| context.what_opens(Some(resource)).is_none()) {
        return Err(OAuthRefusal {
            error: ERROR_INVALID_TARGET,
            description: "There is no MCP server at this resource",
        });
    }

    let (Some(code), Some(code_verifier)) = (get("code"), get("code_verifier")) else {
        return Err(OAuthRefusal {
            error: ERROR_INVALID_REQUEST,
            description: "code and code_verifier are both required",
        });
    };

    let grant = context.sessions.codes.take(code).ok_or(OAuthRefusal {
        error: ERROR_INVALID_GRANT,
        description: "The code is unknown, already used, or expired",
    })?;

    let base_url = context.request.base_url.as_str();

    let is_of_this_request = grant.client == client
        && get("redirect_uri").is_none_or(|redirect_uri| redirect_uri == grant.redirect_uri)
        && verify_s256(code_verifier, &grant.code_challenge)
        && grant.google_auth == context.google_auth.id
        // Issued on this endpoint, and for the resource which is named now, if one is.
        && path_on_endpoint(base_url, resource.unwrap_or(&grant.resource))
            .is_some_and(|path| audience_allows(&grant.resource, base_url, path));

    if !is_of_this_request {
        return Err(OAuthRefusal {
            error: ERROR_INVALID_GRANT,
            description: "The code was not issued for this request",
        });
    }

    if !context.google_auth.lets_in(grant.email.as_str()) {
        return Err(OAuthRefusal {
            error: ERROR_INVALID_GRANT,
            description: "The person is not let in any more",
        });
    }

    Ok(grant)
}
