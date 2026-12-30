use std::sync::Arc;

use super::{
    claude_auth, claude_token, google_sign_in, pages, shown_session, Credential, GoogleSessions,
    OwnPath, OwnRequest, Session, CLAUDE_AUTH_PATHS, CLAUDE_AUTH_REGISTRATION_PATH,
};
use crate::{
    configurations::HttpEndpointInfo,
    oauth::{
        build_protected_resource_metadata, build_public_clients_metadata, build_resource_url,
        method_not_allowed, normalize_resource_path, now_unix_seconds, oauth_error_response,
        path_on_endpoint, register_client, OAuthHttpResponse, OAuthMethod, OAuthRoute,
        ERROR_INVALID_REQUEST, ERROR_TEMPORARILY_UNAVAILABLE, MCP_SCOPE,
    },
    secure::GoogleAuth,
};

/// Answers a request for one of the proxy's own paths on `endpoint`, whose `google_auth:` names
/// `google_auth_id` of the secure store.
pub async fn answer_own_path(
    endpoint: &HttpEndpointInfo,
    google_auth_id: &str,
    request: &OwnRequest,
) -> OAuthHttpResponse {
    let secure = &crate::app::APP_CTX.secure;

    let Some(google_auth) = secure.google_auths.get(google_auth_id) else {
        return match request.path {
            OwnPath::SignIn | OwnPath::SignOut | OwnPath::Mcp(OAuthRoute::Authorize) => {
                pages::not_available()
            }
            OwnPath::McpRegistration | OwnPath::Mcp(_) => not_available_to_a_client(),
        };
    };

    let context = OwnPathContext {
        sessions: &secure.google_sessions,
        google_auth: &google_auth,
        endpoint,
        request,
        now: now_unix_seconds(),
    };

    answer(&context).await
}

pub(super) async fn answer(context: &OwnPathContext<'_>) -> OAuthHttpResponse {
    let route = match &context.request.path {
        OwnPath::SignIn => return google_sign_in::sign_in(context).await,
        OwnPath::SignOut => return google_sign_in::sign_out(context).await,
        OwnPath::McpRegistration => return registration(context),
        OwnPath::Mcp(route) => route,
    };

    match route {
        OAuthRoute::Authorize => claude_auth::claude_auth(context),
        OAuthRoute::Token => claude_token::claude_token(context).await,
        OAuthRoute::AuthorizationServerMetadata | OAuthRoute::ProtectedResourceMetadata { .. }
            if context.request.method != OAuthMethod::Get =>
        {
            method_not_allowed("GET")
        }
        OAuthRoute::AuthorizationServerMetadata => {
            OAuthHttpResponse::metadata(build_public_clients_metadata(
                &context.request.base_url,
                &CLAUDE_AUTH_PATHS,
                CLAUDE_AUTH_REGISTRATION_PATH,
            ))
        }
        OAuthRoute::ProtectedResourceMetadata { resource_path } => {
            // Of what is an MCP server alone: a mistyped address is told at once.
            if context
                .endpoint
                .mcp_location(root_if_empty(resource_path))
                .is_none()
            {
                return oauth_error_response(
                    404,
                    ERROR_INVALID_REQUEST,
                    "There is no MCP server at this path",
                );
            }

            OAuthHttpResponse::metadata(build_protected_resource_metadata(
                &context.request.base_url,
                resource_path,
                &[MCP_SCOPE],
            ))
        }
    }
}

/// `/claude/auth/register`: an MCP client which has no document about itself asks who to come as.
fn registration(context: &OwnPathContext<'_>) -> OAuthHttpResponse {
    if context.request.method != OAuthMethod::Post {
        return method_not_allowed("POST");
    }

    register_client(&context.request.body).unwrap_or_else(|refusal| {
        context.log(format!(
            "An MCP client was not registered: {}",
            refusal.description
        ));

        oauth_error_response(400, refusal.error, refusal.description)
    })
}

/// To an MCP client: the proxy does not know yet how people sign in here. Not a `401`: the client
/// would take its token for a bad one.
pub(super) fn not_available_to_a_client() -> OAuthHttpResponse {
    pages::with_retry_after(oauth_error_response(
        503,
        ERROR_TEMPORARILY_UNAVAILABLE,
        "Signing in is not available yet",
    ))
}

/// A request for one of the own paths, and what it is answered by.
pub(super) struct OwnPathContext<'s> {
    pub sessions: &'s Arc<GoogleSessions>,
    pub google_auth: &'s GoogleAuth,
    pub endpoint: &'s HttpEndpointInfo,
    pub request: &'s OwnRequest,
    /// Unix seconds.
    pub now: i64,
}

/// A browser whose person has shown who they are at the address it is at.
pub(super) struct SignedInBrowser<'s> {
    pub cookie: &'s str,
    pub session: Arc<Session>,
    /// When they did, with Google.
    pub signed_in: i64,
}

impl OwnPathContext<'_> {
    /// The pages of `allowed_origins` call the endpoint with what the browser holds for it.
    pub fn serves_other_sites(&self) -> bool {
        !self.endpoint.allowed_origins.as_written().is_empty()
    }

    /// Who lets a client in, in this browser. `None`: they have to go to Google first.
    ///
    /// To be let in themselves is not enough. A client gets a session of its own, which counts as a
    /// sign-in at the client's address: with a cookie which was carried off, or from an address of
    /// the whitelist, somebody else would make one there. So the person has to have signed in at
    /// the address the browser is at.
    pub fn browser(&self) -> Option<SignedInBrowser<'_>> {
        let google_auth = self.google_auth;

        let cookie = self.request.session_cookie.as_deref()?;
        let session = shown_session(self.sessions, google_auth, Credential::Cookie(cookie))?;
        let email = session.email.as_str();

        if !google_auth.lets_in(email) {
            return None;
        }

        let signed_in_here = self
            .request
            .ip
            .and_then(|ip| self.sessions.signed_in_from(&google_auth.id, email, ip));

        let signed_in = google_auth
            .times
            .shown_here(self.now, session.issued, signed_in_here)?;

        Some(SignedInBrowser {
            cookie,
            session,
            signed_in,
        })
    }

    /// What a token opens which a client has asked for `resource`: the MCP server there, whole - or
    /// every one of the endpoint, for a client which has named none. `None`: there is no MCP server
    /// at `resource`.
    pub fn what_opens(&self, resource: Option<&str>) -> Option<String> {
        let base_url = self.request.base_url.as_str();

        let Some(resource) = resource else {
            return Some(base_url.to_string());
        };

        let path = path_on_endpoint(base_url, resource)?;
        let path = path.split(['?', '#']).next().unwrap_or_default();
        let location = self.endpoint.mcp_location(root_if_empty(path))?;

        Some(build_resource_url(
            base_url,
            &normalize_resource_path(&location.path),
        ))
    }

    /// To the log of the endpoint. Neither a token nor the path of an MCP server is written there.
    pub fn log(&self, message: String) {
        crate::app::APP_CTX.proxy_logs.write(
            self.endpoint.as_str(),
            None,
            self.request.ip.map(|ip| ip.to_string()),
            message,
        );
    }
}

fn root_if_empty(path: &str) -> &str {
    if path.is_empty() {
        "/"
    } else {
        path
    }
}
