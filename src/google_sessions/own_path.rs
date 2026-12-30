use crate::{
    google_auth::{AUTHORIZED_PATH, LOGOUT_PATH},
    oauth::{OAuthPaths, OAuthRoute},
};

/// The authorization server the MCP clients sign in through - every one of them, and not Claude
/// alone. Under `/claude`, and not in the place of it: other things of Claude may come next to it.
pub const CLAUDE_AUTH_PATHS: OAuthPaths = OAuthPaths {
    authorize: "/claude/auth",
    token: "/claude/auth/token",
};

/// Where an MCP client which has no document about itself registers.
pub const CLAUDE_AUTH_REGISTRATION_PATH: &str = "/claude/auth/register";

/// What the proxy answers itself on an endpoint people sign in to with Google. None of it is of a
/// location.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnPath {
    /// `/authorized`: a browser is sent to Google from here, and Google sends it back here.
    SignIn,
    /// `/logout`.
    SignOut,
    /// `/claude/auth/register`.
    McpRegistration,
    /// What an MCP client gets its access token through.
    Mcp(OAuthRoute),
}

impl OwnPath {
    /// `path`: as received, without the query string.
    pub fn of(path: &str) -> Option<Self> {
        if path.eq_ignore_ascii_case(AUTHORIZED_PATH) {
            return Some(Self::SignIn);
        }

        if path.eq_ignore_ascii_case(LOGOUT_PATH) {
            return Some(Self::SignOut);
        }

        if path.eq_ignore_ascii_case(CLAUDE_AUTH_REGISTRATION_PATH) {
            return Some(Self::McpRegistration);
        }

        CLAUDE_AUTH_PATHS.route(path).map(Self::Mcp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_proxy_answers_these_paths_itself_and_no_others() {
        for (path, own_path) in [
            ("/authorized", OwnPath::SignIn),
            ("/logout", OwnPath::SignOut),
            ("/claude/auth", OwnPath::Mcp(OAuthRoute::Authorize)),
            ("/claude/auth/token", OwnPath::Mcp(OAuthRoute::Token)),
            ("/claude/auth/register", OwnPath::McpRegistration),
            (
                "/.well-known/oauth-authorization-server",
                OwnPath::Mcp(OAuthRoute::AuthorizationServerMetadata),
            ),
            (
                "/.well-known/oauth-protected-resource/JetDev/",
                OwnPath::Mcp(OAuthRoute::ProtectedResourceMetadata {
                    // Letter by letter as the client has it.
                    resource_path: "/JetDev/".to_string(),
                }),
            ),
        ] {
            assert_eq!(OwnPath::of(path), Some(own_path), "{path}");
        }

        for path in [
            "/",
            "/authorized/",
            "/authorized2",
            "/claude",
            "/claude/authorize",
            "/claude/auth/",
            "/claude/auth/tokens",
            "/claude/auth/register/",
            "/claude/auth/register/Grok",
            "/register",
            // Of an `oauth:` block.
            "/oauth/authorize",
            "/oauth/token",
        ] {
            assert_eq!(OwnPath::of(path), None, "{path}");
        }
    }
}
