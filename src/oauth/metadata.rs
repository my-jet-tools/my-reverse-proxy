use serde::Serialize;

use super::{OAuthPaths, MCP_SCOPE, OAUTH_BLOCK_PATHS, OFFLINE_SCOPE};

/// RFC 8414 authorization server metadata.
///
/// `code_challenge_methods_supported` is not optional in practice: Claude treats
/// its absence as "this server does not do PKCE" and refuses to start the flow.
#[derive(Serialize)]
struct AuthorizationServerMetadata<'s> {
    issuer: &'s str,
    authorization_endpoint: String,
    token_endpoint: String,
    /// Where a client registers itself: RFC 7591.
    #[serde(skip_serializing_if = "Option::is_none")]
    registration_endpoint: Option<String>,
    response_types_supported: Vec<&'s str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    response_modes_supported: Vec<&'s str>,
    grant_types_supported: Vec<&'s str>,
    code_challenge_methods_supported: Vec<&'s str>,
    token_endpoint_auth_methods_supported: Vec<&'s str>,
    scopes_supported: Vec<&'s str>,
    /// The client is known by the address of the document it publishes about itself.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    client_id_metadata_document_supported: bool,
    /// An answer says who answers: `iss` of RFC 9207.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    authorization_response_iss_parameter_supported: bool,
}

/// RFC 9728 protected resource metadata.
///
/// `resource` has to be byte-for-byte the URL the user typed into the connector
/// dialog, path included — Claude compares them and aborts on a mismatch.
#[derive(Serialize)]
struct ProtectedResourceMetadata<'s> {
    resource: String,
    authorization_servers: Vec<&'s str>,
    scopes_supported: Vec<&'s str>,
    bearer_methods_supported: Vec<&'s str>,
}

/// The server of an `oauth:` block: its client has a secret.
pub fn build_authorization_server_metadata(base_url: &str) -> Vec<u8> {
    let metadata = AuthorizationServerMetadata {
        issuer: base_url,
        authorization_endpoint: format!("{}{}", base_url, OAUTH_BLOCK_PATHS.authorize),
        token_endpoint: format!("{}{}", base_url, OAUTH_BLOCK_PATHS.token),
        registration_endpoint: None,
        response_types_supported: vec!["code"],
        response_modes_supported: Vec::new(),
        grant_types_supported: vec!["authorization_code", "refresh_token"],
        // S256 only — OAuth 2.1 removed `plain` and it protects nothing.
        code_challenge_methods_supported: vec!["S256"],
        token_endpoint_auth_methods_supported: vec!["client_secret_post", "client_secret_basic"],
        // `offline_access` is advertised so Claude asks for it and gets a
        // refresh token; without it the connector re-prompts every hour.
        scopes_supported: vec![MCP_SCOPE, OFFLINE_SCOPE],
        client_id_metadata_document_supported: false,
        authorization_response_iss_parameter_supported: false,
    };

    serialize(&metadata)
}

/// The server at `paths` for the clients which have no secret: PKCE and a one-time
/// code are what protects them. A client comes with the address of its document, or
/// registers itself at `registration_path`; one which can do both takes the first.
pub fn build_public_clients_metadata(
    base_url: &str,
    paths: &OAuthPaths,
    registration_path: &str,
) -> Vec<u8> {
    let metadata = AuthorizationServerMetadata {
        issuer: base_url,
        authorization_endpoint: format!("{}{}", base_url, paths.authorize),
        token_endpoint: format!("{}{}", base_url, paths.token),
        registration_endpoint: Some(format!("{}{}", base_url, registration_path)),
        response_types_supported: vec!["code"],
        response_modes_supported: vec!["query"],
        grant_types_supported: vec!["authorization_code"],
        code_challenge_methods_supported: vec!["S256"],
        token_endpoint_auth_methods_supported: vec!["none"],
        scopes_supported: vec![MCP_SCOPE],
        client_id_metadata_document_supported: true,
        authorization_response_iss_parameter_supported: true,
    };

    serialize(&metadata)
}

/// `scopes`: what a client may ask for.
pub fn build_protected_resource_metadata(
    base_url: &str,
    resource_path: &str,
    scopes: &[&str],
) -> Vec<u8> {
    let metadata = ProtectedResourceMetadata {
        resource: build_resource_url(base_url, resource_path),
        // Claude reads only the first entry.
        authorization_servers: vec![base_url],
        scopes_supported: scopes.to_vec(),
        bearer_methods_supported: vec!["header"],
    };

    serialize(&metadata)
}

/// The `resource` identifier of one protected path — the URL the user typed.
pub fn build_resource_url(base_url: &str, resource_path: &str) -> String {
    if resource_path == "/" || resource_path.is_empty() {
        return base_url.to_string();
    }

    format!("{}{}", base_url, resource_path)
}

/// Where the protected resource metadata for one path lives.
pub fn build_resource_metadata_url(base_url: &str, resource_path: &str) -> String {
    if resource_path == "/" || resource_path.is_empty() {
        return format!("{}{}", base_url, super::PROTECTED_RESOURCE_METADATA_PATH);
    }

    format!(
        "{}{}{}",
        base_url,
        super::PROTECTED_RESOURCE_METADATA_PATH,
        resource_path
    )
}

fn serialize(value: &impl Serialize) -> Vec<u8> {
    serde_json::to_vec(value).unwrap_or_else(|_| {
        super::error_body(
            super::ERROR_SERVER_ERROR,
            "Can not build the metadata document",
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(bytes: &[u8]) -> serde_json::Value {
        serde_json::from_slice(bytes).unwrap()
    }

    #[test]
    fn the_authorization_server_metadata_has_what_claude_requires() {
        let metadata = parse(&build_authorization_server_metadata(
            "https://mcp-home.jetdev.eu",
        ));

        assert_eq!(metadata["issuer"], "https://mcp-home.jetdev.eu");
        assert_eq!(
            metadata["authorization_endpoint"],
            "https://mcp-home.jetdev.eu/oauth/authorize"
        );
        assert_eq!(
            metadata["token_endpoint"],
            "https://mcp-home.jetdev.eu/oauth/token"
        );
        // Without this Claude refuses to start the flow at all.
        assert_eq!(metadata["code_challenge_methods_supported"][0], "S256");
        assert_eq!(
            metadata["code_challenge_methods_supported"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(metadata["response_types_supported"][0], "code");
    }

    #[test]
    fn offline_access_is_advertised_so_a_refresh_token_is_requested() {
        let metadata = parse(&build_authorization_server_metadata(
            "https://mcp-home.jetdev.eu",
        ));

        let scopes = metadata["scopes_supported"].as_array().unwrap();

        assert!(scopes.iter().any(|scope| scope == "offline_access"));
    }

    /// Word for word what the clients were tried with.
    #[test]
    fn the_documents_for_the_clients_with_no_secret() {
        let paths = OAuthPaths {
            authorize: "/claude/auth",
            token: "/claude/auth/token",
        };

        assert_eq!(
            parse(&build_public_clients_metadata(
                "https://mcp.example.com",
                &paths,
                "/claude/auth/register"
            )),
            serde_json::json!({
                "issuer": "https://mcp.example.com",
                "authorization_endpoint": "https://mcp.example.com/claude/auth",
                "token_endpoint": "https://mcp.example.com/claude/auth/token",
                "registration_endpoint": "https://mcp.example.com/claude/auth/register",
                "response_types_supported": ["code"],
                "response_modes_supported": ["query"],
                "grant_types_supported": ["authorization_code"],
                "code_challenge_methods_supported": ["S256"],
                "token_endpoint_auth_methods_supported": ["none"],
                "scopes_supported": ["mcp"],
                "client_id_metadata_document_supported": true,
                "authorization_response_iss_parameter_supported": true
            })
        );

        assert_eq!(
            parse(&build_protected_resource_metadata(
                "https://mcp.example.com",
                "/jetdev",
                &[MCP_SCOPE]
            )),
            serde_json::json!({
                "resource": "https://mcp.example.com/jetdev",
                "authorization_servers": ["https://mcp.example.com"],
                "scopes_supported": ["mcp"],
                "bearer_methods_supported": ["header"]
            })
        );
    }

    /// A client of an `oauth:` block has a secret, and no document.
    #[test]
    fn an_oauth_block_does_not_promise_what_it_does_not_do() {
        let metadata = parse(&build_authorization_server_metadata(
            "https://mcp-home.jetdev.eu",
        ));

        for name in [
            "registration_endpoint",
            "response_modes_supported",
            "client_id_metadata_document_supported",
            "authorization_response_iss_parameter_supported",
        ] {
            assert!(metadata.get(name).is_none(), "{name}");
        }
    }

    #[test]
    fn the_resource_matches_the_url_the_user_typed() {
        let metadata = parse(&build_protected_resource_metadata(
            "https://mcp-home.jetdev.eu",
            "/mt-risks",
            &[MCP_SCOPE],
        ));

        assert_eq!(metadata["resource"], "https://mcp-home.jetdev.eu/mt-risks");
        assert_eq!(
            metadata["authorization_servers"][0],
            "https://mcp-home.jetdev.eu"
        );
        assert_eq!(metadata["bearer_methods_supported"][0], "header");
    }

    #[test]
    fn a_root_resource_has_no_trailing_slash() {
        let metadata = parse(&build_protected_resource_metadata(
            "https://mcp-home.jetdev.eu",
            "/",
            &[MCP_SCOPE],
        ));

        assert_eq!(metadata["resource"], "https://mcp-home.jetdev.eu");
    }

    #[test]
    fn the_metadata_url_carries_the_resource_path_as_a_suffix() {
        assert_eq!(
            build_resource_metadata_url("https://mcp-home.jetdev.eu", "/mt-risks"),
            "https://mcp-home.jetdev.eu/.well-known/oauth-protected-resource/mt-risks"
        );
        assert_eq!(
            build_resource_metadata_url("https://mcp-home.jetdev.eu", "/"),
            "https://mcp-home.jetdev.eu/.well-known/oauth-protected-resource"
        );
    }
}
