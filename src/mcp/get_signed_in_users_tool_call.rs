use mcp_server_middleware::*;
use serde::*;

use super::admin_read_is_open_for;
use crate::{google_sessions::SignedInUser, oauth::unix_seconds_to_rfc3339};

#[derive(ApplyJsonSchema, Debug, Serialize, Deserialize)]
pub struct GetSignedInUsersInputData {}

#[derive(ApplyJsonSchema, Debug, Serialize, Deserialize)]
pub struct GetSignedInUsersResponse {
    #[property(
        description = "Who is let in now, an entry for each address they are let in from; by the users in order."
    )]
    pub signed_in_users: Vec<SignedInUserMcpModel>,
}

#[derive(ApplyJsonSchema, Debug, Serialize, Deserialize)]
pub struct SignedInUserMcpModel {
    #[property(
        description = "The way they sign in by: an endpoint names it as `google_auth: <id>` (see get_google_auths)."
    )]
    pub google_auth: String,

    #[property(
        description = "Who they are let in as: an email, or the name an ip list gives to the user of the address."
    )]
    pub user: String,

    #[property(
        description = "The IP address they are let in from. An IPv6 one which was signed in from is told by its /64 network; `claude.ai` - any address of Anthropic, which the connectors of claude.ai come from."
    )]
    pub ip: String,

    #[property(
        description = "The country of the address, ISO 3166-1 alpha-3; null - it is not known."
    )]
    pub country: Option<String>,

    #[property(
        description = "When they signed in with Google from there last, RFC 3339; null - never: the address is theirs."
    )]
    pub signed_in: Option<String>,

    #[property(
        description = "Until when they are let in from there with no other sign-in, RFC 3339; null - for as long as the address is theirs: by the ip list `ip_list`, or by the whitelist (see get_google_auths)."
    )]
    pub until: Option<String>,

    #[property(
        description = "The id of the ip list which says that the address is theirs; null - it is not by a list."
    )]
    pub ip_list: Option<String>,
}

impl SignedInUserMcpModel {
    fn new(user: SignedInUser) -> Self {
        Self {
            google_auth: user.google_auth,
            user: user.user,
            ip: user.ip,
            country: user.country,
            signed_in: user.signed_in.map(unix_seconds_to_rfc3339),
            until: user.until.map(unix_seconds_to_rfc3339),
            ip_list: user.ip_list,
        }
    }
}

pub struct GetSignedInUsersHandler;

impl ToolDefinition for GetSignedInUsersHandler {
    const FUNC_NAME: &'static str = "get_signed_in_users";
    const DESCRIPTION: &'static str = "Who is let in now to the MCP servers and the web applications behind this proxy by their sign-in with Google, and where from: the email or the name, the IP address and its country, when they signed in there and until when it lasts. The addresses which are of a person with no sign-in - by the whitelists, and by the ip lists the ways to sign in take (see get_google_auths) - are here too. The same list is in the admin ui. Not here: an address somebody comes from without having signed in there, which they are let in from for other_ip_session_expiration; and who signs in through a block of `g_auth` of the settings files - the proxy keeps nothing of them. Works in ADMIN MODE (see get_mcp_admin_mode), or without it for an MCP session which comes from an address of the admin-read-mode-ip-whitelist; refused otherwise - say so, do not retry.";
}

#[async_trait::async_trait]
impl McpToolCallEx<GetSignedInUsersInputData, GetSignedInUsersResponse>
    for GetSignedInUsersHandler
{
    async fn execute_tool_call(
        &self,
        _model: GetSignedInUsersInputData,
        ctx: &ToolCallContext,
    ) -> Result<GetSignedInUsersResponse, String> {
        admin_read_is_open_for(ctx)?;

        let secure = &crate::app::APP_CTX.secure;

        if !secure.is_initialized() {
            return Err(crate::secure::SecureStoreError::NotInitialized.message());
        }

        Ok(GetSignedInUsersResponse {
            signed_in_users: secure
                .signed_in_users(&crate::app::APP_CTX.ip_list_users)
                .into_iter()
                .map(SignedInUserMcpModel::new)
                .collect(),
        })
    }
}
