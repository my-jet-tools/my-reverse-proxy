use mcp_server_middleware::*;
use serde::*;

use super::{admin_read_is_open_for, GoogleAuthMcpModel};

#[derive(ApplyJsonSchema, Debug, Serialize, Deserialize)]
pub struct GetGoogleAuthsInputData {}

#[derive(ApplyJsonSchema, Debug, Serialize, Deserialize)]
pub struct GetGoogleAuthsResponse {
    #[property(description = "The ways to sign in of the secure store, by the ids in order.")]
    pub google_auth: Vec<GoogleAuthMcpModel>,
}

pub struct GetGoogleAuthsHandler;

impl ToolDefinition for GetGoogleAuthsHandler {
    const FUNC_NAME: &'static str = "get_google_auths";
    const DESCRIPTION: &'static str = "The ways people sign in with Google to the MCP servers and the web applications behind this proxy, as they are kept in the secure store: who is let in, for how long, and who is let in by the address with no sign-in. Set with set_google_auth or over the encrypted API; an endpoint names one with `google_auth: <id>`. The secret of the OAuth client is told by no tool. The blocks of `g_auth` of the settings files are not here. Works in ADMIN MODE (see get_mcp_admin_mode), or without it for an MCP session which comes from an address of the admin-read-mode-ip-whitelist; refused otherwise - say so, do not retry.";
}

#[async_trait::async_trait]
impl McpToolCallEx<GetGoogleAuthsInputData, GetGoogleAuthsResponse> for GetGoogleAuthsHandler {
    async fn execute_tool_call(
        &self,
        _model: GetGoogleAuthsInputData,
        ctx: &ToolCallContext,
    ) -> Result<GetGoogleAuthsResponse, String> {
        admin_read_is_open_for(ctx)?;

        let secure = &crate::app::APP_CTX.secure;

        if !secure.is_initialized() {
            return Err(crate::secure::SecureStoreError::NotInitialized.message());
        }

        Ok(GetGoogleAuthsResponse {
            google_auth: secure
                .stored_google_auths()
                .into_iter()
                .map(GoogleAuthMcpModel::new)
                .collect(),
        })
    }
}
