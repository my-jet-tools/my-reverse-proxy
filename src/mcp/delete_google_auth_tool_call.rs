use mcp_server_middleware::*;
use serde::*;

use super::{admin_mode_is_open_for, DeletedMcpModel};

#[derive(ApplyJsonSchema, Debug, Serialize, Deserialize)]
pub struct DeleteGoogleAuthInputData {
    #[property(description = "Id of the way to sign in to remove (see get_google_auths).")]
    pub id: String,
}

pub struct DeleteGoogleAuthHandler;

impl ToolDefinition for DeleteGoogleAuthHandler {
    const FUNC_NAME: &'static str = "delete_google_auth";
    const DESCRIPTION: &'static str = "ADMIN MODE. Removes a way to sign in with Google from the secure store and ends every session made by it: the endpoints which name it - their MCP servers and web applications - answer 503 until it is set again, or they name another one. The blocks of `g_auth` of the settings files are not touched. Refused while admin mode is closed (see get_mcp_admin_mode): then ask the operator to open it, do not retry.";
}

#[async_trait::async_trait]
impl McpToolCallEx<DeleteGoogleAuthInputData, DeletedMcpModel> for DeleteGoogleAuthHandler {
    async fn execute_tool_call(
        &self,
        model: DeleteGoogleAuthInputData,
        ctx: &ToolCallContext,
    ) -> Result<DeletedMcpModel, String> {
        admin_mode_is_open_for(ctx)?;

        let id = model.id.trim().to_string();

        let deleted = crate::scripts::delete_google_auth(&id)
            .await
            .map_err(|err| err.message())?;

        if deleted {
            println!("Secure store: google_auth '{id}' is removed over MCP");
        }

        Ok(DeletedMcpModel { id, deleted })
    }
}
