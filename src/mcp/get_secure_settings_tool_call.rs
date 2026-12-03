use mcp_server_middleware::*;
use serde::*;

use super::admin_read_is_open_for;

#[derive(ApplyJsonSchema, Debug, Serialize, Deserialize)]
pub struct GetSecureSettingsInputData {}

#[derive(ApplyJsonSchema, Debug, Serialize, Deserialize)]
pub struct GetSecureSettingsResponse {
    #[property(
        description = "The secure settings document as it was set: YAML of the schema of the settings file - hosts with their endpoints and locations, variables, lists. Empty when there is none."
    )]
    pub content: String,

    #[property(
        description = "Why this session may read it: `admin mode` - open for its address - or `admin-read-mode-ip-whitelist` - its address is in the list set_admin_read_mode_ip_whitelist keeps."
    )]
    pub read_by: String,
}

pub struct GetSecureSettingsHandler;

impl ToolDefinition for GetSecureSettingsHandler {
    const FUNC_NAME: &'static str = "get_secure_settings";
    const DESCRIPTION: &'static str = "Read the secure settings: the YAML document kept encrypted in the secure store - hosts with their endpoints and locations, variables, lists - merged with the settings files like the dynamic settings file. It may hold secrets: do not repeat values of it you were not asked about. Works in ADMIN MODE (see get_mcp_admin_mode), or without it for an MCP session which comes from an address of the admin-read-mode-ip-whitelist (get_admin_read_mode_ip_whitelist), which reads everything admin mode guards; refused otherwise - say so, do not retry. ALWAYS call this before set_secure_settings: edit the content it returns and write the whole of it back.";
}

#[async_trait::async_trait]
impl McpToolCallEx<GetSecureSettingsInputData, GetSecureSettingsResponse>
    for GetSecureSettingsHandler
{
    async fn execute_tool_call(
        &self,
        _model: GetSecureSettingsInputData,
        ctx: &ToolCallContext,
    ) -> Result<GetSecureSettingsResponse, String> {
        let read_by = admin_read_is_open_for(ctx)?;

        let secure = &crate::app::APP_CTX.secure;

        if !secure.is_initialized() {
            return Err(crate::secure::SecureStoreError::NotInitialized.message());
        }

        let reader = match crate::app::APP_CTX.mcp_session_callers.get(&ctx.session_id) {
            crate::app::McpSessionCaller::From(caller) => {
                format!("{caller} ({})", caller.country())
            }
            other => format!("{other:?}"),
        };

        println!(
            "Secure store: the secure settings are read over MCP from {reader}, by the {}",
            read_by.as_str()
        );

        Ok(GetSecureSettingsResponse {
            content: secure.secure_settings().unwrap_or_default(),
            read_by: read_by.as_str().to_string(),
        })
    }
}
