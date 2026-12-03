use mcp_server_middleware::*;
use serde::*;

use super::admin_mode_is_open_for;

#[derive(ApplyJsonSchema, Debug, Serialize, Deserialize)]
pub struct SetSecureSettingsInputData {
    #[property(
        description = "The whole secure settings document, YAML of the schema of the settings file. It replaces the one there was; blank removes it."
    )]
    pub content: String,
}

#[derive(ApplyJsonSchema, Debug, Serialize, Deserialize)]
pub struct SetSecureSettingsResponse {
    #[property(description = "Bytes of the document kept.")]
    pub bytes_kept: i64,
}

pub struct SetSecureSettingsHandler;

impl ToolDefinition for SetSecureSettingsHandler {
    const FUNC_NAME: &'static str = "set_secure_settings";
    const DESCRIPTION: &'static str = "ADMIN MODE. Overwrite the secure settings: the YAML document kept encrypted in the secure store, merged with the settings files like the dynamic settings file, after it - a host of it replaces a host of the files with the same id. WORKFLOW: get_secure_settings first, edit that exact content, write the whole of it back - this is a full replace, and what is not in `content` is lost. The settings are compiled with the document first: one which is not settings YAML, or with which they do not compile, is refused and nothing is kept. Kept is not applied: call reload_settings (admin mode) afterwards. Refused while admin mode is closed for this session (see get_mcp_admin_mode): then ask the operator to open it, do not retry.";
}

#[async_trait::async_trait]
impl McpToolCallEx<SetSecureSettingsInputData, SetSecureSettingsResponse>
    for SetSecureSettingsHandler
{
    async fn execute_tool_call(
        &self,
        model: SetSecureSettingsInputData,
        ctx: &ToolCallContext,
    ) -> Result<SetSecureSettingsResponse, String> {
        admin_mode_is_open_for(ctx)?;

        let bytes_kept = model.content.len() as i64;

        crate::scripts::set_secure_settings(model.content)
            .await
            .map_err(|err| err.message())?;

        println!("Secure store: the secure settings are set over MCP - a reload applies them");

        Ok(SetSecureSettingsResponse { bytes_kept })
    }
}
