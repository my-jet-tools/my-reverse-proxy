use mcp_server_middleware::*;
use serde::*;

use super::admin_read_is_open_for;

#[derive(ApplyJsonSchema, Debug, Serialize, Deserialize)]
pub struct GetAdminReadModeIpWhitelistInputData {}

#[derive(ApplyJsonSchema, Debug, Serialize, Deserialize)]
pub struct AdminReadModeIpWhitelistResponse {
    #[property(
        description = "The addresses MCP sessions read everything admin mode guards from, without admin mode: IPv4 addresses, from-to ranges, subnets. Empty - only in admin mode."
    )]
    pub ip_whitelist: Vec<String>,
}

pub struct GetAdminReadModeIpWhitelistHandler;

impl ToolDefinition for GetAdminReadModeIpWhitelistHandler {
    const FUNC_NAME: &'static str = "get_admin_read_mode_ip_whitelist";
    const DESCRIPTION: &'static str = "The admin-read-mode-ip-whitelist: the addresses from which an MCP session reads, without admin mode, everything admin mode guards (get_dynamic_settings, get_secure_settings, get_google_auths, get_signed_in_users, and this list) - reading only; every tool which changes something needs admin mode. Works in ADMIN MODE, or for a session from an address of the list itself; refused otherwise - say so, do not retry.";
}

#[async_trait::async_trait]
impl McpToolCallEx<GetAdminReadModeIpWhitelistInputData, AdminReadModeIpWhitelistResponse>
    for GetAdminReadModeIpWhitelistHandler
{
    async fn execute_tool_call(
        &self,
        _model: GetAdminReadModeIpWhitelistInputData,
        ctx: &ToolCallContext,
    ) -> Result<AdminReadModeIpWhitelistResponse, String> {
        admin_read_is_open_for(ctx)?;

        Ok(AdminReadModeIpWhitelistResponse {
            ip_whitelist: crate::app::APP_CTX.secure.admin_read_mode_ip_whitelist(),
        })
    }
}
