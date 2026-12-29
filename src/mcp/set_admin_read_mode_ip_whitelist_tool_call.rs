use mcp_server_middleware::*;
use serde::*;

use super::{admin_mode_is_open_for, AdminReadModeIpWhitelistResponse};

#[derive(ApplyJsonSchema, Debug, Serialize, Deserialize)]
pub struct SetAdminReadModeIpWhitelistInputData {
    #[property(
        description = "The whole list: IPv4 addresses, from-to ranges, subnets (10.0.0.0/24) - never `*`. It replaces the one there was; empty - what admin mode guards is read in admin mode only."
    )]
    pub ip_whitelist: Vec<String>,
}

pub struct SetAdminReadModeIpWhitelistHandler;

impl ToolDefinition for SetAdminReadModeIpWhitelistHandler {
    const FUNC_NAME: &'static str = "set_admin_read_mode_ip_whitelist";
    const DESCRIPTION: &'static str = "ADMIN MODE. Set the admin-read-mode-ip-whitelist: the addresses from which an MCP session reads, without admin mode, everything admin mode guards (get_dynamic_settings, get_secure_settings, get_google_auths, get_admin_read_mode_ip_whitelist) - reading only; writing always needs admin mode. Kept encrypted in the secure store, in force at once. A full replace: get_admin_read_mode_ip_whitelist first, and pass back what should stay. Refused while admin mode is closed for this session (see get_mcp_admin_mode): then ask the operator to open it, do not retry.";
}

#[async_trait::async_trait]
impl McpToolCallEx<SetAdminReadModeIpWhitelistInputData, AdminReadModeIpWhitelistResponse>
    for SetAdminReadModeIpWhitelistHandler
{
    async fn execute_tool_call(
        &self,
        model: SetAdminReadModeIpWhitelistInputData,
        ctx: &ToolCallContext,
    ) -> Result<AdminReadModeIpWhitelistResponse, String> {
        admin_mode_is_open_for(ctx)?;

        let ip_whitelist = crate::secure::check_admin_read_mode_ip_whitelist(&model.ip_whitelist)?;

        crate::app::APP_CTX
            .secure
            .set_admin_read_mode_ip_whitelist(ip_whitelist.clone())
            .await
            .map_err(|err| err.message())?;

        println!(
            "Secure store: the admin-read-mode-ip-whitelist is set over MCP: {ip_whitelist:?}"
        );

        Ok(AdminReadModeIpWhitelistResponse { ip_whitelist })
    }
}
