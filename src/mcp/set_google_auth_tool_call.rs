use mcp_server_middleware::*;
use serde::*;

use super::{
    admin_mode_is_open_for, GoogleAuthMcpModel, SecretArguments, WhitelistedPersonMcpModel,
};

/// No `Debug`: the secret is written nowhere.
#[derive(ApplyJsonSchema, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetGoogleAuthInputData {
    #[property(
        description = "What an endpoint names as `google_auth: <id>`: up to 64 letters, digits, '-', '_' and '.'. What is kept under this id is replaced; the id of a block of `g_auth` of the settings files is refused."
    )]
    pub id: String,

    #[property(
        description = "Id of the OAuth client of Google, of the type \"Web application\": it ends with .apps.googleusercontent.com."
    )]
    pub client_id: String,

    #[property(
        description = "The secret of this OAuth client. Left out - the one which is kept for this id and client_id stays: give it only when it is new, and never repeat it."
    )]
    pub client_secret: Option<String>,

    #[property(description = "The accounts which are let in. Left out - none.")]
    pub emails: Option<Vec<String>>,

    #[property(
        description = "The domains all the accounts of are let in, like company.com; gmail.com is refused. Left out - none."
    )]
    pub domains: Option<Vec<String>>,

    #[property(
        description = "Minutes, up to a year: how long a person is let in from an address they have signed in from, counted from their last sign-in there. A week is 10080."
    )]
    pub same_ip_session_expiration: u32,

    #[property(
        description = "Minutes, up to a year: how long a person is let in from any other address, counted from the issue of the session. 0 - not at all."
    )]
    pub other_ip_session_expiration: u32,

    #[property(
        description = "Who is let in by the address, with no sign-in: whoever comes from `ip` is `email`. Left out - nobody."
    )]
    pub whitelist: Option<Vec<WhitelistedPersonMcpModel>>,

    #[property(
        description = "The id of an ip list - `ip_white_lists` of the settings files or of a url of `real_time_configurations`, like the one ip-whitelister gives: whoever comes from an address an entry of which names its user, `203.0.113.7:ivan@example.com`, is let in as this user with no sign-in, next to the ones of `whitelist`. An address the list gives to two users, or to a user and to nobody in particular as well, is of nobody. A list which is not there lets nobody in: get_signed_in_users tells whose addresses it has. Left out - none."
    )]
    pub ip_white_list: Option<String>,
}

#[derive(ApplyJsonSchema, Debug, Serialize, Deserialize)]
pub struct SetGoogleAuthResponse {
    #[property(description = "Why the call is refused, and nothing is changed; null - it is set.")]
    pub refused: Option<String>,

    #[property(description = "What is kept, without the secret; null when the call is refused.")]
    pub google_auth: Option<GoogleAuthMcpModel>,
}

pub struct SetGoogleAuthHandler;

impl ToolDefinition for SetGoogleAuthHandler {
    const FUNC_NAME: &'static str = "set_google_auth";
    const DESCRIPTION: &'static str = "ADMIN MODE. Sets a way people sign in with Google to the MCP servers and the web applications of every endpoint which names it, and keeps it encrypted in the secure store; it works from the next request on. WORKFLOW: get_google_auths first - this is a full replace of what the id had, so give back everything which should stay: whoever is not let in any more is signed out at once. Only client_secret may be left out when it stays the same. It goes through this conversation: when it must not, the operator gives it with an encrypted call of the control port (POST /api/google-auth/v1/set), and it is left out here. A new id does nothing until an endpoint, or its endpoint template, has `google_auth: <id>`: set_dynamic_settings or set_secure_settings, then reload_settings. The OAuth client has to have `https://<host>[:<port>]/authorized` of every such endpoint among its authorized redirect URIs at Google. A refusal is in `refused` of the answer: while admin mode is closed (see get_mcp_admin_mode) ask the operator to open it, do not retry.";
}

#[async_trait::async_trait]
impl McpToolCallEx<SecretArguments<SetGoogleAuthInputData>, SetGoogleAuthResponse>
    for SetGoogleAuthHandler
{
    /// Never an error: see [`SecretArguments`].
    async fn execute_tool_call(
        &self,
        model: SecretArguments<SetGoogleAuthInputData>,
        ctx: &ToolCallContext,
    ) -> Result<SetGoogleAuthResponse, String> {
        let response = match set_google_auth(model, ctx).await {
            Ok(google_auth) => SetGoogleAuthResponse {
                refused: None,
                google_auth: Some(google_auth),
            },
            Err(reason) => {
                println!("Secure store: a call of set_google_auth over MCP is refused");

                SetGoogleAuthResponse {
                    refused: Some(reason),
                    google_auth: None,
                }
            }
        };

        Ok(response)
    }
}

async fn set_google_auth(
    model: SecretArguments<SetGoogleAuthInputData>,
    ctx: &ToolCallContext,
) -> Result<GoogleAuthMcpModel, String> {
    admin_mode_is_open_for(ctx)?;

    let model = model.0?;

    let google_auth = crate::scripts::set_google_auth(crate::secure::GoogleAuthInput {
        id: model.id,
        client_id: model.client_id,
        client_secret: model.client_secret,
        emails: model.emails.unwrap_or_default(),
        domains: model.domains.unwrap_or_default(),
        same_ip_session_expiration: model.same_ip_session_expiration,
        other_ip_session_expiration: model.other_ip_session_expiration,
        whitelist: model
            .whitelist
            .unwrap_or_default()
            .into_iter()
            .map(|itm| crate::secure::WhitelistedPersonInput {
                email: itm.email,
                ip: itm.ip,
            })
            .collect(),
        ip_white_list: model.ip_white_list,
    })
    .await
    .map_err(|err| err.message())?;

    println!(
        "Secure store: google_auth '{}' is set over MCP",
        google_auth.id
    );

    Ok(GoogleAuthMcpModel::new(google_auth))
}
