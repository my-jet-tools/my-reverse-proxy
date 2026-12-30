use mcp_server_middleware::*;
use rust_extensions::date_time::DateTimeAsMicroseconds;
use serde::*;

use crate::secure::{StoredGatewayConnection, StoredGoogleAuth};

/// `Ok` while the admin mode of MCP is open for where the session of `ctx` comes from; what a tool
/// which changes the proxy answers otherwise.
pub fn admin_mode_is_open_for(ctx: &ToolCallContext) -> Result<(), String> {
    let session = crate::app::APP_CTX.mcp_session_callers.get(&ctx.session_id);

    crate::app::APP_CTX
        .mcp_admin_mode
        .check_for(session, DateTimeAsMicroseconds::now())
}

/// Why a session may use a tool which reads what admin mode guards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminRead {
    /// Admin mode is open for where it comes from.
    AdminMode,
    /// It comes from an address of the admin-read-mode-ip-whitelist, alone.
    AdminReadMode,
}

impl AdminRead {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::AdminMode => "admin mode",
            Self::AdminReadMode => "admin-read-mode-ip-whitelist",
        }
    }
}

/// Whether the session of `ctx` may use a tool which reads what admin mode guards: admin mode is
/// open for it, or it comes - from one address alone - from an address of the
/// admin-read-mode-ip-whitelist, which lets in to read everything admin mode guards, and to write
/// nothing. What a reading tool answers otherwise.
pub fn admin_read_is_open_for(ctx: &ToolCallContext) -> Result<AdminRead, String> {
    let session = crate::app::APP_CTX.mcp_session_callers.get(&ctx.session_id);

    admin_read(
        crate::app::APP_CTX
            .mcp_admin_mode
            .check_for(session, DateTimeAsMicroseconds::now()),
        session,
        &crate::app::APP_CTX.secure.admin_read_mode_ip_whitelist(),
    )
}

/// [`admin_read_is_open_for`] of a session which comes from `session`, with what admin mode says
/// of it and the admin-read-mode-ip-whitelist as it is.
fn admin_read(
    admin_mode: Result<(), String>,
    session: crate::app::McpSessionCaller,
    ip_whitelist: &[String],
) -> Result<AdminRead, String> {
    let Err(admin_refusal) = admin_mode else {
        return Ok(AdminRead::AdminMode);
    };

    // The list names addresses: a session of this host, or of more than one address, is never in
    // it.
    let this_session = match session {
        crate::app::McpSessionCaller::From(crate::app::CallerIp::Ip(ip)) => {
            if !ip_whitelist.is_empty()
                && crate::types::WhiteListedIpList::new(ip_whitelist).is_whitelisted(&ip)
            {
                return Ok(AdminRead::AdminReadMode);
            }

            format!(
                "comes from {ip} ({}), which is not in the list",
                crate::app::CallerIp::Ip(ip).country()
            )
        }
        crate::app::McpSessionCaller::From(crate::app::CallerIp::ThisHost) => {
            "comes from this host, which a list of addresses does not name".to_string()
        }
        crate::app::McpSessionCaller::Mixed => "has come from more than one address".to_string(),
        crate::app::McpSessionCaller::Unknown => "is not known yet".to_string(),
    };

    Err(format!(
        "This tool reads what admin mode guards: it works in admin mode, or for an MCP session from an address of the admin-read-mode-ip-whitelist, and this session {this_session}. {admin_refusal}"
    ))
}

#[derive(ApplyJsonSchema, Debug, Serialize, Deserialize)]
pub struct PublicKeyMcpModel {
    #[property(description = "Id of the key in the secure store.")]
    pub id: String,

    #[property(
        description = "The public key in OpenSSH form, `ssh-ed25519 AAAA...`: a line of an authorized_keys file, or what set_gateway_authorized_key of the proxy whose gateway server is to let it in takes."
    )]
    pub public_key: String,
}

#[derive(ApplyJsonSchema, Debug, Serialize, Deserialize)]
pub struct AuthorizedKeyMcpModel {
    #[property(
        description = "The gateway name a client which signs with the key comes in under: the id of its connection or gateway_clients entry."
    )]
    pub id: String,

    #[property(description = "The public key in OpenSSH form, `ssh-ed25519 AAAA...`.")]
    pub public_key: String,

    #[property(
        description = "The addresses the key is let in from: addresses, from-to ranges, subnets, `*` for any."
    )]
    pub ip_white_list: Vec<String>,
}

#[derive(ApplyJsonSchema, Debug, Serialize, Deserialize)]
pub struct GatewayConnectionMcpModel {
    #[property(
        description = "The gateway id: what routes name as `gateway:<id>->host:port`, and the name the client gives the gateway server in its handshake."
    )]
    pub id: String,

    #[property(description = "host:port of the gateway server.")]
    pub remote_host: String,

    #[property(
        description = "Id of the private key of the secure store the handshake is signed with."
    )]
    pub private_key: String,

    #[property(
        description = "The public key the gateway server has to hold, `ssh-ed25519 AAAA...`: the client connects to no other server. null - it is not checked which server answers at remote_host."
    )]
    pub server_public_key: Option<String>,

    #[property(description = "The compression level of the gateway connection: 0 - off.")]
    pub compress: u32,

    #[property(
        description = "The connect timeout in milliseconds; null - the default of 5 seconds."
    )]
    pub connect_timeout: Option<u64>,

    #[property(
        description = "Whether the gateway server may open connections through this gateway connection towards this side."
    )]
    pub allow_incoming_forward_connections: bool,

    #[property(description = "Ids of the TLS certificates synced from the gateway server.")]
    pub sync_ssl_certificates: Vec<String>,

    #[property(description = "Whether the client logs in debug mode.")]
    pub debug: bool,

    #[property(description = "Whether the gateway connection is up now.")]
    pub connected: bool,
}

impl GatewayConnectionMcpModel {
    pub fn new(connection: StoredGatewayConnection, connected: bool) -> Self {
        Self {
            server_public_key: connection.server_public_key_line(),
            id: connection.id,
            remote_host: connection.remote_host,
            private_key: connection.private_key,
            compress: connection.compress,
            connect_timeout: match connection.connect_timeout_ms {
                0 => None,
                milliseconds => Some(milliseconds),
            },
            allow_incoming_forward_connections: connection.allow_incoming_forward_connections,
            sync_ssl_certificates: connection.sync_ssl_certificates,
            debug: connection.debug,
            connected,
        }
    }
}

/// A way to sign in with Google as the tools tell of it: everything but the secret.
#[derive(ApplyJsonSchema, Debug, Serialize, Deserialize)]
pub struct GoogleAuthMcpModel {
    #[property(description = "What an endpoint names as `google_auth: <id>`.")]
    pub id: String,

    #[property(description = "Id of the OAuth client of Google.")]
    pub client_id: String,

    #[property(description = "The accounts which are let in.")]
    pub emails: Vec<String>,

    #[property(description = "The domains all the accounts of are let in.")]
    pub domains: Vec<String>,

    #[property(
        description = "Minutes a person is let in for from an address they have signed in from, counted from their last sign-in there."
    )]
    pub same_ip_session_expiration: u32,

    #[property(
        description = "Minutes a person is let in for from any other address, counted from the issue of the session; 0 - not at all."
    )]
    pub other_ip_session_expiration: u32,

    #[property(description = "Who is let in by the address, with no sign-in.")]
    pub whitelist: Vec<WhitelistedPersonMcpModel>,

    #[property(
        description = "The id of the ip list whose users are let in from their addresses, with no sign-in; null - none."
    )]
    pub ip_white_list: Option<String>,
}

#[derive(ApplyJsonSchema, Debug, Serialize, Deserialize)]
pub struct WhitelistedPersonMcpModel {
    #[property(description = "The account whoever comes from the address is let in as.")]
    pub email: String,

    #[property(description = "One IP address, of one person.")]
    pub ip: String,
}

impl GoogleAuthMcpModel {
    pub fn new(google_auth: StoredGoogleAuth) -> Self {
        Self {
            id: google_auth.id,
            client_id: google_auth.client_id,
            emails: google_auth.emails,
            domains: google_auth.domains,
            same_ip_session_expiration: google_auth.same_ip_session_expiration,
            other_ip_session_expiration: google_auth.other_ip_session_expiration,
            whitelist: google_auth
                .whitelist
                .into_iter()
                .map(|itm| WhitelistedPersonMcpModel {
                    email: itm.email,
                    ip: itm.ip,
                })
                .collect(),
            ip_white_list: google_auth.ip_white_list,
        }
    }
}

#[derive(ApplyJsonSchema, Debug, Serialize, Deserialize)]
pub struct DeletedMcpModel {
    #[property(description = "The id the call named.")]
    pub id: String,

    #[property(description = "False when there was nothing with this id.")]
    pub deleted: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::{CallerIp, McpSessionCaller};

    fn from(text: &str) -> McpSessionCaller {
        McpSessionCaller::From(CallerIp::Ip(text.parse().unwrap()))
    }

    fn closed() -> Result<(), String> {
        Err("MCP admin mode is closed".to_string())
    }

    #[test]
    fn admin_mode_reads_whatever_the_list_says() {
        assert_eq!(
            admin_read(Ok(()), McpSessionCaller::From(CallerIp::ThisHost), &[]),
            Ok(AdminRead::AdminMode)
        );
    }

    #[test]
    fn a_session_from_an_address_of_the_list_reads_without_admin_mode() {
        let ip_whitelist = ["203.0.113.7".to_string(), "198.51.100.0/24".to_string()];

        for address in ["203.0.113.7", "198.51.100.42"] {
            assert_eq!(
                admin_read(closed(), from(address), &ip_whitelist),
                Ok(AdminRead::AdminReadMode),
                "{address}"
            );
        }

        let err = admin_read(closed(), from("192.0.2.1"), &ip_whitelist).unwrap_err();
        assert!(err.contains("192.0.2.1"), "{err}");
        assert!(err.contains("not in the list"), "{err}");
        assert!(err.contains("admin mode is closed"), "{err}");
    }

    /// The list names addresses: this host, a session of several addresses and an unknown one are
    /// never in it, and an empty list lets nobody read.
    #[test]
    fn only_a_session_of_one_listed_address_is_a_reader() {
        let ip_whitelist = ["203.0.113.7".to_string()];

        for session in [
            McpSessionCaller::From(CallerIp::ThisHost),
            McpSessionCaller::Mixed,
            McpSessionCaller::Unknown,
        ] {
            assert!(
                admin_read(closed(), session, &ip_whitelist).is_err(),
                "{session:?}"
            );
        }

        assert!(admin_read(closed(), from("203.0.113.7"), &[]).is_err());
    }

    #[test]
    fn the_secret_of_a_google_auth_is_not_told() {
        let model = GoogleAuthMcpModel::new(StoredGoogleAuth {
            id: "jetdev".to_string(),
            client_id: "1-a.apps.googleusercontent.com".to_string(),
            client_secret: "GOCSPX-secret".to_string(),
            emails: vec!["ivan@example.com".to_string()],
            domains: vec!["example.org".to_string()],
            same_ip_session_expiration: 10080,
            other_ip_session_expiration: 1440,
            whitelist: vec![crate::secure::StoredWhitelistedPerson {
                email: "ivan@example.com".to_string(),
                ip: "203.0.113.5".to_string(),
            }],
            ip_white_list: Some("ip_whitelister".to_string()),
        });

        assert_eq!(
            serde_json::to_value(&model).unwrap(),
            serde_json::json!({
                "id": "jetdev",
                "client_id": "1-a.apps.googleusercontent.com",
                "emails": ["ivan@example.com"],
                "domains": ["example.org"],
                "same_ip_session_expiration": 10080,
                "other_ip_session_expiration": 1440,
                "whitelist": [{"email": "ivan@example.com", "ip": "203.0.113.5"}],
                "ip_white_list": "ip_whitelister",
            })
        );
    }
}
