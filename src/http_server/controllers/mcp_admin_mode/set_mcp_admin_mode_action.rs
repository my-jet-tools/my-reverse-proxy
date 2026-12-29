use my_http_server::{macros::http_route, HttpContext, HttpFailResult, HttpOkResult, HttpOutput};
use rust_extensions::date_time::DateTimeAsMicroseconds;
use serde::{Deserialize, Serialize};

use crate::{
    app::CallerIp,
    consts::{DEFAULT_MCP_ADMIN_MODE_MINUTES, MAX_MCP_ADMIN_MODE_MINUTES},
};

use super::{parse_call, EncryptedCall, EncryptedJsonHttpInput};

#[http_route(
    method: "POST",
    route: "/api/mcp/v1/admin-mode",
    summary: "Open or close the admin mode of MCP",
    description: "Encrypted with a network key (Content-Encoding: aes128gcm), and answered encrypted with the same key - no MCP tool opens the admin mode. Body: JSON `{\"minutes\": 10, \"ip\": \"203.0.113.7\"}`: it is open for that many minutes from now, 60 at most, in place of the time and the address it had; 0 closes it, from any address; without `minutes` - 10, when the first line of the body names this route (`POST /api/mcp/v1/admin-mode`, what bin/encrypted_call writes). It is open for the address `ip` - inside the encryption, so nobody on the way changes it - or, without it, for the one this call comes from: the first entry of its `X-Forwarded-For` when it is an address (the caller holds a network key: the address it gives is taken, over the unix socket as over TCP), the peer address otherwise, `this host` for the unix socket and the loopback with no address in the header. While it is open, the MCP tools which change the proxy work for the MCP sessions from that address, and are refused for any other - set_dynamic_settings, reload_settings, init_ssl_certificate, init_client_certificate_ca, generate_private_key, set_gateway_connection, delete_gateway_connection, set_gateway_authorized_key, delete_gateway_authorized_key, get_dynamic_settings, get_secure_settings, set_secure_settings, get_admin_read_mode_ip_whitelist, set_admin_read_mode_ip_whitelist. It is closed when the proxy starts. The answer is `{\"open\", \"seconds_left\", \"ip\", \"country\"}`.",
    controller: "Mcp",
    input_data: EncryptedJsonHttpInput,
    result:[
        {status_code: 200, description: "`{\"open\", \"seconds_left\", \"ip\", \"country\"}`, encrypted"},
        {status_code: 400, description: "The body opens with no key, is not the JSON above, names another route, or asks for more than 60 minutes"},
        {status_code: 415, description: "The body did not come encrypted - or the proxy has no network keys yet"},
    ]
)]
pub struct SetMcpAdminModeAction;

async fn handle_request(
    _action: &SetMcpAdminModeAction,
    input_data: EncryptedJsonHttpInput,
    ctx: &HttpContext,
) -> Result<HttpOkResult, HttpFailResult> {
    let encrypted_call = EncryptedCall::open(ctx, &input_data.body)?;

    let call: SetMcpAdminModeCall = parse_call(
        encrypted_call.content,
        "{\"minutes\": 10, \"ip\": \"203.0.113.7\"}",
    )?;

    let minutes = match call.minutes {
        Some(minutes) => minutes,
        None => {
            encrypted_call.check_names_its_route()?;
            DEFAULT_MCP_ADMIN_MODE_MINUTES
        }
    };

    if minutes > MAX_MCP_ADMIN_MODE_MINUTES {
        return Err(HttpFailResult::as_validation_error(format!(
            "minutes is {minutes}: the admin mode of MCP is opened for {MAX_MCP_ADMIN_MODE_MINUTES} minutes at most"
        )));
    }

    let now = DateTimeAsMicroseconds::now();
    let admin_mode = &crate::app::APP_CTX.mcp_admin_mode;

    // Open for the address the call names, or for where it comes from; closed by a call from
    // anywhere.
    let caller = match call.ip.as_deref() {
        Some(ip) => address_of_call(ip)?,
        None => CallerIp::of_encrypted_request(&ctx.request),
    };

    admin_mode.open_for(minutes, now, caller);

    if minutes == 0 {
        println!(
            "MCP admin mode is closed over the encrypted API, from {caller} ({})",
            caller.country()
        );
    } else {
        println!(
            "MCP admin mode is open for {minutes} minutes for {caller} ({}) - opened over the encrypted API",
            caller.country()
        );
    }

    let state = admin_mode.state(now);

    HttpOutput::as_json(McpAdminModeHttpModel {
        open: state.is_some(),
        seconds_left: state.map(|itm| itm.seconds_left).unwrap_or(0),
        ip: state.map(|itm| itm.opened_from.to_string()),
        country: state.map(|itm| itm.opened_from.country()),
    })
    .encode(&encrypted_call.key)
    .into_ok_result(false)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetMcpAdminModeCall {
    minutes: Option<u64>,
    /// The address to open it for, in place of the one the call comes from.
    ip: Option<String>,
}

fn address_of_call(ip: &str) -> Result<CallerIp, HttpFailResult> {
    match ip.trim().parse::<std::net::IpAddr>() {
        Ok(ip) => Ok(CallerIp::Ip(ip.to_canonical())),
        Err(_) => Err(HttpFailResult::as_validation_error(
            "ip is not an address: it is the one the MCP sessions come from, 203.0.113.7"
                .to_string(),
        )),
    }
}

#[derive(Serialize)]
struct McpAdminModeHttpModel {
    open: bool,
    seconds_left: i64,
    /// The address it is open for.
    ip: Option<String>,
    country: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_address_a_call_names_is_the_one_admin_mode_is_open_for() {
        for (ip, address) in [
            ("203.0.113.7", "203.0.113.7"),
            (" 203.0.113.7 ", "203.0.113.7"),
            // One client, whichever listener it came through.
            ("::ffff:203.0.113.7", "203.0.113.7"),
            ("2001:db8::7", "2001:db8::7"),
        ] {
            assert_eq!(address_of_call(ip).unwrap().to_string(), address);
        }

        for ip in ["", "*", "this host", "203.0.113.0/24"] {
            assert!(address_of_call(ip).is_err(), "{ip}");
        }
    }
}
