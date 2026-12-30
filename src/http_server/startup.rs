use std::{net::SocketAddr, sync::Arc};

use mcp_server_middleware::McpMiddleware;
use my_http_server::{
    controllers::swagger::SwaggerMiddleware, MyHttpServer, StaticFilesMiddleware,
};

use crate::mcp::{
    DeleteGatewayAuthorizedKeyHandler, DeleteGatewayConnectionHandler, DeleteGoogleAuthHandler,
    GeneratePrivateKeyHandler, GetAdminReadModeIpWhitelistHandler, GetAppliedSettingsHandler,
    GetClientCaEndpointsStatusHandler, GetClientCertificateCaHandler, GetDynamicSettingsHandler,
    GetGatewayAuthorizedKeysHandler, GetGatewayConnectionsHandler, GetGoogleAuthsHandler,
    GetMcpAdminModeHandler, GetProxyLogsHandler, GetProxyStateSnapshotHandler, GetPublicKeyHandler,
    GetSecureSettingsHandler, GetSettingsHandler, GetSignedInUsersHandler,
    GetSslCertificateHandler, GetSslEndpointsStatusHandler, InitClientCertificateCaHandler,
    InitSslCertificateHandler, LookupPoolHandler, ReloadSettingsHandler,
    SetAdminReadModeIpWhitelistHandler, SetDynamicSettingsHandler, SetGatewayAuthorizedKeyHandler,
    SetGatewayConnectionHandler, SetGoogleAuthHandler, SetSecureSettingsHandler,
};

/// What MCP clients are told about the server as a whole.
const MCP_INSTRUCTIONS: &str = "my-reverse-proxy diagnostic snapshots — pools, locations, and their correlation. Everything which changes the proxy - the dynamic settings file and a reload of the settings, the certificates and the client certificate cas which are uploaded, and the secure store: private keys, connections to gateways, the keys the gateway server lets in, the ways people sign in with Google, the secure settings - needs ADMIN MODE: the tools marked so work only while the operator has opened it, for some minutes, with an encrypted call of the control port - and only for the MCP sessions which come from the address it was opened from. No tool opens it: when one is refused, say so and ask the operator to open it, do not retry. get_mcp_admin_mode tells whether it is open. Reading is never gated, but for what admin mode guards (get_dynamic_settings, get_secure_settings, get_google_auths, get_signed_in_users, get_admin_read_mode_ip_whitelist, the hosts of the secure settings in get_settings and get_applied_settings): admin mode, or a session from an address of the admin-read-mode-ip-whitelist - which reads everything admin mode guards and writes nothing. A private key never leaves the proxy over MCP: only public keys do. Neither does the secret of an OAuth client of Google.";

/// The control port at the address of the settings: `global_settings.http_control_port` and
/// `http_control_ip`, `127.0.0.1:8000` when they say nothing - and on the unix socket of
/// `global_settings.control_unix_socket` too, when it names one.
pub fn start() {
    let control_port = &crate::app::APP_CTX.control_port;

    start_at(control_port.addr);

    if let Some(unix_socket) = control_port.unix_socket.as_ref() {
        start_at_unix_socket(unix_socket);
    }
}

/// The control port server at the address given.
pub fn start_at(addr: SocketAddr) {
    serve(MyHttpServer::new(addr));
}

/// The control port server on the unix socket given: the same as at its address. A file left
/// at the path by a run before is removed first.
#[cfg(unix)]
pub fn start_at_unix_socket(unix_socket: &str) {
    serve(MyHttpServer::new_as_unix_socket(unix_socket));
}

/// The settings load refuses `control_unix_socket` on a platform without unix sockets, so this is
/// never reached there.
#[cfg(not(unix))]
pub fn start_at_unix_socket(unix_socket: &str) {
    panic!("The control port can not be served on the unix socket {unix_socket}: unix sockets are not supported on this platform");
}

/// Everything the control port serves, put on `http_server`, which is started then.
fn serve(mut http_server: MyHttpServer) {
    // The head of an http/1.1 request, and the first bytes of a connection, within the
    // `header_read_timeout` of the global settings - a slow client is not held for ever.
    http_server.set_header_read_timeout(crate::app::APP_CTX.http_control_header_read_timeout);

    // An encrypted request (Content-Encoding: aes128gcm) is decrypted with the network keys before
    // its action runs, and a replayed one is refused. One list for the TCP address and the unix
    // socket: a body accepted on one is refused on the other.
    http_server.set_body_encryption_keys(
        crate::app::APP_CTX
            .secure
            .network_keys
            .body_encryption_keys(),
    );

    let controllers = Arc::new(super::builder::build_controllers());

    let swagger_middleware = SwaggerMiddleware::new(
        controllers.clone(),
        crate::app::APP_NAME,
        crate::app::APP_VERSION,
    );

    // Before everything served here.
    http_server.add_middleware(Arc::new(super::foreign_page_guard::ForeignPageGuard));

    http_server.add_middleware(Arc::new(swagger_middleware));

    let mut mcp = McpMiddleware::new(
        "/mcp",
        crate::app::APP_NAME,
        crate::app::APP_VERSION,
        MCP_INSTRUCTIONS,
    );
    mcp.register_tool_call(Arc::new(GetProxyStateSnapshotHandler));
    mcp.register_tool_call(Arc::new(LookupPoolHandler));
    mcp.register_tool_call_with_context(Arc::new(GetSettingsHandler));
    mcp.register_tool_call_with_context(Arc::new(GetAppliedSettingsHandler));
    mcp.register_tool_call_with_context(Arc::new(ReloadSettingsHandler));
    mcp.register_tool_call_with_context(Arc::new(GetDynamicSettingsHandler));
    mcp.register_tool_call_with_context(Arc::new(SetDynamicSettingsHandler));
    mcp.register_tool_call(Arc::new(GetProxyLogsHandler));
    mcp.register_tool_call(Arc::new(GetSslEndpointsStatusHandler));
    mcp.register_tool_call(Arc::new(GetSslCertificateHandler));
    mcp.register_tool_call_with_context(Arc::new(InitSslCertificateHandler));
    mcp.register_tool_call(Arc::new(GetClientCaEndpointsStatusHandler));
    mcp.register_tool_call(Arc::new(GetClientCertificateCaHandler));
    mcp.register_tool_call_with_context(Arc::new(InitClientCertificateCaHandler));
    mcp.register_tool_call_with_context(Arc::new(GetMcpAdminModeHandler));
    mcp.register_tool_call(Arc::new(GetPublicKeyHandler));
    mcp.register_tool_call_with_context(Arc::new(GeneratePrivateKeyHandler));
    mcp.register_tool_call(Arc::new(GetGatewayConnectionsHandler));
    mcp.register_tool_call_with_context(Arc::new(SetGatewayConnectionHandler));
    mcp.register_tool_call_with_context(Arc::new(DeleteGatewayConnectionHandler));
    mcp.register_tool_call(Arc::new(GetGatewayAuthorizedKeysHandler));
    mcp.register_tool_call_with_context(Arc::new(SetGatewayAuthorizedKeyHandler));
    mcp.register_tool_call_with_context(Arc::new(DeleteGatewayAuthorizedKeyHandler));
    mcp.register_tool_call_with_context(Arc::new(GetGoogleAuthsHandler));
    mcp.register_tool_call_with_context(Arc::new(SetGoogleAuthHandler));
    mcp.register_tool_call_with_context(Arc::new(DeleteGoogleAuthHandler));
    mcp.register_tool_call_with_context(Arc::new(GetSignedInUsersHandler));
    mcp.register_tool_call_with_context(Arc::new(GetSecureSettingsHandler));
    mcp.register_tool_call_with_context(Arc::new(SetSecureSettingsHandler));
    mcp.register_tool_call_with_context(Arc::new(GetAdminReadModeIpWhitelistHandler));
    mcp.register_tool_call_with_context(Arc::new(SetAdminReadModeIpWhitelistHandler));

    // Before MCP: where every request of an MCP session comes from, for the admin mode.
    http_server.add_middleware(Arc::new(super::mcp_caller_recorder::McpCallerRecorder));
    http_server.add_middleware(Arc::new(mcp));

    http_server.add_middleware(controllers);

    // Serves the Dioxus SPA out of `./wwwroot`. UI is a separate crate
    // (`ui/`); built artifacts are copied here. Falls back
    // to `index.html` for unknown paths so client-side routing works.
    let static_files = StaticFilesMiddleware::new()
        .add_index_file("index.html")
        .set_not_found_file("index.html".to_string())
        .with_etag();

    http_server.add_middleware(Arc::new(static_files));

    http_server.start(
        crate::app::APP_CTX.states.clone(),
        my_logger::LOGGER.clone(),
    );
}
