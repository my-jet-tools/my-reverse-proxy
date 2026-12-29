use my_http_server::{
    HttpContext, HttpFailResult, HttpOkResult, HttpRequestHeaders, HttpServerMiddleware,
    SocketAddress,
};

use super::control_port_names::is_host_which_leads_to_the_control_port;

/// In front of everything the control port serves - the admin ui, `/api`, `/swagger` and `/mcp`:
/// refuses with `403` what a page of another site makes a browser send here. See
/// [`super::ControlPortNames`].
///
/// On `control_unix_socket` it looks at nothing: whoever gets to the socket has the right to it,
/// and a browser opens none. What a client writes into `Host` there is its own matter - FlUrl
/// writes the path of the socket.
pub struct ForeignPageGuard;

#[async_trait::async_trait]
impl HttpServerMiddleware for ForeignPageGuard {
    async fn handle_request(
        &self,
        ctx: &mut HttpContext,
    ) -> Option<Result<HttpOkResult, HttpFailResult>> {
        let peer = match &ctx.request.addr {
            SocketAddress::Tcp(peer) => *peer,
            SocketAddress::Unix(_) => return None,
        };

        let app = &crate::app::APP_CTX;

        // One which is not text is none a browser writes: refused as an empty one.
        let origin = ctx
            .request
            .get_headers()
            .try_get_case_insensitive("origin")
            .map(|value| value.as_str().unwrap_or_default().to_string());

        let host = ctx.request.try_get_host().map(str::to_string);

        let refusal = app
            .current_configuration
            .get(|config| {
                app.http_control_names.refusal(
                    host.as_deref(),
                    origin.as_deref().map(str::as_bytes),
                    |name| {
                        is_host_which_leads_to_the_control_port(config, name, &app.control_port)
                            || app.gateway_callers.has(peer)
                    },
                )
            })
            .await?;

        Some(Err(HttpFailResult::as_forbidden(Some(refusal))))
    }
}
