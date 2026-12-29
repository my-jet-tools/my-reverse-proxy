use my_http_server::{macros::http_route, HttpContext, HttpFailResult, HttpOkResult, HttpOutput};
use serde::Serialize;

use super::{parse_call, EncryptedCall, EncryptedJsonHttpInput, NetworkKeyIdCall};

#[http_route(
    method: "POST",
    route: "/api/network-keys/v1/download",
    summary: "The network key itself, for the clients of the locations which name it",
    description: "Encrypted with the network key `default` (Content-Encoding: aes128gcm), and answered encrypted with the same key - the only way a network key leaves the secure store; MCP never gives one. Body: JSON `{\"id\": \"orders-clients\"}`. The answer is `{\"id\", \"key\"}`: `key` is base64 of the 32 bytes, what a client encrypts its requests to the location with - FlUrl's `encrypted(&HttpBodyEncryptionKey::from_base64(key)?)`.",
    controller: "NetworkKeys",
    input_data: EncryptedJsonHttpInput,
    result:[
        {status_code: 200, description: "`{\"id\", \"key\"}`, encrypted"},
        {status_code: 400, description: "The body opens with no key, or is not the JSON above"},
        {status_code: 404, description: "The secure store has no network key with this id"},
        {status_code: 415, description: "The body did not come encrypted - or the proxy has no network keys yet"},
        {status_code: 503, description: "The proxy is not initialized"},
    ]
)]
pub struct DownloadNetworkKeyAction;

async fn handle_request(
    _action: &DownloadNetworkKeyAction,
    input_data: EncryptedJsonHttpInput,
    ctx: &HttpContext,
) -> Result<HttpOkResult, HttpFailResult> {
    let EncryptedCall { key, content, .. } = EncryptedCall::open(ctx, &input_data.body)?;

    let call: NetworkKeyIdCall = parse_call(content, "{\"id\": \"...\"}")?;

    let id = call.id.trim();

    if !crate::app::APP_CTX.secure.is_initialized() {
        return Err(super::store_refusal(
            crate::secure::SecureStoreError::NotInitialized,
        ));
    }

    let Some(network_key) = crate::app::APP_CTX.secure.network_key_base64(id) else {
        return Err(HttpFailResult::as_not_found(
            format!("The secure store has no network key '{id}'"),
            false,
        ));
    };

    println!("Secure store: network key '{id}' is given over the encrypted API");

    HttpOutput::as_json(DownloadedNetworkKeyHttpModel {
        id: id.to_string(),
        key: network_key.to_string(),
    })
    .encode(&key)
    .into_ok_result(false)
}

#[derive(Serialize)]
struct DownloadedNetworkKeyHttpModel {
    id: String,
    key: String,
}
