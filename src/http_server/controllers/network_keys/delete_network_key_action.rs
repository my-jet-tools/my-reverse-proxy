use my_http_server::{macros::http_route, HttpContext, HttpFailResult, HttpOkResult, HttpOutput};
use serde::Serialize;

use super::{parse_call, store_refusal, EncryptedCall, EncryptedJsonHttpInput, NetworkKeyIdCall};

#[http_route(
    method: "POST",
    route: "/api/network-keys/v1/delete",
    summary: "Remove a network key from the pool of the secure store",
    description: "Encrypted with the network key `default` (Content-Encoding: aes128gcm), and answered encrypted with the same key. Body: JSON `{\"id\": \"orders-clients\"}`. From the next request on, sources are not read with it, and a location with `network_key: <id>` no longer takes bodies encrypted with it; a location left with none of its keys answers `503` to what has to be decrypted or encrypted. `default` is not removed here: this API is encrypted with it - replace it with `/api/network-keys/v1/set`, or give a snapshot to `/api/initialize`. The answer is `{\"id\", \"deleted\"}`: `false` when there was no such key.",
    controller: "NetworkKeys",
    input_data: EncryptedJsonHttpInput,
    result:[
        {status_code: 200, description: "`{\"id\", \"deleted\"}`, encrypted"},
        {status_code: 400, description: "The body opens with no key, or is not the JSON above"},
        {status_code: 409, description: "The id is `default`, the key of this API"},
        {status_code: 415, description: "The body did not come encrypted - or the proxy has no network keys yet"},
        {status_code: 503, description: "The proxy is not initialized"},
        {status_code: 500, description: "The secure store can not be written"},
    ]
)]
pub struct DeleteNetworkKeyAction;

async fn handle_request(
    _action: &DeleteNetworkKeyAction,
    input_data: EncryptedJsonHttpInput,
    ctx: &HttpContext,
) -> Result<HttpOkResult, HttpFailResult> {
    let EncryptedCall { key, content, .. } = EncryptedCall::open(ctx, &input_data.body)?;

    let call: NetworkKeyIdCall = parse_call(content, "{\"id\": \"...\"}")?;

    let id = crate::secure::check_network_key_id(&call.id)
        .map_err(HttpFailResult::as_validation_error)?;

    let deleted = crate::app::APP_CTX
        .secure
        .delete_network_key(id)
        .await
        .map_err(store_refusal)?;

    if deleted {
        println!("Secure store: network key '{id}' is removed over the encrypted API");
    }

    HttpOutput::as_json(DeletedHttpModel {
        id: id.to_string(),
        deleted,
    })
    .encode(&key)
    .into_ok_result(false)
}

#[derive(Serialize)]
struct DeletedHttpModel {
    id: String,
    deleted: bool,
}
