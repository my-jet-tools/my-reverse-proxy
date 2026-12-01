use my_http_server::{macros::http_route, HttpContext, HttpFailResult, HttpOkResult, HttpOutput};
use serde::Deserialize;

use super::{
    key_of_encrypted_request, parse_call, store_refusal, EncryptedJsonHttpInput,
    NetworkKeyHttpModel,
};

#[http_route(
    method: "POST",
    route: "/api/network-keys/v1/set",
    summary: "Put a network key into the pool of the secure store",
    description: "Encrypted with a default network key (Content-Encoding: aes128gcm), and answered encrypted with the same key. Body: JSON `{\"id\": \"orders-clients\", \"key\": \"<base64 of 32 bytes>\"}` - what `openssl rand -base64 32` writes. It is kept in the pool under `id`, in place of the key the id had: sources are read with it, and a location with `network_key: <id>` decrypts the request bodies it passes on with it and encrypts the answers to them, from the next request on. A default key - given with `/api/initialize` - is not replaced here, and a key the pool has under another id is refused. The answer is `{\"id\"}`.",
    controller: "NetworkKeys",
    input_data: EncryptedJsonHttpInput,
    result:[
        {status_code: 200, description: "Installed: `{\"id\"}`, encrypted"},
        {status_code: 400, description: "The body opens with no key, is not the JSON above, the id is empty or too long, or the key is not base64 of 32 bytes"},
        {status_code: 409, description: "The pool has this key under another id, or the id is of a default key"},
        {status_code: 415, description: "The body did not come encrypted - or the proxy has no network keys yet"},
        {status_code: 503, description: "The proxy is not initialized"},
        {status_code: 500, description: "The secure store can not be written"},
    ]
)]
pub struct SetNetworkKeyAction;

async fn handle_request(
    _action: &SetNetworkKeyAction,
    input_data: EncryptedJsonHttpInput,
    ctx: &HttpContext,
) -> Result<HttpOkResult, HttpFailResult> {
    let key = key_of_encrypted_request(ctx)?;

    let call: SetNetworkKeyCall =
        parse_call(&input_data.body, "{\"id\": \"...\", \"key\": \"...\"}")?;

    let id = crate::secure::check_network_key_id(&call.id)
        .map_err(HttpFailResult::as_validation_error)?;

    let network_key = crate::secure::parse_secure_key(&call.key, "key")
        .map_err(HttpFailResult::as_validation_error)?;

    crate::app::APP_CTX
        .secure
        .set_network_key(id, network_key)
        .await
        .map_err(store_refusal)?;

    println!("Secure store: network key '{id}' is installed over the encrypted API");

    HttpOutput::as_json(NetworkKeyHttpModel { id: id.to_string() })
        .encode(&key)
        .into_ok_result(false)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetNetworkKeyCall {
    id: String,
    key: String,
}
