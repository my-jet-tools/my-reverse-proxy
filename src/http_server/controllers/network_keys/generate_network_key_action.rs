use my_http_server::{macros::http_route, HttpContext, HttpFailResult, HttpOkResult, HttpOutput};

use super::{
    parse_call, store_refusal, EncryptedCall, EncryptedJsonHttpInput, NetworkKeyHttpModel,
    NetworkKeyIdCall,
};

#[http_route(
    method: "POST",
    route: "/api/network-keys/v1/generate",
    summary: "Generate a network key in the pool of the secure store",
    description: "Encrypted with the network key `default` (Content-Encoding: aes128gcm), and answered encrypted with the same key. Body: JSON `{\"id\": \"orders-clients\"}`. A new random key is kept in the pool under `id`; an id which has a key is refused - delete it first. The answer is `{\"id\"}`: `/api/network-keys/v1/download` gives the key itself, for the clients of the locations which name it.",
    controller: "NetworkKeys",
    input_data: EncryptedJsonHttpInput,
    result:[
        {status_code: 200, description: "Generated: `{\"id\"}`, encrypted"},
        {status_code: 400, description: "The body opens with no key, is not the JSON above, or the id is empty or too long"},
        {status_code: 409, description: "The id has a key already"},
        {status_code: 415, description: "The body did not come encrypted - or the proxy has no network keys yet"},
        {status_code: 503, description: "The proxy is not initialized"},
        {status_code: 500, description: "The secure store can not be written"},
    ]
)]
pub struct GenerateNetworkKeyAction;

async fn handle_request(
    _action: &GenerateNetworkKeyAction,
    input_data: EncryptedJsonHttpInput,
    ctx: &HttpContext,
) -> Result<HttpOkResult, HttpFailResult> {
    let EncryptedCall { key, content, .. } = EncryptedCall::open(ctx, &input_data.body)?;

    let call: NetworkKeyIdCall = parse_call(content, "{\"id\": \"...\"}")?;

    let id = crate::secure::check_network_key_id(&call.id)
        .map_err(HttpFailResult::as_validation_error)?;

    crate::app::APP_CTX
        .secure
        .generate_network_key(id)
        .await
        .map_err(store_refusal)?;

    println!("Secure store: network key '{id}' is generated over the encrypted API");

    HttpOutput::as_json(NetworkKeyHttpModel { id: id.to_string() })
        .encode(&key)
        .into_ok_result(false)
}
