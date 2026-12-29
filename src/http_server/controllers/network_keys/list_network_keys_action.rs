use my_http_server::{macros::http_route, HttpContext, HttpFailResult, HttpOkResult, HttpOutput};
use serde::Serialize;

use super::{EncryptedCall, EncryptedJsonHttpInput, NetworkKeyHttpModel};

#[http_route(
    method: "POST",
    route: "/api/network-keys/v1/list",
    summary: "The network keys of the pool of the secure store",
    description: "Encrypted with the network key `default` (Content-Encoding: aes128gcm), and answered encrypted with the same key. The body is any JSON - `{}` - since an empty body carries no encryption. The answer is `{\"network_keys\": [{\"id\"}]}`, by the ids in order: never the keys.",
    controller: "NetworkKeys",
    input_data: EncryptedJsonHttpInput,
    result:[
        {status_code: 200, description: "`{\"network_keys\": [...]}`, encrypted"},
        {status_code: 400, description: "The body opens with no key"},
        {status_code: 415, description: "The body did not come encrypted - or the proxy has no network keys yet"},
    ]
)]
pub struct ListNetworkKeysAction;

async fn handle_request(
    _action: &ListNetworkKeysAction,
    input_data: EncryptedJsonHttpInput,
    ctx: &HttpContext,
) -> Result<HttpOkResult, HttpFailResult> {
    let EncryptedCall { key, .. } = EncryptedCall::open(ctx, &input_data.body)?;

    let network_keys = crate::app::APP_CTX
        .secure
        .network_key_ids()
        .into_iter()
        .map(|id| NetworkKeyHttpModel { id })
        .collect();

    HttpOutput::as_json(NetworkKeysHttpModel { network_keys })
        .encode(&key)
        .into_ok_result(false)
}

#[derive(Serialize)]
struct NetworkKeysHttpModel {
    network_keys: Vec<NetworkKeyHttpModel>,
}
