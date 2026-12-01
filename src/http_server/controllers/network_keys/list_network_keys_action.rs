use my_http_server::{macros::http_route, HttpContext, HttpFailResult, HttpOkResult, HttpOutput};
use serde::Serialize;

use super::{key_of_encrypted_request, EncryptedJsonHttpInput};

#[http_route(
    method: "POST",
    route: "/api/network-keys/v1/list",
    summary: "The network keys of the pool of the secure store",
    description: "Encrypted with a default network key (Content-Encoding: aes128gcm), and answered encrypted with the same key. The body is any JSON - `{}` - since an empty body carries no encryption. The answer is `{\"network_keys\": [{\"id\", \"default\"}]}`, by the ids in order: `default` - given with `/api/initialize`. Never the keys.",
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
    _input_data: EncryptedJsonHttpInput,
    ctx: &HttpContext,
) -> Result<HttpOkResult, HttpFailResult> {
    let key = key_of_encrypted_request(ctx)?;

    let network_keys = crate::app::APP_CTX
        .secure
        .network_key_list()
        .into_iter()
        .map(|(id, is_default)| ListedNetworkKeyHttpModel {
            id,
            default: is_default,
        })
        .collect();

    HttpOutput::as_json(NetworkKeysHttpModel { network_keys })
        .encode(&key)
        .into_ok_result(false)
}

#[derive(Serialize)]
struct NetworkKeysHttpModel {
    network_keys: Vec<ListedNetworkKeyHttpModel>,
}

/// A key of the pool as the list tells of it: its id, and whether it is a default key - never the
/// key.
#[derive(Serialize)]
struct ListedNetworkKeyHttpModel {
    id: String,
    default: bool,
}
