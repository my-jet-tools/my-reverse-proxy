use my_http_server::{macros::http_route, HttpContext, HttpFailResult, HttpOkResult, HttpOutput};
use serde::{Deserialize, Serialize};

use super::{parse_call, store_refusal, EncryptedCall, EncryptedJsonHttpInput};

#[http_route(
    method: "POST",
    route: "/api/google-auth/v1/delete",
    summary: "Remove a way to sign in with Google",
    description: "Encrypted with a network key (Content-Encoding: aes128gcm), and answered encrypted with the same key. Body: JSON `{\"id\": \"jetdev\"}`. It is removed from the secure store, and all its sessions are over: an endpoint which names it answers 503 until it is set again. The answer is `{\"id\", \"deleted\"}`: `false` when there was no such one.",
    controller: "GoogleAuth",
    input_data: EncryptedJsonHttpInput,
    result:[
        {status_code: 200, description: "`{\"id\", \"deleted\"}`, encrypted"},
        {status_code: 400, description: "The body opens with no key, or is not the JSON above"},
        {status_code: 415, description: "The body did not come encrypted - or the proxy has no network keys yet"},
        {status_code: 503, description: "The proxy is not initialized"},
        {status_code: 500, description: "The secure store can not be written"},
    ]
)]
pub struct DeleteGoogleAuthAction;

async fn handle_request(
    _action: &DeleteGoogleAuthAction,
    input_data: EncryptedJsonHttpInput,
    ctx: &HttpContext,
) -> Result<HttpOkResult, HttpFailResult> {
    let EncryptedCall { key, content, .. } = EncryptedCall::open(ctx, &input_data.body)?;

    let call: DeleteGoogleAuthCall = parse_call(content, "{\"id\": \"...\"}")?;
    let id = call.id.trim();

    let deleted = crate::scripts::delete_google_auth(id)
        .await
        .map_err(store_refusal)?;

    if deleted {
        println!("Secure store: google_auth '{id}' is removed over the encrypted API");
    }

    HttpOutput::as_json(DeletedGoogleAuthHttpModel {
        id: id.to_string(),
        deleted,
    })
    .encode(&key)
    .into_ok_result(false)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeleteGoogleAuthCall {
    id: String,
}

#[derive(Serialize)]
struct DeletedGoogleAuthHttpModel {
    id: String,
    deleted: bool,
}
