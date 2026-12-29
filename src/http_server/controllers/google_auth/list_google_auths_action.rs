use my_http_server::{macros::http_route, HttpContext, HttpFailResult, HttpOkResult, HttpOutput};
use serde::Serialize;

use super::{EncryptedCall, EncryptedJsonHttpInput, GoogleAuthHttpModel};

#[http_route(
    method: "POST",
    route: "/api/google-auth/v1/list",
    summary: "The ways to sign in with Google of the secure store",
    description: "Encrypted with a network key (Content-Encoding: aes128gcm), and answered encrypted with the same key. The body is any JSON - `{}` - since an empty body carries no encryption. The answer is `{\"google_auth\": [...]}`, by the ids in order: each as `/api/google-auth/v1/set` was given it, without the secret. The blocks of `g_auth` of the settings are not here.",
    controller: "GoogleAuth",
    input_data: EncryptedJsonHttpInput,
    result:[
        {status_code: 200, description: "`{\"google_auth\": [...]}`, encrypted"},
        {status_code: 400, description: "The body opens with no key"},
        {status_code: 415, description: "The body did not come encrypted - or the proxy has no network keys yet"},
    ]
)]
pub struct ListGoogleAuthsAction;

async fn handle_request(
    _action: &ListGoogleAuthsAction,
    input_data: EncryptedJsonHttpInput,
    ctx: &HttpContext,
) -> Result<HttpOkResult, HttpFailResult> {
    let EncryptedCall { key, .. } = EncryptedCall::open(ctx, &input_data.body)?;

    let google_auth = crate::app::APP_CTX
        .secure
        .stored_google_auths()
        .into_iter()
        .map(GoogleAuthHttpModel::new)
        .collect();

    HttpOutput::as_json(GoogleAuthsHttpModel { google_auth })
        .encode(&key)
        .into_ok_result(false)
}

#[derive(Serialize)]
struct GoogleAuthsHttpModel {
    google_auth: Vec<GoogleAuthHttpModel>,
}
