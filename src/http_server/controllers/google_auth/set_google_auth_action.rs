use my_http_server::{macros::http_route, HttpContext, HttpFailResult, HttpOkResult, HttpOutput};

use super::{
    parse_call, store_refusal, EncryptedCall, EncryptedJsonHttpInput, GoogleAuthHttpModel,
};

#[http_route(
    method: "POST",
    route: "/api/google-auth/v1/set",
    summary: "Set a way to sign in with Google",
    description: "Encrypted with a network key (Content-Encoding: aes128gcm), and answered encrypted with the same key. Body: JSON `{\"id\": \"jetdev\", \"client_id\": \"....apps.googleusercontent.com\", \"client_secret\": \"...\", \"emails\": [\"ivan@gmail.com\"], \"domains\": [\"company.com\"], \"same_ip_session_expiration\": 10080, \"other_ip_session_expiration\": 1440, \"whitelist\": [{\"email\": \"ivan@gmail.com\", \"ip\": \"203.0.113.5\"}]}`. An endpoint names it with `google_auth: jetdev`: whoever comes to its MCP servers and web applications signs in with Google, and they are told who it is by `X-Forwarded-User`. `client_id` and `client_secret` are of an OAuth client of Google whose redirect URIs have `https://<host>/authorized` of every such endpoint; `client_secret` left out - the one which is kept for this `client_id` stays. `emails` are the accounts which are let in, `domains` - the domains all the accounts of are. Both expirations are in minutes: from an address a person has signed in from they are let in for `same_ip_session_expiration` after their last sign-in there, from any other one - for `other_ip_session_expiration` after the session was issued; `0` - not at all. Whoever comes from an address of `whitelist` is let in as its `email` with no sign-in; the addresses of Anthropic, which claude.ai comes from, are refused there. It is kept in the secure store under `id`, in place of what there was, and works from the next request on; the sessions of who is not let in any more are over. The answer is what is kept, without the secret.",
    controller: "GoogleAuth",
    input_data: EncryptedJsonHttpInput,
    result:[
        {status_code: 200, description: "Set: what is kept, without the secret, encrypted"},
        {status_code: 400, description: "The body opens with no key, is not the JSON above, a field can not work, or there is no client_secret and none is kept"},
        {status_code: 409, description: "The settings have a block with this id in `g_auth`"},
        {status_code: 415, description: "The body did not come encrypted - or the proxy has no network keys yet"},
        {status_code: 503, description: "The proxy is not initialized"},
        {status_code: 500, description: "The secure store can not be written"},
    ]
)]
pub struct SetGoogleAuthAction;

async fn handle_request(
    _action: &SetGoogleAuthAction,
    input_data: EncryptedJsonHttpInput,
    ctx: &HttpContext,
) -> Result<HttpOkResult, HttpFailResult> {
    let EncryptedCall { key, content, .. } = EncryptedCall::open(ctx, &input_data.body)?;

    let input: crate::secure::GoogleAuthInput = parse_call(
        content,
        "{\"id\": \"...\", \"client_id\": \"...\", \"client_secret\": \"...\", \"emails\": [...], \"domains\": [...], \"same_ip_session_expiration\": 10080, \"other_ip_session_expiration\": 1440, \"whitelist\": [{\"email\": \"...\", \"ip\": \"...\"}]}",
    )?;

    let google_auth = crate::scripts::set_google_auth(input)
        .await
        .map_err(store_refusal)?;

    println!(
        "Secure store: google_auth '{}' is set over the encrypted API",
        google_auth.id
    );

    HttpOutput::as_json(GoogleAuthHttpModel::new(google_auth))
        .encode(&key)
        .into_ok_result(false)
}
