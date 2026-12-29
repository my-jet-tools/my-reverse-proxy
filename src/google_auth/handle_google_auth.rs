use crate::{configurations::HttpEndpointInfo, types::*};

use super::*;

/// Who a request to `endpoint` is of, by its sign-in through the `g_auth` block `g_auth_id` - or the
/// page it is answered with.
pub async fn handle_google_auth(
    req: &impl HttpRequestReader,
    g_auth_id: &str,
    endpoint: &HttpEndpointInfo,
) -> SignInOutcome {
    let credentials = crate::app::APP_CTX
        .current_configuration
        .get(|config| config.google_auth_credentials.get(g_auth_id))
        .await;

    // Settings which name a block they do not have are not loaded. But a connection may outlive
    // the settings it came with.
    let Some(credentials) = credentials else {
        return SignInOutcome::Page(SignInPage::failed(req, "it is not configured any more"));
    };

    // The pages of these sites call the endpoint with what the browser holds for it.
    let has_other_sites = !endpoint.allowed_origins.as_written().is_empty();

    let path = req.get_path();

    if path.eq_ignore_ascii_case(LOGOUT_PATH) {
        return SignInOutcome::Page(SignInPage::signed_out(req, has_other_sites));
    }

    let signed_in = req
        .get_authorization_token()
        .and_then(|token| token::resolve(g_auth_id, token));

    if !path.eq_ignore_ascii_case(AUTHORIZED_PATH) {
        return match signed_in {
            Some(email) if credentials.domain_is_allowed(&email) => SignInOutcome::SignedIn(email),
            Some(_) => SignInOutcome::NotAllowed,
            None => SignInOutcome::Page(SignInPage::sign_in(req, &credentials)),
        };
    }

    if let Some(email) = signed_in {
        return if credentials.domain_is_allowed(&email) {
            SignInOutcome::Page(SignInPage::signed_in(req, &email))
        } else {
            SignInOutcome::NotAllowed
        };
    }

    // Google sends the browser back without a code when the sign-in was called off there.
    let Some(code) = req.get_query_string_param("code") else {
        return SignInOutcome::Page(SignInPage::sign_in(req, &credentials));
    };

    let client = GoogleClient {
        client_id: &credentials.client_id,
        client_secret: &credentials.client_secret,
    };

    let page = match resolve_email(&client, code.as_str(), redirect_url(req)).await {
        Ok(email) if credentials.domain_is_allowed(&email) => SignInPage::signed_in(req, &email)
            .with_cookie(sign_in_cookie(g_auth_id, email.as_str(), has_other_sites)),
        Ok(_) => SignInPage::domain_not_allowed(req, has_other_sites),
        Err(reason) => {
            if endpoint.debug {
                println!("A sign-in through `{g_auth_id}` failed: {reason}");
            }

            SignInPage::failed(req, &reason)
        }
    };

    SignInOutcome::Page(page)
}
