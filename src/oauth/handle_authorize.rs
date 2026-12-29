use std::collections::HashMap;

use super::{
    generate_consent_page, generate_error_page, is_allowed_redirect_uri, method_not_allowed,
    AuthCode, ClientAnswer, CodeRequest, ConsentPageParams, OAuthContext, OAuthHttpResponse,
    OAuthMethod, OAuthRequest,
};

/// `GET` renders the consent screen; `POST` is that screen coming back with the
/// consent password.
pub fn handle_authorize(context: &OAuthContext, request: &OAuthRequest) -> OAuthHttpResponse {
    match request.method {
        OAuthMethod::Get | OAuthMethod::Post => {}
        OAuthMethod::Other => return method_not_allowed("GET, POST"),
    }

    let parameters = request.parameters();
    let base_url = context.base_url(request.base_url);

    let validated = match validate(context, &parameters, base_url) {
        Validated::Rejected(response) => return response,
        Validated::Accepted(validated) => validated,
    };

    if request.method == OAuthMethod::Get {
        return consent_page(&validated, None);
    }

    let presented_password = parameters
        .get("consent_password")
        .map(String::as_str)
        .unwrap_or_default();

    if !context.check_consent_password(presented_password) {
        // 401 rather than 200 so the block-list sees a credential failure, and
        // the same screen comes back so the user can simply retype it.
        return consent_page(&validated, Some("Wrong consent password. Try again."))
            .into_credential_failure();
    }

    issue_code(context, &validated, base_url)
}

/// Everything `/authorize` needs once the request has been checked over, shared
/// by the GET that renders the form and the POST that acts on it — the two must
/// agree on every value or the second could widen what the first showed.
struct ValidatedAuthorizeRequest<'s> {
    client_id: &'s str,
    answer: ClientAnswer<'s>,
    code_request: CodeRequest<'s>,
    granted_scope: String,
}

enum Validated<'s> {
    Accepted(ValidatedAuthorizeRequest<'s>),
    Rejected(OAuthHttpResponse),
}

fn validate<'s>(
    context: &OAuthContext,
    parameters: &'s HashMap<String, String>,
    base_url: &str,
) -> Validated<'s> {
    let client_id = get(parameters, "client_id");
    let redirect_uri = get(parameters, "redirect_uri");

    // RFC 6749 §4.1.2.1: when the client or its redirect URI can not be trusted,
    // the error must NOT be sent to that redirect URI — otherwise the endpoint
    // becomes an open redirector that also leaks the error to an attacker.
    if !context.check_client_id(client_id) {
        return Validated::Rejected(
            OAuthHttpResponse::html(
                400,
                generate_error_page(
                    "Unknown client",
                    "The client_id is not configured on this proxy.",
                ),
            )
            .into_credential_failure(),
        );
    }

    if !is_allowed_redirect_uri(redirect_uri) {
        return Validated::Rejected(OAuthHttpResponse::html(
            400,
            generate_error_page(
                "Invalid redirect_uri",
                "This proxy only redirects to the Claude callback or to a loopback address.",
            ),
        ));
    }

    // From here the redirect URI is trusted, so failures go back to the client
    // as OAuth errors, which is what lets Claude report them properly.
    let answer = ClientAnswer {
        redirect_uri,
        state: ClientAnswer::state_of(parameters),
        issuer: None,
    };

    match CodeRequest::read(parameters, base_url) {
        Ok(code_request) => Validated::Accepted(ValidatedAuthorizeRequest {
            client_id,
            answer,
            code_request,
            granted_scope: context.granted_scope(parameters.get("scope").map(String::as_str)),
        }),
        Err(refusal) => Validated::Rejected(answer.with_error(&refusal)),
    }
}

fn consent_page(validated: &ValidatedAuthorizeRequest, error: Option<&str>) -> OAuthHttpResponse {
    let status_code = if error.is_some() { 401 } else { 200 };

    OAuthHttpResponse::html(
        status_code,
        generate_consent_page(&ConsentPageParams {
            client_id: validated.client_id,
            redirect_uri: validated.answer.redirect_uri,
            state: validated.answer.state,
            scope: &validated.granted_scope,
            code_challenge: validated.code_request.code_challenge,
            resource: validated.code_request.resource,
            error,
        }),
    )
}

/// `base_url`: the endpoint itself — what is granted to a client which asked for
/// no resource.
fn issue_code(
    context: &OAuthContext,
    validated: &ValidatedAuthorizeRequest,
    base_url: &str,
) -> OAuthHttpResponse {
    let code = context.codes.issue(AuthCode {
        redirect_uri: validated.answer.redirect_uri.to_string(),
        code_challenge: validated.code_request.code_challenge.to_string(),
        scope: validated.granted_scope.clone(),
        resource: validated
            .code_request
            .resource
            .unwrap_or(base_url)
            .to_string(),
    });

    validated.answer.with_code(&code)
}

fn get<'s>(parameters: &'s HashMap<String, String>, name: &str) -> &'s str {
    parameters.get(name).map(String::as_str).unwrap_or_default()
}
