use std::collections::HashMap;

use sha2::{Digest, Sha256};

use super::{
    google_sign_in,
    pages::{self, ANSWER_ALLOW, ANSWER_CANCEL, ANSWER_FIELD},
    CodeGrant, OwnPathContext, CLAUDE_AUTH_PATHS,
};
use crate::oauth::{
    base64_url_encode, constant_time_eq, method_not_allowed, percent_encode, ClientAnswer,
    CodeRequest, McpClient, OAuthHttpResponse, OAuthMethod, OAuthRefusal, ERROR_ACCESS_DENIED,
    ERROR_INVALID_TARGET,
};

/// The field of the page which shows that the answer was given on it.
const PAGE_FIELD: &str = "page";

/// `/claude/auth`: an MCP client has sent the browser here to be let in as its person. Whoever has
/// not signed in at this address goes to Google first, and gets back to this very request; then the
/// person is asked, and the answer goes to the client.
pub(super) fn claude_auth(context: &OwnPathContext<'_>) -> OAuthHttpResponse {
    let request = context.request;

    if request.method == OAuthMethod::Other {
        return method_not_allowed("GET, POST");
    }

    let parameters = request.parameters();

    let access = match AccessRequest::read(context, &parameters) {
        Ok(access) => access,
        Err(response) => return response,
    };

    let this_request = access.as_path();

    let Some(browser) = context.browser() else {
        return if request.method == OAuthMethod::Get {
            google_sign_in::send_to_google(context, &this_request, false)
        } else {
            // The session was over while the page was open.
            OAuthHttpResponse::redirect(format!("{}{this_request}", request.base_url))
        };
    };

    let email = browser.session.email.as_str();
    let page_token = page_token(browser.cookie);

    let answer = (request.method == OAuthMethod::Post
        && constant_time_eq(
            get(&parameters, PAGE_FIELD).as_bytes(),
            page_token.as_bytes(),
        ))
    .then(|| get(&parameters, ANSWER_FIELD));

    match answer {
        Some(ANSWER_ALLOW) => {
            let code = context.sessions.codes.issue(CodeGrant {
                google_auth: context.google_auth.id.clone(),
                email: browser.session.email.clone(),
                client: access.client,
                redirect_uri: access.answer.redirect_uri.to_string(),
                code_challenge: access.code_challenge.to_string(),
                resource: access.opens.clone(),
                signed_in: browser.signed_in,
            });

            context.log(format!("{email} lets {} in", access.client.name));

            access.answer.with_code(&code)
        }
        Some(ANSWER_CANCEL) => access.answer.with_error(&OAuthRefusal {
            error: ERROR_ACCESS_DENIED,
            description: "The person did not let the client in",
        }),
        _ => {
            let mut fields = access.parameters();
            fields.push((PAGE_FIELD, &page_token));

            pages::consent(&pages::Consent {
                client: access.client,
                email,
                resource: access.resource,
                redirect_uri: access.answer.redirect_uri,
                return_to: &this_request,
                action: CLAUDE_AUTH_PATHS.authorize,
                fields: &fields,
            })
        }
    }
}

/// What an MCP client asks for, with everything in it checked.
struct AccessRequest<'s> {
    client: &'static McpClient,
    answer: ClientAnswer<'s>,
    code_challenge: &'s str,
    /// As the client wrote it.
    resource: Option<&'s str>,
    /// What its token will open.
    opens: String,
}

impl<'s> AccessRequest<'s> {
    /// `Err`: what is wrong is said to the client - unless it is the client itself, or the address
    /// it is answered at: then the browser is sent nowhere, and the person is told.
    fn read(
        context: &'s OwnPathContext<'_>,
        parameters: &'s HashMap<String, String>,
    ) -> Result<Self, OAuthHttpResponse> {
        let base_url = context.request.base_url.as_str();

        let Some(client) = McpClient::find(get(parameters, "client_id")) else {
            return Err(pages::not_a_client(
                "The client which has sent you here is not one of those which are let in: its client_id is not known.",
            ));
        };

        let redirect_uri = get(parameters, "redirect_uri");

        if !client.is_its_address(redirect_uri) {
            return Err(pages::not_a_client(&format!(
                "The answer was to go to an address which is not one of {}: its redirect_uri is not known.",
                client.name
            )));
        }

        let answer = ClientAnswer {
            redirect_uri,
            state: ClientAnswer::state_of(parameters),
            issuer: Some(base_url),
        };

        let CodeRequest {
            code_challenge,
            resource,
        } = match CodeRequest::read(parameters, base_url) {
            Ok(request) => request,
            Err(refusal) => return Err(answer.with_error(&refusal)),
        };

        let Some(opens) = context.what_opens(resource) else {
            return Err(answer.with_error(&OAuthRefusal {
                error: ERROR_INVALID_TARGET,
                description: "There is no MCP server at this resource",
            }));
        };

        Ok(Self {
            client,
            answer,
            code_challenge,
            resource,
            opens,
        })
    }

    fn parameters(&self) -> Vec<(&'static str, &str)> {
        let mut result = vec![
            ("response_type", "code"),
            ("client_id", self.client.client_id),
            ("redirect_uri", self.answer.redirect_uri),
            ("code_challenge", self.code_challenge),
            ("code_challenge_method", "S256"),
        ];

        result.extend(self.answer.state.map(|state| ("state", state)));
        result.extend(self.resource.map(|resource| ("resource", resource)));
        result
    }

    /// The same request once more: its path with the query string.
    fn as_path(&self) -> String {
        let query: Vec<String> = self
            .parameters()
            .into_iter()
            .map(|(name, value)| format!("{name}={}", percent_encode(value)))
            .collect();

        format!("{}?{}", CLAUDE_AUTH_PATHS.authorize, query.join("&"))
    }
}

/// Another site can make a browser send a form with the session of its person, but can not read
/// what is on the page: the form of the page has this in it.
fn page_token(session_cookie: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(b"the page of /claude/auth\0");
    hash.update(session_cookie.as_bytes());

    base64_url_encode(&hash.finalize()[..])
}

fn get<'s>(parameters: &'s HashMap<String, String>, name: &str) -> &'s str {
    parameters.get(name).map(String::as_str).unwrap_or_default()
}
