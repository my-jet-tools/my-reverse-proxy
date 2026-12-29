use std::collections::HashMap;

use super::{
    path_on_endpoint, percent_encode, OAuthHttpResponse, ERROR_INVALID_REQUEST,
    ERROR_INVALID_TARGET, ERROR_UNSUPPORTED_RESPONSE_TYPE,
};

/// What a client asks for when it sends the browser to the authorization
/// endpoint. Who the client is, and whether it may be answered at the address it
/// gives, is settled before: each of the two servers knows its clients its own way.
pub struct CodeRequest<'s> {
    pub code_challenge: &'s str,
    /// The RFC 8707 `resource`: a URL on this endpoint. `None`: the client named
    /// none.
    pub resource: Option<&'s str>,
}

/// Why a request of a client is refused, as the client is told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthRefusal {
    pub error: &'static str,
    pub description: &'static str,
}

impl<'s> CodeRequest<'s> {
    /// `base_url`: scheme and host of the endpoint the request came to.
    pub fn read(
        parameters: &'s HashMap<String, String>,
        base_url: &str,
    ) -> Result<Self, OAuthRefusal> {
        let get = |name: &str| {
            parameters
                .get(name)
                .map(String::as_str)
                .filter(|value| !value.is_empty())
        };

        if get("response_type") != Some("code") {
            return Err(OAuthRefusal {
                error: ERROR_UNSUPPORTED_RESPONSE_TYPE,
                description: "Only the authorization code flow is supported",
            });
        }

        let Some(code_challenge) = get("code_challenge") else {
            return Err(OAuthRefusal {
                error: ERROR_INVALID_REQUEST,
                description: "code_challenge is required — this server requires PKCE with S256",
            });
        };

        // An absent method is treated as S256 rather than as the RFC 7636 default of
        // `plain`: `plain` is not accepted at the token endpoint either way, so a
        // client that genuinely meant it still fails there, and a client that meant
        // S256 but omitted the field is not turned away for a formality.
        let is_s256 = parameters
            .get("code_challenge_method")
            .is_none_or(|method| method.eq_ignore_ascii_case("S256"));

        if !is_s256 {
            return Err(OAuthRefusal {
                error: ERROR_INVALID_REQUEST,
                description: "Only the S256 code_challenge_method is supported",
            });
        }

        let resource = get("resource");

        // RFC 8707: a resource that is not on this server can not be granted.
        if resource.is_some_and(|resource| path_on_endpoint(base_url, resource).is_none()) {
            return Err(OAuthRefusal {
                error: ERROR_INVALID_TARGET,
                description: "The requested resource is not served by this authorization server",
            });
        }

        Ok(Self {
            code_challenge,
            resource,
        })
    }
}

/// How an authorization request is answered: the browser is sent back to the
/// client. The address is one of the client's own — never made of one before that
/// is checked.
pub struct ClientAnswer<'s> {
    pub redirect_uri: &'s str,
    /// Goes back as it came: the client knows by it that the answer is to its own
    /// request.
    pub state: Option<&'s str>,
    /// `iss` of RFC 9207: who answers. `None`: the metadata does not promise it.
    pub issuer: Option<&'s str>,
}

impl<'s> ClientAnswer<'s> {
    pub fn state_of(parameters: &'s HashMap<String, String>) -> Option<&'s str> {
        parameters
            .get("state")
            .map(String::as_str)
            .filter(|state| !state.is_empty())
    }

    pub fn with_code(&self, code: &str) -> OAuthHttpResponse {
        self.redirect(&[("code", code)])
    }

    pub fn with_error(&self, refusal: &OAuthRefusal) -> OAuthHttpResponse {
        self.redirect(&[
            ("error", refusal.error),
            ("error_description", refusal.description),
        ])
    }

    fn redirect(&self, answer: &[(&str, &str)]) -> OAuthHttpResponse {
        let mut url = self.redirect_uri.to_string();

        // Any parameters the client already put there stay — RFC 6749 requires them
        // to survive.
        let mut separator = if url.contains('?') { '&' } else { '?' };

        let state = self.state.map(|state| ("state", state));
        let issuer = self.issuer.map(|issuer| ("iss", issuer));

        for (name, value) in answer.iter().copied().chain(state).chain(issuer) {
            url.push(separator);
            url.push_str(name);
            url.push('=');
            url.push_str(&percent_encode(value));
            separator = '&';
        }

        OAuthHttpResponse::redirect(url)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oauth::{parse_form_urlencoded, OAuthHeader};

    const BASE_URL: &str = "https://mcp.example.com";
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    fn error_of(query: &str) -> &'static str {
        match CodeRequest::read(&parse_form_urlencoded(query), BASE_URL) {
            Ok(_) => panic!("{query} is taken"),
            Err(refusal) => refusal.error,
        }
    }

    #[test]
    fn a_request_says_what_the_code_is_for() {
        let parameters = parse_form_urlencoded(&format!(
            "response_type=code&code_challenge={CHALLENGE}&code_challenge_method=S256&resource=https%3A%2F%2Fmcp.example.com%2Fjetdev"
        ));
        let request = CodeRequest::read(&parameters, BASE_URL).ok().unwrap();

        assert_eq!(request.code_challenge, CHALLENGE);
        assert_eq!(request.resource, Some("https://mcp.example.com/jetdev"));

        let parameters = parse_form_urlencoded(&format!(
            "response_type=code&code_challenge={CHALLENGE}&resource="
        ));
        let request = CodeRequest::read(&parameters, BASE_URL).ok().unwrap();
        assert_eq!(request.resource, None);
    }

    #[test]
    fn what_this_server_does_not_do_is_refused_with_the_registered_code() {
        for (query, error) in [
            ("code_challenge=x", "unsupported_response_type"),
            ("response_type=token&code_challenge=x", "unsupported_response_type"),
            ("response_type=code", "invalid_request"),
            ("response_type=code&code_challenge=", "invalid_request"),
            (
                "response_type=code&code_challenge=x&code_challenge_method=plain",
                "invalid_request",
            ),
            (
                "response_type=code&code_challenge=x&resource=https%3A%2F%2Felsewhere.example.com%2F",
                "invalid_target",
            ),
        ] {
            assert_eq!(error_of(query), error, "{query}");
        }
    }

    fn location(response: &OAuthHttpResponse) -> &str {
        response
            .headers
            .iter()
            .find(|OAuthHeader { name, .. }| name == "Location")
            .map(|header| header.value.as_str())
            .expect("a redirect")
    }

    #[test]
    fn an_answer_goes_to_the_client_with_its_state_as_it_came() {
        for (state, encoded) in [
            ("xUBhAVFT+oXf7jW1/S==", "xUBhAVFT%2BoXf7jW1%2FS%3D%3D"),
            ("a&code=stolen", "a%26code%3Dstolen"),
            ("a#b?c", "a%23b%3Fc"),
        ] {
            let answer = ClientAnswer {
                redirect_uri: "http://localhost:52311/callback",
                state: Some(state),
                issuer: Some(BASE_URL),
            };

            assert_eq!(
                location(&answer.with_code("c0de")),
                format!("http://localhost:52311/callback?code=c0de&state={encoded}&iss=https%3A%2F%2Fmcp.example.com")
            );
        }

        let answer = ClientAnswer {
            redirect_uri: "https://claude.ai/api/mcp/auth_callback?a=1",
            state: None,
            issuer: None,
        };
        assert_eq!(
            location(&answer.with_error(&OAuthRefusal {
                error: "access_denied",
                description: "Said no",
            })),
            "https://claude.ai/api/mcp/auth_callback?a=1&error=access_denied&error_description=Said%20no"
        );
    }
}
