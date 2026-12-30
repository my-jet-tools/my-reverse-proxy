use super::{
    not_available_to_a_client, own_cookie, pages, who_is, Credential, GoogleSessions, Visitor,
    SESSION_COOKIE_NAME,
};
use crate::{
    configurations::{HttpEndpointInfo, IpListUsers},
    oauth::{
        bearer_challenge, bearer_token, build_resource_metadata_url, normalize_resource_path,
        now_unix_seconds, OAuthHttpResponse, MCP_SCOPE,
    },
    secure::GoogleAuth,
    types::{ConnectionIp, Email, HttpRequestReader},
};

/// A request on its way to a location.
pub struct RequestToCheck<'s, TRequest> {
    pub endpoint: &'s HttpEndpointInfo,
    pub connection_ip: &'s ConnectionIp,
    pub method: &'s str,
    /// Its `Authorization`.
    pub authorization: Option<&'s str>,
    pub request: &'s TRequest,
}

/// Whose a request is.
pub enum CheckedRequest {
    /// It goes on, as of this person.
    Of(Email),
    /// It does not, and is answered with this: how to sign in.
    Answered(OAuthHttpResponse),
}

/// Whose `request` is, on an endpoint whose `google_auth:` names `google_auth_id` of the encrypted
/// API. An MCP server is asked by its clients with an access token, everything else by browsers
/// with a cookie; neither is taken in the place of the other.
pub fn check_request<TRequest: HttpRequestReader>(
    google_auth_id: &str,
    request: &RequestToCheck<'_, TRequest>,
) -> CheckedRequest {
    let app = &crate::app::APP_CTX;

    check(
        &app.secure.google_sessions,
        app.secure.google_auths.get(google_auth_id).as_deref(),
        &app.ip_list_users,
        request,
        now_unix_seconds(),
    )
}

fn check<TRequest: HttpRequestReader>(
    sessions: &GoogleSessions,
    google_auth: Option<&GoogleAuth>,
    ip_list_users: &IpListUsers,
    request: &RequestToCheck<'_, TRequest>,
    now: i64,
) -> CheckedRequest {
    let path = request.request.get_path();

    let result = match request.endpoint.mcp_location(path) {
        Some(location) => check_mcp(
            sessions,
            google_auth,
            ip_list_users,
            request,
            &location.path,
            now,
        ),
        None => check_web(sessions, google_auth, ip_list_users, request, now),
    };

    match result {
        Ok(email) => CheckedRequest::Of(email),
        Err(response) => CheckedRequest::Answered(response),
    }
}

/// `location_path`: of the MCP server.
fn check_mcp<TRequest: HttpRequestReader>(
    sessions: &GoogleSessions,
    google_auth: Option<&GoogleAuth>,
    ip_list_users: &IpListUsers,
    request: &RequestToCheck<'_, TRequest>,
    location_path: &str,
    now: i64,
) -> Result<Email, OAuthHttpResponse> {
    let google_auth = google_auth.ok_or_else(not_available_to_a_client)?;

    let base_url = request.endpoint.base_url(request.request.get_host());
    let resource_path = normalize_resource_path(location_path);

    let credential = bearer_token(request.authorization).map(|token| Credential::AccessToken {
        token,
        base_url: &base_url,
        resource_path: &resource_path,
    });

    let is_over = match who_is(
        sessions,
        google_auth,
        ip_list_users,
        credential,
        request.connection_ip.get_ip_addr(),
        now,
    ) {
        Visitor::Person(email) => return Ok(email),
        Visitor::Unknown => false,
        Visitor::SessionIsOver => true,
    };

    // Letter by letter as the client has it: the document there names it so, and Claude Code goes
    // no further when the two are not the same.
    let path = request.request.get_path();
    let path = if is_plain_path(path) {
        path
    } else {
        &resource_path
    };

    Err(bearer_challenge(
        &build_resource_metadata_url(&base_url, path),
        Some(MCP_SCOPE),
        is_over.then_some("The session is over: sign in again"),
    ))
}

fn check_web<TRequest: HttpRequestReader>(
    sessions: &GoogleSessions,
    google_auth: Option<&GoogleAuth>,
    ip_list_users: &IpListUsers,
    request: &RequestToCheck<'_, TRequest>,
    now: i64,
) -> Result<Email, OAuthHttpResponse> {
    let google_auth = google_auth.ok_or_else(pages::not_available)?;

    let is_over = match who_is(
        sessions,
        google_auth,
        ip_list_users,
        own_cookie(request.request, SESSION_COOKIE_NAME).map(Credential::Cookie),
        request.connection_ip.get_ip_addr(),
        now,
    ) {
        Visitor::Person(email) => return Ok(email),
        Visitor::Unknown => false,
        Visitor::SessionIsOver => true,
    };

    // A form is not sent again: the browser gets to the first page.
    let return_to = match request.method {
        "GET" | "HEAD" => request.request.get_path_and_query().unwrap_or("/"),
        _ => "/",
    };

    Err(pages::not_signed_in(return_to, is_over))
}

/// It goes into a header, inside of quotes.
fn is_plain_path(path: &str) -> bool {
    path.bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@%/".contains(&byte))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::{
        google_sessions::{test_site::*, NewSession, SessionHolder},
        secure::StoredGoogleAuth,
    };

    const IVAN: &str = "ivan@example.com";

    /// The head of a request, as the hyper path has it.
    fn head(path: &str, cookie: Option<&str>) -> hyper::http::request::Parts {
        let mut request = hyper::Request::builder()
            .uri(path)
            .header("host", "mcp.example.com");

        if let Some(cookie) = cookie {
            request = request.header("cookie", cookie);
        }

        request.body(()).unwrap().into_parts().0
    }

    struct Site {
        endpoint: HttpEndpointInfo,
        sessions: Arc<GoogleSessions>,
        google_auth: GoogleAuth,
        ip_list_users: IpListUsers,
    }

    #[derive(Clone, Copy)]
    struct Asked<'s> {
        method: &'s str,
        path: &'s str,
        cookie: Option<&'s str>,
        authorization: Option<&'s str>,
        ip: &'s str,
        now: i64,
    }

    impl<'s> Asked<'s> {
        fn get(path: &'s str) -> Self {
            Self {
                method: "GET",
                path,
                cookie: None,
                authorization: None,
                ip: HOME,
                now: NOW,
            }
        }
    }

    impl Site {
        async fn new() -> Self {
            let TestSite {
                endpoint,
                sessions,
                google_auth,
                ..
            } = TestSite::new().await;

            Self {
                endpoint,
                sessions,
                google_auth,
                ip_list_users: IpListUsers::new(),
            }
        }

        async fn issue(&self, holder: SessionHolder) -> String {
            self.sessions
                .issue(
                    NewSession {
                        google_auth: "office",
                        email: &Email::new(IVAN.to_string()),
                        holder,
                        signed_in: NOW,
                        ip: HOME.parse().ok(),
                        instead_of: None,
                    },
                    NOW,
                )
                .await
        }

        fn ask(&self, asked: Asked) -> Result<String, OAuthHttpResponse> {
            self.ask_with(Some(&self.google_auth), asked)
        }

        fn ask_with(
            &self,
            google_auth: Option<&GoogleAuth>,
            asked: Asked,
        ) -> Result<String, OAuthHttpResponse> {
            let checked = check(
                &self.sessions,
                google_auth,
                &self.ip_list_users,
                &RequestToCheck {
                    endpoint: &self.endpoint,
                    connection_ip: &ConnectionIp::Tcp(format!("{}:1", asked.ip).parse().unwrap()),
                    method: asked.method,
                    authorization: asked.authorization,
                    request: &head(asked.path, asked.cookie),
                },
                asked.now,
            );

            match checked {
                CheckedRequest::Of(email) => Ok(email.as_str().to_string()),
                CheckedRequest::Answered(response) => Err(response),
            }
        }
    }

    fn mcp_client() -> SessionHolder {
        SessionHolder::McpClient {
            client_id: "client".to_string(),
            resource: format!("{BASE_URL}/jetdev"),
        }
    }

    #[tokio::test]
    async fn an_mcp_client_is_told_where_to_sign_in() {
        let site = Site::new().await;

        for (path, document) in [
            ("/jetdev", "/jetdev"),
            // Letter by letter as the client has it.
            ("/JetDev/v1/", "/JetDev/v1/"),
            ("/jetdev?a=1", "/jetdev"),
            // What would end the quotes of the header.
            ("/jetdev/%22", "/jetdev/%22"),
        ] {
            for method in ["GET", "POST"] {
                let answer = site
                    .ask(Asked {
                        method,
                        ..Asked::get(path)
                    })
                    .unwrap_err();

                assert_eq!(answer.status_code, 401, "{path}");
                assert_eq!(
                    header_of(&answer, "www-authenticate"),
                    Some(
                        format!(
                            "Bearer resource_metadata=\"https://mcp.example.com/.well-known/oauth-protected-resource{document}\", scope=\"mcp\""
                        )
                        .as_str()
                    ),
                    "{path}"
                );
                assert_eq!(json_of(&answer)["error"], "invalid_token");
            }
        }

        assert!(is_plain_path("/a/B-9._~!$&'()*+,;=:@%20"));
        assert!(!is_plain_path("/a\"b"));
        assert!(!is_plain_path("/a\\b"));
    }

    #[tokio::test]
    async fn a_token_opens_the_mcp_server_it_is_for() {
        let site = Site::new().await;
        let token = format!("Bearer {}", site.issue(mcp_client()).await);

        let asked = Asked {
            method: "POST",
            authorization: Some(&token),
            ..Asked::get("/jetdev/messages")
        };
        assert_eq!(site.ask(asked).ok().as_deref(), Some(IVAN));

        for (asked, path) in [
            (
                Asked {
                    path: "/other",
                    ..asked
                },
                "/other",
            ),
            (
                Asked {
                    authorization: Some("Bearer mrp_unknown"),
                    ..asked
                },
                "/jetdev/messages",
            ),
            // The time is out: here, and anywhere else sooner.
            (
                Asked {
                    now: NOW + 7 * DAY,
                    ..asked
                },
                "/jetdev/messages",
            ),
            (
                Asked {
                    now: NOW + DAY,
                    ip: ELSEWHERE,
                    ..asked
                },
                "/jetdev/messages",
            ),
        ] {
            let answer = site.ask(asked).unwrap_err();

            assert_eq!(answer.status_code, 401);
            assert_eq!(
                header_of(&answer, "www-authenticate"),
                Some(
                    format!(
                        "Bearer resource_metadata=\"https://mcp.example.com/.well-known/oauth-protected-resource{path}\", scope=\"mcp\", error=\"invalid_token\", error_description=\"The session is over: sign in again\""
                    )
                    .as_str()
                )
            );
        }
    }

    #[tokio::test]
    async fn a_browser_is_shown_how_to_sign_in_and_gets_back() {
        let site = Site::new().await;
        let cookie = format!(
            "{SESSION_COOKIE_NAME}={}",
            site.issue(SessionHolder::Browser).await
        );

        let signed_in = Asked {
            cookie: Some(&cookie),
            ..Asked::get("/report?day=1&by=me")
        };
        assert_eq!(site.ask(signed_in).ok().as_deref(), Some(IVAN));

        for (asked, title, return_to) in [
            (
                Asked::get("/report?day=1&by=me"),
                "Sign in to continue",
                "%2Freport%3Fday%3D1%26by%3Dme",
            ),
            (
                Asked {
                    now: NOW + 7 * DAY,
                    ..signed_in
                },
                "Your session is over",
                "%2Freport%3Fday%3D1%26by%3Dme",
            ),
            // The form is gone.
            (
                Asked {
                    method: "POST",
                    ..Asked::get("/report?day=1")
                },
                "Sign in to continue",
                "%2F",
            ),
        ] {
            let answer = site.ask(asked).unwrap_err();
            let page = text_of(&answer);

            assert_eq!(answer.status_code, 200);
            assert!(page.contains(&format!("<h1>{title}</h1>")), "{page}");
            assert!(
                page.contains(&format!("href=\"/authorized?return_to={return_to}\"")),
                "{page}"
            );
        }
    }

    /// The token of an MCP client got into a browser, the cookie of a browser into an MCP client:
    /// neither lets anybody in there.
    #[tokio::test]
    async fn a_cookie_is_no_token_and_a_token_is_no_cookie() {
        let site = Site::new().await;
        let cookie = site.issue(SessionHolder::Browser).await;
        let token = site.issue(mcp_client()).await;

        for asked in [
            Asked {
                cookie: Some(&format!("{SESSION_COOKIE_NAME}={cookie}")),
                ..Asked::get("/jetdev")
            },
            Asked {
                authorization: Some(&format!("Bearer {cookie}")),
                ..Asked::get("/jetdev")
            },
            Asked {
                cookie: Some(&format!("{SESSION_COOKIE_NAME}={token}")),
                ..Asked::get("/")
            },
            Asked {
                authorization: Some(&format!("Bearer {token}")),
                ..Asked::get("/")
            },
        ] {
            assert!(site.ask(asked).is_err());
        }
    }

    #[tokio::test]
    async fn an_address_of_the_whitelist_is_let_in_everywhere() {
        let site = Site::new().await;

        for path in ["/", "/report", "/jetdev", "/other"] {
            let asked = Asked {
                ip: OFFICE,
                now: NOW + 100 * DAY,
                ..Asked::get(path)
            };

            assert_eq!(
                site.ask(asked).ok().as_deref(),
                Some("petr@example.com"),
                "{path}"
            );
        }
    }

    #[tokio::test]
    async fn an_address_an_ip_list_gives_to_a_user_is_let_in_everywhere() {
        let site = Site::new().await;
        site.ip_list_users
            .add_for_tests("vpn", &["198.51.100.9:anna@example.com"]);

        let with_list = GoogleAuth::of_stored(&StoredGoogleAuth {
            id: "office".to_string(),
            emails: vec![IVAN.to_string()],
            same_ip_session_expiration: 10080,
            ip_white_list: Some("vpn".to_string()),
            ..Default::default()
        })
        .unwrap();

        for path in ["/", "/report", "/jetdev", "/other"] {
            let asked = Asked {
                ip: "198.51.100.9",
                ..Asked::get(path)
            };

            assert_eq!(
                site.ask_with(Some(&with_list), asked).ok().as_deref(),
                Some("anna@example.com"),
                "{path}"
            );
            assert!(site.ask(asked).is_err(), "{path}");
        }
    }

    /// Not a `401`: every client would take its token for a bad one, and ask its person to sign in.
    #[tokio::test]
    async fn nobody_is_let_in_and_nobody_is_sent_to_sign_in_before_it_is_known_how() {
        let site = Site::new().await;
        let token = format!("Bearer {}", site.issue(mcp_client()).await);

        for (asked, content_type) in [
            (
                Asked {
                    authorization: Some(&token),
                    ..Asked::get("/jetdev")
                },
                "application/json",
            ),
            (
                Asked {
                    ip: OFFICE,
                    ..Asked::get("/")
                },
                "text/html; charset=UTF-8",
            ),
        ] {
            let answer = site.ask_with(None, asked).unwrap_err();

            assert_eq!(answer.status_code, 503);
            assert_eq!(answer.content_type, content_type);
            assert_eq!(header_of(&answer, "retry-after"), Some("30"));
            assert_eq!(header_of(&answer, "www-authenticate"), None);
        }
    }

    #[tokio::test]
    async fn a_session_is_of_the_way_it_was_made_by() {
        let site = Site::new().await;
        let token = format!("Bearer {}", site.issue(mcp_client()).await);

        let another = GoogleAuth::of_stored(&StoredGoogleAuth {
            id: "another".to_string(),
            emails: vec![IVAN.to_string()],
            same_ip_session_expiration: 10080,
            ..Default::default()
        })
        .unwrap();

        let asked = Asked {
            authorization: Some(&token),
            ..Asked::get("/jetdev")
        };
        assert!(site.ask(asked).is_ok());
        assert!(site.ask_with(Some(&another), asked).is_err());
    }
}
