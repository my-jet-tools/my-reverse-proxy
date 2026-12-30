//! The paths the proxy answers itself: how a person signs in, and how a client of theirs gets its
//! token.

use super::{test_site::*, SessionHolder, SIGN_IN_TAKES_SEC};
use crate::{
    oauth::{base64_url_encode, percent_encode, OAuthHttpResponse},
    secure::{GoogleAuth, StoredGoogleAuth},
};

const IVAN: &str = "ivan@example.com";

const CLAUDE_CODE: &str = "https://claude.ai/oauth/claude-code-client-metadata";
const CLAUDE: &str = "https://claude.ai/oauth/mcp-oauth-client-metadata";
const CODEX: &str = "https://chatgpt.com/oauth/codex/client.json";
const CHAT_GPT: &str = "https://chatgpt.com/oauth/client.json";

const TO_CLAUDE_CODE: &str = "http://localhost:3118/callback";
const TO_CLAUDE: &str = "https://claude.ai/api/mcp/auth_callback";
const TO_CHAT_GPT: &str = "https://chatgpt.com/connector_platform_oauth_redirect";

const JETDEV: &str = "https://mcp.example.com/jetdev";

const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

fn challenge() -> String {
    use sha2::{Digest, Sha256};
    base64_url_encode(&Sha256::digest(VERIFIER.as_bytes())[..])
}

/// `name=value&...`, encoded. A pair of `changes` takes the place of the one with its name; with an
/// empty value, the parameter is not there at all.
fn form(parameters: &[(&str, &str)], changes: &[(&str, &str)]) -> String {
    let changed = |name: &str| changes.iter().any(|(changed, _)| *changed == name);

    parameters
        .iter()
        .filter(|(name, _)| !changed(name))
        .chain(changes)
        .filter(|(_, value)| !value.is_empty())
        .map(|(name, value)| format!("{name}={}", percent_encode(value)))
        .collect::<Vec<_>>()
        .join("&")
}

/// The address Claude Code opens the browser at.
fn asks_for_access(changes: &[(&str, &str)]) -> String {
    let query = form(
        &[
            ("response_type", "code"),
            ("client_id", CLAUDE_CODE),
            ("redirect_uri", TO_CLAUDE_CODE),
            ("code_challenge", &challenge()),
            ("code_challenge_method", "S256"),
            ("state", "st&te 1"),
            ("resource", JETDEV),
            ("scope", "mcp"),
        ],
        changes,
    );

    format!("/claude/auth?{query}")
}

/// What Claude Code comes for its token with.
fn asks_for_token(code: &str, changes: &[(&str, &str)]) -> String {
    form(
        &[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("client_id", CLAUDE_CODE),
            ("code_verifier", VERIFIER),
            ("redirect_uri", TO_CLAUDE_CODE),
            ("resource", JETDEV),
        ],
        changes,
    )
}

/// A code of the client whose request `request` is: ivan has signed in and let it in.
async fn code(site: &TestSite, request: &str) -> String {
    let browser = site.sign_in(Sent::get(request), IVAN).await;
    let answer = press(site, request, &browser.cookies, "allow").await;

    parameter_of(location_of(&answer), "code")
}

/// The way to sign in of `site`, with petr alone let in.
fn without_ivan(site: &TestSite) -> GoogleAuth {
    GoogleAuth::of_stored(&StoredGoogleAuth {
        id: site.google_auth.id.clone(),
        client_id: site.google_auth.client_id.clone(),
        emails: vec!["petr@example.com".to_string()],
        same_ip_session_expiration: 60,
        ..Default::default()
    })
    .unwrap()
}

/// Presses the button `answer` on the page of `request`.
async fn press(site: &TestSite, request: &str, cookies: &str, answer: &str) -> OAuthHttpResponse {
    let page = site
        .send(Sent {
            cookies,
            ..Sent::get(request)
        })
        .await;
    assert_eq!(page.status_code, 200, "{}", text_of(&page));

    site.send(Sent {
        cookies,
        ..Sent::post("/claude/auth", &form_of(&page, answer))
    })
    .await
}

#[tokio::test]
async fn the_documents_tell_the_client_where_to_sign_in() {
    let site = TestSite::new().await;

    let answer = site
        .send(Sent::get("/.well-known/oauth-authorization-server"))
        .await;
    assert_eq!(answer.status_code, 200);
    assert_eq!(
        json_of(&answer),
        serde_json::json!({
            "issuer": "https://mcp.example.com",
            "authorization_endpoint": "https://mcp.example.com/claude/auth",
            "token_endpoint": "https://mcp.example.com/claude/auth/token",
            "registration_endpoint": "https://mcp.example.com/claude/auth/register",
            "response_types_supported": ["code"],
            "response_modes_supported": ["query"],
            "grant_types_supported": ["authorization_code"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["none"],
            "scopes_supported": ["mcp"],
            "client_id_metadata_document_supported": true,
            "authorization_response_iss_parameter_supported": true,
        })
    );

    // Letter by letter the address the client has.
    for path in ["/jetdev", "/jetdev/", "/JetDev/v1"] {
        let answer = site
            .send(Sent::get(&format!(
                "/.well-known/oauth-protected-resource{path}"
            )))
            .await;
        assert_eq!(answer.status_code, 200, "{path}");
        assert_eq!(
            json_of(&answer),
            serde_json::json!({
                "resource": format!("https://mcp.example.com{path}"),
                "authorization_servers": ["https://mcp.example.com"],
                "scopes_supported": ["mcp"],
                "bearer_methods_supported": ["header"],
            }),
            "{path}"
        );
    }

    // A web application, and nothing at all.
    for path in ["", "/", "/report"] {
        let answer = site
            .send(Sent::get(&format!(
                "/.well-known/oauth-protected-resource{path}"
            )))
            .await;
        assert_eq!(answer.status_code, 404, "{path}");
    }

    let answer = site
        .send(Sent::post("/.well-known/oauth-authorization-server", "a=b"))
        .await;
    assert_eq!(answer.status_code, 405);
}

#[tokio::test]
async fn a_person_signs_in_and_gets_to_what_was_asked_for() {
    let site = TestSite::new().await;

    let to_google = site
        .send(Sent::get("/authorized?return_to=%2Freport%3Fday%3D1"))
        .await;

    let url = location_of(&to_google);
    assert!(url.starts_with(&site.google.authorize_url()), "{url}");
    assert_eq!(
        parameter_of(url, "client_id"),
        site.google_auth.client_id.as_str()
    );
    assert_eq!(
        parameter_of(url, "redirect_uri"),
        "https://mcp.example.com/authorized"
    );
    assert!(!url.contains("prompt="), "{url}");

    let browser = site
        .sign_in(Sent::get("/authorized?return_to=%2Freport%3Fday%3D1"), IVAN)
        .await;

    assert_eq!(browser.location, "https://mcp.example.com/report?day=1");

    let (name, token) = browser.cookies.split_once('=').unwrap();
    assert_eq!(name, "__Host-mrp-session");

    let session = site.sessions.find(token).unwrap();
    assert!(session.is_of("office", IVAN));
    assert_eq!(session.holder, SessionHolder::Browser);

    // The secret goes to Google, and to nobody else.
    let requests = site.google.token_requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0]["client_secret"], "secret");
    assert_eq!(
        requests[0]["redirect_uri"],
        "https://mcp.example.com/authorized"
    );
}

#[tokio::test]
async fn the_cookie_lasts_as_long_as_a_session_may() {
    let site = TestSite::new().await;
    let to_google = site.send(Sent::get("/authorized")).await;
    let state = parameter_of(location_of(&to_google), "state");
    site.google.knows_code("code", "Ivan@Example.com", true);

    let back = site
        .send(Sent {
            cookies: &cookie_of(&to_google),
            ..Sent::get(&format!("/authorized?code=code&state={state}"))
        })
        .await;

    let cookie = header_of(&back, "set-cookie").unwrap();
    assert!(
        cookie.ends_with("; Max-Age=604800; Path=/; HttpOnly; Secure; SameSite=Lax"),
        "{cookie}"
    );
    assert_eq!(location_of(&back), "https://mcp.example.com/");

    // Google keeps the letters of an email as they were typed.
    let token = cookie_of(&back);
    let (_, token) = token.split_once('=').unwrap();
    assert!(site.sessions.find(token).unwrap().is_of("office", IVAN));
}

#[tokio::test]
async fn a_browser_is_never_sent_to_another_site() {
    let site = TestSite::new().await;

    for return_to in [
        "https://evil.example.com/",
        "//evil.example.com/",
        "/\\evil.example.com/",
        "/a\r\nSet-Cookie: x=y",
    ] {
        let path = format!("/authorized?return_to={}", percent_encode(return_to));
        let browser = site.sign_in(Sent::get(&path), IVAN).await;

        assert_eq!(browser.location, "https://mcp.example.com/", "{return_to}");
    }
}

/// Only the browser which was sent to Google comes back signed in, once and in time: nobody is
/// signed in as somebody else by a link.
#[tokio::test]
async fn a_sign_in_is_finished_by_the_browser_which_started_it() {
    let site = TestSite::new().await;
    site.google.knows_code("code", IVAN, true);

    let to_google = site.send(Sent::get("/authorized")).await;
    let state = parameter_of(location_of(&to_google), "state");
    let nonce = cookie_of(&to_google);
    let back = format!("/authorized?code=code&state={state}");

    let another = cookie_of(&site.send(Sent::get("/authorized")).await);
    assert_ne!(another, nonce);

    for (path, cookies, now) in [
        (back.as_str(), "", NOW),
        (back.as_str(), another.as_str(), NOW),
        ("/authorized?code=code", nonce.as_str(), NOW),
        ("/authorized?code=code&state=1", nonce.as_str(), NOW),
        (back.as_str(), nonce.as_str(), NOW + SIGN_IN_TAKES_SEC),
    ] {
        let answer = site
            .send(Sent {
                cookies,
                now,
                ..Sent::get(path)
            })
            .await;

        assert_eq!(answer.status_code, 400, "{path} {cookies}");
        assert_eq!(header_of(&answer, "set-cookie"), None);
    }

    assert!(site.google.token_requests().is_empty());

    // It was late, and not taken by the ones before.
    let to_google = site
        .send(Sent {
            cookies: &nonce,
            ..Sent::get("/authorized")
        })
        .await;
    assert_eq!(cookie_of(&to_google), nonce, "one for all the tabs");

    let state = parameter_of(location_of(&to_google), "state");
    let path = format!("/authorized?code=code&state={state}");
    let sent = Sent {
        cookies: &nonce,
        ..Sent::get(&path)
    };

    assert_eq!(site.send(sent).await.status_code, 302);
    assert_eq!(site.send(sent).await.status_code, 400);
}

#[tokio::test]
async fn an_account_which_is_not_let_in_gets_no_session() {
    let site = TestSite::new().await;

    for (email, verified, status, text) in [
        ("eve@example.com", true, 403, "<b>eve@example.com</b>"),
        (
            "ivan@example.com.evil.com",
            true,
            403,
            "Use another account",
        ),
        // Google does not vouch for it.
        (IVAN, false, 400, "not verified by Google"),
    ] {
        let to_google = site.send(Sent::get("/authorized?return_to=%2Fa")).await;
        let state = parameter_of(location_of(&to_google), "state");
        site.google.knows_code("code", email, verified);

        let answer = site
            .send(Sent {
                cookies: &cookie_of(&to_google),
                ..Sent::get(&format!("/authorized?code=code&state={state}"))
            })
            .await;

        assert_eq!(answer.status_code, status, "{email}");
        assert_eq!(header_of(&answer, "set-cookie"), None, "{email}");
        assert!(text_of(&answer).contains(text), "{}", text_of(&answer));
        // And the way back is not lost.
        assert!(text_of(&answer).contains("return_to=%2Fa"), "{email}");
    }

    let answer = site
        .send(Sent::get("/authorized?return_to=%2Fa&account=another"))
        .await;
    assert!(location_of(&answer).ends_with("&prompt=select_account"));
}

#[tokio::test]
async fn a_sign_in_which_came_to_nothing_says_why() {
    let site = TestSite::new().await;

    for (answer_of_google, text) in [
        ("error=access_denied", "Google says: access_denied"),
        ("error=%3Cb%3E", "Google says: &lt;b&gt;"),
        ("code=unknown", "Google refused it: invalid_grant"),
    ] {
        let to_google = site.send(Sent::get("/authorized?return_to=%2Fa")).await;
        let state = parameter_of(location_of(&to_google), "state");

        let answer = site
            .send(Sent {
                cookies: &cookie_of(&to_google),
                ..Sent::get(&format!("/authorized?{answer_of_google}&state={state}"))
            })
            .await;

        assert_eq!(answer.status_code, 400, "{answer_of_google}");
        assert!(text_of(&answer).contains(text), "{}", text_of(&answer));
    }
}

#[tokio::test]
async fn a_sign_out_ends_the_session_and_takes_the_cookie_away() {
    let site = TestSite::new().await;
    let browser = site.sign_in(Sent::get("/authorized"), IVAN).await;
    let (_, token) = browser.cookies.split_once('=').unwrap();

    let answer = site
        .send(Sent {
            cookies: &browser.cookies,
            ..Sent::get("/logout")
        })
        .await;

    assert_eq!(answer.status_code, 200);
    assert_eq!(
        header_of(&answer, "set-cookie"),
        Some("__Host-mrp-session=; Max-Age=0; Path=/; HttpOnly; Secure; SameSite=Lax")
    );
    assert!(site.sessions.find(token).is_none());
}

/// Whichever client it is: what counts is who the person is.
#[tokio::test]
async fn a_client_is_let_in_by_its_person() {
    for (client_id, redirect_uri, title) in [
        (
            CLAUDE_CODE,
            TO_CLAUDE_CODE,
            "Claude Code on this computer asks for access",
        ),
        (CLAUDE, TO_CLAUDE, "Claude asks for access"),
        (
            CODEX,
            "http://127.0.0.1:1455/callback",
            "Codex on this computer asks for access",
        ),
        (CHAT_GPT, TO_CHAT_GPT, "ChatGPT asks for access"),
        // One nobody here has heard of, with a document and with an id typed into its settings.
        (
            "https://example.com/client.json",
            "http://[::1]:8080/oauth/callback",
            "A program on this computer asks for access",
        ),
        (
            "my agent & co",
            "http://127.0.0.1:33418/",
            "It calls itself <b>my agent &amp; co</b>.",
        ),
    ] {
        let site = TestSite::new().await;
        let of_client = [("client_id", client_id), ("redirect_uri", redirect_uri)];
        let request = asks_for_access(&of_client);

        // Nobody is signed in: Google first, and back to the same request.
        let browser = site.sign_in(Sent::get(&request), IVAN).await;
        let back = browser.location.strip_prefix(BASE_URL).unwrap();
        for (name, value) in of_client.into_iter().chain([
            ("state", "st&te 1"),
            ("resource", JETDEV),
            ("code_challenge", challenge().as_str()),
        ]) {
            assert_eq!(parameter_of(back, name), value, "{back}");
        }

        // Signed in: the page at once.
        let page = site
            .send(Sent {
                cookies: &browser.cookies,
                ..Sent::get(back)
            })
            .await;
        assert_eq!(page.status_code, 200);
        for text in [title, "<b>ivan@example.com</b>", "account=another", JETDEV] {
            assert!(text_of(&page).contains(text), "{text}: {}", text_of(&page));
        }

        let answer = press(&site, back, &browser.cookies, "allow").await;
        assert_eq!(answer.status_code, 302);

        let url = location_of(&answer);
        assert!(url.starts_with(&format!("{redirect_uri}?code=")), "{url}");
        assert_eq!(parameter_of(url, "state"), "st&te 1");
        assert_eq!(parameter_of(url, "iss"), BASE_URL);

        for (code, redirect_uri, resource) in [
            (parameter_of(url, "code"), redirect_uri, JETDEV),
            // The client may leave these two out.
            (code(&site, &request).await, "", ""),
        ] {
            let changes = [
                ("client_id", client_id),
                ("redirect_uri", redirect_uri),
                ("resource", resource),
            ];

            let answer = site
                .send(Sent::post(
                    "/claude/auth/token",
                    &asks_for_token(&code, &changes),
                ))
                .await;

            assert_eq!(answer.status_code, 200, "{}", text_of(&answer));
            assert_eq!(header_of(&answer, "cache-control"), Some("no-store"));

            let token = json_of(&answer);
            assert_eq!(token["token_type"], "Bearer");
            assert_eq!(token["scope"], "mcp");
            // Claude Code stops sending a token whose time is over, and one sign-in would not
            // bring it back.
            assert_eq!(token["expires_in"], 315_360_000);
            assert_eq!(token.get("refresh_token"), None);

            let session = site
                .sessions
                .find(token["access_token"].as_str().unwrap())
                .unwrap();
            assert!(session.is_of("office", IVAN));
            assert_eq!(
                session.holder,
                SessionHolder::McpClient {
                    client_id: client_id.to_string(),
                    resource: JETDEV.to_string(),
                }
            );
        }
    }
}

/// A client with no document about itself asks who to come as, and is let in like any other.
#[tokio::test]
async fn a_client_which_has_registered_itself_is_let_in_by_its_person() {
    const TO_GROK: &str = "http://127.0.0.1:52311/callback";

    let site = TestSite::new().await;

    let register = async |body: &str| site.send(Sent::post("/claude/auth/register", body)).await;

    let answer = register(&format!(
        r#"{{"client_name": "Grok", "redirect_uris": ["{TO_GROK}"], "grant_types": ["authorization_code", "refresh_token"], "token_endpoint_auth_method": "none"}}"#
    ))
    .await;
    assert_eq!(answer.status_code, 201, "{}", text_of(&answer));
    assert_eq!(header_of(&answer, "cache-control"), Some("no-store"));

    let registered = json_of(&answer);
    assert_eq!(registered["redirect_uris"], serde_json::json!([TO_GROK]));
    assert_eq!(registered.get("client_secret"), None);

    let client_id = registered["client_id"].as_str().unwrap();
    let of_client = [("client_id", client_id), ("redirect_uri", TO_GROK)];
    let request = asks_for_access(&of_client);

    // To be registered is not to be let in: the person signs in and is asked.
    let to_google = site.send(Sent::get(&request)).await;
    assert!(location_of(&to_google).starts_with(&site.google.authorize_url()));

    let browser = site.sign_in(Sent::get(&request), IVAN).await;
    let page = site
        .send(Sent {
            cookies: &browser.cookies,
            ..Sent::get(&request)
        })
        .await;
    assert!(
        text_of(&page).contains("It calls itself <b>Grok</b>."),
        "{}",
        text_of(&page)
    );

    let answer = press(&site, &request, &browser.cookies, "allow").await;
    let code = parameter_of(location_of(&answer), "code");
    let answer = site
        .send(Sent::post(
            "/claude/auth/token",
            &asks_for_token(&code, &of_client),
        ))
        .await;
    assert_eq!(answer.status_code, 200, "{}", text_of(&answer));

    let token = json_of(&answer);
    let session = site
        .sessions
        .find(token["access_token"].as_str().unwrap())
        .unwrap();
    assert!(session.is_of("office", IVAN));

    // It is told at once when nobody would answer it.
    for (body, error) in [
        (
            r#"{"client_name": "Grok", "redirect_uris": ["https://evil.example.com/callback"]}"#,
            "invalid_redirect_uri",
        ),
        ("client_name=Grok", "invalid_client_metadata"),
    ] {
        let answer = register(body).await;
        assert_eq!(answer.status_code, 400, "{body}");
        assert_eq!(json_of(&answer)["error"], error, "{body}");
    }

    let answer = site.send(Sent::get("/claude/auth/register")).await;
    assert_eq!(answer.status_code, 405);
    assert_eq!(header_of(&answer, "allow"), Some("POST"));
}

/// The address a client is answered at is where its person's code goes: a stranger's one is never
/// followed.
#[tokio::test]
async fn a_stranger_gets_a_page_and_the_browser_is_sent_nowhere() {
    let site = TestSite::new().await;
    let browser = site.sign_in(Sent::get("/authorized"), IVAN).await;

    for changes in [
        &[("client_id", "")][..],
        &[("client_id", "a\r\nb")],
        &[("redirect_uri", "https://evil.example.com/callback")],
        &[("redirect_uri", "http://localhost.evil.example.com/callback")],
        &[("redirect_uri", "http://localhost:3118/callback?next=1")],
        &[("redirect_uri", "")],
        // Whatever it says it is.
        &[
            ("client_id", CLAUDE),
            ("redirect_uri", "https://claude.ai.evil.example.com/"),
        ],
    ] {
        for cookies in ["", browser.cookies.as_str()] {
            let answer = site
                .send(Sent {
                    cookies,
                    ..Sent::get(&asks_for_access(changes))
                })
                .await;

            assert_eq!(answer.status_code, 400, "{changes:?}");
            assert_eq!(header_of(&answer, "location"), None, "{changes:?}");
            assert!(text_of(&answer).contains("This sign-in can not go on"));
        }
    }
}

/// What else is wrong with the request, the client is told itself.
#[tokio::test]
async fn a_wrong_request_goes_back_to_the_client() {
    let site = TestSite::new().await;

    for (changes, error) in [
        (("response_type", "token"), "unsupported_response_type"),
        (("code_challenge", ""), "invalid_request"),
        (("code_challenge_method", "plain"), "invalid_request"),
        (
            ("resource", "https://evil.example.com/jetdev"),
            "invalid_target",
        ),
        // Of the web application, not of an MCP server.
        (
            ("resource", "https://mcp.example.com/report"),
            "invalid_target",
        ),
        (("resource", "https://mcp.example.com"), "invalid_target"),
    ] {
        let answer = site.send(Sent::get(&asks_for_access(&[changes]))).await;

        let url = location_of(&answer);
        assert!(
            url.starts_with(&format!("{TO_CLAUDE_CODE}?error=")),
            "{url}"
        );
        assert_eq!(parameter_of(url, "error"), error, "{changes:?}");
        assert_eq!(parameter_of(url, "state"), "st&te 1");
        assert_eq!(parameter_of(url, "iss"), BASE_URL);
    }
}

#[tokio::test]
async fn a_person_may_refuse() {
    let site = TestSite::new().await;
    let request = asks_for_access(&[]);
    let browser = site.sign_in(Sent::get(&request), IVAN).await;

    let answer = press(&site, &request, &browser.cookies, "cancel").await;

    let url = location_of(&answer);
    assert!(url.starts_with(&format!("{TO_CLAUDE_CODE}?error=access_denied")));
    assert_eq!(parameter_of(url, "state"), "st&te 1");
}

/// A page of another site can send the form with the session of its visitor, and can not read what
/// the form has to have in it.
#[tokio::test]
async fn an_answer_which_was_not_given_on_the_page_is_no_answer() {
    let site = TestSite::new().await;
    let request = asks_for_access(&[]);
    let ivan = site.sign_in(Sent::get(&request), IVAN).await;
    let another_browser = site.sign_in(Sent::get(&request), IVAN).await;

    let page_of_another = site
        .send(Sent {
            cookies: &another_browser.cookies,
            ..Sent::get(&request)
        })
        .await;

    let (_, query) = request.split_once('?').unwrap();

    for form in [
        format!("{query}&answer=allow"),
        format!("{query}&answer=allow&page="),
        form_of(&page_of_another, "allow"),
    ] {
        let answer = site
            .send(Sent {
                cookies: &ivan.cookies,
                ..Sent::post("/claude/auth", &form)
            })
            .await;

        // The page once more.
        assert_eq!(answer.status_code, 200, "{form}");
        assert!(text_of(&answer).contains("asks for access"));
    }

    // Nor is it one when it came as an address.
    let page = site
        .send(Sent {
            cookies: &ivan.cookies,
            ..Sent::get(&request)
        })
        .await;
    let answer = site
        .send(Sent {
            cookies: &ivan.cookies,
            ..Sent::get(&format!("/claude/auth?{}", form_of(&page, "allow")))
        })
        .await;
    assert_eq!(answer.status_code, 200);
}

/// The page was open for so long that the session is over: the person signs in, and is asked again.
#[tokio::test]
async fn a_session_which_was_over_under_the_page_starts_it_again() {
    let site = TestSite::new().await;
    let request = asks_for_access(&[]);
    let browser = site.sign_in(Sent::get(&request), IVAN).await;

    let sent = Sent {
        cookies: &browser.cookies,
        ..Sent::get(&request)
    };
    let form = form_of(&site.send(sent).await, "allow");

    let answer = site
        .send(Sent {
            cookies: &browser.cookies,
            now: NOW + 7 * DAY,
            ..Sent::post("/claude/auth", &form)
        })
        .await;

    let url = location_of(&answer);
    assert!(
        url.starts_with("https://mcp.example.com/claude/auth?"),
        "{url}"
    );
    assert_eq!(parameter_of(url, "state"), "st&te 1");
    assert_eq!(parameter_of(url, "resource"), JETDEV);

    let answer = site
        .send(Sent {
            now: NOW + 7 * DAY,
            ..sent
        })
        .await;
    assert!(location_of(&answer).starts_with(&site.google.authorize_url()));
}

/// The cookie of a browser is good elsewhere too, for a day. A client which was let in with it would
/// have a week there: so the person signs in there first.
#[tokio::test]
async fn a_cookie_which_was_carried_off_lets_no_client_in() {
    let site = TestSite::new().await;
    let request = asks_for_access(&[]);
    let browser = site.sign_in(Sent::get(&request), IVAN).await;

    let at = |ip, now| Sent {
        cookies: &browser.cookies,
        ip,
        now,
        ..Sent::get(&request)
    };
    let form = form_of(&site.send(at(HOME, NOW)).await, "allow");
    let later = NOW + 60 * 60;

    // The page, and its button.
    let page = site.send(at(ELSEWHERE, later)).await;
    assert!(location_of(&page).starts_with(&site.google.authorize_url()));

    let answer = site
        .send(Sent {
            cookies: &browser.cookies,
            ip: ELSEWHERE,
            now: later,
            ..Sent::post("/claude/auth", &form)
        })
        .await;
    assert!(
        location_of(&answer).starts_with("https://mcp.example.com/claude/auth?"),
        "{}",
        location_of(&answer)
    );

    // At home it is as it was.
    assert_eq!(site.send(at(HOME, later)).await.status_code, 200);

    // The person has moved there, and signs in: one more way through Google.
    let there = site.sign_in(at(ELSEWHERE, later), IVAN).await;
    let page = site
        .send(Sent {
            cookies: &there.cookies,
            ..at(ELSEWHERE, later + DAY)
        })
        .await;
    assert_eq!(page.status_code, 200);
}

/// In some networks every connection has an address of its own: the browser which has just come back
/// from Google is not sent there again.
#[tokio::test]
async fn a_browser_which_has_just_signed_in_lets_a_client_in_from_any_address() {
    let site = TestSite::new().await;
    let request = asks_for_access(&[]);
    let browser = site.sign_in(Sent::get(&request), IVAN).await;

    let page = site
        .send(Sent {
            cookies: &browser.cookies,
            ip: ELSEWHERE,
            now: NOW + 60,
            ..Sent::get(&request)
        })
        .await;

    assert_eq!(page.status_code, 200, "{}", text_of(&page));
}

#[tokio::test]
async fn who_is_let_in_no_more_lets_no_client_in() {
    let mut site = TestSite::new().await;
    let request = asks_for_access(&[]);
    let browser = site.sign_in(Sent::get(&request), IVAN).await;

    site.google_auth = without_ivan(&site);

    let answer = site
        .send(Sent {
            cookies: &browser.cookies,
            ..Sent::get(&request)
        })
        .await;

    assert!(location_of(&answer).starts_with(&site.google.authorize_url()));
}

/// Whoever comes from an address of the whitelist is let in there with no sign-in. A client may be
/// anywhere, so it is let in by who has shown who they are.
#[tokio::test]
async fn an_address_of_the_whitelist_lets_no_client_in() {
    let site = TestSite::new().await;

    let answer = site
        .send(Sent {
            ip: OFFICE,
            ..Sent::get(&asks_for_access(&[]))
        })
        .await;

    assert!(location_of(&answer).starts_with(&site.google.authorize_url()));
}

#[tokio::test]
async fn a_token_is_given_for_the_right_code_alone() {
    let site = TestSite::new().await;
    let request = asks_for_access(&[]);

    let ask = async |form: &str| {
        let answer = site.send(Sent::post("/claude/auth/token", form)).await;
        let error = json_of(&answer)["error"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        (answer.status_code, error)
    };
    let refused = |status: u16, error: &str| (status, error.to_string());

    // What can be told without the code leaves it good.
    let good = code(&site, &request).await;

    for (changes, status, error) in [
        (("grant_type", ""), 400, "unsupported_grant_type"),
        (
            ("grant_type", "refresh_token"),
            400,
            "unsupported_grant_type",
        ),
        (("client_id", ""), 401, "invalid_client"),
        (
            ("resource", "https://evil.example.com/"),
            400,
            "invalid_target",
        ),
        (
            ("resource", "https://mcp.example.com/report"),
            400,
            "invalid_target",
        ),
        (("code", ""), 400, "invalid_request"),
        (("code_verifier", ""), 400, "invalid_request"),
        (("code", "unknown"), 400, "invalid_grant"),
    ] {
        assert_eq!(
            ask(&asks_for_token(&good, &[changes])).await,
            refused(status, error),
            "{changes:?}"
        );
    }

    assert_eq!(ask("").await, refused(400, "invalid_request"));

    assert_eq!(ask(&asks_for_token(&good, &[])).await, refused(200, ""));
    assert_eq!(
        ask(&asks_for_token(&good, &[])).await,
        refused(400, "invalid_grant"),
        "a code is good once"
    );

    // What does not fit the code spends it.
    for changes in [
        ("client_id", CLAUDE),
        ("client_id", "https://evil.example.com/"),
        (
            "code_verifier",
            "another-verifier-another-verifier-another-ver",
        ),
        ("redirect_uri", "http://localhost:4000/callback"),
        ("resource", "https://mcp.example.com/other"),
    ] {
        let code = code(&site, &request).await;

        assert_eq!(
            ask(&asks_for_token(&code, &[changes])).await,
            refused(400, "invalid_grant"),
            "{changes:?}"
        );
        assert_eq!(
            ask(&asks_for_token(&code, &[])).await,
            refused(400, "invalid_grant"),
            "{changes:?}"
        );
    }

    let answer = site.send(Sent::get("/claude/auth/token?code=1")).await;
    assert_eq!(answer.status_code, 405);
}

/// A code is good for some minutes, and the way to sign in may change in them.
#[tokio::test]
async fn a_code_is_of_the_way_the_person_signed_in_by_and_of_who_is_let_in() {
    let mut site = TestSite::new().await;
    let request = asks_for_access(&[]);

    let of_another = code(&site, &request).await;
    site.google_auth.id = "another".to_string();
    let answer = site
        .send(Sent::post(
            "/claude/auth/token",
            &asks_for_token(&of_another, &[]),
        ))
        .await;
    assert_eq!(json_of(&answer)["error"], "invalid_grant");
    site.google_auth.id = "office".to_string();

    let of_ivan = code(&site, &request).await;
    site.google_auth = without_ivan(&site);
    let answer = site
        .send(Sent::post(
            "/claude/auth/token",
            &asks_for_token(&of_ivan, &[]),
        ))
        .await;
    assert_eq!(json_of(&answer)["error"], "invalid_grant");
}

/// The exchange is no sign-in: the time goes from when the person was at Google.
#[tokio::test]
async fn a_token_is_counted_from_the_sign_in_with_google() {
    let site = TestSite::new().await;
    let request = asks_for_access(&[]);
    let browser = site.sign_in(Sent::get(&request), IVAN).await;

    let later = NOW + 5 * DAY;
    let page = site
        .send(Sent {
            cookies: &browser.cookies,
            now: later,
            ..Sent::get(&request)
        })
        .await;
    let answer = site
        .send(Sent {
            cookies: &browser.cookies,
            now: later,
            ..Sent::post("/claude/auth", &form_of(&page, "allow"))
        })
        .await;
    let code = parameter_of(location_of(&answer), "code");

    // claude.ai comes for it from its own network, the first time ever.
    let ip = "160.79.104.10";
    let answer = site
        .send(Sent {
            ip,
            now: later,
            ..Sent::post("/claude/auth/token", &asks_for_token(&code, &[]))
        })
        .await;
    assert_eq!(answer.status_code, 200, "{}", text_of(&answer));

    assert_eq!(
        site.sessions
            .signed_in_from("office", IVAN, ip.parse().unwrap()),
        Some(NOW)
    );
}
