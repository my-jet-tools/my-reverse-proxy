//! The pages of the sign-in. Each comes in the place of what was asked for, so nobody keeps it, and
//! no other site shows it inside of its own page.

use crate::google_auth::AUTHORIZED_PATH;
use crate::oauth::{html_escape, percent_encode, McpClient, OAuthHttpResponse};

/// Nothing is loaded, and there are no scripts. What the form is answered with is no matter of it:
/// with a `form-action` a browser would not follow the answer to the client.
const CONTENT_SECURITY_POLICY: &str =
    "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'";

/// When a browser or a client may come again.
const RETRY_AFTER_SEC: u32 = 30;

const STYLE: &str = "\
body{font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;background:#f5f6f8;color:#1c1e21;margin:0}\
main{max-width:440px;margin:10vh auto;padding:28px 32px;background:#fff;border-radius:10px;box-shadow:0 1px 4px rgba(0,0,0,.14)}\
h1{font-size:20px;margin:0 0 12px}\
p{font-size:14px;line-height:1.5;color:#55595e;margin:0 0 14px;overflow-wrap:anywhere}\
b{color:#1c1e21}\
a{color:#2f6fdb}\
.button{display:inline-block;padding:10px 20px;margin:4px 8px 0 0;border:0;border-radius:6px;background:#2f6fdb;color:#fff;font-size:15px;font-family:inherit;text-decoration:none;cursor:pointer}\
.second{background:#e4e6eb;color:#1c1e21}\
@media(prefers-color-scheme:dark){body{background:#18191a;color:#e4e6eb}main{background:#242526}p{color:#b0b3b8}b{color:#e4e6eb}a{color:#6ea8fe}.button{color:#fff}.second{background:#3a3b3c;color:#e4e6eb}}";

/// Where a browser goes to sign in with Google. `return_to`: where it gets once it is back - a path
/// of this host with its query string.
pub(super) fn sign_in_link(return_to: &str, another_account: bool) -> String {
    format!(
        "{AUTHORIZED_PATH}?return_to={}{}",
        percent_encode(return_to),
        if another_account {
            "&account=another"
        } else {
            ""
        }
    )
}

/// In the place of a web application, to who is not signed in.
pub(super) fn not_signed_in(return_to: &str, is_over: bool) -> OAuthHttpResponse {
    let title = if is_over {
        "Your session is over"
    } else {
        "Sign in to continue"
    };

    page(
        200,
        title,
        &link(&sign_in_link(return_to, false), "Sign in with Google"),
    )
}

/// Google knows the person, and the proxy was not told of them.
pub(super) fn not_let_in(email: &str, return_to: &str) -> OAuthHttpResponse {
    page(
        403,
        "This account is not let in",
        &format!(
            "<p>You have signed in as <b>{}</b>.</p>{}",
            html_escape(email),
            link(&sign_in_link(return_to, true), "Use another account")
        ),
    )
}

pub(super) fn sign_in_failed(reason: &str, return_to: &str) -> OAuthHttpResponse {
    page(
        400,
        "Sign in with Google failed",
        &format!(
            "<p>{}</p>{}",
            html_escape(reason),
            link(&sign_in_link(return_to, false), "Try again")
        ),
    )
}

pub(super) fn too_many_sign_ins() -> OAuthHttpResponse {
    page(
        429,
        "Too many people are signing in",
        "<p>Try again in a few minutes.</p>",
    )
    .add_header("Retry-After", super::SIGN_IN_TAKES_SEC.to_string())
}

pub(super) fn signed_out() -> OAuthHttpResponse {
    page(200, "You have signed out", &link("/", "Ok"))
}

/// The proxy does not know yet how people sign in here: it is not initialized, or nobody has set
/// it.
pub(super) fn not_available() -> OAuthHttpResponse {
    with_retry_after(page(
        503,
        "Signing in is not available yet",
        "<p>Try again in a minute.</p>",
    ))
}

pub(super) fn with_retry_after(response: OAuthHttpResponse) -> OAuthHttpResponse {
    response.add_header("Retry-After", RETRY_AFTER_SEC.to_string())
}

/// To who came from a client which is not let in: the browser is sent nowhere.
pub(super) fn not_a_client(reason: &str) -> OAuthHttpResponse {
    page(
        400,
        "This sign-in can not go on",
        &format!("<p>{}</p>", html_escape(reason)),
    )
}

/// What the person is asked: whether to let `client` in as them.
pub(super) struct Consent<'s> {
    pub client: &'s McpClient,
    pub email: &'s str,
    /// The MCP server the client named, if it did.
    pub resource: Option<&'s str>,
    /// This page once more, for a sign-in with another account.
    pub return_to: &'s str,
    /// Where the answer of the person goes, and what it says besides.
    pub action: &'s str,
    pub fields: &'s [(&'static str, &'s str)],
}

/// Values of the button the person has pressed.
pub(super) const ANSWER_FIELD: &str = "answer";
pub(super) const ANSWER_ALLOW: &str = "allow";
pub(super) const ANSWER_CANCEL: &str = "cancel";

pub(super) fn consent(consent: &Consent) -> OAuthHttpResponse {
    let client = consent.client;

    let title = match client.known_name() {
        Some(name) if client.is_on_this_computer() => {
            format!("{name} on this computer asks for access")
        }
        Some(name) => format!("{name} asks for access"),
        None => "A program on this computer asks for access".to_string(),
    };

    // Its own word for it does not get into the title: anybody can write a link with any name.
    let calls_itself = match client.known_name() {
        Some(_) => String::new(),
        None => format!("It calls itself <b>{}</b>. ", html_escape(client.name())),
    };

    let resource = match consent.resource {
        Some(resource) => format!("<p>To <b>{}</b></p>", html_escape(resource)),
        None => String::new(),
    };

    let goes_to = if client.is_on_this_computer() {
        "a program on this computer"
    } else {
        "the site of this client"
    };

    let fields: String = consent
        .fields
        .iter()
        .map(|(name, value)| {
            format!(
                r#"<input type="hidden" name="{name}" value="{}">"#,
                html_escape(value)
            )
        })
        .collect();

    let content = format!(
        r#"{resource}<p>{calls_itself}It will act as <b>{email}</b>. <a href="{another_account}">Use another account</a></p>
<p>Allow it only if you have just started signing in there yourself. Your answer goes to <b>{address}</b>, {goes_to}.</p>
<form method="post" action="{action}">{fields}<button class="button" name="{ANSWER_FIELD}" value="{ANSWER_ALLOW}">Authorize</button><button class="button second" name="{ANSWER_FIELD}" value="{ANSWER_CANCEL}">Cancel</button></form>"#,
        email = html_escape(consent.email),
        another_account = html_escape(&sign_in_link(consent.return_to, true)),
        address = html_escape(origin_of(client.redirect_uri())),
        action = html_escape(consent.action),
    );

    page(200, &title, &content)
}

/// `https://claude.ai` of `https://claude.ai/api/mcp/auth_callback`.
fn origin_of(url: &str) -> &str {
    let host = url.find("://").map_or(0, |position| position + 3);

    match url[host..].find('/') {
        Some(end) => &url[..host + end],
        None => url,
    }
}

fn link(url: &str, text: &str) -> String {
    format!(
        r#"<a class="button" href="{}">{text}</a>"#,
        html_escape(url)
    )
}

/// `content`: html.
fn page(status: u16, title: &str, content: &str) -> OAuthHttpResponse {
    let title = html_escape(title);

    OAuthHttpResponse::html(
        status,
        format!(
            r#"<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>{title}</title><meta name="viewport" content="width=device-width, initial-scale=1"><style>{STYLE}</style></head><body><main><h1>{title}</h1>{content}</main></body></html>"#
        ),
    )
    .add_header(
        "Content-Security-Policy",
        CONTENT_SECURITY_POLICY.to_string(),
    )
    .add_header("X-Frame-Options", "DENY".to_string())
    // The address of a page may have the request of a client in it.
    .add_header("Referrer-Policy", "same-origin".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn html(response: OAuthHttpResponse) -> String {
        String::from_utf8(response.body).unwrap()
    }

    fn header<'s>(response: &'s OAuthHttpResponse, name: &str) -> Option<&'s str> {
        response
            .headers
            .iter()
            .find(|header| header.name == name)
            .map(|header| header.value.as_str())
    }

    fn client(client_id: &str, redirect_uri: &str) -> McpClient {
        McpClient::read(client_id, redirect_uri).unwrap()
    }

    #[test]
    fn a_page_is_kept_by_nobody_and_shown_inside_of_no_other() {
        for response in [
            not_signed_in("/", false),
            not_let_in("ivan@example.com", "/"),
            sign_in_failed("reason", "/"),
            too_many_sign_ins(),
            signed_out(),
            not_available(),
            not_a_client("reason"),
        ] {
            assert_eq!(header(&response, "Cache-Control"), Some("no-store"));
            assert_eq!(header(&response, "X-Frame-Options"), Some("DENY"));
            assert!(header(&response, "Content-Security-Policy")
                .is_some_and(|policy| policy.contains("frame-ancestors 'none'")));
        }
    }

    #[test]
    fn the_browser_gets_back_to_what_it_asked_for() {
        assert_eq!(
            sign_in_link("/report?day=1&by=me", false),
            "/authorized?return_to=%2Freport%3Fday%3D1%26by%3Dme"
        );
        assert!(html(not_signed_in("/a?b=\"><script>", false))
            .contains(r#"href="/authorized?return_to=%2Fa%3Fb%3D%22%3E%3Cscript%3E""#));
        assert!(html(not_let_in("a@example.com", "/a"))
            .contains(r#"href="/authorized?return_to=%2Fa&amp;account=another""#));
    }

    #[test]
    fn nothing_which_came_with_a_request_is_markup() {
        let evil = r#""><script>alert(1)</script>"#;

        for response in [
            not_let_in(evil, evil),
            sign_in_failed(evil, evil),
            not_a_client(evil),
            consent(&Consent {
                client: &client(evil, r#"http://localhost/"><script>alert(1)</script>"#),
                email: evil,
                resource: Some(evil),
                return_to: evil,
                action: "/claude/auth",
                fields: &[("state", evil)],
            }),
        ] {
            let html = html(response);
            assert!(!html.contains("<script>"), "{html}");
        }
    }

    #[test]
    fn the_person_is_told_who_asks_and_where_the_answer_goes() {
        for (client, expected) in [
            (
                client(
                    "https://claude.ai/oauth/claude-code-client-metadata",
                    "http://localhost:3118/callback",
                ),
                [
                    "<h1>Claude Code on this computer asks for access</h1>",
                    "<p>It will act as",
                    "<b>http://localhost:3118</b>, a program on this computer",
                ],
            ),
            (
                client("Grok", "http://127.0.0.1:8080/callback"),
                [
                    "<h1>A program on this computer asks for access</h1>",
                    "<p>It calls itself <b>Grok</b>. It will act as",
                    "<b>http://127.0.0.1:8080</b>, a program on this computer",
                ],
            ),
            (
                client(
                    "https://claude.ai/oauth/mcp-oauth-client-metadata",
                    "https://claude.ai/api/mcp/auth_callback",
                ),
                [
                    "<h1>Claude asks for access</h1>",
                    "<p>It will act as",
                    "<b>https://claude.ai</b>, the site of this client",
                ],
            ),
        ] {
            let html = html(consent(&Consent {
                client: &client,
                email: "ivan@example.com",
                resource: Some("https://mcp.example.com/jetdev"),
                return_to: "/claude/auth?client_id=1",
                action: "/claude/auth",
                fields: &[("state", "s&t")],
            }));

            for expected in expected.into_iter().chain([
                "<b>ivan@example.com</b>",
                "<b>https://mcp.example.com/jetdev</b>",
                r#"<form method="post" action="/claude/auth">"#,
                r#"<input type="hidden" name="state" value="s&amp;t">"#,
                r#"href="/authorized?return_to=%2Fclaude%2Fauth%3Fclient_id%3D1&amp;account=another""#,
            ]) {
                assert!(html.contains(expected), "{expected} is not in {html}");
            }
        }
    }
}
