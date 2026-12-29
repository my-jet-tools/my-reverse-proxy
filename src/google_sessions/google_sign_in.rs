use super::{
    no_session_cookie, pages, session_cookie, sign_in_cookie_of_browser, NewSession,
    OwnPathContext, PendingSignIn, PendingSignIns, SessionHolder,
};
use crate::{
    google_auth::{google_sign_in_url, resolve_email, GoogleClient, AUTHORIZED_PATH},
    oauth::{method_not_allowed, OAuthHttpResponse, OAuthMethod},
    types::Email,
};

/// The longest path a browser is brought back to: it is kept while the person is at Google.
const MAX_RETURN_TO: usize = 4 * 1024;

/// `/authorized`: sends a browser to Google, and signs its person in once it is back.
pub(super) async fn sign_in(context: &OwnPathContext<'_>) -> OAuthHttpResponse {
    if context.request.method != OAuthMethod::Get {
        return method_not_allowed("GET");
    }

    let parameters = context.request.parameters();
    let get = |name: &str| {
        parameters
            .get(name)
            .map(String::as_str)
            .filter(|value| !value.is_empty())
    };

    let state = get("state");

    match (get("code"), get("error")) {
        (Some(code), _) => come_back(context, state, Ok(code)).await,
        (None, Some(error)) => come_back(context, state, Err(error)).await,
        (None, None) => {
            let return_to = get("return_to")
                .filter(|path| is_path_to_return_to(path))
                .unwrap_or("/");

            send_to_google(context, return_to, get("account") == Some("another"))
        }
    }
}

/// `/logout`.
pub(super) async fn sign_out(context: &OwnPathContext<'_>) -> OAuthHttpResponse {
    if let Some(token) = context.request.session_cookie.as_deref() {
        context.sessions.end(token).await;
    }

    pages::signed_out().add_header(
        "Set-Cookie",
        no_session_cookie(context.serves_other_sites()),
    )
}

/// `return_to`: where the browser gets once its person is signed in - a path of this host, with its
/// query string. `another_account`: Google asks which account it is, even when there is one.
pub(super) fn send_to_google(
    context: &OwnPathContext<'_>,
    return_to: &str,
    another_account: bool,
) -> OAuthHttpResponse {
    if !is_path_to_return_to(return_to) {
        return pages::not_a_client("The request is too long, or has what no address has.");
    }

    let request = context.request;
    let nonce = PendingSignIns::nonce_of_browser(request.sign_in_cookie.as_deref());

    let state = context.sessions.pending.start(
        PendingSignIn {
            google_auth: context.google_auth.id.clone(),
            base_url: request.base_url.clone(),
            return_to: return_to.to_string(),
            ip: request.ip,
        },
        &nonce,
        context.now,
    );

    let Some(state) = state else {
        return pages::too_many_sign_ins();
    };

    OAuthHttpResponse::redirect(google_sign_in_url(
        &context.google_auth.client_id,
        &redirect_uri(&request.base_url),
        &state,
        another_account,
    ))
    .add_header("Set-Cookie", sign_in_cookie_of_browser(&nonce))
}

/// The browser is back from Google. `code`: what tells who its person is - or why there is none.
async fn come_back(
    context: &OwnPathContext<'_>,
    state: Option<&str>,
    code: Result<&str, &str>,
) -> OAuthHttpResponse {
    let request = context.request;
    let google_auth = context.google_auth;

    let sign_in = match (state, request.sign_in_cookie.as_deref()) {
        (Some(state), Some(nonce)) => context.sessions.pending.finish(state, nonce, context.now),
        _ => None,
    };

    let sign_in = sign_in.filter(|sign_in| {
        sign_in.google_auth == google_auth.id && sign_in.base_url == request.base_url
    });

    let Some(sign_in) = sign_in else {
        return pages::sign_in_failed("It took too long, or was started in another browser.", "/");
    };

    // The person has called it off, as often as not.
    let code = match code {
        Ok(code) => code,
        Err(error) => {
            return pages::sign_in_failed(&format!("Google says: {error}"), &sign_in.return_to)
        }
    };

    let client = GoogleClient {
        client_id: &google_auth.client_id,
        client_secret: &google_auth.client_secret,
    };

    let email = match resolve_email(&client, code, redirect_uri(&sign_in.base_url)).await {
        // As the emails of the settings are.
        Ok(email) => Email::new(email.as_str().to_ascii_lowercase()),
        Err(reason) => {
            context.log(format!("A sign-in with Google failed: {reason}"));
            return pages::sign_in_failed(&reason, &sign_in.return_to);
        }
    };

    if !google_auth.lets_in(email.as_str()) {
        context.log(format!(
            "{} signed in with Google, and is not let in by google_auth '{}'",
            email.as_str(),
            google_auth.id
        ));
        return pages::not_let_in(email.as_str(), &sign_in.return_to);
    }

    let token = context
        .sessions
        .issue(
            NewSession {
                google_auth: &google_auth.id,
                email: &email,
                holder: SessionHolder::Browser,
                signed_in: context.now,
                ip: request.ip,
                instead_of: request.session_cookie.as_deref(),
            },
            context.now,
        )
        .await;

    context.log(format!("{} signed in with Google", email.as_str()));

    OAuthHttpResponse::redirect(format!("{}{}", sign_in.base_url, sign_in.return_to)).add_header(
        "Set-Cookie",
        session_cookie(
            &token,
            google_auth.times.longest_sec(),
            context.serves_other_sites(),
        ),
    )
}

/// Where Google sends the browser back to: one of the redirect URIs of the OAuth client there.
fn redirect_uri(base_url: &str) -> String {
    format!("{base_url}{AUTHORIZED_PATH}")
}

/// A path of this host, which goes into an address as it is. Browsers take `//host` and `/\host`
/// for another host.
fn is_path_to_return_to(path: &str) -> bool {
    path.starts_with('/')
        && !path.starts_with("//")
        && path.len() <= MAX_RETURN_TO
        && path
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'\\')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_browser_is_brought_back_to_a_path_of_this_host_alone() {
        for path in ["/", "/report?day=1&next=//a", "/a%20b", "/claude/auth?a=b"] {
            assert!(is_path_to_return_to(path), "{path}");
        }

        for path in [
            "",
            "report",
            "https://evil.example.com/",
            "//evil.example.com",
            "/\\evil.example.com",
            "/a\\b",
            "/a b",
            "/a\r\nSet-Cookie: a=b",
            "/\u{444}",
            &format!("/{}", "a".repeat(MAX_RETURN_TO)),
        ] {
            assert!(!is_path_to_return_to(path), "{path}");
        }
    }
}
