use super::SIGN_IN_TAKES_SEC;
use crate::google_auth::sign_in_cookie_attributes;

/// Shows the session of a browser. `__Host-`: the browser takes it only over TLS and only from the
/// very host it is of, so another host of the domain can not give its own in the place of it.
pub const SESSION_COOKIE_NAME: &str = "__Host-mrp-session";

/// Shows that the browser which is back from Google is the one which was sent there.
pub const SIGN_IN_COOKIE_NAME: &str = "__Host-mrp-sign-in";

/// `Set-Cookie` of a new session. `for_other_sites`: the endpoint has `allowed_origins`.
pub(super) fn session_cookie(token: &str, lasts_sec: i64, for_other_sites: bool) -> String {
    format!(
        "{SESSION_COOKIE_NAME}={token}; Max-Age={lasts_sec}; {}",
        sign_in_cookie_attributes(for_other_sites)
    )
}

/// `Set-Cookie` which takes the session away from the browser.
pub(super) fn no_session_cookie(for_other_sites: bool) -> String {
    session_cookie("", 0, for_other_sites)
}

/// `Set-Cookie` of a browser which goes to Google. It comes back by a link of Google's site.
pub(super) fn sign_in_cookie_of_browser(nonce: &str) -> String {
    format!(
        "{SIGN_IN_COOKIE_NAME}={nonce}; Max-Age={SIGN_IN_TAKES_SEC}; {}",
        sign_in_cookie_attributes(false)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What `__Host-` asks for: `Secure`, `Path=/`, and no `Domain`.
    #[test]
    fn the_cookies_are_of_this_host_alone_and_no_script_sees_them() {
        for (cookie, expected) in [
            (
                session_cookie("mrp_1", 604800, false),
                "__Host-mrp-session=mrp_1; Max-Age=604800; Path=/; HttpOnly; Secure; SameSite=Lax",
            ),
            (
                session_cookie("mrp_1", 60, true),
                "__Host-mrp-session=mrp_1; Max-Age=60; Path=/; HttpOnly; Secure; SameSite=None",
            ),
            (
                no_session_cookie(false),
                "__Host-mrp-session=; Max-Age=0; Path=/; HttpOnly; Secure; SameSite=Lax",
            ),
            (
                sign_in_cookie_of_browser("nonce"),
                "__Host-mrp-sign-in=nonce; Max-Age=600; Path=/; HttpOnly; Secure; SameSite=Lax",
            ),
        ] {
            assert_eq!(cookie, expected);
        }
    }
}
