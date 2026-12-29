use crate::{
    consts::AUTHORIZED_COOKIE_NAME,
    google_sessions::{SESSION_COOKIE_NAME, SIGN_IN_COOKIE_NAME},
};

/// The cookies of the proxy itself: the sign-in through a `g_auth` block of the settings, and the
/// two of [`crate::google_sessions`].
const OWN_COOKIES: [&str; 3] = [
    AUTHORIZED_COOKIE_NAME,
    SESSION_COOKIE_NAME,
    SIGN_IN_COOKIE_NAME,
];

/// `Set-Cookie` which keeps a sign-in of `email` through the `g_auth` block `g_auth_id`.
/// `for_other_sites`: the endpoint has `allowed_origins`.
pub fn sign_in_cookie(g_auth_id: &str, email: &str, for_other_sites: bool) -> String {
    format!(
        "{AUTHORIZED_COOKIE_NAME}={}; {}",
        super::token::generate(g_auth_id, email),
        sign_in_cookie_attributes(for_other_sites)
    )
}

/// `Set-Cookie` which takes the sign-in away.
pub fn signed_out_cookie(for_other_sites: bool) -> String {
    format!(
        "{AUTHORIZED_COOKIE_NAME}=; Max-Age=0; {}",
        sign_in_cookie_attributes(for_other_sites)
    )
}

/// The cookie goes over TLS alone, and no script of a page sees it.
///
/// It comes with the requests of the pages of its own site, and with a link to it which is followed
/// on another one. The pages of the sites of `allowed_origins` call the endpoint on behalf of its
/// user, so there it comes with the requests of other sites as well, and it is the check of
/// `Origin` which tells the listed sites from the rest.
pub fn sign_in_cookie_attributes(for_other_sites: bool) -> &'static str {
    if for_other_sites {
        "Path=/; HttpOnly; Secure; SameSite=None"
    } else {
        "Path=/; HttpOnly; Secure; SameSite=Lax"
    }
}

/// The value of a `Cookie` header with the sign-in taken out of it. A sign-in is between the
/// client and the proxy: an upstream which got it could come to the endpoint as that user.
/// `None`: there is no sign-in in the header, it goes on as it came.
pub fn without_sign_in(cookies: &[u8]) -> Option<Vec<u8>> {
    if !pairs(cookies).any(is_sign_in) {
        return None;
    }

    let mut result = Vec::with_capacity(cookies.len());

    for pair in pairs(cookies).filter(|pair| !pair.is_empty() && !is_sign_in(pair)) {
        if !result.is_empty() {
            result.extend_from_slice(b"; ");
        }

        result.extend_from_slice(pair);
    }

    Some(result)
}

fn pairs(cookies: &[u8]) -> impl Iterator<Item = &[u8]> {
    cookies
        .split(|byte| *byte == b';')
        .map(|pair| pair.trim_ascii())
}

fn is_sign_in(pair: &[u8]) -> bool {
    let name = match pair.iter().position(|byte| *byte == b'=') {
        Some(name_end) => &pair[..name_end],
        None => pair,
    };

    let name = name.trim_ascii();

    OWN_COOKIES.iter().any(|own| name == own.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The cookies of other sites' requests are asked for only where other sites call the endpoint.
    #[test]
    fn a_sign_in_is_seen_by_no_script_and_comes_with_the_requests_of_its_own_site() {
        for (for_other_sites, attributes) in [
            (false, "; Path=/; HttpOnly; Secure; SameSite=Lax"),
            (true, "; Path=/; HttpOnly; Secure; SameSite=None"),
        ] {
            let cookie = sign_in_cookie("g_auth", "someone@example.com", for_other_sites);

            let token = cookie
                .strip_prefix("x-authorized=")
                .and_then(|cookie| cookie.strip_suffix(attributes))
                .unwrap_or_else(|| panic!("{cookie}"));

            let email = crate::google_auth::token::resolve("g_auth", token).unwrap();
            assert_eq!(email.as_str(), "someone@example.com");
        }
    }

    #[test]
    fn the_sign_in_is_taken_out_and_the_other_cookies_stay() {
        for (cookies, left) in [
            ("x-authorized=token", ""),
            ("x-authorized=token;", ""),
            ("theme=dark; x-authorized=token", "theme=dark"),
            ("x-authorized=token; theme=dark", "theme=dark"),
            ("a=1; x-authorized=token; b=2", "a=1; b=2"),
            ("a=1;x-authorized=token;b=2", "a=1; b=2"),
            (
                "x-authorized=one; a=x-authorized=; x-authorized=two",
                "a=x-authorized=",
            ),
            ("a=1; x-authorized =token", "a=1"),
            ("a=1; x-authorized", "a=1"),
            (
                "__Host-mrp-session=token; a=1; __Host-mrp-sign-in=nonce",
                "a=1",
            ),
        ] {
            assert_eq!(
                without_sign_in(cookies.as_bytes()).as_deref(),
                Some(left.as_bytes()),
                "{cookies}"
            );
        }
    }

    #[test]
    fn a_header_with_no_sign_in_goes_on_as_it_came() {
        for cookies in [
            "",
            "theme=dark",
            "a=1;b=2;; c=\"3\"",
            "x-authorized-by=somebody; my-x-authorized=1",
            "a=x-authorized",
            "mrp-session=1; __Host-session=2; __host-mrp-session=3",
        ] {
            assert_eq!(without_sign_in(cookies.as_bytes()), None, "{cookies}");
        }
    }

    #[test]
    fn what_is_not_utf8_is_no_obstacle() {
        assert_eq!(
            without_sign_in(b"a=\xff\xfe; x-authorized=token").as_deref(),
            Some(&b"a=\xff\xfe"[..])
        );
    }
}
