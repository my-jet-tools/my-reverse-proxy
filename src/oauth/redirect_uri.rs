/// Where the hosted Claude surfaces send the user back after consent.
pub const CLAUDE_REDIRECT_URI: &str = "https://claude.ai/api/mcp/auth_callback";

/// The hosts a computer calls itself by, as a uri has them.
const LOOPBACK_HOSTS: [&str; 3] = ["localhost", "127.0.0.1", "[::1]"];

/// True when `redirect_uri` is one the server of an `oauth:` block will send a code to.
///
/// The hosted Claude surfaces use one fixed callback. Claude Code is a native
/// client on an RFC 8252 loopback redirect whose port changes every session, so
/// loopback is matched with the port ignored — which that RFC requires for the
/// IP-literal form and which Claude Code needs for `localhost` too.
pub fn is_allowed_redirect_uri(redirect_uri: &str) -> bool {
    redirect_uri == CLAUDE_REDIRECT_URI || after_loopback(redirect_uri).is_some()
}

/// What is behind the host and the port in `redirect_uri`, when it is of a program on
/// the computer of the browser: nothing, or a path, with a query if there is one.
/// `None`: it is of anything else.
///
/// It goes into the `Location` of the answer as it came, with the code after it: what no uri has -
/// a line break, a space, anything but visible ASCII - is refused, and so is a fragment (RFC 6749,
/// 3.1.2).
pub fn after_loopback(redirect_uri: &str) -> Option<&str> {
    if !redirect_uri
        .bytes()
        .all(|byte| byte.is_ascii_graphic() && byte != b'#')
    {
        return None;
    }

    // Loopback is the only case where plain http is acceptable.
    let rest = redirect_uri.strip_prefix("http://")?;

    // The whole of what is before the path, so nothing gets in next to the host: a
    // name in front of `@`, a longer name of another host.
    let (host_and_port, after) = rest.split_at(rest.find('/').unwrap_or(rest.len()));

    LOOPBACK_HOSTS
        .iter()
        .filter_map(|host| host_and_port.strip_prefix(host))
        .any(is_nothing_or_a_port)
        .then_some(after)
}

fn is_nothing_or_a_port(text: &str) -> bool {
    if text.is_empty() {
        return true;
    }

    // Digits alone: a number is also read from `+80`.
    text.strip_prefix(':').is_some_and(|port| {
        port.bytes().all(|byte| byte.is_ascii_digit())
            && port.parse::<u16>().is_ok_and(|port| port != 0)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_the_hosted_claude_callback() {
        assert!(is_allowed_redirect_uri(
            "https://claude.ai/api/mcp/auth_callback"
        ));
    }

    #[test]
    fn accepts_loopback_on_any_port() {
        assert!(is_allowed_redirect_uri("http://localhost:3118/callback"));
        assert!(is_allowed_redirect_uri("http://127.0.0.1:51234/callback"));
        assert!(is_allowed_redirect_uri("http://127.0.0.1/callback"));
        assert!(is_allowed_redirect_uri("http://[::1]:8080/callback"));
    }

    #[test]
    fn refuses_anywhere_else() {
        assert!(!is_allowed_redirect_uri("https://evil.example/callback"));
        assert!(!is_allowed_redirect_uri("http://evil.example/callback"));
        // A lookalike host that merely contains the allowed one.
        assert!(!is_allowed_redirect_uri("http://localhost.evil.example/x"));
        assert!(!is_allowed_redirect_uri(
            "https://claude.ai/api/mcp/auth_callback/../elsewhere"
        ));
        // Credentials smuggled into the authority.
        assert!(!is_allowed_redirect_uri("http://localhost@evil.example/x"));
        assert!(!is_allowed_redirect_uri("http://127.0.0.1:notaport/x"));
        assert!(!is_allowed_redirect_uri(""));
    }

    #[test]
    fn what_is_behind_the_host_and_the_port_is_told_of_a_loopback_address_alone() {
        for (redirect_uri, after) in [
            ("http://localhost", ""),
            ("http://localhost:3118", ""),
            ("http://127.0.0.1:1/", "/"),
            ("http://[::1]:65535/a/b", "/a/b"),
            ("http://localhost:80/callback?a=1", "/callback?a=1"),
            ("http://localhost/@me", "/@me"),
        ] {
            assert_eq!(after_loopback(redirect_uri), Some(after), "{redirect_uri}");
        }

        for redirect_uri in [
            "http://localhost:/callback",
            "http://localhost:0/callback",
            "http://localhost:+80/callback",
            "http://localhost:99999/callback",
            "http://localhost:80.evil.example/callback",
            "http://localhost:80@evil.example/callback",
            "http://localhost?a=.evil.example/callback",
            "http://localhost\\.evil.example/callback",
            "http://LOCALHOST:80/callback",
            "http://127.0.0.2:80/callback",
            "http://[::2]:80/callback",
            "http://::1/callback",
            "http:///callback",
            "https://localhost:80/callback",
        ] {
            assert_eq!(after_loopback(redirect_uri), None, "{redirect_uri}");
        }
    }

    #[test]
    fn refuses_what_no_uri_has() {
        for end in [
            "\r\nX-Another: header",
            "\nx",
            "\0",
            "\t",
            " x",
            "\u{7f}",
            "é",
            "#x",
        ] {
            let redirect_uri = format!("http://localhost:3118/callback{end}");
            assert!(!is_allowed_redirect_uri(&redirect_uri), "{end:?}");
        }
    }
}
