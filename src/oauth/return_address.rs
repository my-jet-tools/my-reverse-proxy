use super::after_loopback;

/// Where the browser of a person is sent back to with a code, when the client has no
/// secret. The code is what lets the client in as the person, and nobody vouches for
/// what a client says of itself: so what is looked at is the address, and not who the
/// client says it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReturnAddress {
    /// Of a program on the computer of the browser, whichever it is: the code does not
    /// leave the computer.
    ThisComputer,
    /// Of a site which takes a code for its own user alone, with the name of the client
    /// there.
    Site(&'static str),
}

/// The clients which run on the servers of their makers, by the address each takes a
/// code at. It is compared whole: another page of the same site may do anything with a
/// code. One more client is one more line; there is no taking whatever site a request
/// names - whoever has made the link a person follows would get in as them.
const SITES: &[(&str, &str)] = &[
    // And with it the desktop and the mobile applications: their connectors are kept
    // there.
    ("https://claude.ai/api/mcp/auth_callback", "Claude"),
    ("https://claude.com/api/mcp/auth_callback", "Claude"),
    (
        "https://chatgpt.com/connector_platform_oauth_redirect",
        "ChatGPT",
    ),
    ("https://grok.com/connectors-oauth-exchange-code/", "Grok"),
    // Its agents on the web, which were of Cursor. The desktop application may take its
    // code there as well.
    (
        "https://www.cursor.com/agents/mcp/oauth/callback",
        "Grok Build",
    ),
];

impl ReturnAddress {
    /// `None`: no code goes there.
    pub fn of(redirect_uri: &str) -> Option<Self> {
        let site = SITES
            .iter()
            .find(|(address, _)| *address == redirect_uri)
            .map(|(_, name)| Self::Site(name));

        site.or_else(|| {
            // None of the clients which are known has a query in its address, and there are
            // programs which send the browser on to where a query says.
            after_loopback(redirect_uri)
                .filter(|after| !after.contains('?'))
                .map(|_| Self::ThisComputer)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_on_the_computer_of_the_browser_is_answered_whichever_it_is() {
        for address in [
            // Claude Code, Codex, Grok Build.
            "http://localhost:52311/callback",
            "http://127.0.0.1:1455/callback",
            "http://localhost:8787/callback",
            // VS Code, and the libraries clients are made with.
            "http://127.0.0.1:33418/",
            "http://localhost:6274/oauth/callback",
            "http://[::1]:8080/callback",
            "http://127.0.0.1/callback",
            "http://localhost",
        ] {
            assert_eq!(
                ReturnAddress::of(address),
                Some(ReturnAddress::ThisComputer),
                "{address}"
            );
        }
    }

    #[test]
    fn a_site_is_answered_at_its_own_address() {
        for (address, name) in [
            ("https://claude.ai/api/mcp/auth_callback", "Claude"),
            ("https://claude.com/api/mcp/auth_callback", "Claude"),
            (
                "https://chatgpt.com/connector_platform_oauth_redirect",
                "ChatGPT",
            ),
            ("https://grok.com/connectors-oauth-exchange-code/", "Grok"),
            (
                "https://www.cursor.com/agents/mcp/oauth/callback",
                "Grok Build",
            ),
        ] {
            assert_eq!(
                ReturnAddress::of(address),
                Some(ReturnAddress::Site(name)),
                "{address}"
            );
        }
    }

    /// Every one of these is a way to have a code sent to somebody else.
    #[test]
    fn nobody_is_answered_anywhere_else() {
        for address in [
            "",
            "https://evil.example/callback",
            "http://evil.example/callback",
            "http://localhost.evil.example/callback",
            "http://localhost:80.evil.example/callback",
            "http://localhost:80@evil.example/callback",
            "http://localhost@evil.example/callback",
            "http://localhost:/callback",
            "http://localhost:0/callback",
            "http://localhost:+80/callback",
            "http://localhost:99999/callback",
            "http://localhost:80/callback?next=https://evil.example",
            "http://localhost:80?next=https://evil.example",
            "http://localhost:80/callback#fragment",
            "http://localhost:80/callback\r\nX-Another: header",
            " http://localhost:80/callback",
            "https://localhost:80/callback",
            "http://LOCALHOST:80/callback",
            "http://127.0.0.2:80/callback",
            "http://192.0.2.1:80/callback",
            "javascript:alert(1)//localhost/callback",
            "cursor://localhost/callback",
            "https://claude.ai/api/mcp/auth_callback/",
            "https://claude.ai/api/mcp/auth_callback?next=https://evil.example",
            "https://claude.ai/another/page",
            "https://claude.ai.evil.example/api/mcp/auth_callback",
            "https://claude.ai@evil.example/api/mcp/auth_callback",
            "http://claude.ai/api/mcp/auth_callback",
            "HTTPS://claude.ai/api/mcp/auth_callback",
            // It hands the code on to where `state` says.
            "https://vscode.dev/redirect",
        ] {
            assert_eq!(ReturnAddress::of(address), None, "{address:?}");
        }
    }
}
