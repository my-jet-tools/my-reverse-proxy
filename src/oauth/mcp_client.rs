/// An MCP client which is let in with no secret. It names itself by the address of a
/// document it publishes about itself (a Client ID Metadata Document). What the
/// document says is written here, so nothing is fetched from an address a stranger
/// gives: another client is one more entry of [`MCP_CLIENTS`].
#[derive(Debug, PartialEq, Eq)]
pub struct McpClient {
    /// What it sends as `client_id`.
    pub client_id: &'static str,
    /// What people call it.
    pub name: &'static str,
    /// It runs on the computer the browser is on.
    pub is_on_this_computer: bool,
    return_addresses: &'static [ReturnAddress],
}

/// Where the browser may be sent back to with a code. The code is what lets the
/// client in as the person, so an address is compared whole.
#[derive(Debug, PartialEq, Eq)]
enum ReturnAddress {
    Exact(&'static str),
    /// A program on the computer of the browser, listening on whatever port was free
    /// (RFC 8252, 7.3).
    Loopback {
        host: &'static str,
        path: &'static str,
    },
}

pub const MCP_CLIENTS: &[McpClient] = &[
    McpClient {
        client_id: "https://claude.ai/oauth/claude-code-client-metadata",
        name: "Claude Code",
        is_on_this_computer: true,
        return_addresses: &[
            ReturnAddress::Loopback {
                host: "localhost",
                path: "/callback",
            },
            ReturnAddress::Loopback {
                host: "127.0.0.1",
                path: "/callback",
            },
        ],
    },
    // And with it the desktop and the mobile applications: their connectors are kept
    // there.
    McpClient {
        client_id: "https://claude.ai/oauth/mcp-oauth-client-metadata",
        name: "Claude",
        is_on_this_computer: false,
        return_addresses: &[
            ReturnAddress::Exact("https://claude.ai/api/mcp/auth_callback"),
            ReturnAddress::Exact("https://claude.com/api/mcp/auth_callback"),
        ],
    },
];

impl McpClient {
    pub fn find(client_id: &str) -> Option<&'static Self> {
        MCP_CLIENTS
            .iter()
            .find(|client| client.client_id == client_id)
    }

    /// Whether the browser may be sent back to `redirect_uri` with the code of this
    /// client.
    pub fn is_its_address(&self, redirect_uri: &str) -> bool {
        self.return_addresses
            .iter()
            .any(|address| address.is(redirect_uri))
    }
}

impl ReturnAddress {
    fn is(&self, redirect_uri: &str) -> bool {
        match self {
            Self::Exact(address) => redirect_uri == *address,
            Self::Loopback { host, path } => redirect_uri
                .strip_prefix("http://")
                .and_then(|rest| rest.strip_prefix(host))
                .and_then(|rest| rest.strip_suffix(path))
                .is_some_and(is_nothing_or_a_port),
        }
    }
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

    fn client(name: &str) -> &'static McpClient {
        MCP_CLIENTS
            .iter()
            .find(|client| client.name == name)
            .unwrap()
    }

    #[test]
    fn a_client_is_known_by_the_address_of_its_document() {
        for client in MCP_CLIENTS {
            assert_eq!(McpClient::find(client.client_id), Some(client));
        }

        for stranger in [
            "",
            "claude",
            "https://evil.example/oauth/claude-code-client-metadata",
            "https://claude.ai/oauth/claude-code-client-metadata/",
            "HTTPS://claude.ai/oauth/claude-code-client-metadata",
        ] {
            assert_eq!(McpClient::find(stranger), None, "{stranger:?}");
        }
    }

    #[test]
    fn a_client_is_answered_at_its_own_address() {
        for (name, addresses) in [
            (
                "Claude Code",
                &[
                    "http://localhost:52311/callback",
                    "http://127.0.0.1:1/callback",
                    "http://localhost/callback",
                    "http://127.0.0.1/callback",
                ][..],
            ),
            (
                "Claude",
                &[
                    "https://claude.ai/api/mcp/auth_callback",
                    "https://claude.com/api/mcp/auth_callback",
                ],
            ),
        ] {
            for address in addresses {
                assert!(client(name).is_its_address(address), "{address}");

                // And no other client there.
                for other in MCP_CLIENTS.iter().filter(|client| client.name != name) {
                    assert!(!other.is_its_address(address), "{}: {address}", other.name);
                }
            }
        }
    }

    /// Every one of these is a way to have a code sent to somebody else.
    #[test]
    fn nobody_is_answered_anywhere_else() {
        for address in [
            "",
            "https://evil.example/callback",
            "http://localhost.evil.example/callback",
            "http://localhost:80.evil.example/callback",
            "http://localhost:80@evil.example/callback",
            "http://localhost@evil.example/callback",
            "http://localhost:/callback",
            "http://localhost:0/callback",
            "http://localhost:+80/callback",
            "http://localhost:99999/callback",
            "http://localhost:80/other/callback",
            "http://localhost:80/callback/",
            "http://localhost:80/callback?next=https://evil.example",
            "http://localhost:80/callback#fragment",
            "http://localhost:80/callback\r\nX-Another: header",
            " http://localhost:80/callback",
            "https://localhost:80/callback",
            "http://LOCALHOST:80/callback",
            "http://127.0.0.2:80/callback",
            "http://[::1]:80/callback",
            "javascript:alert(1)//localhost/callback",
            "https://claude.ai/api/mcp/auth_callback/",
            "https://claude.ai/api/mcp/auth_callback?next=https://evil.example",
            "https://claude.ai.evil.example/api/mcp/auth_callback",
            "http://claude.ai/api/mcp/auth_callback",
        ] {
            for client in MCP_CLIENTS {
                assert!(
                    !client.is_its_address(address),
                    "{}: {address:?}",
                    client.name
                );
            }
        }
    }
}
