use super::ReturnAddress;

/// A longer `client_id` is of nobody: it is kept with the session of the client.
const MAX_CLIENT_ID: usize = 512;

/// How much a client which registers itself may say of its name.
const MAX_NAME: usize = 64;

/// What a client which registers itself with no name is called.
const NO_NAME: &str = "mcp-client";

/// What people call the programs which come with the address of a document about
/// themselves as their `client_id` (a Client ID Metadata Document). The document is never
/// downloaded: nothing is fetched from an address a stranger gives. It is for the eyes
/// alone - a program which is not here signs its person in like any other, and is called
/// what it calls itself.
const NAMES: &[(&str, &str)] = &[
    (
        "https://claude.ai/oauth/claude-code-client-metadata",
        "Claude Code",
    ),
    ("https://chatgpt.com/oauth/codex/client.json", "Codex"),
    (
        "https://vscode.dev/oauth/client-metadata.json",
        "Visual Studio Code",
    ),
];

/// An MCP client which is let in with no secret. It may be any one: who is let in is the
/// person it comes with, and the person is who signs in and allows it. Of the client
/// itself there is what it says it is, which nobody vouches for, and where it is answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpClient {
    client_id: String,
    redirect_uri: String,
    answered_at: ReturnAddress,
}

impl McpClient {
    /// The client whose request has these two. `Err`: it can not be answered - what is
    /// wrong, for its person: the browser is sent nowhere.
    pub fn read(client_id: &str, redirect_uri: &str) -> Result<Self, String> {
        if !is_client_id(client_id) {
            return Err(
                "The client which has sent you here does not say who it is: there is no right client_id in its request."
                    .to_string(),
            );
        }

        if redirect_uri.is_empty() {
            return Err(
                "The client which has sent you here does not say where your answer goes: there is no redirect_uri in its request."
                    .to_string(),
            );
        }

        let Some(answered_at) = ReturnAddress::of(redirect_uri) else {
            return Err(format!(
                "Your answer was to go to {redirect_uri} - neither a program on this computer nor a site which is known here."
            ));
        };

        Ok(Self {
            client_id: client_id.to_string(),
            redirect_uri: redirect_uri.to_string(),
            answered_at,
        })
    }

    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    pub fn redirect_uri(&self) -> &str {
        &self.redirect_uri
    }

    /// It runs on the computer the browser is on.
    pub fn is_on_this_computer(&self) -> bool {
        self.answered_at == ReturnAddress::ThisComputer
    }

    /// `None`: there is nothing but what it calls itself, its `client_id`.
    pub fn known_name(&self) -> Option<&'static str> {
        match self.answered_at {
            // Whatever it says it is: this is where the code goes.
            ReturnAddress::Site(name) => Some(name),
            ReturnAddress::ThisComputer => NAMES
                .iter()
                .find(|(client_id, _)| *client_id == self.client_id)
                .map(|(_, name)| *name),
        }
    }

    pub fn name(&self) -> &str {
        self.known_name().unwrap_or(&self.client_id)
    }
}

/// `client_id` as RFC 6749 has it (appendix A.1): printable ASCII - so it is one line of
/// the log.
fn is_client_id(client_id: &str) -> bool {
    (1..=MAX_CLIENT_ID).contains(&client_id.len())
        && client_id.bytes().all(|byte| matches!(byte, b' '..=b'~'))
}

/// The `client_id` of a client which registers itself: the name it has, in the letters no
/// address has to encode.
pub fn client_id_of_name(name: &str) -> String {
    let words: Vec<&str> = name
        .split(|letter: char| {
            !(letter.is_ascii_alphanumeric() || matches!(letter, '-' | '.' | '_' | '~'))
        })
        .filter(|word| !word.is_empty())
        .collect();

    let mut client_id = words.join("-");
    client_id.truncate(MAX_NAME);

    if client_id.is_empty() {
        client_id.push_str(NO_NAME);
    }

    client_id
}

#[cfg(test)]
mod tests {
    use super::*;

    const ON_THIS_COMPUTER: &str = "http://localhost:3118/callback";

    #[test]
    fn any_client_is_read_and_called_by_its_name() {
        for (client_id, redirect_uri, known_name, name) in [
            (
                "https://claude.ai/oauth/claude-code-client-metadata",
                ON_THIS_COMPUTER,
                Some("Claude Code"),
                "Claude Code",
            ),
            (
                "https://chatgpt.com/oauth/codex/client.json",
                "http://127.0.0.1:1455/callback",
                Some("Codex"),
                "Codex",
            ),
            // One which has registered itself, one whose id was typed into its settings, and one
            // with a document nobody here has heard of.
            ("Grok", "http://127.0.0.1:8080/callback", None, "Grok"),
            ("my agent 1", ON_THIS_COMPUTER, None, "my agent 1"),
            (
                "https://example.com/client.json",
                ON_THIS_COMPUTER,
                None,
                "https://example.com/client.json",
            ),
            // A site is who it is, whatever it says of itself.
            (
                "https://claude.ai/oauth/mcp-oauth-client-metadata",
                "https://claude.ai/api/mcp/auth_callback",
                Some("Claude"),
                "Claude",
            ),
            (
                "https://claude.ai/oauth/claude-code-client-metadata",
                "https://chatgpt.com/connector_platform_oauth_redirect",
                Some("ChatGPT"),
                "ChatGPT",
            ),
        ] {
            let client = McpClient::read(client_id, redirect_uri).unwrap();

            assert_eq!(client.client_id(), client_id);
            assert_eq!(client.redirect_uri(), redirect_uri);
            assert_eq!(client.known_name(), known_name, "{client_id}");
            assert_eq!(client.name(), name, "{client_id}");
            assert_eq!(
                client.is_on_this_computer(),
                redirect_uri.starts_with("http://"),
                "{client_id}"
            );
        }
    }

    #[test]
    fn who_does_not_say_who_it_is_or_is_somewhere_else_is_no_client() {
        let too_long = "a".repeat(MAX_CLIENT_ID + 1);

        for client_id in ["", too_long.as_str(), "a\nb", "a\u{7f}", "клиент"] {
            let err = McpClient::read(client_id, ON_THIS_COMPUTER).unwrap_err();
            assert!(err.contains("no right client_id"), "{err}");
        }

        assert!(McpClient::read(&too_long[1..], ON_THIS_COMPUTER).is_ok());

        for (redirect_uri, told) in [
            (
                "https://evil.example/callback",
                "go to https://evil.example/callback - neither",
            ),
            ("", "there is no redirect_uri"),
        ] {
            let err = McpClient::read("Grok", redirect_uri).unwrap_err();
            assert!(err.contains(told), "{err}");
        }
    }

    #[test]
    fn a_name_becomes_a_client_id_which_needs_no_encoding() {
        for (name, client_id) in [
            ("Grok", "Grok"),
            ("Visual Studio Code", "Visual-Studio-Code"),
            ("Claude Code (jetdev)", "Claude-Code-jetdev"),
            ("my_agent-1.2~x", "my_agent-1.2~x"),
            (" <b>a</b>\r\nX: y ", "b-a-b-X-y"),
            ("Клиент 7", "7"),
            ("Клиент", "mcp-client"),
            ("", "mcp-client"),
        ] {
            let result = client_id_of_name(name);

            assert_eq!(result, client_id, "{name}");
            assert_eq!(crate::oauth::percent_encode(&result), result);
            assert!(McpClient::read(&result, ON_THIS_COMPUTER).is_ok());
        }

        // None of them is taken for one of the programs which are known by name.
        for (known, _) in NAMES {
            assert_ne!(client_id_of_name(known), *known);
        }

        assert_eq!(client_id_of_name(&"a".repeat(1000)).len(), MAX_NAME);
    }
}
