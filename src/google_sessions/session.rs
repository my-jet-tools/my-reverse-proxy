use std::sync::atomic::{AtomicI64, Ordering};

use sha2::{Digest, Sha256};

use super::SessionTimes;
use crate::types::Email;

/// How many bytes of entropy what shows a session carries.
const TOKEN_BYTES: usize = 32;

/// What every one of them starts with: a token which got into a log or a repository is known by it.
const TOKEN_START: &str = "mrp_";

/// How often the last use of a session is noted.
const USE_IS_NOTED_EVERY_SEC: i64 = 60;

/// The token of an MCP client comes back to life with the next sign-in of its person from the same
/// address, so it outlives its time: it is kept until nobody has shown it for so long.
const UNUSED_TOKEN_IS_KEPT_SEC: i64 = 90 * 24 * 60 * 60;

/// What a session is known by: the hash of what shows it, which itself is kept nowhere.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SessionId([u8; 32]);

impl SessionId {
    pub fn of_token(token: &str) -> Self {
        Self(Sha256::digest(token.as_bytes()).into())
    }

    pub(super) fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub(super) fn of_bytes(bytes: &[u8]) -> Option<Self> {
        bytes.try_into().ok().map(Self)
    }
}

/// What shows a new session: the cookie of a browser, the access token of an MCP client.
pub(super) fn new_token() -> String {
    format!("{TOKEN_START}{}", crate::oauth::random_secret(TOKEN_BYTES))
}

/// Who holds a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionHolder {
    /// A browser, as a cookie.
    Browser,
    /// An MCP client, as an access token.
    McpClient {
        client_id: String,
        /// What the token opens: the URL of an MCP server - or the endpoint, for a client which
        /// named none.
        resource: String,
    },
}

/// Somebody who signed in, in one browser or one MCP client.
#[derive(Debug)]
pub struct Session {
    /// The id of the way they signed in by.
    pub google_auth: String,
    pub email: Email,
    pub holder: SessionHolder,
    /// When it was issued. Here and below - unix seconds.
    pub issued: i64,
    last_used: AtomicI64,
}

impl Session {
    pub fn new(
        google_auth: String,
        email: Email,
        holder: SessionHolder,
        issued: i64,
        last_used: i64,
    ) -> Self {
        Self {
            google_auth,
            email,
            holder,
            issued,
            last_used: AtomicI64::new(last_used),
        }
    }

    pub fn last_used(&self) -> i64 {
        self.last_used.load(Ordering::Relaxed)
    }

    /// Notes that it was shown at `now`. `false`: it was, a moment ago.
    pub fn used(&self, now: i64) -> bool {
        if now - self.last_used() < USE_IS_NOTED_EVERY_SEC {
            return false;
        }

        self.last_used.store(now, Ordering::Relaxed);
        true
    }

    pub fn is_of(&self, google_auth: &str, email: &str) -> bool {
        self.google_auth == google_auth && self.email.as_str() == email
    }

    /// Whether it may still let anybody in. `signed_in`: the last sign-in of its person, from any
    /// address.
    pub fn is_worth_keeping(&self, times: &SessionTimes, signed_in: Option<i64>, now: i64) -> bool {
        match self.holder {
            // The browser has thrown the cookie away by then.
            SessionHolder::Browser => now < self.issued + times.longest_sec(),
            SessionHolder::McpClient { .. } => {
                now < self.last_used() + UNUSED_TOKEN_IS_KEPT_SEC
                    || times.let_in(now, self.issued, signed_in)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: i64 = 24 * 60 * 60;

    fn session(holder: SessionHolder) -> Session {
        Session::new(
            "office".to_string(),
            Email::new("ivan@example.com".to_string()),
            holder,
            0,
            0,
        )
    }

    #[test]
    fn a_token_is_unguessable_and_known_by_its_hash() {
        let token = new_token();

        assert!(token.starts_with("mrp_"), "{token}");
        assert!(token.len() > 40, "{token}");
        assert_ne!(token, new_token());

        let id = SessionId::of_token(&token);
        assert_eq!(id, SessionId::of_token(&token));
        assert_ne!(id, SessionId::of_token(&new_token()));
        assert_eq!(SessionId::of_bytes(id.as_bytes()), Some(id));
        assert_eq!(SessionId::of_bytes(&[0; 31]), None);
    }

    #[test]
    fn a_use_is_noted_once_a_minute() {
        let session = session(SessionHolder::Browser);

        assert!(!session.used(59));
        assert_eq!(session.last_used(), 0);
        assert!(session.used(60));
        assert!(!session.used(61));
        assert_eq!(session.last_used(), 60);
    }

    #[test]
    fn a_cookie_is_kept_while_the_browser_has_it_and_a_token_while_it_is_shown() {
        // A week and a day.
        let times = SessionTimes::of_minutes(10080, 1440);

        let browser = session(SessionHolder::Browser);
        assert!(browser.is_worth_keeping(&times, None, 7 * DAY - 1));
        assert!(!browser.is_worth_keeping(&times, Some(7 * DAY), 7 * DAY));

        let token = session(SessionHolder::McpClient {
            client_id: "client".to_string(),
            resource: "https://mcp.example.com".to_string(),
        });
        // Its time is out, and the next sign-in brings it back.
        assert!(token.is_worth_keeping(&times, None, 89 * DAY));
        assert!(!token.is_worth_keeping(&times, None, 90 * DAY));
        // Nobody shows it, but it is still good where the person signed in.
        assert!(token.is_worth_keeping(&times, Some(85 * DAY), 90 * DAY));

        token.used(60 * DAY);
        assert!(token.is_worth_keeping(&times, None, 149 * DAY));
    }
}
