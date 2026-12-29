use std::net::IpAddr;

use ahash::AHashMap;

use crate::oauth::{constant_time_eq, random_secret};

/// How long a person has to sign in at Google.
pub const SIGN_IN_TAKES_SEC: i64 = 10 * 60;

/// How many people of one address may be at Google at a time: an office is one address.
const MAX_OF_ADDRESS: usize = 100;

const MAX_OF_ALL: usize = 10_000;

/// How many bytes of entropy a state and a nonce carry.
const SECRET_BYTES: usize = 32;

/// A browser which was sent to Google to sign its person in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingSignIn {
    /// The id of the way to sign in.
    pub google_auth: String,
    /// Scheme and host of the endpoint it was sent from.
    pub base_url: String,
    /// What it asked the endpoint for: the path with the query. It gets there once it is back.
    pub return_to: String,
    pub ip: Option<IpAddr>,
}

struct Pending {
    sign_in: PendingSignIn,
    /// Only the browser which was sent to Google may come back: it keeps this in a cookie.
    nonce: String,
    until: i64,
}

/// The browsers which are at Google now, by the `state` they come back with. In memory alone: a
/// sign-in a restart came in the middle of is started again.
///
/// Anybody can start one, so there may be so many of them. One which is over the limit is refused,
/// and never takes the place of another.
pub struct PendingSignIns {
    items: parking_lot::Mutex<AHashMap<String, Pending>>,
}

impl PendingSignIns {
    pub fn new() -> Self {
        Self {
            items: parking_lot::Mutex::new(AHashMap::new()),
        }
    }

    /// What a browser which has no nonce yet is given one. A browser which has one keeps it: two
    /// of its tabs may be at Google at once.
    pub fn nonce_of_browser(cookie: Option<&str>) -> String {
        let nonce = random_secret(SECRET_BYTES);

        match cookie {
            Some(cookie)
                if cookie.len() == nonce.len()
                    && cookie.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')
                    }) =>
            {
                cookie.to_string()
            }
            _ => nonce,
        }
    }

    /// The `state` the browser goes to Google with. `None`: too many are there.
    pub fn start(&self, sign_in: PendingSignIn, nonce: &str, now: i64) -> Option<String> {
        let mut items = self.items.lock();

        items.retain(|_, pending| now < pending.until);

        let of_address = items
            .values()
            .filter(|pending| pending.sign_in.ip == sign_in.ip)
            .count();

        if items.len() >= MAX_OF_ALL || (sign_in.ip.is_some() && of_address >= MAX_OF_ADDRESS) {
            return None;
        }

        let state = random_secret(SECRET_BYTES);

        items.insert(
            state.clone(),
            Pending {
                sign_in,
                nonce: nonce.to_string(),
                until: now + SIGN_IN_TAKES_SEC,
            },
        );

        Some(state)
    }

    /// The browser with `nonce` is back with `state`. `None`: it was not sent there, or it was too
    /// long ago - or it is back already.
    pub fn finish(&self, state: &str, nonce: &str, now: i64) -> Option<PendingSignIn> {
        let mut items = self.items.lock();

        let pending = items.get(state)?;

        if now >= pending.until || !constant_time_eq(pending.nonce.as_bytes(), nonce.as_bytes()) {
            return None;
        }

        items.remove(state).map(|pending| pending.sign_in)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000;

    fn sign_in(ip: &str) -> PendingSignIn {
        PendingSignIn {
            google_auth: "office".to_string(),
            base_url: "https://mcp.example.com".to_string(),
            return_to: "/report?day=1".to_string(),
            ip: ip.parse().ok(),
        }
    }

    #[test]
    fn a_browser_comes_back_once_and_in_time_and_no_other_does() {
        let pending = PendingSignIns::new();
        let start = || pending.start(sign_in("10.0.0.1"), "nonce", NOW).unwrap();

        let state = start();
        assert_eq!(pending.finish(&state, "another", NOW), None);
        assert_eq!(pending.finish("another", "nonce", NOW), None);
        assert_eq!(
            pending.finish(&state, "nonce", NOW + SIGN_IN_TAKES_SEC - 1),
            Some(sign_in("10.0.0.1"))
        );
        assert_eq!(pending.finish(&state, "nonce", NOW), None);

        let state = start();
        assert_eq!(
            pending.finish(&state, "nonce", NOW + SIGN_IN_TAKES_SEC),
            None
        );
    }

    #[test]
    fn an_address_has_so_many_at_a_time_and_does_not_hold_the_others_up() {
        let pending = PendingSignIns::new();
        let start = |ip: &str, now: i64| pending.start(sign_in(ip), "nonce", now);

        let first = start("10.0.0.1", NOW).unwrap();
        for _ in 1..MAX_OF_ADDRESS {
            assert!(start("10.0.0.1", NOW).is_some());
        }

        assert!(start("10.0.0.1", NOW).is_none());
        assert!(start("10.0.0.2", NOW).is_some());

        // The one which is back makes room, and so does the time.
        assert!(pending.finish(&first, "nonce", NOW).is_some());
        assert!(start("10.0.0.1", NOW).is_some());
        assert!(start("10.0.0.1", NOW).is_none());
        assert!(start("10.0.0.1", NOW + SIGN_IN_TAKES_SEC).is_some());
    }

    #[test]
    fn all_together_have_so_many() {
        let pending = PendingSignIns::new();

        // Of a unix socket: with no address.
        for _ in 0..MAX_OF_ALL {
            assert!(pending.start(sign_in("-"), "nonce", NOW).is_some());
        }

        assert!(pending.start(sign_in("-"), "nonce", NOW).is_none());
        assert!(pending.start(sign_in("10.0.0.1"), "nonce", NOW).is_none());
    }

    #[test]
    fn a_browser_keeps_its_nonce() {
        let nonce = PendingSignIns::nonce_of_browser(None);

        assert_eq!(PendingSignIns::nonce_of_browser(Some(&nonce)), nonce);

        for cookie in ["", "short", &"=".repeat(nonce.len())] {
            assert_ne!(PendingSignIns::nonce_of_browser(Some(cookie)), cookie);
        }
    }
}
