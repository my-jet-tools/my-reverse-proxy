use ahash::AHashMap;
use parking_lot::Mutex;

use super::{now_unix_seconds, random_secret};

/// How many bytes of entropy a code carries.
const CODE_BYTES: usize = 32;

/// Authorization codes are exchanged within moments of being issued, so a short
/// life is both enough and what OAuth 2.1 asks for.
pub const AUTH_CODE_TTL_SEC: i64 = 300;

/// A guard against a stuck flow filling memory; far above any real use, since
/// codes live five minutes and one is issued per consent.
const MAX_CODES: usize = 256;

/// What was agreed to when an authorization code was issued, by the code: each is
/// taken once, and within [`AUTH_CODE_TTL_SEC`].
///
/// The one piece of OAuth state that lives only in memory. It does not need to
/// survive a restart: a code is redeemed seconds after it is issued, so the worst
/// a restart mid-flow costs is one retry of the consent screen.
///
/// `parking_lot` because nothing is awaited under the lock.
pub struct OneTimeCodes<T> {
    issued: Mutex<AHashMap<String, Issued<T>>>,
}

struct Issued<T> {
    value: T,
    expires_at_sec: i64,
}

impl<T> OneTimeCodes<T> {
    pub fn new() -> Self {
        Self {
            issued: Mutex::new(AHashMap::new()),
        }
    }

    /// A new code, which `value` is taken by.
    pub fn issue(&self, value: T) -> String {
        let code = random_secret(CODE_BYTES);
        self.add(code.clone(), value, now_unix_seconds());
        code
    }

    /// Single use by construction: a replayed code finds nothing.
    pub fn take(&self, code: &str) -> Option<T> {
        let mut issued = self.issued.lock();
        remove_expired(&mut issued, now_unix_seconds());
        issued.remove(code).map(|issued| issued.value)
    }

    fn add(&self, code: String, value: T, now: i64) {
        let mut issued = self.issued.lock();
        remove_expired(&mut issued, now);

        // Drop the oldest rather than refuse to issue: a fresh consent should
        // always work, and stale codes are worthless anyway.
        if issued.len() >= MAX_CODES {
            if let Some(oldest) = oldest_code(&issued) {
                issued.remove(&oldest);
            }
        }

        issued.insert(
            code,
            Issued {
                value,
                expires_at_sec: now + AUTH_CODE_TTL_SEC,
            },
        );
    }
}

fn remove_expired<T>(issued: &mut AHashMap<String, Issued<T>>, now: i64) {
    issued.retain(|_, issued| issued.expires_at_sec > now);
}

fn oldest_code<T>(issued: &AHashMap<String, Issued<T>>) -> Option<String> {
    issued
        .iter()
        .min_by_key(|(_, issued)| issued.expires_at_sec)
        .map(|(code, _)| code.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_code_can_be_redeemed_once() {
        let codes = OneTimeCodes::new();

        let code = codes.issue("agreed");

        assert!(code.len() >= 40, "an unguessable code: {code}");
        assert_eq!(codes.take(&code), Some("agreed"));
        assert_eq!(codes.take(&code), None, "a replay finds nothing");
        assert_eq!(codes.take("never-issued"), None);
    }

    #[test]
    fn an_expired_code_is_not_redeemable() {
        let codes = OneTimeCodes::new();
        let now = now_unix_seconds();

        codes.add("old".to_string(), (), now - AUTH_CODE_TTL_SEC);
        codes.add("last-moment".to_string(), (), now - AUTH_CODE_TTL_SEC + 60);

        assert_eq!(codes.take("old"), None);
        assert_eq!(codes.take("last-moment"), Some(()));
    }

    #[test]
    fn the_store_stays_bounded_and_the_oldest_code_goes() {
        let codes = OneTimeCodes::new();
        let now = now_unix_seconds();

        codes.add("oldest".to_string(), (), now - 60);

        for index in 0..MAX_CODES {
            codes.add(format!("code-{index}"), (), now);
        }

        assert_eq!(codes.issued.lock().len(), MAX_CODES);
        assert_eq!(codes.take("oldest"), None);
        assert_eq!(codes.take("code-0"), Some(()));
    }
}
