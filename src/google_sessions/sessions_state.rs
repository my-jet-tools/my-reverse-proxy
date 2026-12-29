use std::sync::Arc;

use ahash::AHashMap;

use super::{Session, SessionHolder, SessionId, StoredSession, StoredSessions, StoredSignIn};
use crate::{
    secure::GoogleAuths,
    types::{ClientKey, Email},
};

/// The most sessions a person has: with the next one, the one which was not used the longest goes.
const MAX_SESSIONS_OF_PERSON: usize = 1000;

/// The sessions, and from where each person has signed in. Never changed in place: see
/// [`super::GoogleSessions`].
#[derive(Clone, Default)]
pub(super) struct SessionsState {
    sessions: AHashMap<SessionId, Arc<Session>>,
    /// The id of the way to sign in, then the email.
    sign_ins: AHashMap<String, AHashMap<String, SignIns>>,
}

/// The last sign-in of a person from each address.
type SignIns = AHashMap<ClientKey, i64>;

impl SessionsState {
    pub fn get(&self, id: &SessionId) -> Option<&Arc<Session>> {
        self.sessions.get(id)
    }

    pub fn signed_in_from(
        &self,
        google_auth: &str,
        email: &str,
        address: &ClientKey,
    ) -> Option<i64> {
        self.sign_ins
            .get(google_auth)?
            .get(email)?
            .get(address)
            .copied()
    }

    pub fn add(&mut self, id: SessionId, session: Session) {
        self.make_room_for(&session);
        self.sessions.insert(id, Arc::new(session));
    }

    /// `false`: there is no such session.
    pub fn remove(&mut self, id: &SessionId) -> bool {
        self.sessions.remove(id).is_some()
    }

    /// `email` signed in with Google at `at`, and is at `address`.
    pub fn note_sign_in(&mut self, google_auth: &str, email: &str, address: ClientKey, at: i64) {
        let last = self
            .sign_ins
            .entry(google_auth.to_string())
            .or_default()
            .entry(email.to_string())
            .or_default()
            .entry(address)
            .or_insert(at);

        *last = at.max(*last);
    }

    /// Takes away the sessions and the sign-ins which let nobody in any more: their time is out, or
    /// the way they were made by does not let the person in - or is gone. `false`: there are none.
    pub fn clean_up(&mut self, google_auths: &GoogleAuths, now: i64) -> bool {
        let before = (self.sessions.len(), self.sign_ins_len());

        self.sign_ins.retain(|google_auth, people| {
            let Some(google_auth) = google_auths.get(google_auth) else {
                return false;
            };

            people.retain(|email, sign_ins| {
                sign_ins.retain(|_, at| now < *at + google_auth.times.same_ip_sec);
                !sign_ins.is_empty() && google_auth.lets_in(email)
            });

            !people.is_empty()
        });

        let sign_ins = &self.sign_ins;

        self.sessions.retain(|_, session| {
            let Some(google_auth) = google_auths.get(&session.google_auth) else {
                return false;
            };

            let email = session.email.as_str();
            let signed_in = sign_ins
                .get(&session.google_auth)
                .and_then(|people| people.get(email))
                .and_then(|sign_ins| sign_ins.values().max().copied());

            google_auth.lets_in(email)
                && session.is_worth_keeping(&google_auth.times, signed_in, now)
        });

        before != (self.sessions.len(), self.sign_ins_len())
    }

    fn sign_ins_len(&self) -> usize {
        self.sign_ins
            .values()
            .flat_map(|people| people.values())
            .map(|sign_ins| sign_ins.len())
            .sum()
    }

    fn make_room_for(&mut self, new: &Session) {
        let mut of_person: Vec<(i64, SessionId)> = self
            .sessions
            .iter()
            .filter(|(_, session)| session.is_of(&new.google_auth, new.email.as_str()))
            .map(|(id, session)| (session.last_used(), *id))
            .collect();

        let Some(too_many) = (of_person.len() + 1).checked_sub(MAX_SESSIONS_OF_PERSON) else {
            return;
        };

        of_person.sort_unstable_by_key(|(last_used, _)| *last_used);

        for (_, id) in of_person.iter().take(too_many) {
            self.sessions.remove(id);
        }
    }

    pub fn to_stored(&self) -> StoredSessions {
        let sessions = self
            .sessions
            .iter()
            .map(|(id, session)| {
                let (client_id, resource) = match &session.holder {
                    SessionHolder::Browser => Default::default(),
                    SessionHolder::McpClient {
                        client_id,
                        resource,
                    } => (client_id.clone(), resource.clone()),
                };

                StoredSession {
                    id: id.as_bytes().to_vec(),
                    google_auth: session.google_auth.clone(),
                    email: session.email.as_str().to_string(),
                    client_id,
                    resource,
                    issued: session.issued,
                    last_used: session.last_used(),
                }
            })
            .collect();

        let mut sign_ins = Vec::with_capacity(self.sign_ins_len());

        for (google_auth, people) in &self.sign_ins {
            for (email, addresses) in people {
                for (address, at) in addresses {
                    sign_ins.push(StoredSignIn {
                        google_auth: google_auth.clone(),
                        email: email.clone(),
                        address: address.as_bytes().to_vec(),
                        at: *at,
                    });
                }
            }
        }

        StoredSessions { sessions, sign_ins }
    }

    pub fn of_stored(stored: StoredSessions) -> Self {
        let mut result = Self::default();

        for session in stored.sessions {
            let Some(id) = SessionId::of_bytes(&session.id) else {
                continue;
            };

            let holder = if session.client_id.is_empty() {
                SessionHolder::Browser
            } else {
                SessionHolder::McpClient {
                    client_id: session.client_id,
                    resource: session.resource,
                }
            };

            result.sessions.insert(
                id,
                Arc::new(Session::new(
                    session.google_auth,
                    Email::new(session.email),
                    holder,
                    session.issued,
                    session.last_used,
                )),
            );
        }

        for sign_in in stored.sign_ins {
            if let Some(address) = ClientKey::of_bytes(&sign_in.address) {
                result.note_sign_in(&sign_in.google_auth, &sign_in.email, address, sign_in.at);
            }
        }

        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secure::StoredGoogleAuth;

    const IVAN: &str = "ivan@example.com";
    const PETR: &str = "petr@example.com";

    fn session(google_auth: &str, email: &str, issued: i64) -> Session {
        Session::new(
            google_auth.to_string(),
            Email::new(email.to_string()),
            SessionHolder::Browser,
            issued,
            issued,
        )
    }

    fn id(name: &str) -> SessionId {
        SessionId::of_token(name)
    }

    fn address(last: u8) -> ClientKey {
        ClientKey::V4([10, 0, 0, last])
    }

    /// `office`: lets in the `emails`, for an hour.
    fn google_auths(emails: &[&str]) -> GoogleAuths {
        let result = GoogleAuths::new();
        result.add_for_tests(&StoredGoogleAuth {
            id: "office".to_string(),
            emails: emails.iter().map(|email| email.to_string()).collect(),
            same_ip_session_expiration: 60,
            other_ip_session_expiration: 60,
            ..Default::default()
        });
        result
    }

    #[test]
    fn the_last_sign_in_from_an_address_is_the_one_which_counts() {
        let mut state = SessionsState::default();

        state.note_sign_in("office", IVAN, address(1), 200);
        // A client may be told of an older one: see `claude_token`.
        state.note_sign_in("office", IVAN, address(1), 100);
        state.note_sign_in("office", IVAN, address(2), 100);

        for (google_auth, email, address, at) in [
            ("office", IVAN, address(1), Some(200)),
            ("office", IVAN, address(2), Some(100)),
            ("office", IVAN, address(3), None),
            ("office", PETR, address(1), None),
            ("home", IVAN, address(1), None),
        ] {
            assert_eq!(state.signed_in_from(google_auth, email, &address), at);
        }
    }

    #[test]
    fn what_lets_nobody_in_is_taken_away() {
        let mut state = SessionsState::default();
        state.add(id("ivan"), session("office", IVAN, 0));
        state.add(id("petr"), session("office", PETR, 0));
        state.add(id("home"), session("home", IVAN, 0));
        state.note_sign_in("office", IVAN, address(1), 0);
        state.note_sign_in("office", PETR, address(1), 0);
        state.note_sign_in("home", IVAN, address(1), 0);

        // Another way to sign in is there no more.
        assert!(state.clean_up(&google_auths(&[IVAN, PETR]), 1));
        assert!(state.get(&id("home")).is_none());
        assert_eq!((state.sessions.len(), state.sign_ins_len()), (2, 2));
        assert!(!state.clean_up(&google_auths(&[IVAN, PETR]), 1));

        // Petr is let in no more.
        assert!(state.clean_up(&google_auths(&[IVAN]), 1));
        assert!(state.get(&id("petr")).is_none());
        assert_eq!((state.sessions.len(), state.sign_ins_len()), (1, 1));

        // The time is out.
        assert!(state.clean_up(&google_auths(&[IVAN]), 3600));
        assert_eq!((state.sessions.len(), state.sign_ins_len()), (0, 0));
    }

    #[test]
    fn a_person_has_so_many_sessions_and_the_one_not_used_the_longest_goes() {
        let mut state = SessionsState::default();
        state.add(id("petr"), session("office", PETR, 0));

        for issued in 1..=MAX_SESSIONS_OF_PERSON as i64 {
            state.add(
                id(&issued.to_string()),
                session("office", IVAN, issued * 100),
            );
        }
        state.get(&id("1")).unwrap().used(1_000_000);

        state.add(id("new"), session("office", IVAN, 1_000_000));

        assert_eq!(state.sessions.len(), MAX_SESSIONS_OF_PERSON + 1);
        assert!(state.get(&id("2")).is_none());

        for name in ["1", "3", "new", "petr"] {
            assert!(state.get(&id(name)).is_some(), "{name}");
        }
    }
}
