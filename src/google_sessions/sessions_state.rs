use std::sync::Arc;

use ahash::{AHashMap, AHashSet};

use super::{
    Session, SessionHolder, SessionId, SignedInUser, StoredSession, StoredSessions, StoredSignIn,
};
use crate::{
    configurations::IpListUsers,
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
        let last_issued = last_issued(&self.sessions);

        self.sign_ins.retain(|id, people| {
            let Some(google_auth) = google_auths.get(id) else {
                return false;
            };

            people.retain(|email, sign_ins| {
                let issued = last_issued
                    .get(&(id.as_str(), email.as_str()))
                    .copied()
                    .unwrap_or_default();

                sign_ins.retain(|_, at| now < google_auth.times.let_in_until(issued, Some(*at)));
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

    /// Who is let in at `now`, and from where: from every address they have signed in from, until
    /// their time there is out, and from the ones which are theirs by the whitelist or an ip list.
    /// An address somebody comes from and has not signed in from is not here: it is noted nowhere.
    /// Neither is who has no session left: they have to sign in again.
    pub fn signed_in_users(
        &self,
        google_auths: &GoogleAuths,
        ip_list_users: &IpListUsers,
        now: i64,
    ) -> Vec<SignedInUser> {
        let last_issued = last_issued(&self.sessions);
        let mut result = Vec::new();

        for google_auth in google_auths.all() {
            let id = google_auth.id.as_str();

            let people = google_auth.people(ip_list_users);
            let mut addresses_of_people = AHashSet::with_capacity(people.len());

            for person in &people {
                let user = person.user.as_str();
                let address = ClientKey::of(person.ip);
                addresses_of_people.insert((user, address));

                result.push(SignedInUser::whose_the_address_is(
                    id,
                    person,
                    self.signed_in_from(id, user, &address),
                ));
            }

            for (email, sign_ins) in self.sign_ins.get(id).into_iter().flatten() {
                let Some(issued) = last_issued.get(&(id, email.as_str())) else {
                    continue;
                };

                if !google_auth.lets_in(email) {
                    continue;
                }

                for (address, at) in sign_ins {
                    let until = google_auth.times.let_in_until(*issued, Some(*at));
                    let is_theirs = addresses_of_people.contains(&(email.as_str(), *address));

                    if now < until && !is_theirs {
                        result.push(SignedInUser::who_signed_in(id, email, *address, *at, until));
                    }
                }
            }
        }

        result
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

/// When the last session of each person was issued, by the way they sign in and the email.
fn last_issued(sessions: &AHashMap<SessionId, Arc<Session>>) -> AHashMap<(&str, &str), i64> {
    let mut result = AHashMap::new();

    for session in sessions.values() {
        let issued = result
            .entry((session.google_auth.as_str(), session.email.as_str()))
            .or_insert(session.issued);

        *issued = session.issued.max(*issued);
    }

    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secure::{StoredGoogleAuth, StoredWhitelistedPerson};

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

    /// A sign-in counts there for a minute, and a session lasts for an hour at any address.
    #[test]
    fn an_address_is_kept_while_a_session_of_its_person_is_let_in_there() {
        let google_auths = google_auths(&[IVAN]);
        google_auths.add_for_tests(&StoredGoogleAuth {
            id: "office".to_string(),
            emails: vec![IVAN.to_string()],
            same_ip_session_expiration: 1,
            other_ip_session_expiration: 60,
            ..Default::default()
        });

        let mut state = SessionsState::default();
        state.add(id("ivan"), session("office", IVAN, 0));
        state.note_sign_in("office", IVAN, address(1), 0);

        for (now, is_there) in [(3599, true), (3600, false)] {
            assert_eq!(
                state
                    .signed_in_users(&google_auths, &IpListUsers::new(), now)
                    .len(),
                usize::from(is_there),
                "{now}"
            );

            state.clean_up(&google_auths, now);
            assert_eq!(state.sign_ins_len(), usize::from(is_there), "{now}");
        }
    }

    #[test]
    fn who_is_let_in_is_told_with_every_address_they_signed_in_from() {
        let google_auths = google_auths(&[IVAN, PETR]);

        let mut state = SessionsState::default();
        state.add(id("ivan"), session("office", IVAN, 0));
        state.add(id("ivan again"), session("office", IVAN, 600));

        let claude_ai = crate::google_sessions::sign_in_address("160.79.106.7".parse().unwrap());
        let ip = |ip: &str| ClientKey::of(ip.parse().unwrap());

        for (address, at) in [
            (ip("8.8.8.8"), 0),
            (ip("2001:db8:1:2::1"), 900),
            (claude_ai, 1200),
        ] {
            state.note_sign_in("office", IVAN, address, at);
        }

        // He has signed out: there is no session.
        state.note_sign_in("office", PETR, address(1), 0);

        let users = |now: i64, google_auths: &GoogleAuths| {
            let mut result: Vec<_> = state
                .signed_in_users(google_auths, &IpListUsers::new(), now)
                .into_iter()
                .map(|user| {
                    assert_eq!(
                        (user.google_auth, user.user, user.ip_list),
                        ("office".into(), IVAN.into(), None)
                    );
                    (user.ip, user.country, user.signed_in, user.until)
                })
                .collect();
            result.sort();
            result
        };

        let usa = Some("USA".to_string());
        // From any address - an hour after the last session was issued.
        let of_google = ("8.8.8.8".to_string(), usa, Some(0), Some(600 + 3600));
        let of_network = (
            "2001:db8:1:2::/64".to_string(),
            None,
            Some(900),
            Some(900 + 3600),
        );
        let of_claude_ai = ("claude.ai".to_string(), None, Some(1200), Some(1200 + 3600));

        assert_eq!(
            users(1200, &google_auths),
            [of_network.clone(), of_google, of_claude_ai.clone()]
        );
        assert_eq!(users(4200, &google_auths), [of_network, of_claude_ai]);
        assert_eq!(users(4800, &google_auths), []);

        // Ivan is let in no more, though nothing is cleaned up yet.
        assert_eq!(users(1200, &self::google_auths(&[PETR])), []);
        google_auths.remove_for_tests("office");
        assert_eq!(users(1200, &google_auths), []);
    }

    #[test]
    fn an_address_which_is_of_a_person_is_told_once_and_lasts() {
        let ip_list_users = IpListUsers::new();
        ip_list_users.add_for_tests(
            "vpn",
            // The first is of Ivan by the whitelist.
            &[
                "10.0.0.1:anna",
                "10.0.0.3:anna",
                "10.0.0.4:ivan@example.com",
            ],
        );

        let google_auths = GoogleAuths::new();
        google_auths.add_for_tests(&StoredGoogleAuth {
            id: "office".to_string(),
            emails: vec![IVAN.to_string(), PETR.to_string()],
            same_ip_session_expiration: 60,
            other_ip_session_expiration: 60,
            whitelist: [(IVAN, "10.0.0.1"), (PETR, "10.0.0.2")]
                .map(|(email, ip)| StoredWhitelistedPerson {
                    email: email.to_string(),
                    ip: ip.to_string(),
                })
                .to_vec(),
            ip_white_list: Some("vpn".to_string()),
            ..Default::default()
        });

        let mut state = SessionsState::default();
        state.add(id("ivan"), session("office", IVAN, 0));
        // At his own addresses, and at the one of Petr.
        for octet in [1, 2, 4] {
            state.note_sign_in("office", IVAN, address(octet), 0);
        }

        let mut users: Vec<_> = state
            .signed_in_users(&google_auths, &ip_list_users, 60)
            .into_iter()
            .map(|user| (user.ip, user.user, user.signed_in, user.until, user.ip_list))
            .collect();
        users.sort();

        let vpn = || Some("vpn".to_string());

        assert_eq!(
            users,
            [
                ("10.0.0.1", IVAN, Some(0), None, None),
                ("10.0.0.2", IVAN, Some(0), Some(3600), None),
                ("10.0.0.2", PETR, None, None, None),
                ("10.0.0.3", "anna", None, None, vpn()),
                ("10.0.0.4", IVAN, Some(0), None, vpn()),
            ]
            .map(|(ip, user, signed_in, until, ip_list)| (
                ip.to_string(),
                user.to_string(),
                signed_in,
                until,
                ip_list
            ))
        );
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
