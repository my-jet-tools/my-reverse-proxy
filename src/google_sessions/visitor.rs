use std::{net::IpAddr, sync::Arc};

use super::{GoogleSessions, Session, SessionHolder};
use crate::{
    configurations::IpListUsers, oauth::audience_allows, secure::GoogleAuth, types::Email,
};

/// What a request comes with to show its session.
#[derive(Debug, Clone, Copy)]
pub enum Credential<'s> {
    /// The cookie of a browser.
    Cookie(&'s str),
    /// The access token of an MCP client, for the MCP server at `resource_path` of the endpoint
    /// `base_url`.
    AccessToken {
        token: &'s str,
        base_url: &'s str,
        resource_path: &'s str,
    },
}

/// Whose a request is.
#[derive(Debug)]
pub enum Visitor {
    Person(Email),
    /// It shows no session.
    Unknown,
    /// It shows one which is over, or is of nobody.
    SessionIsOver,
}

/// Whose the request from `ip` at `now` is.
///
/// Its own session comes first, then the address - by the whitelist, or by the ip list
/// `google_auth` takes: an address may be of a whole office, and whoever has signed in there is who
/// they are. For the same reason a person whose session is over is asked to sign in, and does not
/// become the one of the address.
pub fn who_is(
    sessions: &GoogleSessions,
    google_auth: &GoogleAuth,
    ip_list_users: &IpListUsers,
    credential: Option<Credential<'_>>,
    ip: Option<IpAddr>,
    now: i64,
) -> Visitor {
    let session =
        credential.and_then(|credential| shown_session(sessions, google_auth, credential));

    if let Some(session) = session.as_ref() {
        sessions.note_use(session, now);

        if is_let_in(sessions, google_auth, session, ip, now) {
            return Visitor::Person(session.email.clone());
        }
    }

    if let Some(user) = ip.and_then(|ip| google_auth.person_at(ip, ip_list_users)) {
        let is_of_another = session
            .as_ref()
            .is_some_and(|session| session.email.as_str() != user.as_str());

        if !is_of_another {
            return Visitor::Person(user);
        }
    }

    if credential.is_some() {
        Visitor::SessionIsOver
    } else {
        Visitor::Unknown
    }
}

/// Whether `session` still lets its person in from `ip`.
fn is_let_in(
    sessions: &GoogleSessions,
    google_auth: &GoogleAuth,
    session: &Session,
    ip: Option<IpAddr>,
    now: i64,
) -> bool {
    let email = session.email.as_str();
    let signed_in_here = ip.and_then(|ip| sessions.signed_in_from(&google_auth.id, email, ip));

    google_auth.lets_in(email)
        && google_auth
            .times
            .let_in(now, session.issued, signed_in_here)
}

/// The session `credential` shows: one of this way to sign in, held by whom it is of, and for the
/// MCP server it is shown to.
pub(super) fn shown_session(
    sessions: &GoogleSessions,
    google_auth: &GoogleAuth,
    credential: Credential<'_>,
) -> Option<Arc<Session>> {
    let (Credential::Cookie(token) | Credential::AccessToken { token, .. }) = credential;

    let session = sessions.find(token)?;

    let is_the_one = match (credential, &session.holder) {
        (Credential::Cookie(_), SessionHolder::Browser) => true,
        (
            Credential::AccessToken {
                base_url,
                resource_path,
                ..
            },
            SessionHolder::McpClient { resource, .. },
        ) => audience_allows(resource, base_url, resource_path),
        _ => false,
    };

    (is_the_one && session.google_auth == google_auth.id).then_some(session)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        google_sessions::NewSession,
        secure::{StoredGoogleAuth, StoredWhitelistedPerson},
    };

    const NOW: i64 = 1_800_000_000;
    const HOUR: i64 = 60 * 60;
    const DAY: i64 = 24 * HOUR;

    const HOME: &str = "203.0.113.5";
    const ELSEWHERE: &str = "198.51.100.7";
    const OFFICE: &str = "192.0.2.1";

    const BASE_URL: &str = "https://mcp.example.com";

    /// A week from the address of the sign-in, a day from any other. `OFFICE` is of petr.
    fn google_auth(emails: &[&str]) -> GoogleAuth {
        GoogleAuth::of_stored(&StoredGoogleAuth {
            id: "office".to_string(),
            emails: emails.iter().map(|email| email.to_string()).collect(),
            same_ip_session_expiration: 10080,
            other_ip_session_expiration: 1440,
            whitelist: vec![StoredWhitelistedPerson {
                email: "petr@example.com".to_string(),
                ip: OFFICE.to_string(),
            }],
            ..Default::default()
        })
        .unwrap()
    }

    fn everybody() -> GoogleAuth {
        google_auth(&["ivan@example.com", "petr@example.com"])
    }

    struct Test {
        sessions: Arc<GoogleSessions>,
        ip_list_users: IpListUsers,
    }

    impl Test {
        fn new() -> Self {
            Self {
                sessions: Arc::new(GoogleSessions::new()),
                ip_list_users: IpListUsers::new(),
            }
        }

        async fn issue(&self, email: &str, resource: Option<&str>, ip: &str, now: i64) -> String {
            let holder = match resource {
                None => SessionHolder::Browser,
                Some(resource) => SessionHolder::McpClient {
                    client_id: "client".to_string(),
                    resource: resource.to_string(),
                },
            };

            self.sessions
                .issue(
                    NewSession {
                        google_auth: "office",
                        email: &Email::new(email.to_string()),
                        holder,
                        signed_in: now,
                        ip: ip.parse().ok(),
                        instead_of: None,
                    },
                    now,
                )
                .await
        }

        /// `ivan`, `petr`, `unknown` or `over`.
        fn who(
            &self,
            google_auth: &GoogleAuth,
            credential: Option<Credential<'_>>,
            ip: &str,
            now: i64,
        ) -> String {
            match who_is(
                &self.sessions,
                google_auth,
                &self.ip_list_users,
                credential,
                ip.parse().ok(),
                now,
            ) {
                Visitor::Person(email) => email.as_str().split('@').next().unwrap().to_string(),
                Visitor::Unknown => "unknown".to_string(),
                Visitor::SessionIsOver => "over".to_string(),
            }
        }
    }

    fn access_token<'s>(token: &'s str, resource_path: &'s str) -> Option<Credential<'s>> {
        Some(Credential::AccessToken {
            token,
            base_url: BASE_URL,
            resource_path,
        })
    }

    #[tokio::test]
    async fn a_session_lasts_a_week_where_the_person_signed_in_and_a_day_elsewhere() {
        let test = Test::new();
        let google_auth = everybody();
        let token = test
            .issue("ivan@example.com", Some(BASE_URL), HOME, NOW)
            .await;
        let cookie = test.issue("ivan@example.com", None, HOME, NOW).await;

        for (ip, after, who) in [
            (HOME, 0, "ivan"),
            (HOME, 7 * DAY - 1, "ivan"),
            (HOME, 7 * DAY, "over"),
            (ELSEWHERE, DAY - 1, "ivan"),
            (ELSEWHERE, DAY, "over"),
            // By a unix socket: from no address.
            ("-", DAY - 1, "ivan"),
            ("-", DAY, "over"),
        ] {
            for credential in [
                access_token(&token, "/jetdev"),
                Some(Credential::Cookie(&cookie)),
            ] {
                assert_eq!(
                    test.who(&google_auth, credential, ip, NOW + after),
                    who,
                    "{ip} {after} {credential:?}"
                );
            }
        }
    }

    /// One sign-in is enough for all the MCP servers of a person at the address.
    #[tokio::test]
    async fn a_sign_in_brings_back_every_session_of_the_person_from_there() {
        let test = Test::new();
        let google_auth = everybody();
        let old = test
            .issue("ivan@example.com", Some(BASE_URL), HOME, NOW)
            .await;
        let of_petr = test
            .issue("petr@example.com", Some(BASE_URL), HOME, NOW)
            .await;

        let later = NOW + 30 * DAY;
        assert_eq!(
            test.who(&google_auth, access_token(&old, "/jetdev"), HOME, later),
            "over"
        );

        test.issue("ivan@example.com", None, HOME, later).await;

        for (token, ip, who) in [
            (&old, HOME, "ivan"),
            (&old, ELSEWHERE, "over"),
            (&of_petr, HOME, "over"),
        ] {
            assert_eq!(
                test.who(&google_auth, access_token(token, "/jetdev"), ip, later),
                who,
                "{ip}"
            );
        }
    }

    /// claude.ai comes from another address of Anthropic every time.
    #[tokio::test]
    async fn the_network_of_anthropic_is_one_address() {
        let test = Test::new();
        let google_auth = everybody();
        let token = test
            .issue("ivan@example.com", Some(BASE_URL), "160.79.106.7", NOW)
            .await;

        for (ip, who) in [
            ("160.79.106.8", "ivan"),
            ("153.61.216.1", "ivan"),
            (HOME, "over"),
        ] {
            assert_eq!(
                test.who(&google_auth, access_token(&token, "/"), ip, NOW + 6 * DAY),
                who,
                "{ip}"
            );
        }
    }

    #[tokio::test]
    async fn an_address_of_the_whitelist_needs_no_sign_in_and_takes_nobody_for_another() {
        let test = Test::new();
        let google_auth = everybody();
        let of_ivan = test
            .issue("ivan@example.com", Some(BASE_URL), HOME, NOW)
            .await;
        let of_petr = test
            .issue("petr@example.com", Some(BASE_URL), HOME, NOW)
            .await;

        for (token, after, who) in [
            (None, 0, "petr"),
            (Some("mrp_unknown"), 0, "petr"),
            (Some(of_petr.as_str()), 30 * DAY, "petr"),
            // Ivan has signed in himself, and is not petr when his time is out either.
            (Some(of_ivan.as_str()), 0, "ivan"),
            (Some(of_ivan.as_str()), 30 * DAY, "over"),
        ] {
            assert_eq!(
                test.who(
                    &google_auth,
                    token.and_then(|token| access_token(token, "/jetdev")),
                    OFFICE,
                    NOW + after
                ),
                who,
                "{token:?} {after}"
            );
        }

        assert_eq!(test.who(&google_auth, None, HOME, NOW), "unknown");
    }

    /// The people of an ip list are let in as the ones of the whitelist are, whoever else signs in.
    #[tokio::test]
    async fn an_address_an_ip_list_gives_to_a_user_needs_no_sign_in() {
        let test = Test::new();
        test.ip_list_users.add_for_tests(
            "vpn",
            &[
                "198.51.100.7:ivan@example.com",
                "198.51.100.8",
                "198.51.100.9:anna",
            ],
        );

        let google_auth = GoogleAuth::of_stored(&StoredGoogleAuth {
            id: "office".to_string(),
            emails: vec!["petr@example.com".to_string()],
            same_ip_session_expiration: 10080,
            other_ip_session_expiration: 1440,
            ip_white_list: Some("vpn".to_string()),
            ..Default::default()
        })
        .unwrap();

        for (ip, who) in [
            (ELSEWHERE, "ivan"),
            ("198.51.100.9", "anna"),
            // The list lets it in, and does not say whose it is.
            ("198.51.100.8", "unknown"),
            (HOME, "unknown"),
            // By a unix socket: from no address.
            ("-", "unknown"),
        ] {
            assert_eq!(test.who(&google_auth, None, ip, NOW), who, "{ip}");
        }

        // Petr has signed in at the address of ivan: he is who he is, and is not ivan when his time
        // is out.
        let of_petr = test
            .issue("petr@example.com", Some(BASE_URL), ELSEWHERE, NOW)
            .await;
        for (after, who) in [(0, "petr"), (30 * DAY, "over")] {
            assert_eq!(
                test.who(
                    &google_auth,
                    access_token(&of_petr, "/jetdev"),
                    ELSEWHERE,
                    NOW + after
                ),
                who,
                "{after}"
            );
        }

        // The list gives the address to nobody any more.
        test.ip_list_users
            .add_for_tests("vpn", &["198.51.100.7", "198.51.100.8"]);
        assert_eq!(test.who(&google_auth, None, ELSEWHERE, NOW), "unknown");

        // A way to sign in which takes no list is not concerned.
        test.ip_list_users
            .add_for_tests("vpn", &["198.51.100.7:ivan@example.com"]);
        assert_eq!(test.who(&everybody(), None, ELSEWHERE, NOW), "unknown");
    }

    #[tokio::test]
    async fn a_session_is_good_for_what_it_was_issued_for_and_no_more() {
        let test = Test::new();
        let google_auth = everybody();
        let token = test
            .issue(
                "ivan@example.com",
                Some("https://mcp.example.com/jetdev"),
                HOME,
                NOW,
            )
            .await;
        let cookie = test.issue("ivan@example.com", None, HOME, NOW).await;

        let on_another_host = Some(Credential::AccessToken {
            token: &token,
            base_url: "https://another.example.com",
            resource_path: "/jetdev",
        });

        for (credential, who) in [
            (access_token(&token, "/jetdev"), "ivan"),
            (access_token(&token, "/another"), "over"),
            (on_another_host, "over"),
            (access_token("mrp_unknown", "/jetdev"), "over"),
            // A cookie is no token, and a token is no cookie.
            (access_token(&cookie, "/jetdev"), "over"),
            (Some(Credential::Cookie(&token)), "over"),
            (Some(Credential::Cookie(&cookie)), "ivan"),
        ] {
            assert_eq!(
                test.who(&google_auth, credential, HOME, NOW),
                who,
                "{credential:?}"
            );
        }

        // Another way to sign in is another one, whoever it lets in.
        let mut another = everybody();
        another.id = "another".to_string();
        assert_eq!(
            test.who(&another, access_token(&token, "/jetdev"), HOME, NOW),
            "over"
        );
    }

    #[tokio::test]
    async fn who_is_let_in_no_more_is_not_let_in_by_a_session_either() {
        let test = Test::new();
        let token = test
            .issue("ivan@example.com", Some(BASE_URL), HOME, NOW)
            .await;

        let without_ivan = google_auth(&["petr@example.com"]);
        assert_eq!(
            test.who(&without_ivan, access_token(&token, "/"), HOME, NOW),
            "over"
        );
    }

    #[tokio::test]
    async fn a_use_is_noted_when_the_time_is_out_too() {
        let test = Test::new();
        let token = test
            .issue("ivan@example.com", Some(BASE_URL), HOME, NOW)
            .await;

        let later = NOW + 30 * DAY;
        test.who(&everybody(), access_token(&token, "/"), HOME, later);

        assert_eq!(test.sessions.find(&token).unwrap().last_used(), later);
    }
}
