use std::{
    net::IpAddr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

use arc_swap::{ArcSwap, ArcSwapOption};

use super::{
    new_token, sign_in_address, CodeGrant, PendingSignIns, Session, SessionHolder, SessionId,
    SessionsFile, SessionsState, SignedInUser,
};
use crate::{
    configurations::IpListUsers,
    oauth::OneTimeCodes,
    secure::{GoogleAuths, SecureKey},
    types::Email,
};

/// The sessions of everybody who signed in with Google, and what is on the way to one.
///
/// They are in memory, and in an encrypted file next to the secure store. Every request looks its
/// session up, while they change with a sign-in: so the state is read with no lock, and is copied
/// by whoever changes it.
pub struct GoogleSessions {
    state: ArcSwap<SessionsState>,
    /// How many changes there were. Held by whoever makes one.
    changes: parking_lot::Mutex<u64>,
    /// A use of a session was noted, and is not written.
    used: AtomicBool,
    /// `None`: the store is not opened - and then there is no session either.
    file: ArcSwapOption<SessionsFile>,
    /// The last change which is in the file. Of tokio, as it is held while the file is written: so
    /// the writes go one after another, and each writes the state as it is when its turn comes.
    written: tokio::sync::Mutex<u64>,
    /// The browsers which are at Google now.
    pub pending: PendingSignIns,
    /// The codes MCP clients come for their access tokens with.
    pub codes: OneTimeCodes<CodeGrant>,
}

/// Somebody signed in: a session is made of it.
pub struct NewSession<'s> {
    pub google_auth: &'s str,
    pub email: &'s Email,
    pub holder: SessionHolder,
    /// When the person signed in with Google - not when the session is made of it.
    pub signed_in: i64,
    /// Where whoever gets the session is. `None`: it came by a unix socket.
    pub ip: Option<IpAddr>,
    /// What the browser showed before, if it did: that session ends.
    pub instead_of: Option<&'s str>,
}

impl GoogleSessions {
    pub fn new() -> Self {
        Self {
            state: ArcSwap::from_pointee(SessionsState::default()),
            changes: parking_lot::Mutex::new(0),
            used: AtomicBool::new(false),
            file: ArcSwapOption::empty(),
            written: tokio::sync::Mutex::new(0),
            pending: PendingSignIns::new(),
            codes: OneTimeCodes::new(),
        }
    }

    /// Takes the sessions the file at `path` keeps; from now on they are kept there. A file which
    /// can not be read is no obstacle: see [`SessionsFile::read`].
    pub async fn open(&self, path: String, files_key: SecureKey) {
        let file = Arc::new(SessionsFile::new(path, files_key));

        let stored = {
            let file = file.clone();
            tokio::task::spawn_blocking(move || file.read()).await
        };

        match stored {
            Ok(stored) => self.state.store(Arc::new(SessionsState::of_stored(stored))),
            Err(err) => println!("Google sessions: reading them did not end: {err}"),
        }

        self.file.store(Some(file));
    }

    /// The session which `token` shows.
    pub fn find(&self, token: &str) -> Option<Arc<Session>> {
        self.state.load().get(&SessionId::of_token(token)).cloned()
    }

    /// When `email` signed in with Google from the address `ip` last - in whichever browser, for
    /// whichever client.
    pub fn signed_in_from(&self, google_auth: &str, email: &str, ip: IpAddr) -> Option<i64> {
        self.state
            .load()
            .signed_in_from(google_auth, email, &sign_in_address(ip))
    }

    /// Who is let in at `now` by the ways to sign in `google_auths`, and from where: by the users in
    /// order.
    pub fn signed_in_users(
        &self,
        google_auths: &GoogleAuths,
        ip_list_users: &IpListUsers,
        now: i64,
    ) -> Vec<SignedInUser> {
        let mut result = self
            .state
            .load()
            .signed_in_users(google_auths, ip_list_users, now);

        result.sort_by(|a, b| {
            (&a.user, &a.google_auth, &a.ip).cmp(&(&b.user, &b.google_auth, &b.ip))
        });

        result
    }

    /// Notes that `session` was shown at `now`.
    pub fn note_use(&self, session: &Session, now: i64) {
        if session.used(now) {
            self.used.store(true, Ordering::Relaxed);
        }
    }

    /// Makes a session, and returns what shows it. It is in the file by then.
    pub async fn issue(self: &Arc<Self>, new: NewSession<'_>, now: i64) -> String {
        let token = new_token();
        let email = new.email.as_str();

        self.change(|state| {
            if let Some(token) = new.instead_of {
                state.remove(&SessionId::of_token(token));
            }

            if let Some(ip) = new.ip {
                state.note_sign_in(new.google_auth, email, sign_in_address(ip), new.signed_in);
            }

            state.add(
                SessionId::of_token(&token),
                Session::new(
                    new.google_auth.to_string(),
                    new.email.clone(),
                    new.holder,
                    now,
                    now,
                ),
            );

            true
        });

        self.save().await;

        token
    }

    /// Ends the session which `token` shows.
    pub async fn end(self: &Arc<Self>, token: &str) {
        if self.change(|state| state.remove(&SessionId::of_token(token))) {
            self.save().await;
        }
    }

    /// Takes away the sessions which let nobody in any more, and writes down when the others were
    /// used last.
    pub async fn clean_up(self: &Arc<Self>, google_auths: &GoogleAuths, now: i64) {
        self.change(|state| {
            let used = self.used.swap(false, Ordering::Relaxed);
            state.clean_up(google_auths, now) || used
        });

        self.save().await;
    }

    /// `change` says whether it has changed anything. No other change is made meanwhile, and
    /// whoever reads has the state as it was or as it is now.
    fn change(&self, change: impl FnOnce(&mut SessionsState) -> bool) -> bool {
        let mut changes = self.changes.lock();

        let mut state = SessionsState::clone(&self.state.load());

        if !change(&mut state) {
            return false;
        }

        self.state.store(Arc::new(state));
        *changes += 1;

        true
    }

    /// Writes the file, unless it has everything. The write goes on when the request which asked
    /// for it is given up: the next one would not know of it.
    async fn save(self: &Arc<Self>) {
        let sessions = self.clone();

        if let Err(err) = tokio::spawn(async move { sessions.write().await }).await {
            println!("Google sessions: writing them did not end: {err}");
        }
    }

    async fn write(&self) {
        let Some(file) = self.file.load_full() else {
            return;
        };

        let mut written = self.written.lock().await;

        let (change, state) = {
            let changes = self.changes.lock();
            (*changes, self.state.load_full())
        };

        if change == *written {
            return;
        }

        let result = tokio::task::spawn_blocking(move || file.write(&state.to_stored())).await;

        match result {
            Ok(Ok(())) => *written = change,
            Ok(Err(err)) => {
                println!("Google sessions: {err}. They last until the proxy stops")
            }
            Err(err) => println!("Google sessions: writing them did not end: {err}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secure::{StoredGoogleAuth, SECURE_KEY_LEN};

    const NOW: i64 = 1_800_000_000;
    const DAY: i64 = 24 * 60 * 60;

    /// Next to it are the files which were put aside.
    struct TemporaryFile {
        path: std::path::PathBuf,
    }

    impl TemporaryFile {
        fn new() -> Self {
            let folder = std::env::temp_dir().join(format!(
                "mrp-google-sessions-{}",
                uuid::Uuid::new_v4().simple()
            ));
            std::fs::create_dir_all(&folder).unwrap();

            Self {
                path: folder.join("store.sessions"),
            }
        }

        fn path(&self) -> String {
            self.path.to_str().unwrap().to_string()
        }

        fn names(&self) -> Vec<String> {
            std::fs::read_dir(self.path.parent().unwrap())
                .unwrap()
                .map(|file| file.unwrap().file_name().into_string().unwrap())
                .collect()
        }

        async fn open(&self, key: u8) -> Arc<GoogleSessions> {
            let result = Arc::new(GoogleSessions::new());
            result
                .open(self.path(), SecureKey::new([key; SECURE_KEY_LEN]))
                .await;
            result
        }
    }

    impl Drop for TemporaryFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(self.path.parent().unwrap());
        }
    }

    fn ip(ip: &str) -> Option<IpAddr> {
        Some(ip.parse().unwrap())
    }

    fn new_session<'s>(email: &'s Email, holder: SessionHolder) -> NewSession<'s> {
        NewSession {
            google_auth: "office",
            email,
            holder,
            signed_in: NOW - 60,
            ip: ip("203.0.113.5"),
            instead_of: None,
        }
    }

    fn claude_code() -> SessionHolder {
        SessionHolder::McpClient {
            client_id: "https://claude.ai/oauth/claude-code-client-metadata".to_string(),
            resource: "https://mcp.example.com/jetdev".to_string(),
        }
    }

    fn google_auths(emails: &[&str]) -> GoogleAuths {
        let result = GoogleAuths::new();
        result.add_for_tests(&StoredGoogleAuth {
            id: "office".to_string(),
            emails: emails.iter().map(|email| email.to_string()).collect(),
            same_ip_session_expiration: 10080,
            other_ip_session_expiration: 1440,
            ..Default::default()
        });
        result
    }

    #[tokio::test]
    async fn the_sessions_are_there_after_a_restart_and_the_file_tells_nothing() {
        let file = TemporaryFile::new();
        let ivan = Email::new("ivan@example.com".to_string());

        let sessions = file.open(1).await;
        let cookie = sessions
            .issue(new_session(&ivan, SessionHolder::Browser), NOW)
            .await;
        let token = sessions
            .issue(
                NewSession {
                    ip: ip("2001:db8:1:2::1"),
                    ..new_session(&ivan, claude_code())
                },
                NOW,
            )
            .await;

        let content = std::fs::read(&file.path).unwrap();
        for secret in ["ivan@example.com", &cookie, &token, "mcp.example.com"] {
            assert!(
                !content
                    .windows(secret.len())
                    .any(|window| window == secret.as_bytes()),
                "{secret} is in the file as it is"
            );
        }

        let restarted = file.open(1).await;

        let browser = restarted.find(&cookie).unwrap();
        assert_eq!(browser.holder, SessionHolder::Browser);
        assert!(browser.is_of("office", "ivan@example.com"));
        assert_eq!((browser.issued, browser.last_used()), (NOW, NOW));
        assert_eq!(restarted.find(&token).unwrap().holder, claude_code());
        assert!(restarted.find("mrp_another").is_none());

        for (from, at) in [
            ("203.0.113.5", Some(NOW - 60)),
            // The same /64 network.
            ("2001:db8:1:2:3::4", Some(NOW - 60)),
            ("203.0.113.6", None),
        ] {
            assert_eq!(
                restarted.signed_in_from("office", "ivan@example.com", ip(from).unwrap()),
                at,
                "{from}"
            );
        }

        restarted.end(&cookie).await;
        assert!(restarted.find(&cookie).is_none());

        let again = file.open(1).await;
        assert!(again.find(&cookie).is_none());
        assert!(again.find(&token).is_some());
    }

    #[tokio::test]
    async fn a_new_session_of_a_browser_takes_the_place_of_the_one_it_had() {
        let sessions = Arc::new(GoogleSessions::new());
        let ivan = Email::new("ivan@example.com".to_string());
        let petr = Email::new("petr@example.com".to_string());

        let first = sessions
            .issue(new_session(&ivan, SessionHolder::Browser), NOW)
            .await;
        let second = sessions
            .issue(
                NewSession {
                    instead_of: Some(&first),
                    ..new_session(&petr, SessionHolder::Browser)
                },
                NOW,
            )
            .await;

        assert!(sessions.find(&first).is_none());
        assert!(sessions
            .find(&second)
            .unwrap()
            .is_of("office", "petr@example.com"));
    }

    /// People sign in again, and the proxy starts: a file which can not be read is put aside.
    #[tokio::test]
    async fn a_file_which_can_not_be_read_is_put_aside() {
        let ivan = Email::new("ivan@example.com".to_string());

        for damaged in [false, true] {
            let file = TemporaryFile::new();
            let token = file
                .open(1)
                .await
                .issue(new_session(&ivan, claude_code()), NOW)
                .await;

            if damaged {
                std::fs::write(&file.path, b"what is this").unwrap();
            }

            // Another key: of another store.
            let sessions = file.open(if damaged { 1 } else { 2 }).await;
            assert!(sessions.find(&token).is_none());

            let names = file.names();
            assert_eq!(names.len(), 1, "{names:?}");
            assert!(names[0].starts_with("store.sessions.unread-"), "{names:?}");

            // And the next session has a file of its own.
            let token = sessions.issue(new_session(&ivan, claude_code()), NOW).await;
            let restarted = file.open(if damaged { 1 } else { 2 }).await;
            assert!(restarted.find(&token).is_some());
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn sessions_made_at_once_are_all_in_the_file() {
        let file = TemporaryFile::new();
        let sessions = file.open(1).await;

        let issued = (0..50).map(|index| {
            let sessions = sessions.clone();
            tokio::spawn(async move {
                let email = Email::new(format!("user-{index}@example.com"));
                sessions
                    .issue(new_session(&email, claude_code()), NOW)
                    .await
            })
        });

        let tokens = futures::future::join_all(issued).await;
        let restarted = file.open(1).await;

        for token in tokens {
            assert!(restarted.find(&token.unwrap()).is_some());
        }
        assert_eq!(file.names(), ["store.sessions"]);
    }

    #[tokio::test]
    async fn the_last_use_is_written_with_a_clean_up_and_a_person_let_in_no_more_is_gone() {
        let file = TemporaryFile::new();
        let ivan = Email::new("ivan@example.com".to_string());
        let petr = Email::new("petr@example.com".to_string());

        let sessions = file.open(1).await;
        let of_ivan = sessions.issue(new_session(&ivan, claude_code()), NOW).await;
        let of_petr = sessions.issue(new_session(&petr, claude_code()), NOW).await;

        let both = google_auths(&["ivan@example.com", "petr@example.com"]);
        sessions.note_use(&sessions.find(&of_ivan).unwrap(), NOW + DAY);
        sessions.clean_up(&both, NOW + DAY).await;

        let restarted = file.open(1).await;
        assert_eq!(restarted.find(&of_ivan).unwrap().last_used(), NOW + DAY);
        assert_eq!(restarted.find(&of_petr).unwrap().last_used(), NOW);

        restarted
            .clean_up(&google_auths(&["ivan@example.com"]), NOW + DAY)
            .await;

        let again = file.open(1).await;
        assert!(again.find(&of_ivan).is_some());
        assert!(again.find(&of_petr).is_none());
    }
}
