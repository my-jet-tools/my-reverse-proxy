use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

use my_ssh::{SshCredentials, SshHostKeyCheck, SshSession};
use parking_lot::Mutex;

pub struct SshSessionUsage {
    instance: Arc<SshSession>,
    usage: isize,
}

impl SshSessionUsage {
    pub fn new(instance: Arc<SshSession>) -> Self {
        Self { instance, usage: 1 }
    }
}

pub struct SshSessionsPool {
    /// Kept while something uses them: [`Self::get`].
    data: Mutex<HashMap<String, SshSessionUsage>>,
    /// Kept while they are alive: [`Self::get_or_create`].
    kept: Mutex<Vec<Arc<SshSession>>>,
    host_key_check: SshHostKeyCheck,
    /// It was said that the keys of the servers are not checked.
    unchecked_keys_told: AtomicBool,
}

impl SshSessionsPool {
    /// `host_key_check`: how the key of the server is checked, in every session made here.
    pub fn new(host_key_check: SshHostKeyCheck) -> Self {
        Self {
            data: Default::default(),
            kept: Default::default(),
            host_key_check,
            unchecked_keys_told: AtomicBool::new(false),
        }
    }

    fn new_session(&self, credentials: &Arc<SshCredentials>) -> Arc<SshSession> {
        if matches!(self.host_key_check, SshHostKeyCheck::AcceptAny)
            && !self.unchecked_keys_told.swap(true, Ordering::Relaxed)
        {
            println!(
                "The keys of ssh servers are not checked - of {} first. Name a known_hosts file in global_settings.ssh_known_hosts to have them checked",
                credentials.to_string()
            );
        }

        Arc::new(SshSession::new_with_host_key_check(
            credentials.clone(),
            self.host_key_check.clone(),
        ))
    }

    pub fn get(&self, credentials: &Arc<SshCredentials>) -> SshSessionHandler {
        let as_string = credentials.to_string();
        let mut write_access = self.data.lock();
        if let Some(result) = write_access.get_mut(as_string.as_str()) {
            result.usage += 1;
            return SshSessionHandler {
                ssh_session: result.instance.clone(),
            };
        }

        let ssh_session = self.new_session(credentials);
        write_access.insert(
            as_string.to_string(),
            SshSessionUsage::new(ssh_session.clone()),
        );

        SshSessionHandler { ssh_session }
    }

    /// The session with these credentials, one for all who ask for it: the same one while it is
    /// alive.
    pub async fn get_or_create(&self, credentials: &Arc<SshCredentials>) -> Arc<SshSession> {
        let session = self.kept_or_new(credentials);

        // A session which is being opened says nothing until it is open, and its host may never
        // answer: it is taken as it is, and neither it nor the sessions of other hosts are waited
        // for here.
        let is_alive = tokio::select! {
            biased;
            is_alive = session.is_alive() => is_alive,
            _ = std::future::ready(()) => true,
        };

        if is_alive {
            return session;
        }

        self.forget(&session);
        self.kept_or_new(credentials)
    }

    fn kept_or_new(&self, credentials: &Arc<SshCredentials>) -> Arc<SshSession> {
        let mut kept = self.kept.lock();

        let session = kept
            .iter()
            .find(|session| session.get_ssh_credentials().are_same(credentials));

        if let Some(session) = session {
            return session.clone();
        }

        let session = self.new_session(credentials);
        kept.push(session.clone());

        session
    }

    /// Whoever asks for a session next gets another one than `session`. The ones who have it go on
    /// with it.
    pub fn forget(&self, session: &Arc<SshSession>) {
        let forgotten = {
            let mut kept = self.kept.lock();

            kept.iter()
                .position(|kept| Arc::ptr_eq(kept, session))
                .map(|position| kept.swap_remove(position))
        };

        // Let go of behind the lock: the last one to have a session closes it.
        drop(forgotten);
    }

    /// Whether [`Self::get_or_create`] has a session with these credentials.
    #[cfg(test)]
    pub fn is_kept(&self, credentials: &SshCredentials) -> bool {
        self.kept
            .lock()
            .iter()
            .any(|session| session.get_ssh_credentials().are_same(credentials))
    }

    pub fn connection_is_dropped(&self, credentials: &Arc<SshCredentials>) {
        let as_string = credentials.to_string();

        let mut write_access = self.data.lock();

        let mut delete = false;
        if let Some(item) = write_access.get_mut(as_string.as_str()) {
            item.usage -= 1;

            if item.usage == 0 {
                delete = true;
            }
        }

        if delete {
            write_access.remove(as_string.as_str());
            println!("Ssh session `{}` is dropped", as_string.as_str());
        }
    }
}

pub struct SshSessionHandler {
    pub ssh_session: Arc<SshSession>,
}

impl Drop for SshSessionHandler {
    fn drop(&mut self) {
        crate::app::APP_CTX
            .ssh_sessions_pool
            .connection_is_dropped(self.ssh_session.get_ssh_credentials());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn credentials(host: &str) -> Arc<SshCredentials> {
        Arc::new(SshCredentials::SshAgent {
            ssh_remote_host: host.to_string(),
            ssh_remote_port: 22,
            ssh_user_name: "user".to_string(),
        })
    }

    /// Whatever the session is for - an upstream, a tcp endpoint, a file, a certificate - it is
    /// one which checks the key of its server.
    #[tokio::test]
    async fn every_session_checks_the_key_as_the_settings_say() {
        let known_hosts = std::path::PathBuf::from("/etc/my-reverse-proxy/known_hosts");
        let pool = SshSessionsPool::new(SshHostKeyCheck::KnownHostsAt(known_hosts.clone()));

        let checks = |session: &Arc<SshSession>| matches!(&session.inner.host_key_check, SshHostKeyCheck::KnownHostsAt(path) if *path == known_hosts);

        assert!(checks(&pool.get_or_create(&credentials("10.0.0.5")).await));

        let handler = pool.get(&credentials("10.0.0.5"));
        assert!(checks(&handler.ssh_session));
        // Its `Drop` is about the pool of the application, not about this one.
        std::mem::forget(handler);
    }

    #[tokio::test]
    async fn a_session_which_is_alive_is_used_again() {
        let pool = SshSessionsPool::new(SshHostKeyCheck::AcceptAny);

        let first = pool.get_or_create(&credentials("10.0.0.5")).await;
        let other = pool.get_or_create(&credentials("10.0.0.6")).await;

        assert!(Arc::ptr_eq(
            &first,
            &pool.get_or_create(&credentials("10.0.0.5")).await
        ));
        assert!(!Arc::ptr_eq(&first, &other));
    }

    #[tokio::test]
    async fn a_forgotten_session_is_not_handed_out_again() {
        let pool = SshSessionsPool::new(SshHostKeyCheck::AcceptAny);

        let first = pool.get_or_create(&credentials("10.0.0.5")).await;
        let other = pool.get_or_create(&credentials("10.0.0.6")).await;
        pool.forget(&first);

        let second = pool.get_or_create(&credentials("10.0.0.5")).await;
        assert!(!Arc::ptr_eq(&first, &second));

        // Forgotten once: whoever was late with the first one does not take the second one away.
        pool.forget(&first);
        for (kept, host) in [(second, "10.0.0.5"), (other, "10.0.0.6")] {
            assert!(Arc::ptr_eq(
                &kept,
                &pool.get_or_create(&credentials(host)).await
            ));
        }
    }

    /// A host which takes the connection and says nothing: its session is being opened for good.
    #[tokio::test]
    async fn a_session_which_is_being_opened_is_not_waited_for() {
        let silent_host = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();

        let credentials = Arc::new(SshCredentials::UserNameAndPassword {
            ssh_remote_host: "127.0.0.1".to_string(),
            ssh_remote_port: silent_host.local_addr().unwrap().port(),
            ssh_user_name: "user".to_string(),
            password: "password".to_string(),
        });

        let pool = SshSessionsPool::new(SshHostKeyCheck::AcceptAny);
        let session = pool.get_or_create(&credentials).await;

        let opened = session.clone();
        let opening = tokio::spawn(async move {
            let timeout = std::time::Duration::from_secs(30);
            opened.remote_metadata("/file", timeout).await
        });
        let _connection = silent_host.accept().await.unwrap();

        let second = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            pool.get_or_create(&credentials),
        )
        .await
        .expect("handed out at once");
        assert!(Arc::ptr_eq(&session, &second));

        opening.abort();
    }
}
