//! The access log, for the tests which read it. The process has one, and the test which had it on
//! turns it off: they take it in turns.

use std::{path::PathBuf, time::Duration};

use crate::access_log::AccessLogSettings;

static IN_USE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The access log of the process, on until this is dropped. The other tests which run meanwhile
/// write to it as well: a test looks for the lines of its own.
pub struct TestAccessLog {
    dir: PathBuf,
    _in_use: tokio::sync::MutexGuard<'static, ()>,
}

impl TestAccessLog {
    /// Turns the log on, once no other test has it.
    pub async fn start() -> Self {
        let in_use = IN_USE.lock().await;

        let dir = std::env::temp_dir().join(format!(
            "my-reverse-proxy-access-log-e2e-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);

        crate::app::APP_CTX
            .access_log
            .apply(Some(AccessLogSettings {
                path: dir.join("access.log"),
                max_size: 100 * 1024 * 1024,
                files: 1,
            }));

        Self {
            dir,
            _in_use: in_use,
        }
    }

    /// The lines with `marker` in them, once there are `count`: a line is written after its
    /// answer, by the writer task of the log.
    pub async fn lines_with(&self, marker: &str, count: usize) -> Vec<String> {
        let mut lines = Vec::new();

        for _ in 0..50 {
            lines = std::fs::read_to_string(self.dir.join("access.log"))
                .unwrap_or_default()
                .lines()
                .filter(|line| line.contains(marker))
                .map(str::to_string)
                .collect();

            if lines.len() >= count {
                break;
            }

            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        lines
    }
}

impl Drop for TestAccessLog {
    fn drop(&mut self) {
        crate::app::APP_CTX.access_log.apply(None);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}
