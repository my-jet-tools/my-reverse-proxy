use std::io::Read;

use my_http_server::WebContentType;

use crate::http_content_source::{
    ContentBody, FileRequestPath, FileStream, RequestExecutorResult, READ_AT_ONCE,
};
use crate::http_proxy_pass::ProxyPassError;

pub struct LocalPathContentSrc {
    /// The folder, a leading `~` expanded.
    files_path: String,
    default_file: Option<String>,
}

impl LocalPathContentSrc {
    /// It is made for every request, so it does not fail: when the home directory is not known -
    /// the process does not start without one - the folder is kept as it is, and nothing is found
    /// in it.
    pub fn new(files_path: &str, default_file: Option<String>) -> Self {
        Self {
            files_path: crate::settings::expand_home(files_path)
                .unwrap_or_else(|_| files_path.to_string()),
            default_file,
        }
    }

    pub async fn get_file(
        &self,
        path: &FileRequestPath<'_>,
    ) -> Result<RequestExecutorResult, ProxyPassError> {
        let Some(file_path) = path.in_folder(&self.files_path, self.default_file.as_deref()) else {
            return Ok(RequestExecutorResult::not_found());
        };

        let content_type = WebContentType::detect_by_extension(&file_path);

        let result = match tokio::task::spawn_blocking(move || open_file(&file_path)).await {
            Ok(Ok(body)) => RequestExecutorResult {
                status_code: 200,
                content_type,
                body,
            },
            _ => RequestExecutorResult::not_found(),
        };

        Ok(result)
    }
}

/// The content of the file, or the file itself, open, when it is too big to be read at once.
fn open_file(file_path: &str) -> std::io::Result<ContentBody> {
    // Asked before it is opened: opening a fifo waits until somebody writes to it.
    if !std::fs::metadata(file_path)?.is_file() {
        return Err(std::io::ErrorKind::NotFound.into());
    }

    let file = std::fs::File::open(file_path)?;
    let size = file.metadata()?.len();

    if size > READ_AT_ONCE {
        return Ok(ContentBody::File(FileStream::new(
            tokio::fs::File::from_std(file),
            size,
            crate::consts::DEFAULT_READ_TIMEOUT,
        )));
    }

    // To its end, and not to `size`: a file of /proc says that it is empty.
    let mut content = Vec::with_capacity(size as usize);
    file.take(READ_AT_ONCE).read_to_end(&mut content)?;

    Ok(content.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_content_source::test_utils::*;

    #[test]
    fn a_leading_tilde_of_the_folder_is_the_home_directory() {
        let home = crate::settings::home_dir().unwrap();

        let source = LocalPathContentSrc::new("~/web_content", None);
        assert_eq!(source.files_path, format!("{}/web_content", home));

        let source = LocalPathContentSrc::new("/srv/~web_content", None);
        assert_eq!(source.files_path, "/srv/~web_content");
    }

    #[tokio::test]
    async fn a_file_too_big_to_be_read_at_once_is_not_held_whole() {
        let site = TestSite::new();
        let source = LocalPathContentSrc::new(&site.root(), None);

        for (size, is_read_at_once) in [
            (0, true),
            (READ_AT_ONCE as usize, true),
            (READ_AT_ONCE as usize + 1, false),
        ] {
            let content = big_content(size);
            std::fs::write(format!("{}/file.bin", site.root()), &content).unwrap();

            let file = source
                .get_file(&FileRequestPath::parse("/file.bin").unwrap())
                .await
                .unwrap();

            assert_eq!(file.status_code, 200, "{size}");
            assert_eq!(
                matches!(file.body, ContentBody::Whole(_)),
                is_read_at_once,
                "{size}"
            );
            assert!(file.body.read_whole().await == content, "{size}");
        }
    }

    /// Whoever opens a fifo waits for the one who writes to it - with a thread of the runtime.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_fifo_is_not_waited_for() {
        let site = TestSite::new();
        let made = std::process::Command::new("mkfifo")
            .arg(format!("{}/pipe", site.root()))
            .status()
            .unwrap();
        assert!(made.success());

        let source = LocalPathContentSrc::new(&site.root(), None);
        let path = FileRequestPath::parse("/pipe").unwrap();

        let file = tokio::time::timeout(std::time::Duration::from_secs(5), source.get_file(&path))
            .await
            .expect("answered at once")
            .unwrap();
        assert_eq!(file.status_code, 404);
    }
}
