use std::{
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use my_ssh::{
    russh_sftp::{
        client::error::Error, client::fs::File, protocol::OpenFlags, protocol::StatusCode,
    },
    SshCredentials, SshSession, SshSessionError,
};
use tokio::io::{AsyncRead, AsyncReadExt, ReadBuf};

use crate::http_content_source::{ContentBody, FileStream, READ_AT_ONCE};

/// Reads the whole remote file over SFTP. The session, the opening of the file and the reading of
/// it get `timeout` each.
pub async fn download_remote_file(
    ssh_credentials: &Arc<SshCredentials>,
    path: &str,
    timeout: Duration,
) -> Result<Vec<u8>, SshSessionError> {
    let ssh_session = get_session(ssh_credentials).await?;

    answered_in_time(&ssh_session, 3 * timeout, async {
        let mut file = ssh_session
            .open_remote_file(path, OpenFlags::READ, None, timeout)
            .await?;

        let mut content = Vec::new();
        file.read_to_end(&mut content).await?;

        Ok(content)
    })
    .await
}

/// The content of the remote file `path`, or the file itself, open, when it is too big to be read
/// at once - or `None` when what is there is not a file: a directory, a device, a fifo.
///
/// The session, the opening of the file and the reading of it get `timeout` each - a big file is
/// only opened here, and every piece of it gets `timeout` as it is taken.
pub async fn open_remote_regular_file(
    ssh_credentials: &Arc<SshCredentials>,
    path: &str,
    timeout: Duration,
) -> Result<Option<ContentBody>, SshSessionError> {
    let ssh_session = get_session(ssh_credentials).await?;

    answered_in_time(&ssh_session, 3 * timeout, async {
        // Asked before it is opened. An ssh host opens a directory as readily as a file, and fails
        // on the first read of it with a bare `Failure`. And to open a fifo it waits for somebody
        // to write to it - while everybody else who asks it for a file waits for that.
        let metadata = ssh_session.remote_metadata(path, timeout).await?;

        if !metadata.is_regular() {
            return Ok(None);
        }

        let file = ssh_session
            .open_remote_file(path, OpenFlags::READ, None, timeout)
            .await?;

        match metadata.size {
            Some(size) if size > READ_AT_ONCE => {
                let file = RemoteFile {
                    file,
                    _ssh_session: ssh_session.clone(),
                };

                Ok(Some(ContentBody::File(FileStream::new(
                    file, size, timeout,
                ))))
            }
            Some(_) => {
                let mut content = Vec::new();
                file.take(READ_AT_ONCE).read_to_end(&mut content).await?;

                Ok(Some(content.into()))
            }
            None => Err(SshSessionError::Other(
                "the ssh host does not say how big the file is".to_string(),
            )),
        }
    })
    .await
}

/// Taken from the pool for every request: the pool replaces a session which died, and one held by
/// the caller would stay dead.
async fn get_session(
    ssh_credentials: &Arc<SshCredentials>,
) -> Result<Arc<SshSession>, SshSessionError> {
    super::get_ssh_session(ssh_credentials)
        .await
        .map_err(SshSessionError::Other)
}

/// What `request` to the host of `ssh_session` comes to within `timeout`.
///
/// my-ssh limits the requests to an open session itself, and waits for the session to be opened
/// without a limit: a host which takes the connection and then says nothing would be waited for
/// for good.
///
/// The requests for files of one session go one behind another. So the session whose host did not
/// answer one of them is not used for the next ones: they would wait for the same thing.
async fn answered_in_time<T>(
    ssh_session: &Arc<SshSession>,
    timeout: Duration,
    request: impl Future<Output = Result<T, SshSessionError>>,
) -> Result<T, SshSessionError> {
    let result = tokio::time::timeout(timeout, request)
        .await
        .unwrap_or(Err(SshSessionError::Timeout));

    let is_answered = match &result {
        Ok(_) | Err(SshSessionError::SftpError(Error::Status(_))) => true,
        Err(SshSessionError::Timeout | SshSessionError::SftpError(_)) => false,
        // A host which was not connected to: the next request tries again on the same session.
        Err(_) => true,
    };

    if !is_answered {
        crate::app::APP_CTX.ssh_sessions_pool.forget(ssh_session);
    }

    result
}

/// An open remote file, and the ssh session it is read through: the pool may let go of the session
/// before the client has taken all of the file.
struct RemoteFile {
    file: File,
    _ssh_session: Arc<SshSession>,
}

impl AsyncRead for RemoteFile {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().file).poll_read(cx, buf)
    }
}

/// True if the remote side answered that the file does not exist.
pub fn is_remote_file_not_found(err: &SshSessionError) -> bool {
    match err {
        SshSessionError::SftpError(Error::Status(status)) => {
            status.status_code == StatusCode::NoSuchFile
        }
        _ => false,
    }
}

/// True if the remote side would not take the name at all. An OpenSSH server answers a path
/// longer than its file system takes (`ENAMETOOLONG`) with `Bad message`, not with `No such
/// file` - and there is no file under such a name.
pub fn is_remote_name_refused(err: &SshSessionError) -> bool {
    match err {
        SshSessionError::SftpError(Error::Status(status)) => {
            status.status_code == StatusCode::BadMessage
        }
        _ => false,
    }
}
