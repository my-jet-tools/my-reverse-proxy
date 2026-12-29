use std::sync::Arc;

use my_http_client::MyHttpClientConnector;

use super::H1Entry;

/// The hold of one request - or of one probe - on a pooled connection: while it is there, nobody
/// else is given the connection. It is given back when this is dropped, so a client which leaves
/// in the middle of an `await` gives it back as well.
pub struct Rent<TStream, TConnector>
where
    TStream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + Sync + 'static,
    TConnector: MyHttpClientConnector<TStream> + Send + Sync + 'static,
{
    entry: Arc<H1Entry<TStream, TConnector>>,
}

impl<TStream, TConnector> Rent<TStream, TConnector>
where
    TStream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + Sync + 'static,
    TConnector: MyHttpClientConnector<TStream> + Send + Sync + 'static,
{
    /// `None`: the connection is rented already.
    pub fn take(entry: &Arc<H1Entry<TStream, TConnector>>) -> Option<Self> {
        entry.try_rent().then(|| Self {
            entry: entry.clone(),
        })
    }

    pub fn entry(&self) -> &Arc<H1Entry<TStream, TConnector>> {
        &self.entry
    }
}

impl<TStream, TConnector> Drop for Rent<TStream, TConnector>
where
    TStream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + Sync + 'static,
    TConnector: MyHttpClientConnector<TStream> + Send + Sync + 'static,
{
    fn drop(&mut self) {
        self.entry.release_rent();
    }
}
