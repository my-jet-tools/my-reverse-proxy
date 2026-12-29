use std::sync::{atomic::Ordering, Arc};
use std::time::Duration;

use my_http_client::{
    http1::{MyHttpClient, MyHttpRequest, MyHttpResponse},
    MyHttpClientConnector, MyHttpClientError,
};
use rust_extensions::date_time::DateTimeAsMicroseconds;

use super::{DisposableSlot, H1Entry, Rent, RequestInFlight};

/// h1 client handle returned by `H1Pool::get_connection` / `create_ws_connection`.
///
/// - **Reusable** — the client lives in the pool. Drop gives the [`Rent`] back
///   so the next request can pick this entry. `do_request` updates the entry's
///   `last_success` / `dead` based on result.
/// - **Disposable** — overflow client (or Phase 0 race-lost). Drop gives its
///   [`DisposableSlot`] back. Underlying TCP closes when Arc dies.
/// - **Ws** — fresh client created for a WebSocket session. Drop is a no-op;
///   the WS-upgraded TCP keeps the Arc alive until the session closes.
pub enum H1ClientHandle<TStream, TConnector>
where
    TStream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + Sync + 'static,
    TConnector: MyHttpClientConnector<TStream> + Send + Sync + 'static,
{
    Reusable {
        client: Arc<MyHttpClient<TStream, TConnector>>,
        rent: Rent<TStream, TConnector>,
    },
    Disposable {
        client: Arc<MyHttpClient<TStream, TConnector>>,
        _slot: DisposableSlot,
    },
    Ws {
        client: Arc<MyHttpClient<TStream, TConnector>>,
    },
}

impl<TStream, TConnector> H1ClientHandle<TStream, TConnector>
where
    TStream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + Sync + 'static,
    TConnector: MyHttpClientConnector<TStream> + Send + Sync + 'static,
{
    /// The client the rented entry has now.
    pub(super) fn reusable(rent: Rent<TStream, TConnector>) -> Self {
        Self::Reusable {
            client: rent.entry().client.load_full(),
            rent,
        }
    }

    pub(super) fn disposable(
        client: Arc<MyHttpClient<TStream, TConnector>>,
        slot: DisposableSlot,
    ) -> Self {
        Self::Disposable {
            client,
            _slot: slot,
        }
    }

    pub(super) fn ws(client: Arc<MyHttpClient<TStream, TConnector>>) -> Self {
        Self::Ws { client }
    }

    fn client(&self) -> &Arc<MyHttpClient<TStream, TConnector>> {
        match self {
            Self::Reusable { client, .. } => client,
            Self::Disposable { client, .. } => client,
            Self::Ws { client } => client,
        }
    }

    /// The entry of a pooled connection. The other ones are never reused, so nothing is kept of
    /// what becomes of them.
    fn entry(&self) -> Option<&H1Entry<TStream, TConnector>> {
        match self {
            Self::Reusable { rent, .. } => Some(rent.entry()),
            Self::Disposable { .. } | Self::Ws { .. } => None,
        }
    }

    /// The response body was dropped before its end: the connection is still in the middle of
    /// that response and can take no other request - it would queue behind a body which may never
    /// end. A pooled entry goes dead, so the next rent, or the supervisor, connects it anew; the
    /// other clients are never reused anyway.
    pub fn abandon(&self) {
        if let Some(entry) = self.entry() {
            entry.dead.store(true, Ordering::Relaxed);
        }
    }

    pub async fn do_request(
        &self,
        req: &MyHttpRequest,
        request_timeout: Duration,
    ) -> Result<MyHttpResponse<TStream>, MyHttpClientError> {
        let Some(entry) = self.entry() else {
            return self.client().do_request(req, request_timeout).await;
        };

        let in_flight = RequestInFlight::new(&entry.dead);
        let response = self.client().do_request(req, request_timeout).await?;
        in_flight.answered();

        entry.last_success.update(DateTimeAsMicroseconds::now());

        Ok(response)
    }
}
