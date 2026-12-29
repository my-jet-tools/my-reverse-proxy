use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc,
};
use std::time::Duration;

use arc_swap::ArcSwap;
use my_http_client::{http1::MyHttpClient, MyHttpClientConnector, MyHttpClientError};
use parking_lot::Mutex;
use rust_extensions::date_time::DateTimeAsMicroseconds;

use rust_extensions::sorted_vec::EntityWithKey;

use crate::upstream_status::{AtomicUpstreamStatus, UpstreamStatus};

use super::{
    ConnectorFactory, DisposableSlot, H1ClientHandle, H1Entry, PoolDesc, PoolParams, Rent,
};

const OVERFLOW_RETRY_SLEEP: Duration = Duration::from_millis(10);

pub struct H1Pool<TStream, TConnector>
where
    TStream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + Sync + 'static,
    TConnector: MyHttpClientConnector<TStream> + Send + Sync + 'static,
{
    pub desc: PoolDesc,
    pub params: PoolParams,
    pub clients: ArcSwap<Vec<Arc<H1Entry<TStream, TConnector>>>>,
    /// Held briefly (no await) only during a Path 0 push. Connect happens
    /// before acquiring this — never held across await.
    pub grow_lock: Mutex<()>,
    pub next: AtomicUsize,
    pub shutdown: AtomicBool,
    pub factory: ConnectorFactory<TConnector>,
    /// Outcome of the most recent connect / revive / health-ping attempt.
    /// Surfaced to the admin UI; not used for routing decisions (the pool
    /// already tracks per-entry `dead` for that).
    pub last_status: AtomicUpstreamStatus,
    /// Live on-demand (disposable) connections of THIS pool — Phase 0
    /// race-losers + Phase 2 overflow, the ones being dialled included. Counted
    /// by [`DisposableSlot`]. The global `DISPOSABLE_COUNTER` caps the total
    /// across all pools; this attributes the count per upstream for
    /// diagnostics. Held in an `Arc` so a slot can give its place back without
    /// keeping the whole pool alive.
    pub live_disposables: Arc<AtomicUsize>,
}

impl<TStream, TConnector> H1Pool<TStream, TConnector>
where
    TStream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + Sync + 'static,
    TConnector: MyHttpClientConnector<TStream> + Send + Sync + 'static,
{
    pub fn new(desc: PoolDesc, params: PoolParams, factory: ConnectorFactory<TConnector>) -> Self {
        Self {
            desc,
            params,
            clients: ArcSwap::from_pointee(Vec::new()),
            grow_lock: Mutex::new(()),
            next: AtomicUsize::new(0),
            shutdown: AtomicBool::new(false),
            factory,
            last_status: AtomicUpstreamStatus::new(),
            live_disposables: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Acquires a client handle for one in-flight h1 request. Three-phase loop:
    ///
    /// - **Phase 0** — pool below target: connect a fresh client, push it
    ///   pre-rented under `grow_lock` with re-check; if race lost, hand it out
    ///   as Disposable (counter inc'd).
    /// - **Phase 1** — pool at target: round-robin scan, `compare_exchange` to
    ///   rent the first free entry. Alive → Path A. Dead → Path B (revive).
    /// - **Phase 2** — pool full and all rented: overflow disposable up to
    ///   `MAX_DISPOSABLE`. Above limit → sleep 10ms and retry whole loop.
    ///
    /// The one who asks can leave at any `await` of it - a client which is gone
    /// takes its request with it. What is held for it by then is held by a
    /// guard ([`Rent`], [`DisposableSlot`]) and is given back.
    pub async fn get_connection(
        &self,
    ) -> Result<H1ClientHandle<TStream, TConnector>, MyHttpClientError> {
        let target = self.params.pool_size as usize;

        // Bounds the Phase 2 overflow wait so a saturated upstream can't spin
        // forever (it used to sleep-retry with no deadline once the disposable
        // budget was exhausted).
        let overflow_deadline = tokio::time::Instant::now() + self.params.connect_timeout;

        loop {
            if self.shutdown.load(Ordering::Relaxed) {
                return Err(MyHttpClientError::Disposed);
            }

            let snap = self.clients.load_full();
            let len = snap.len();

            // Phase 0 — grow
            if len < target {
                let new_client = Arc::new(self.connect_one().await?);
                let new_entry = Arc::new(H1Entry::new(new_client.clone()));

                // Rented before anybody else can see it.
                if let Some(rent) = Rent::take(&new_entry) {
                    let _g = self.grow_lock.lock();
                    let cur = self.clients.load_full();
                    if cur.len() < target {
                        let mut new_vec: Vec<_> = (*cur).clone();
                        new_vec.push(new_entry);
                        self.clients.store(Arc::new(new_vec));
                        return Ok(H1ClientHandle::reusable(rent));
                    }
                }
                // Race lost — pool already at target. Don't waste the connect:
                // hand it out as Disposable.
                return Ok(H1ClientHandle::disposable(
                    new_client,
                    DisposableSlot::take(&self.live_disposables),
                ));
            }

            // Phase 1 — rent scan (pool at target).
            let start = self.next.fetch_add(1, Ordering::Relaxed) % len;
            for offset in 0..len {
                let i = (start + offset) % len;
                let entry = &snap[i];
                let Some(rent) = Rent::take(entry) else {
                    continue;
                };
                // Path A: it is alive. Path B — revive under per-entry lock.
                if entry.dead.load(Ordering::Relaxed) {
                    self.revive_entry(entry).await?;
                }
                return Ok(H1ClientHandle::reusable(rent));
            }

            // Phase 2 — all rented; need overflow disposable, within both the
            // global and the per-pool budget. The place is taken before the
            // dial, and a dial which fails gives it back.
            if let Some(slot) =
                DisposableSlot::try_take(&self.live_disposables, self.params.max_disposables)
            {
                let client = self.connect_one().await?;
                return Ok(H1ClientHandle::disposable(Arc::new(client), slot));
            }

            // Over a limit. Give up if we've waited past the deadline instead
            // of spinning forever.
            if tokio::time::Instant::now() >= overflow_deadline {
                return Err(MyHttpClientError::Disconnected);
            }
            tokio::time::sleep(OVERFLOW_RETRY_SLEEP).await;
        }
    }

    /// Fresh `MyHttpClient` for a WebSocket session. Not stored anywhere; not
    /// counted against `DISPOSABLE_COUNTER`. The handle's Drop is a no-op —
    /// the underlying TCP closes via `MyHttpClient::Drop` when the WS Arc dies.
    pub async fn create_ws_connection(
        &self,
    ) -> Result<H1ClientHandle<TStream, TConnector>, MyHttpClientError> {
        let client = Arc::new(self.connect_one().await?);
        Ok(H1ClientHandle::ws(client))
    }

    async fn connect_one(&self) -> Result<MyHttpClient<TStream, TConnector>, MyHttpClientError> {
        let (connector, metrics) = (self.factory)();
        let mut client = MyHttpClient::new_with_metrics(connector, metrics);
        client.set_connect_timeout(self.params.connect_timeout);
        client.set_read_from_stream_timeout(self.params.read_stream_timeout);
        match client.connect().await {
            Ok(_) => {
                self.last_status.set(UpstreamStatus::Ok);
                Ok(client)
            }
            Err(e) => {
                self.last_status.set(UpstreamStatus::Error);
                Err(e)
            }
        }
    }

    /// Revive a dead entry under its `revive_lock`. Used by Path B (foreground)
    /// and the supervisor's spawned revive task. Re-checks `dead` after lock —
    /// if already revived by a parallel caller, returns Ok without doing work.
    pub async fn revive_entry(
        &self,
        entry: &Arc<H1Entry<TStream, TConnector>>,
    ) -> Result<(), MyHttpClientError> {
        let _g = entry.revive_lock.lock().await;
        if !entry.dead.load(Ordering::Relaxed) {
            return Ok(());
        }
        let new_client = self.connect_one().await?;
        entry.client.store(Arc::new(new_client));
        entry.last_success.update(DateTimeAsMicroseconds::now());
        entry.dead.store(false, Ordering::Relaxed);
        Ok(())
    }

    pub fn last_status(&self) -> UpstreamStatus {
        self.last_status.get()
    }

    /// Publishes the alive gauge unless the pool is drained; re-checks
    /// `shutdown` AFTER the write and undoes it — `drain_unused` may reset
    /// the gauge concurrently, and a removed pool's label must stay reset
    /// (nothing will ever reset it again).
    pub(crate) fn publish_alive_gauge(&self) {
        if self.shutdown.load(Ordering::Relaxed) {
            return;
        }
        crate::app::APP_CTX
            .prometheus
            .set_h1_pool_alive(&self.desc.name, self.alive_count() as i64);
        if self.shutdown.load(Ordering::Relaxed) {
            crate::app::APP_CTX
                .prometheus
                .reset_h1_pool(&self.desc.name);
        }
    }

    /// Live on-demand (disposable) connections currently handed out for this pool.
    pub fn live_disposables(&self) -> usize {
        self.live_disposables.load(Ordering::Relaxed)
    }

    pub fn alive_count(&self) -> usize {
        self.clients
            .load()
            .iter()
            .filter(|e| !e.dead.load(Ordering::Relaxed))
            .count()
    }

    pub fn total_count(&self) -> usize {
        self.clients.load().len()
    }
}

impl<TStream, TConnector> EntityWithKey<i64> for H1Pool<TStream, TConnector>
where
    TStream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + Sync + 'static,
    TConnector: MyHttpClientConnector<TStream> + Send + Sync + 'static,
{
    fn get_key(&self) -> &i64 {
        &self.desc.location_id
    }
}
