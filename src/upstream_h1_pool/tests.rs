//! The h1 upstream pool against a real http/1.1 upstream.

use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};

use http_body_util::BodyExt;
use my_http_client::{
    http1::{MyHttpRequestBuilder, MyHttpResponse},
    MyHttpClientConnector, MyHttpClientError,
};
use rust_extensions::remote_endpoint::{RemoteEndpoint, RemoteEndpointOwned};
use tokio::net::{TcpListener, TcpStream};

use super::{H1Pool, PoolDesc, PoolParams};
use crate::{
    http_client_connectors::HttpConnector, http_proxy_pass::content_source::attach_conn_guard,
};

const TIMEOUT: Duration = Duration::from_secs(10);

/// How long a client of these tests waits before it leaves.
const PATIENCE: Duration = Duration::from_millis(100);

/// Connects as the proxy does - or never ends the dial, while `hangs` is set.
struct TestConnector {
    inner: HttpConnector,
    hangs: Arc<AtomicBool>,
}

#[async_trait::async_trait]
impl MyHttpClientConnector<TcpStream> for TestConnector {
    async fn connect(&self) -> Result<TcpStream, MyHttpClientError> {
        if self.hangs.load(Ordering::Relaxed) {
            std::future::pending::<()>().await;
        }

        self.inner.connect().await
    }

    fn get_remote_endpoint(&self) -> RemoteEndpoint<'_> {
        self.inner.get_remote_endpoint()
    }

    fn is_debug(&self) -> bool {
        self.inner.is_debug()
    }

    fn reunite(
        read: tokio::io::ReadHalf<TcpStream>,
        write: tokio::io::WriteHalf<TcpStream>,
    ) -> TcpStream {
        read.unsplit(write)
    }
}

/// A pool of one connection to an upstream of its own, and the switch which makes its dials hang.
async fn pool_of_one(name: &str) -> (H1Pool<TcpStream, TestConnector>, Arc<AtomicBool>) {
    let upstream = start_upstream().await;
    let hangs = Arc::new(AtomicBool::new(false));
    let hangs_of_connector = hangs.clone();

    let pool = H1Pool::new(
        PoolDesc {
            location_id: 1,
            name: name.to_string(),
            authority: "upstream".to_string(),
            id_string: name.to_string(),
        },
        PoolParams {
            pool_size: 1,
            ..Default::default()
        },
        Arc::new(move || {
            let connector = TestConnector {
                inner: HttpConnector {
                    remote_endpoint: Arc::new(
                        RemoteEndpointOwned::try_parse(format!("http://127.0.0.1:{upstream}"))
                            .unwrap(),
                    ),
                    debug: false,
                },
                hangs: hangs_of_connector.clone(),
            };
            let metrics: Arc<dyn my_http_client::http1::MyHttpClientMetrics + Send + Sync> =
                crate::app::APP_CTX.prometheus.clone();
            (connector, metrics)
        }),
    );

    (pool, hangs)
}

/// A client leaves while a connection is dialled for it. The place it had in the pool is not its
/// any more: it is the only one here, so the next client could not be served without it.
#[tokio::test]
async fn a_client_which_leaves_during_the_dial_gives_its_place_back() {
    // The connection of the pool is lost, and is dialled anew.
    let (pool, hangs) = pool_of_one("leaves-during-revive").await;
    drop(pool.get_connection().await.unwrap());
    pool.clients.load()[0].dead.store(true, Ordering::Relaxed);

    hangs.store(true, Ordering::Relaxed);
    let left = tokio::time::timeout(PATIENCE, pool.get_connection()).await;
    assert!(left.is_err());
    assert!(!pool.clients.load()[0].rented.load(Ordering::Relaxed));

    hangs.store(false, Ordering::Relaxed);
    let handle = pool.get_connection().await.unwrap();
    assert_eq!(pool.live_disposables(), 0, "it is the one of the pool");
    drop(handle);

    // The connection of the pool is busy, and one more is dialled.
    let (pool, hangs) = pool_of_one("leaves-during-overflow").await;
    let busy = pool.get_connection().await.unwrap();

    hangs.store(true, Ordering::Relaxed);
    for _ in 0..3 {
        let left = tokio::time::timeout(PATIENCE, pool.get_connection()).await;
        assert!(left.is_err());
    }
    assert_eq!(pool.live_disposables(), 0);

    hangs.store(false, Ordering::Relaxed);
    let one_more = pool.get_connection().await.unwrap();
    assert_eq!(pool.live_disposables(), 1);
    drop(one_more);
    assert_eq!(pool.live_disposables(), 0);
    drop(busy);
}

/// A client leaves while its request waits for an answer. The request is still on the connection,
/// and the next one would wait behind it: it gets a connection of its own at once.
#[tokio::test]
async fn a_request_given_up_takes_its_connection_out_of_service() {
    let (pool, _) = pool_of_one("given-up").await;

    let handle = pool.get_connection().await.unwrap();
    let given_up = tokio::time::timeout(PATIENCE, handle.do_request(&get("/slow"), TIMEOUT)).await;
    assert!(given_up.is_err());
    drop(handle);
    assert_eq!(pool.alive_count(), 0);

    let handle = pool.get_connection().await.unwrap();
    tokio::time::timeout(
        Duration::from_secs(3),
        handle.do_request(&get("/answer"), TIMEOUT),
    )
    .await
    .expect("the next request waits behind the one given up")
    .unwrap();
    assert_eq!(pool.alive_count(), 1);
}

/// A client which leaves in the middle of a streaming response - the normal end of an SSE session -
/// drops the body before its end. The pooled connection is still reading that response, so it must
/// not serve the next request: the request would queue behind a body which never ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_abandoned_streaming_body_takes_its_connection_out_of_service() {
    let (pool, _) = pool_of_one("abandoned-body").await;

    // A body read to its end leaves the connection in service.
    let handle = pool.get_connection().await.unwrap();
    let MyHttpResponse::Response(response) =
        handle.do_request(&get("/answer"), TIMEOUT).await.unwrap()
    else {
        panic!("not an upgrade");
    };
    let response = attach_conn_guard(response, Box::new(handle));
    response.into_body().collect().await.unwrap();
    assert_eq!(pool.alive_count(), 1);

    // The same connection, now for a stream the client of the proxy leaves after the first event.
    let handle = pool.get_connection().await.unwrap();
    let MyHttpResponse::Response(response) =
        handle.do_request(&get("/stream"), TIMEOUT).await.unwrap()
    else {
        panic!("not an upgrade");
    };
    let mut response = attach_conn_guard(response, Box::new(handle));
    tokio::time::timeout(TIMEOUT, response.body_mut().frame())
        .await
        .expect("the first event did not come")
        .unwrap()
        .unwrap();
    drop(response);
    assert_eq!(pool.alive_count(), 0);

    // The next request gets a connection of its own at once instead of waiting behind the stream.
    let handle = pool.get_connection().await.unwrap();
    let MyHttpResponse::Response(response) = tokio::time::timeout(
        Duration::from_secs(3),
        handle.do_request(&get("/answer"), TIMEOUT),
    )
    .await
    .expect("the next request waits behind the abandoned stream")
    .unwrap() else {
        panic!("not an upgrade");
    };
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        "answer".as_bytes()
    );
}

fn get(path: &str) -> my_http_client::http1::MyHttpRequest {
    MyHttpRequestBuilder::new(hyper::Method::GET, path)
        .append_header("Host", "upstream")
        .build()
        .unwrap()
}

/// An http/1.1 upstream: `/stream` sends one event and then stays open with nothing more, `/slow`
/// never answers, every other path answers `answer`.
async fn start_upstream() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(serve(stream));
        }
    });

    port
}

async fn serve(stream: TcpStream) {
    let service = hyper::service::service_fn(
        |request: hyper::Request<hyper::body::Incoming>| async move {
            if request.uri().path() == "/slow" {
                std::future::pending::<()>().await;
            }

            if request.uri().path() == "/stream" {
                use futures::StreamExt;

                let events = futures::stream::once(async {
                    Ok::<_, std::convert::Infallible>(hyper::body::Frame::data(
                        bytes::Bytes::from_static(b"data: first\n\n"),
                    ))
                })
                .chain(futures::stream::pending());

                return Ok::<_, std::convert::Infallible>(hyper::Response::new(BodyExt::boxed(
                    http_body_util::StreamBody::new(events),
                )));
            }

            Ok(hyper::Response::new(BodyExt::boxed(
                http_body_util::Full::new(bytes::Bytes::from_static(b"answer"))
                    .map_err(|never| match never {}),
            )))
        },
    );

    let _ = hyper::server::conn::http1::Builder::new()
        .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
        .await;
}
