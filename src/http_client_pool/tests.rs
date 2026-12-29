//! Which connections go back to the pool of the upstreams behind ssh and a gateway.

use std::{collections::HashMap, convert::Infallible, sync::Arc, time::Duration};

use bytes::Bytes;
use http_body_util::Full;
use my_http_client::http1::{MyHttpRequest, MyHttpRequestBuilder};
use rust_extensions::remote_endpoint::RemoteEndpointOwned;
use tokio::net::{TcpListener, TcpStream};

use super::{HttpClientPool, HttpClientPoolItem};
use crate::http_client_connectors::HttpConnector;

const TIMEOUT: Duration = Duration::from_secs(10);

/// An http/1.1 upstream: `/slow` never answers, every other path does.
async fn start_upstream() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let service = hyper::service::service_fn(
                |request: hyper::Request<hyper::body::Incoming>| async move {
                    if request.uri().path() == "/slow" {
                        std::future::pending::<()>().await;
                    }

                    Ok::<_, Infallible>(hyper::Response::new(Full::new(Bytes::from_static(
                        b"answer",
                    ))))
                },
            );

            tokio::spawn(
                hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(stream), service),
            );
        }
    });

    endpoint
}

fn get(path: &str) -> MyHttpRequest {
    MyHttpRequestBuilder::new(hyper::Method::GET, path)
        .append_header("Host", "upstream")
        .build()
        .unwrap()
}

fn idle_connections(pool: &HttpClientPool<TcpStream, HttpConnector>) -> usize {
    let mut amounts = HashMap::new();
    pool.fill_connections_amount(&mut amounts);
    amounts.values().sum()
}

/// A client leaves while its request waits for an answer. The request is still on the connection,
/// and the next one would wait behind it: the connection does not go back to the pool.
#[tokio::test]
async fn a_connection_with_a_request_given_up_is_not_used_again() {
    let upstream = start_upstream().await;
    let pool = HttpClientPool::new();

    let take = || -> HttpClientPoolItem<TcpStream, HttpConnector> {
        pool.get(upstream.as_str().into(), TIMEOUT, None, || HttpConnector {
            remote_endpoint: Arc::new(RemoteEndpointOwned::try_parse(upstream.clone()).unwrap()),
            debug: false,
        })
    };

    let answered = take();
    answered.do_request(&get("/"), TIMEOUT).await.unwrap();
    drop(answered);
    assert_eq!(idle_connections(&pool), 1);

    let given_up = take();
    let waited = tokio::time::timeout(
        Duration::from_millis(100),
        given_up.do_request(&get("/slow"), TIMEOUT),
    )
    .await;
    assert!(waited.is_err());
    drop(given_up);
    assert_eq!(idle_connections(&pool), 0);
}
