//! The connections to an upstream are shared by all the clients: what one of them does with its
//! request is no business of the others.

use std::{collections::BTreeMap, future::pending, time::Duration};

use bytes::Bytes;
use http_body_util::Full;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::{net::TcpListener, time::Instant};

use super::ambiguous_path_tests::{start_endpoint_with_locations, H2Client};
use crate::configurations::ListenHttpEndpointType;

/// An upstream over plain http/1.1 or h2: `/slow` is never answered, `/reset` ends with an error,
/// everything else is `ok`.
async fn start_upstream(h2: bool) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let service = hyper::service::service_fn(
                    |req: hyper::Request<hyper::body::Incoming>| async move {
                        match req.uri().path() {
                            "/slow" => pending().await,
                            "/reset" => Err("this request fails"),
                            _ => Ok(hyper::Response::new(Full::new(Bytes::from_static(b"ok")))),
                        }
                    },
                );

                let io = TokioIo::new(socket);

                if h2 {
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(io, service)
                        .await;
                } else {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(io, service)
                        .await;
                }
            });
        }
    });

    port
}

/// An endpoint of `type: http2` with a location of `location_type` in front of the upstream.
async fn start_proxy(location_type: &str, upstream_port: u16) -> u16 {
    start_endpoint_with_locations(
        ListenHttpEndpointType::Http2,
        &format!(
            "- path: /\n  type: {location_type}\n  proxy_pass_to: http://127.0.0.1:{upstream_port}\n"
        ),
    )
    .await
}

/// A pooled http/1.1 connection has one request at a time in it. The client of that request goes
/// away before its answer: whatever connection the next request is given, it is a free one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_its_client_gave_up_holds_no_request_of_another_client() {
    let upstream_port = start_upstream(false).await;
    let port = start_proxy("http", upstream_port).await;

    // Several of them, so that there is one in every connection of the pool.
    for _ in 0..8 {
        let mut leaving = H2Client::connect(port).await;
        let given_up =
            tokio::time::timeout(Duration::from_millis(50), leaving.get("/slow", None)).await;
        assert!(given_up.is_err());
    }

    let mut other = H2Client::connect(port).await;

    for _ in 0..16 {
        let response = tokio::time::timeout(Duration::from_secs(2), other.get("/ok", None))
            .await
            .expect("it waits behind the request of another client");
        assert_eq!(response.status, 200);
    }
}

/// The requests to an h2 upstream go through one connection side by side. Some of them fail, one
/// after another, and nobody else gets an error for that.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn requests_which_fail_at_the_upstream_fail_no_request_of_another_client() {
    let upstream_port = start_upstream(true).await;
    let port = start_proxy("http2", upstream_port).await;
    let until = Instant::now() + Duration::from_millis(1500);

    for _ in 0..4 {
        tokio::spawn(async move {
            let mut failing = H2Client::connect(port).await;
            while Instant::now() < until {
                assert_ne!(failing.get("/reset", None).await.status, 200);
            }
        });
    }

    let mut other = H2Client::connect(port).await;
    let mut statuses = BTreeMap::new();

    while Instant::now() < until {
        let status = other.get("/ok", None).await.status;
        *statuses.entry(status).or_insert(0) += 1;
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    assert_eq!(statuses.keys().collect::<Vec<_>>(), [&200], "{statuses:?}");
}
