//! What a request which fails does to the connection it shares with the other ones.

use std::{
    convert::Infallible,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use bytes::Bytes;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::Frame;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::net::TcpListener;

use super::{streaming_body_tests::TestConnector, MyHttp2Client};

const TIMEOUT: Duration = Duration::from_secs(5);

/// An h2 upstream: `/reset` ends its stream with an error, `/refused` refuses its first request
/// before it is processed and answers the next one, everything else is answered.
struct Upstream {
    host_port: String,
    connections: Arc<AtomicUsize>,
    /// The path of every request it was given.
    requests: Arc<Mutex<Vec<String>>>,
}

impl Upstream {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();

        let result = Self {
            host_port: listener.local_addr().unwrap().to_string(),
            connections: Default::default(),
            requests: Default::default(),
        };

        let connections = result.connections.clone();
        let requests = result.requests.clone();

        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                connections.fetch_add(1, Ordering::Relaxed);
                let requests = requests.clone();

                let service = hyper::service::service_fn(
                    move |req: hyper::Request<hyper::body::Incoming>| {
                        let requests = requests.clone();
                        async move {
                            let path = req.uri().path().to_string();
                            let _ = req.into_body().collect().await;

                            let first = {
                                let mut requests = requests.lock().unwrap();
                                requests.push(path.clone());
                                requests.iter().filter(|itm| **itm == path).count() == 1
                            };

                            match path.as_str() {
                                "/reset" => Err(h2::Error::from(h2::Reason::INTERNAL_ERROR)),
                                "/refused" if first => {
                                    Err(h2::Error::from(h2::Reason::REFUSED_STREAM))
                                }
                                _ => Ok(hyper::Response::new(Full::new(Bytes::from_static(b"ok")))),
                            }
                        }
                    },
                );

                tokio::spawn(async move {
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(socket), service)
                        .await;
                });
            }
        });

        result
    }

    fn client(&self) -> MyHttp2Client<tokio::net::TcpStream, TestConnector> {
        MyHttp2Client::new(TestConnector {
            host_port: self.host_port.clone(),
        })
    }

    fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }

    fn connections(&self) -> usize {
        self.connections.load(Ordering::Relaxed)
    }
}

fn request(method: hyper::Method, path: &str) -> hyper::Request<Full<Bytes>> {
    hyper::Request::builder()
        .method(method)
        .uri(format!("https://localhost{path}"))
        .body(Full::new(Bytes::new()))
        .unwrap()
}

/// The upstream ends a request with an error, and a client leaves in the middle of its upload:
/// both are of their own streams, and the connection serves the requests of everybody else.
#[tokio::test]
async fn the_failure_of_one_request_leaves_the_connection_to_the_others() {
    let upstream = Upstream::start().await;
    let client = upstream.client();
    let get_ok = request(hyper::Method::GET, "/ok");

    client.do_request(&get_ok, TIMEOUT).await.unwrap();

    let reset = client
        .do_request(&request(hyper::Method::POST, "/reset"), TIMEOUT)
        .await;
    assert!(reset.is_err());
    assert!(client.is_alive(), "after a stream the upstream has reset");
    client.do_request(&get_ok, TIMEOUT).await.unwrap();

    let broken_upload = StreamBody::new(futures::stream::iter(vec![
        Ok(Frame::data(Bytes::from_static(b"first"))),
        Err("the client has left".to_string()),
    ]));
    let (head, _) = request(hyper::Method::POST, "/upload").into_parts();
    let broken = client
        .do_streamed_request(
            hyper::Request::from_parts(head, broken_upload),
            None,
            TIMEOUT,
        )
        .await;
    assert!(broken.is_err());
    assert!(client.is_alive(), "after an upload which broke");
    client.do_request(&get_ok, TIMEOUT).await.unwrap();

    assert_eq!(upstream.connections(), 1);
}

/// The upstream had the request and ended it: that is its answer, for an idempotent one as well.
#[tokio::test]
async fn a_request_the_upstream_has_reset_is_not_sent_again() {
    let upstream = Upstream::start().await;

    let reset = upstream
        .client()
        .do_request(&request(hyper::Method::GET, "/reset"), TIMEOUT)
        .await;

    assert!(reset.is_err());
    assert_eq!(upstream.requests(), ["/reset"]);
}

/// `REFUSED_STREAM` says that the request was not looked at: any method can be sent again
/// (RFC 9113 §8.7) - through the connection there is.
#[tokio::test]
async fn a_request_refused_before_it_was_processed_is_sent_again() {
    let upstream = Upstream::start().await;

    let response = upstream
        .client()
        .do_request(&request(hyper::Method::POST, "/refused"), TIMEOUT)
        .await
        .unwrap();

    assert_eq!(response.status(), 200);
    assert_eq!(upstream.requests(), ["/refused", "/refused"]);
    assert_eq!(upstream.connections(), 1);
}

/// The connection itself is gone: the client holds none, until the next request dials.
#[tokio::test]
async fn a_lost_connection_is_let_go_of() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host_port = listener.local_addr().unwrap().to_string();

    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            // Takes one request, and is gone in the middle of it.
            let service = hyper::service::service_fn(|_| async {
                tokio::time::sleep(Duration::from_millis(100)).await;
                Ok::<_, Infallible>(hyper::Response::new(Full::new(Bytes::new())))
            });
            let connection = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(socket), service);
            let _ = tokio::time::timeout(Duration::from_millis(50), connection).await;
        }
    });

    let client = MyHttp2Client::new(TestConnector { host_port });

    let lost = client
        .do_request(&request(hyper::Method::POST, "/"), TIMEOUT)
        .await;

    assert!(lost.is_err());
    assert!(!client.is_alive());
}
