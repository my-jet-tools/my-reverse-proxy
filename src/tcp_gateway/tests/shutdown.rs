//! What is left of a gateway server or of a client once it is shut down.

use super::*;

/// Reads until the other end closes. Whatever comes before that is a failure of the test.
async fn is_closed_with_nothing_sent(stream: &mut TcpStream) {
    let mut received = Vec::new();

    // A reset closes the connection as well.
    let _ = tokio::time::timeout(TIMEOUT / 4, stream.read_to_end(&mut received))
        .await
        .expect("the connection is not closed");

    assert!(received.is_empty(), "got {} bytes", received.len());
}

/// A client which connected before the server was stopped, and has not finished its handshake: the
/// keys it would be checked against are the ones of a server which is no more.
#[tokio::test]
async fn a_handshake_does_not_outlive_the_server() {
    let key = signing_key();
    let (server, port) = start_server(&key, None).await;

    let mut silent = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut late = TcpStream::connect(("127.0.0.1", port)).await.unwrap();

    // Served: both of them are past `accept`.
    let _client = start_client("before-shutdown", &key, port, false);
    wait_until(|| server.get_gateway_connection("before-shutdown").is_some()).await;

    server.shutdown().await;

    // It may be closed before the client has written all of it.
    let _ = handshake::write_handshake_frame(
        &mut late,
        &handshake::build_client_handshake([3u8; 32], &key, "late", CompressionLevel::OFF).encode(),
    )
    .await;

    for stream in [&mut silent, &mut late] {
        is_closed_with_nothing_sent(stream).await;
    }

    assert!(server.get_gateway_connection("late").is_none());
}

/// A client which is replaced while it connects: had it finished its handshake after that, it would
/// have taken the place of the one started instead of it, which has the same name.
#[tokio::test]
async fn a_handshake_does_not_outlive_the_client() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let client = start_client("replaced", &signing_key(), port, false);
    let (mut stream, _) = tokio::time::timeout(TIMEOUT, listener.accept())
        .await
        .expect("the client did not connect")
        .unwrap();
    assert!(handshake::read_handshake_frame(&mut stream).await.is_ok());

    client.shutdown();

    is_closed_with_nothing_sent(&mut stream).await;
}
