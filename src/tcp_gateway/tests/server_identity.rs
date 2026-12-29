//! Whether a client connects to the server it is meant for, and to no other one.

use super::*;
use crate::secure::{PrivateKeys, SecureState};

/// A server which lets in whoever signs with `client_key`, and holds `signing_key` - when it has a
/// key at all.
async fn start_server_of(
    client_key: &SigningKey,
    signing_key: Option<GatewaySigningKey>,
) -> (TcpGatewayServer, u16) {
    let port = free_port().await;

    let server = TcpGatewayServer::new(TcpGatewayServerParams {
        signing_key,
        ..server_params(client_key, port)
    })
    .unwrap();

    (server, port)
}

/// A client of the server at `port` which has to hold `server_key` - any one, for `None`.
fn start_client_of(
    name: &str,
    client_key: &SigningKey,
    port: u16,
    server_key: Option<&SigningKey>,
) -> TcpGatewayClient {
    TcpGatewayClient::new(TcpGatewayClientParams {
        server_public_key: server_key.map(|key| key.verifying_key()),
        ..client_params(name, client_key, port)
    })
}

/// The handshake of a client which checks the server with `server_key`: the key the server has
/// proved to hold, or why the client does not go on.
async fn shake_hands(
    port: u16,
    client_key: &SigningKey,
    server_key: Option<&SigningKey>,
) -> Result<Option<ed25519_dalek::VerifyingKey>, String> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();

    handshake::perform_client_handshake(
        &mut stream,
        client_key,
        "checks-the-server",
        CompressionLevel::OFF,
        server_key.map(|key| key.verifying_key()).as_ref(),
    )
    .await
    .map(|outcome| outcome.server_key)
}

/// The client connects to the server which holds the key it is told, and everything goes through as
/// it does without one.
#[tokio::test]
async fn a_client_connects_to_the_server_of_its_key() {
    const NAME: &str = "server-of-the-key";

    let (client_key, server_key) = (signing_key(), signing_key());
    let (server, port) = start_server_of(&client_key, Some(server_key.clone().into())).await;
    assert_eq!(
        server.public_key(),
        Some(crate::secure::openssh_public_key(&server_key))
    );

    let client = start_client_of(NAME, &client_key, port, Some(&server_key));
    wait_until(|| client.get_gateway_connection(NAME).is_some()).await;

    let upstream = start_upstream(|stream| echo(stream, None)).await;
    let stream = client
        .get_gateway_connection(NAME)
        .unwrap()
        .connect_to_forward_proxy_connection(
            endpoint(upstream),
            CONNECT_TIMEOUT,
            client.get_next_connection_id(),
        )
        .await
        .unwrap();
    echo_round_trip(stream, 100_000).await;
}

/// Whoever is at the address of the server - with a key of its own, or without one - the client
/// does not take it for the server. One which is told no key takes any, and learns which it is.
#[tokio::test]
async fn a_client_goes_on_with_no_other_server() {
    let (client_key, server_key, of_another) = (signing_key(), signing_key(), signing_key());

    let (_another, port) = start_server_of(&client_key, Some(of_another.clone().into())).await;
    let err = shake_hands(port, &client_key, Some(&server_key))
        .await
        .unwrap_err();
    assert!(
        err.contains(&crate::secure::openssh_public_key(&of_another)),
        "{err}"
    );
    assert_eq!(
        shake_hands(port, &client_key, None).await,
        Ok(Some(of_another.verifying_key()))
    );

    let (without_a_key, port) = start_server_of(&client_key, None).await;
    assert_eq!(without_a_key.public_key(), None);
    let err = shake_hands(port, &client_key, Some(&server_key))
        .await
        .unwrap_err();
    assert!(err.contains("has no key of its own"), "{err}");
    assert_eq!(shake_hands(port, &client_key, None).await, Ok(None));

    // The same for a client which runs: it has no gateway connection, however often it tries.
    let client = start_client_of("no-other-server", &client_key, port, Some(&server_key));
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(client.is_running());
    assert!(client.get_gateway_connections().is_empty());
}

/// The key of the server is one of the secure store, which is opened after the start of the proxy.
/// Until then the server lets in the clients which do not check it; from then on it proves who it
/// is, without a restart - and with another key once that is installed.
#[tokio::test]
async fn a_server_takes_its_key_out_of_the_store_as_soon_as_it_is_there() {
    use base64::Engine;

    let path = std::env::temp_dir()
        .join(format!(
            "my-reverse-proxy-gateway-identity-{}",
            std::process::id()
        ))
        .to_str()
        .unwrap()
        .to_string();
    let _ = std::fs::remove_file(&path);

    let secure = SecureState::new();
    let keys: Arc<PrivateKeys> = secure.private_keys.clone();
    let client_key = signing_key();
    let (server, port) = start_server_of(
        &client_key,
        Some(GatewaySigningKey::Stored {
            id: "of-server".to_string(),
            keys,
        }),
    )
    .await;

    assert_eq!(server.public_key(), None);
    assert_eq!(shake_hands(port, &client_key, None).await, Ok(None));

    let files_key = base64::engine::general_purpose::STANDARD.encode([1u8; 32]);
    secure.initialize(&path, &files_key, None).await.unwrap();

    for _ in 0..2 {
        let server_key = signing_key();
        assert!(shake_hands(port, &client_key, Some(&server_key))
            .await
            .is_err());

        secure
            .set_private_key("of-server", server_key.clone())
            .await
            .unwrap();

        assert_eq!(
            shake_hands(port, &client_key, Some(&server_key)).await,
            Ok(Some(server_key.verifying_key()))
        );
        assert_eq!(
            server.public_key(),
            Some(crate::secure::openssh_public_key(&server_key))
        );
    }

    std::fs::remove_file(&path).unwrap();
}
