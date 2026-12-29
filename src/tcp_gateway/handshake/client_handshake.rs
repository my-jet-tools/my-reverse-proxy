use ed25519_dalek::{SigningKey, VerifyingKey};
use tokio::net::TcpStream;
use x25519_dalek::{EphemeralSecret, PublicKey};
use zeroize::Zeroize;

use crate::tcp_gateway::session::{CompressionLevel, SessionKeys};

use super::protocol::{
    build_client_handshake, derive_session_keys, read_handshake_frame, write_handshake_frame,
    ServerHandshakeFrame,
};

pub struct ClientHandshakeOutcome {
    pub session_keys: SessionKeys,
    /// The key the server has proved to hold; `None` - it has none.
    pub server_key: Option<VerifyingKey>,
}

/// `compression`: what the batches of this gateway connection are packed with, in both
/// directions - the server packs what it sends with the level its client asks for here.
///
/// `server_public_key`: the key the server has to hold; `None` - whoever answers is taken for the
/// server.
pub async fn perform_client_handshake(
    stream: &mut TcpStream,
    signing_key: &SigningKey,
    gateway_name: &str,
    compression: CompressionLevel,
    server_public_key: Option<&VerifyingKey>,
) -> Result<ClientHandshakeOutcome, String> {
    let eph_secret = EphemeralSecret::random();
    let eph_pub = PublicKey::from(&eph_secret);
    let eph_pub_bytes = eph_pub.to_bytes();

    let frame = build_client_handshake(eph_pub_bytes, signing_key, gateway_name, compression);
    write_handshake_frame(stream, &frame.encode()).await?;

    let server_body = read_handshake_frame(stream).await?;
    // Refuses a server of another protocol version.
    let server = ServerHandshakeFrame::decode(&server_body)?;
    let server_key = server.verify_identity(&eph_pub_bytes)?;
    check_server(server_public_key, server_key.as_ref())?;

    let server_eph = PublicKey::from(server.server_eph_pub);
    let shared = eph_secret.diffie_hellman(&server_eph);
    let session_keys = derive_session_keys(&eph_pub, &server_eph, &shared)?;

    let mut shared_bytes = shared.as_bytes().to_owned();
    shared_bytes.zeroize();

    Ok(ClientHandshakeOutcome {
        session_keys,
        server_key,
    })
}

/// Whether the server which has proved to hold `server_key` is the one the client connects to.
fn check_server(
    expected: Option<&VerifyingKey>,
    server_key: Option<&VerifyingKey>,
) -> Result<(), String> {
    let Some(expected) = expected else {
        return Ok(());
    };

    match server_key {
        Some(server_key) if server_key == expected => Ok(()),
        Some(server_key) => Err(format!(
            "ServerHandshake: the key of the server is '{}', and not server_public_key of this client",
            crate::secure::openssh_verifying_key(server_key)
        )),
        None => Err(
            "ServerHandshake: the server has no key of its own to check with server_public_key"
                .to_string(),
        ),
    }
}
