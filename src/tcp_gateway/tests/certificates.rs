//! The certificates which go through a gateway connection: what a server gives, and what a client
//! takes.

use rust_extensions::SliceOrVec;

use super::*;
use crate::{
    app::APP_CTX,
    configurations::SslCertificateIdRef,
    self_signed_cert::SELF_SIGNED_CERT_NAME,
    ssl::{SslCertificate, SslCertificateHolder, SslCertificateOrigin},
};

/// A certificate of its own, with its key, as they go through the gateway.
struct Pem {
    cert: Vec<u8>,
    private_key: Vec<u8>,
}

impl Pem {
    fn new() -> Self {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["gateway.test".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();

        Self {
            cert: cert.pem().into_bytes(),
            private_key: key.serialize_pem().into_bytes(),
        }
    }

    fn sent_as<'s>(&'s self, cert_id: &'s str) -> TcpGatewayContract<'s> {
        TcpGatewayContract::SyncSslCertificates {
            cert_id,
            cert_pem: SliceOrVec::AsSlice(&self.cert),
            private_key_pem: SliceOrVec::AsSlice(&self.private_key),
        }
    }

    /// Puts it among the certificates of the proxy. Both ends of a gateway of a test are of one
    /// proxy: the certificates of one are the ones of the other.
    async fn put_as(&self, cert_id: &str, origin: SslCertificateOrigin) {
        let ssl_cert = SslCertificate::new(self.private_key.clone(), self.cert.clone()).unwrap();

        APP_CTX
            .ssl_certificates_cache
            .write(|cache| {
                cache.ssl_certs.add_or_update(
                    SslCertificateIdRef::new(cert_id),
                    ssl_cert,
                    origin,
                    self.cert.clone(),
                    self.private_key.clone(),
                )
            })
            .await;
    }
}

async fn certificate(cert_id: &str) -> Option<Arc<SslCertificateHolder>> {
    APP_CTX
        .ssl_certificates_cache
        .read(|cache| cache.ssl_certs.get(SslCertificateIdRef::new(cert_id)))
        .await
}

fn is_gateway_pushed(holder: &SslCertificateHolder) -> bool {
    matches!(holder.origin, SslCertificateOrigin::GatewayPushed { .. })
}

async fn wait_for_certificate(
    cert_id: &str,
    what: &str,
    is_so: impl Fn(Option<&SslCertificateHolder>) -> bool,
) {
    let deadline = Instant::now() + TIMEOUT;

    while !is_so(certificate(cert_id).await.as_deref()) {
        assert!(Instant::now() < deadline, "{cert_id}: {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// The server asks for no list of its own: a certificate goes with its private key to any client
/// which names it. The one it does not have is not found - and so is the self-signed one, which
/// every proxy makes for itself.
#[tokio::test]
async fn a_server_gives_every_certificate_a_client_asks_for() {
    const FIRST: &str = "gateway-server-first";
    const SECOND: &str = "gateway-server-second";
    const NOT_THERE: &str = "gateway-server-not-there";

    let own = Pem::new();
    for cert_id in [FIRST, SECOND] {
        own.put_as(cert_id, SslCertificateOrigin::ManuallyProvided)
            .await;
    }

    let key = signing_key();
    let (server, port) = start_server(&key, None).await;
    let mut client = RawClient::connect(&server, port, &key, "asks-for-certificates").await;
    client
        .send(&TcpGatewayContract::SyncSslCertificatesRequest {
            cert_ids: vec![FIRST, NOT_THERE, SELF_SIGNED_CERT_NAME, SECOND],
        })
        .await;

    for (asked_for, is_there) in [
        (FIRST, true),
        (NOT_THERE, false),
        (SELF_SIGNED_CERT_NAME, false),
        (SECOND, true),
    ] {
        let frame = client.read_frame().await;

        match TcpGatewayContract::parse(&frame).unwrap() {
            TcpGatewayContract::SyncSslCertificates {
                cert_id,
                private_key_pem,
                ..
            } if is_there => {
                assert_eq!(cert_id, asked_for);
                assert_eq!(private_key_pem.as_slice(), own.private_key);
            }
            TcpGatewayContract::SyncSslCertificateNotFound { cert_id } if !is_there => {
                assert_eq!(cert_id, asked_for);
            }
            _ => panic!("{asked_for}: is there - {is_there}, and the answer says otherwise"),
        }
    }
}

/// The endpoints of the proxy take their certificates by the id. What a server sends under an id
/// which its client does not sync - the one of a certificate of the client's own - changes nothing.
#[tokio::test]
async fn a_client_takes_only_the_certificates_it_syncs() {
    const NAME: &str = "certificates-of-a-client";
    const OWN: &str = "gateway-client-own";
    const OF_ANOTHER_GATEWAY: &str = "gateway-client-of-another";
    const UNKNOWN: &str = "gateway-client-unknown";
    const SYNCED: &str = "gateway-client-synced";

    let own = Pem::new();
    for cert_id in [OWN, SYNCED] {
        own.put_as(cert_id, SslCertificateOrigin::ManuallyProvided)
            .await;
    }
    own.put_as(
        OF_ANOTHER_GATEWAY,
        SslCertificateOrigin::GatewayPushed {
            gateway_id: "another".to_string(),
        },
    )
    .await;

    let key = signing_key();
    let (server, port) = start_server(&key, None).await;
    let _client = TcpGatewayClient::new(TcpGatewayClientParams {
        sync_ssl_certificates: vec![SYNCED.to_string()],
        ..client_params(NAME, &key, port)
    });
    wait_until(|| server.get_gateway_connection(NAME).is_some()).await;
    let server_side = server.get_gateway_connection(NAME).unwrap();

    // The answer to what the client asks for as soon as it is connected.
    wait_for_certificate(SYNCED, "is not synced", |holder| {
        holder.is_some_and(is_gateway_pushed)
    })
    .await;

    // The one it syncs is the last: once it is there, the ones before it have been looked at.
    let sent = Pem::new();
    for cert_id in [OWN, OF_ANOTHER_GATEWAY, UNKNOWN, SYNCED] {
        assert!(server_side.send_payload(&sent.sent_as(cert_id)));
    }
    wait_for_certificate(SYNCED, "is not taken", |holder| {
        holder.is_some_and(|holder| holder.cert_pem == sent.cert)
    })
    .await;

    assert!(certificate(UNKNOWN).await.is_none());
    for cert_id in [OWN, OF_ANOTHER_GATEWAY] {
        assert_eq!(certificate(cert_id).await.unwrap().cert_pem, own.cert);
    }

    // Nor does it lose one to a server which says that it does not have it.
    for cert_id in [OF_ANOTHER_GATEWAY, SYNCED] {
        assert!(
            server_side.send_payload(&TcpGatewayContract::SyncSslCertificateNotFound { cert_id })
        );
    }
    wait_for_certificate(SYNCED, "is still there", |holder| holder.is_none()).await;

    assert!(certificate(OF_ANOTHER_GATEWAY).await.is_some());
}
