use std::sync::Arc;

use my_http_client::MyHttpClientConnector;
use my_tls::tokio_rustls::{client::TlsStream, rustls::pki_types::ServerName};
use rust_extensions::remote_endpoint::*;
use tokio::{
    io::{ReadHalf, WriteHalf},
    net::TcpStream,
};

pub struct HttpTlsConnector {
    pub remote_endpoint: Arc<RemoteEndpointOwned>,
    pub domain_name: Option<String>,
    pub debug: bool,
}

#[async_trait::async_trait]
impl MyHttpClientConnector<TlsStream<TcpStream>> for HttpTlsConnector {
    fn get_remote_endpoint<'s>(&'s self) -> RemoteEndpoint<'s> {
        self.remote_endpoint.to_ref()
    }

    fn is_debug(&self) -> bool {
        self.debug
    }

    async fn connect(&self) -> Result<TlsStream<TcpStream>, my_http_client::MyHttpClientError> {
        connect_tls(
            &self.remote_endpoint,
            self.domain_name.as_deref(),
            self.debug,
        )
        .await
    }

    fn reunite(
        read: ReadHalf<TlsStream<TcpStream>>,
        write: WriteHalf<TlsStream<TcpStream>>,
    ) -> TlsStream<TcpStream> {
        read.unsplit(write)
    }
}

pub async fn connect_tls(
    remote_endpoint: &Arc<RemoteEndpointOwned>,
    domain_name: Option<&str>,
    debug: bool,
) -> Result<TlsStream<TcpStream>, my_http_client::MyHttpClientError> {
    let server_name = server_name_of(domain_name.unwrap_or(remote_endpoint.get_host()))?;

    let host_port = remote_endpoint.get_host_port();

    // TCP_NODELAY is on before the handshake starts.
    let tcp_stream = match crate::tcp_utils::connect_tcp(host_port.as_str()).await {
        Ok(tcp_stream) => tcp_stream,
        Err(err) => {
            return Err(
                my_http_client::MyHttpClientError::CanNotConnectToRemoteHost(format!("{}", err)),
            )
        }
    };

    if debug {
        println!(
            "Connecting to TLS remote host: {}",
            remote_endpoint.as_str(),
        );
    }

    let config = crate::ssl::client_config_builder(my_tls::tokio_rustls::rustls::DEFAULT_VERSIONS)
        .map_err(|err| {
            my_http_client::MyHttpClientError::CanNotConnectToRemoteHost(err.to_string())
        })?
        .with_root_certificates(my_tls::ROOT_CERT_STORE.clone())
        .with_no_client_auth();

    let connector = my_tls::tokio_rustls::TlsConnector::from(Arc::new(config));

    if debug {
        println!("TLS Domain Name: {:?}", server_name);
    }

    let tls_stream = connector
        .connect_with(server_name, tcp_stream, |itm| {
            if debug {
                println!("Debugging: {:?}", itm.alpn_protocol());
            }
        })
        .await;

    let tls_stream = match tls_stream {
        Ok(tls_stream) => tls_stream,
        Err(err) => {
            return Err(
                my_http_client::MyHttpClientError::CanNotConnectToRemoteHost(format!("{}", err)),
            )
        }
    };

    Ok(tls_stream)
}

/// The name the certificate of the upstream has to be of: `host` is a name, or an address - an IPv6
/// one in brackets.
fn server_name_of(host: &str) -> Result<ServerName<'static>, my_http_client::MyHttpClientError> {
    let name = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);

    ServerName::try_from(name.to_string()).map_err(|_| {
        my_http_client::MyHttpClientError::CanNotConnectToRemoteHost(format!(
            "'{host}' is not a name a TLS certificate can be of"
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_host_is_a_name_or_an_address_a_certificate_can_be_of() {
        for (host, name) in [
            ("example.com", "example.com"),
            ("127.0.0.1", "127.0.0.1"),
            ("[::1]", "::1"),
        ] {
            assert_eq!(server_name_of(host).unwrap().to_str(), name);
        }

        for host in ["", "a b", "bad..name", "[", "[::1", "\u{e9}.example"] {
            assert!(server_name_of(host).is_err(), "{host}");
        }
    }
}
