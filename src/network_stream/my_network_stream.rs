use std::{sync::Arc, time::Duration};

use my_ssh::SshSession;
use rust_extensions::remote_endpoint::RemoteEndpointOwned;
use tokio::io::AsyncWriteExt;

use crate::{
    tcp_gateway::forwarded_connection::TcpGatewayProxyForwardStream,
    types::AcceptedServerConnection,
};

use super::*;

pub enum MyNetworkStream {
    Tcp(tokio::net::TcpStream),
    #[cfg(unix)]
    UnixSocket(tokio::net::UnixStream),
}

impl From<AcceptedServerConnection> for MyNetworkStream {
    fn from(val: AcceptedServerConnection) -> Self {
        match val {
            AcceptedServerConnection::Tcp {
                network_stream,
                addr: _,
            } => MyNetworkStream::Tcp(network_stream),
            #[cfg(unix)]
            AcceptedServerConnection::Unix(unix_stream) => MyNetworkStream::UnixSocket(unix_stream),
        }
    }
}

impl MyNetworkStream {
    pub fn into_split(self) -> (MyOwnedReadHalf, MyOwnedWriteHalf) {
        match self {
            MyNetworkStream::Tcp(tcp_stream) => {
                let result = tcp_stream.into_split();
                (result.0.into(), result.1.into())
            }
            #[cfg(unix)]
            MyNetworkStream::UnixSocket(unix_stream) => {
                let result = unix_stream.into_split();
                (result.0.into(), result.1.into())
            }
        }
    }
}

impl From<tokio::net::TcpStream> for MyNetworkStream {
    fn from(val: tokio::net::TcpStream) -> Self {
        MyNetworkStream::Tcp(val)
    }
}

#[cfg(unix)]
impl From<tokio::net::UnixStream> for MyNetworkStream {
    fn from(val: tokio::net::UnixStream) -> Self {
        MyNetworkStream::UnixSocket(val)
    }
}

#[async_trait::async_trait]
impl NetworkStreamWritePart for tokio::net::TcpStream {
    async fn shutdown_socket(&mut self) {
        let _ = self.shutdown().await;
    }

    async fn write_to_socket(&mut self, buffer: &[u8]) -> Result<(), std::io::Error> {
        self.write_all(buffer).await
    }

    async fn flush_it(&mut self) -> Result<(), NetworkError> {
        self.flush().await?;
        Ok(())
    }
}

pub trait NetworkStream {
    type WritePart: NetworkStreamWritePart + Send + Sync + 'static;
    type ReadPart: NetworkStreamReadPart + Send + Sync + 'static;
    fn split(self) -> (Self::ReadPart, Self::WritePart);

    async fn connect(
        gateway_id: Option<&Arc<String>>,
        ssh_session: Option<Arc<SshSession>>,
        server_name: Option<&str>,
        remote_endpoint: &Arc<RemoteEndpointOwned>,
        timeout: Duration,
    ) -> Result<Self, NetworkError>
    where
        Self: Sized;
}

impl NetworkStream for my_tls::tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
    type WritePart =
        tokio::io::WriteHalf<my_tls::tokio_rustls::client::TlsStream<tokio::net::TcpStream>>;
    type ReadPart =
        tokio::io::ReadHalf<my_tls::tokio_rustls::client::TlsStream<tokio::net::TcpStream>>;

    fn split(self) -> (Self::ReadPart, Self::WritePart) {
        tokio::io::split(self)
    }

    async fn connect(
        _gateway_id: Option<&Arc<String>>,
        _ssh_session: Option<Arc<SshSession>>,
        server_name: Option<&str>,
        remote_endpoint: &Arc<RemoteEndpointOwned>,
        timeout: Duration,
    ) -> Result<Self, NetworkError> {
        let connect =
            crate::http_client_connectors::connect_tls(remote_endpoint, server_name, false);

        let Ok(result) = tokio::time::timeout(timeout, connect).await else {
            return Err(NetworkError::Timeout(timeout));
        };

        Ok(result?)
    }
}

impl NetworkStream for my_tls::tokio_rustls::server::TlsStream<tokio::net::TcpStream> {
    type WritePart =
        tokio::io::WriteHalf<my_tls::tokio_rustls::server::TlsStream<tokio::net::TcpStream>>;
    type ReadPart =
        tokio::io::ReadHalf<my_tls::tokio_rustls::server::TlsStream<tokio::net::TcpStream>>;

    fn split(self) -> (Self::ReadPart, Self::WritePart) {
        tokio::io::split(self)
    }

    async fn connect(
        _gateway_id: Option<&Arc<String>>,
        _ssh_session: Option<Arc<SshSession>>,
        _server_name: Option<&str>,
        _remote_endpoint: &Arc<RemoteEndpointOwned>,
        _timeout: Duration,
    ) -> Result<Self, NetworkError> {
        panic!("Not supported");
    }
}

impl NetworkStream for tokio::net::TcpStream {
    type WritePart = tokio::io::WriteHalf<tokio::net::TcpStream>;
    type ReadPart = tokio::io::ReadHalf<tokio::net::TcpStream>;

    fn split(self) -> (Self::ReadPart, Self::WritePart) {
        tokio::io::split(self)
    }

    async fn connect(
        _gateway_id: Option<&Arc<String>>,
        _ssh_session: Option<Arc<SshSession>>,
        _server_name: Option<&str>,
        remote_endpoint: &Arc<RemoteEndpointOwned>,
        timeout: Duration,
    ) -> Result<Self, NetworkError> {
        let host_port = remote_endpoint.get_host_port();
        let connect = crate::tcp_utils::connect_tcp(host_port.as_str());
        let Ok(result) = tokio::time::timeout(timeout, connect).await else {
            return Err(NetworkError::Timeout(timeout));
        };

        Ok(result?)
    }
}

#[cfg(unix)]
impl NetworkStream for tokio::net::UnixStream {
    type WritePart = tokio::io::WriteHalf<tokio::net::UnixStream>;
    type ReadPart = tokio::io::ReadHalf<tokio::net::UnixStream>;

    fn split(self) -> (Self::ReadPart, Self::WritePart) {
        tokio::io::split(self)
    }

    async fn connect(
        _gateway_id: Option<&Arc<String>>,
        _ssh_session: Option<Arc<SshSession>>,
        _server_name: Option<&str>,
        remote_endpoint: &Arc<RemoteEndpointOwned>,
        timeout: Duration,
    ) -> Result<Self, NetworkError> {
        // `~/sockets/app.sock` is in the home directory, as `UnixSocketHttpConnector` reads it.
        let socket_path = crate::settings::expand_home(remote_endpoint.get_host_port().as_str())
            .map_err(NetworkError::Other)?;
        let connect = tokio::net::UnixStream::connect(socket_path.as_str());
        let Ok(result) = tokio::time::timeout(timeout, connect).await else {
            return Err(NetworkError::Timeout(timeout));
        };

        Ok(result?)
    }
}

impl NetworkStream for my_ssh::SshAsyncChannel {
    type WritePart = tokio::io::WriteHalf<my_ssh::SshAsyncChannel>;
    type ReadPart = tokio::io::ReadHalf<my_ssh::SshAsyncChannel>;

    fn split(self) -> (Self::ReadPart, Self::WritePart) {
        tokio::io::split(self)
    }

    async fn connect(
        _gateway_id: Option<&Arc<String>>,
        ssh_session: Option<Arc<SshSession>>,
        _server_name: Option<&str>,
        remote_endpoint: &Arc<RemoteEndpointOwned>,
        timeout: Duration,
    ) -> Result<Self, NetworkError> {
        let result = ssh_session
            .unwrap()
            .open_remote_tcp_stream(
                remote_endpoint.get_host(),
                // The port `SshConnector` takes for an address without one.
                remote_endpoint.get_port().unwrap_or(80),
                timeout,
            )
            .await;

        match result {
            Ok(result) => Ok(result),
            Err(err) => match err {
                my_ssh::SshSessionError::Timeout => Err(NetworkError::Timeout(timeout)),
                _ => Err(NetworkError::Other(format!("{:?}", err))),
            },
        }
    }
}

impl NetworkStream for TcpGatewayProxyForwardStream {
    type WritePart = TcpGatewayProxyForwardStream;
    type ReadPart = TcpGatewayProxyForwardStream;

    fn split(self) -> (Self::ReadPart, Self::WritePart) {
        self.split_halves()
    }

    async fn connect(
        gateway_id: Option<&Arc<String>>,
        _ssh_session: Option<Arc<SshSession>>,
        _server_name: Option<&str>,
        remote_endpoint: &Arc<RemoteEndpointOwned>,
        timeout: Duration,
    ) -> Result<Self, NetworkError> {
        let gateway_id = gateway_id.unwrap();
        let Some(connection) =
            crate::app::APP_CTX.get_gateway_by_id_with_next_connection_id(gateway_id)
        else {
            return Err(NetworkError::Other(format!(
                "Gateway with ID '{}' is not found",
                gateway_id
            )));
        };

        let (connection, id) = connection;

        match connection
            .connect_to_forward_proxy_connection(remote_endpoint.clone(), timeout, id)
            .await
        {
            Ok(result) => {
                println!("Connected to gateway");
                Ok(result)
            }
            Err(err) => Err(NetworkError::Other(format!("{:?}", err))),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{sync::Arc, time::Duration};

    use rust_extensions::remote_endpoint::RemoteEndpointOwned;

    use super::NetworkStream;

    /// The tcp connection of an http/1.1 upstream (`h1_remote_connection`) relays a request as
    /// it comes: it does not hold a small write back until the one before it is acknowledged.
    #[tokio::test]
    async fn the_tcp_connection_to_an_upstream_sends_without_delay() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let remote_endpoint =
            Arc::new(RemoteEndpointOwned::try_parse(format!("http://127.0.0.1:{port}")).unwrap());

        let stream = <tokio::net::TcpStream as NetworkStream>::connect(
            None,
            None,
            None,
            &remote_endpoint,
            Duration::from_secs(5),
        )
        .await
        .unwrap();

        assert!(stream.nodelay().unwrap());
    }
}
