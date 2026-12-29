use std::{sync::Arc, time::Duration};

use my_ssh::SshSession;
use rust_extensions::remote_endpoint::RemoteEndpointOwned;
use tokio::{
    io::{ReadHalf, WriteHalf},
    net::TcpStream,
};

use super::*;

/// The connection to an upstream which a request names: to anything but the control port of this
/// proxy.
pub struct UpstreamOfRequest(TcpStream);

impl NetworkStream for UpstreamOfRequest {
    type WritePart = WriteHalf<TcpStream>;
    type ReadPart = ReadHalf<TcpStream>;

    fn split(self) -> (Self::ReadPart, Self::WritePart) {
        tokio::io::split(self.0)
    }

    async fn connect(
        gateway_id: Option<&Arc<String>>,
        ssh_session: Option<Arc<SshSession>>,
        server_name: Option<&str>,
        remote_endpoint: &Arc<RemoteEndpointOwned>,
        timeout: Duration,
    ) -> Result<Self, NetworkError> {
        let stream = <TcpStream as NetworkStream>::connect(
            gateway_id,
            ssh_session,
            server_name,
            remote_endpoint,
            timeout,
        )
        .await?;

        if crate::app::APP_CTX.control_port.is_other_end_of(&stream) {
            return Err(NetworkError::ControlPortIsNotAllowed);
        }

        Ok(Self(stream))
    }
}
