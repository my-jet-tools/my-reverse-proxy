use crate::{h1_proxy_server::*, network_stream::*, tcp_utils::*, types::HttpTimeouts};

/// Relays a body which ends where its connection does: all that comes until the other end closes
/// it. A connection which breaks instead - a reset, a TLS one closed without a word, a silence as
/// long as the read timeout - is an error: what came may be only a part of the body.
///
/// Returns how many bytes went on.
pub async fn transfer_until_close<
    ReadPart: NetworkStreamReadPart + Send + Sync + 'static,
    WritePart: H1Writer + Send + Sync + 'static,
>(
    connection_id: u64,
    read_stream: &mut ReadPart,
    write_stream: &mut WritePart,
    loop_buffer: &mut LoopBuffer,
    timeouts: HttpTimeouts,
) -> Result<usize, ProxyServerError> {
    let mut total = 0;

    loop {
        // Same rule as the known-size path: everything already in the buffer goes out first, in
        // capped steps, and nothing is read while unforwarded bytes remain.
        loop {
            let data = loop_buffer.get_data();

            if data.is_empty() {
                break;
            }

            let to_send = data.len().min(crate::consts::BODY_RELAY_CHUNK_SIZE);

            write_stream
                .write_http_payload(connection_id, &data[..to_send], timeouts.write_timeout)
                .await
                .map_err(ProxyServerError::CanNotWriteContentToRemoteConnection)?;

            loop_buffer.commit_read(to_send);
            total += to_send;
        }

        let Some(buffer) = loop_buffer.get_mut() else {
            return Err(ProxyServerError::BufferAllocationFail);
        };

        match read_stream
            .read_with_timeout(buffer, timeouts.read_timeout)
            .await
        {
            Ok(read_size) => loop_buffer.advance(read_size),
            Err(NetworkError::Disconnected) => return Ok(total),
            Err(err) => return Err(err.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_utils::*;
    use super::*;

    const CAP: usize = crate::consts::BODY_RELAY_CHUNK_SIZE;

    /// What came with the head goes out before anything is read, and every read as it comes.
    #[tokio::test]
    async fn everything_up_to_the_end_of_the_connection_is_the_body() {
        let buffered = vec![b'x'; CAP + 10];
        let mut loop_buffer = preloaded_buffer(&buffered);
        let mut source = FakeSource::with_max_read(b"hello world".to_vec(), 5);
        let mut sink = RelaySink::new();

        let transferred =
            transfer_until_close(0, &mut source, &mut sink, &mut loop_buffer, test_timeouts())
                .await
                .unwrap();

        assert_eq!(sink.write_sizes(), vec![CAP, 10, 5, 5, 1]);
        assert_eq!(
            sink.written(),
            [&buffered[..], &b"hello world"[..]].concat()
        );
        assert_eq!(transferred, buffered.len() + 11);
    }

    /// Gives what it has, and breaks where another one would end.
    struct BreakingSource(Option<Vec<u8>>);

    #[async_trait::async_trait]
    impl NetworkStreamReadPart for BreakingSource {
        async fn read_from_socket(&mut self, buf: &mut [u8]) -> Result<usize, std::io::Error> {
            let Some(data) = self.0.take() else {
                return Err(std::io::ErrorKind::ConnectionReset.into());
            };

            buf[..data.len()].copy_from_slice(&data);
            Ok(data.len())
        }
    }

    #[tokio::test]
    async fn a_connection_which_breaks_is_not_the_end_of_the_body() {
        let mut source = BreakingSource(Some(b"half of".to_vec()));
        let mut sink = RelaySink::new();

        let transferred = transfer_until_close(
            0,
            &mut source,
            &mut sink,
            &mut LoopBuffer::new(),
            test_timeouts(),
        )
        .await;

        assert!(transferred.is_err());
        assert_eq!(sink.written(), b"half of");
    }
}
