use rust_extensions::slice_of_u8_utils::SliceOfU8Ext;

use crate::{
    consts::HTTP_CR_LF, h1_proxy_server::*, h1_utils::verify_header_line, network_stream::*,
    tcp_utils::*, types::HttpTimeouts,
};

use super::*;

/// The last chunk of a chunked body, with no trailers behind it.
pub const LAST_CHUNK: &[u8] = b"0\r\n\r\n";

/// One piece of a chunked body: the size line, the data and the line end. `data` is not empty:
/// that would be the last chunk.
pub fn as_chunk(data: &[u8]) -> Vec<u8> {
    let size_line = format!("{:x}\r\n", data.len());

    let mut chunk = Vec::with_capacity(size_line.len() + data.len() + HTTP_CR_LF.len());
    chunk.extend_from_slice(size_line.as_bytes());
    chunk.extend_from_slice(data);
    chunk.extend_from_slice(HTTP_CR_LF);

    chunk
}

/// The trailer section of a body may take so much - as in hyper.
const MAX_TRAILERS_SIZE: usize = 16 * 1024;

/// Relays a chunked body as it comes, its framing with it - and checks the framing on the way: who
/// gets the bytes finds the end of the body by them on its own, and has to find it where the proxy
/// does. What is no framing is an error, and the connection it came from can not be read further.
///
/// The trailer section is not passed on (RFC 9110 §6.5.1 lets a proxy drop it): it is read to its
/// end, and the body ends with a plain last chunk.
///
/// Returns how many bytes went on.
pub async fn transfer_chunked_body<
    ReadPart: NetworkStreamReadPart + Send + Sync + 'static,
    WritePart: H1Writer + Send + Sync + 'static,
>(
    connection_id: u64,
    read_stream: &mut ReadPart,
    write_stream: &mut WritePart,
    loop_buffer: &mut LoopBuffer,
    timeouts: HttpTimeouts,
) -> Result<usize, ProxyServerError> {
    let mut total = 0usize;

    loop {
        let chunk_header = read_chunk_header(read_stream, loop_buffer, timeouts).await?;

        if chunk_header.chunk_size == 0 {
            loop_buffer.commit_read(chunk_header.len + HTTP_CR_LF.len());
            break;
        }

        total += transfer_chunk_data(
            connection_id,
            read_stream,
            write_stream,
            loop_buffer,
            chunk_header,
            timeouts,
        )
        .await?;
    }

    skip_trailers(read_stream, loop_buffer, timeouts).await?;

    write_stream
        .write_http_payload(connection_id, LAST_CHUNK, timeouts.write_timeout)
        .await
        .map_err(ProxyServerError::CanNotWriteContentToRemoteConnection)?;

    Ok(total + LAST_CHUNK.len())
}

/// Reads once more. Called only when the buffer has nothing left to go on with.
async fn read_more<ReadPart: NetworkStreamReadPart + Send + Sync + 'static>(
    read_stream: &mut ReadPart,
    loop_buffer: &mut LoopBuffer,
    timeouts: HttpTimeouts,
) -> Result<(), ProxyServerError> {
    let Some(buffer) = loop_buffer.get_mut() else {
        println!("Buffer allocation fail - transfer_chunked_body");
        return Err(ProxyServerError::BufferAllocationFail);
    };

    let read_size = read_stream
        .read_with_timeout(buffer, timeouts.read_timeout)
        .await?;

    loop_buffer.advance(read_size);

    Ok(())
}

/// Reads until the buffer starts with a whole line, and says how long the line is, its line end
/// not counted. A line longer than `max_len` is an error, as soon as that much of it is there.
async fn read_line<ReadPart: NetworkStreamReadPart + Send + Sync + 'static>(
    read_stream: &mut ReadPart,
    loop_buffer: &mut LoopBuffer,
    max_len: usize,
    timeouts: HttpTimeouts,
) -> Result<usize, ProxyServerError> {
    let longest = max_len + HTTP_CR_LF.len();

    loop {
        let data = loop_buffer.get_data();
        let line = &data[..data.len().min(longest)];

        if let Some(len) = line.find_sequence_pos(HTTP_CR_LF, 0) {
            return Ok(len);
        }

        if line.len() == longest {
            return Err(ProxyServerError::ParsingPayloadError(
                "A line of a chunked body which does not end",
            ));
        }

        read_more(read_stream, loop_buffer, timeouts).await?;
    }
}

async fn read_chunk_header<ReadPart: NetworkStreamReadPart + Send + Sync + 'static>(
    read_stream: &mut ReadPart,
    loop_buffer: &mut LoopBuffer,
    timeouts: HttpTimeouts,
) -> Result<ChunkHeader, ProxyServerError> {
    let len = read_line(read_stream, loop_buffer, MAX_CHUNK_SIZE_DIGITS, timeouts).await?;

    ChunkHeader::new(len, loop_buffer.get_data())
}

/// Takes the trailer section off the connection: header lines, up to an empty one.
async fn skip_trailers<ReadPart: NetworkStreamReadPart + Send + Sync + 'static>(
    read_stream: &mut ReadPart,
    loop_buffer: &mut LoopBuffer,
    timeouts: HttpTimeouts,
) -> Result<(), ProxyServerError> {
    let mut left = MAX_TRAILERS_SIZE;

    loop {
        let len = read_line(read_stream, loop_buffer, left, timeouts).await?;

        if len > 0 {
            verify_header_line(&loop_buffer.get_data()[..len])?;
        }

        loop_buffer.commit_read(len + HTTP_CR_LF.len());

        if len == 0 {
            return Ok(());
        }

        left = left.saturating_sub(len + HTTP_CR_LF.len());
    }
}

/// Relays one chunk: its size line, its data and the line end behind the data. The line end goes
/// on only once it is known to be one.
async fn transfer_chunk_data<
    ReadPart: NetworkStreamReadPart + Send + Sync + 'static,
    WritePart: H1Writer + Send + Sync + 'static,
>(
    connection_id: u64,
    read_stream: &mut ReadPart,
    remote_stream: &mut WritePart,
    loop_buffer: &mut LoopBuffer,
    chunk_header: ChunkHeader,
    timeouts: HttpTimeouts,
) -> Result<usize, ProxyServerError> {
    let total = chunk_header.len + chunk_header.chunk_size + HTTP_CR_LF.len() * 2;
    let mut remain_to_send = total;

    while remain_to_send > 0 {
        // Same rule as the known-size path: everything already in the buffer goes
        // out first, in capped steps, and nothing is read while unforwarded bytes
        // remain.
        while remain_to_send > 0 {
            let buf = loop_buffer.get_data();

            if buf.is_empty() {
                break;
            }

            let to_send = buf
                .len()
                .min(remain_to_send)
                .min(crate::consts::BODY_RELAY_CHUNK_SIZE);

            if !ends_as_a_chunk(&buf[..to_send], remain_to_send) {
                return Err(ProxyServerError::ParsingPayloadError(
                    "The data of a chunk does not end with CRLF",
                ));
            }

            remote_stream
                .write_http_payload(connection_id, &buf[..to_send], timeouts.write_timeout)
                .await
                .map_err(ProxyServerError::CanNotWriteContentToRemoteConnection)?;

            loop_buffer.commit_read(to_send);
            remain_to_send -= to_send;
        }

        if remain_to_send == 0 {
            break;
        }

        read_more(read_stream, loop_buffer, timeouts).await?;
    }

    Ok(total)
}

/// Whether as much of the line end of a chunk as there is in `step` is a line end. `step` is what
/// goes on next of the `remain_to_send` bytes left of the chunk - the last two of which are the
/// line end behind its data.
fn ends_as_a_chunk(step: &[u8], remain_to_send: usize) -> bool {
    let data_left = remain_to_send.saturating_sub(HTTP_CR_LF.len());

    let Some(line_end) = step.get(data_left..) else {
        return true;
    };

    // What of the line end went on with the step before this one.
    let sent = HTTP_CR_LF.len().saturating_sub(remain_to_send);

    HTTP_CR_LF[sent..].starts_with(line_end)
}

#[cfg(test)]
mod tests {
    use super::super::test_utils::*;
    use super::*;

    const CAP: usize = crate::consts::BODY_RELAY_CHUNK_SIZE;

    /// One chunk larger than the relay cap, already fully buffered: it is relayed
    /// verbatim (framing included) in capped steps, with no read in between — the
    /// cap splits the write, it does not make the pump wait for bytes that will
    /// never come.
    #[tokio::test]
    async fn a_buffered_chunk_bigger_than_the_cap_is_relayed_without_another_read() {
        let payload = vec![b'z'; CAP + 4096];
        let mut wire = format!("{:x}\r\n", payload.len()).into_bytes();
        let header_len = wire.len();
        wire.extend_from_slice(&payload);
        wire.extend_from_slice(crate::consts::HTTP_CR_LF);
        wire.extend_from_slice(b"0\r\n\r\n");

        let mut loop_buffer = preloaded_buffer(&wire);
        let mut source = FakeSource::exhausted();
        let mut sink = RelaySink::new();

        let transferred =
            transfer_chunked_body(0, &mut source, &mut sink, &mut loop_buffer, test_timeouts())
                .await
                .unwrap();

        assert_eq!(
            sink.written(),
            wire,
            "the chunked framing is relayed verbatim"
        );
        assert_eq!(transferred, wire.len());
        assert_eq!(
            source.reads, 0,
            "nothing may be read while unforwarded bytes are still in the buffer"
        );
        let first_chunk_on_wire = header_len + payload.len() + crate::consts::HTTP_CR_LF.len();
        assert_eq!(
            sink.write_sizes(),
            vec![CAP, first_chunk_on_wire - CAP, "0\r\n\r\n".len()]
        );
    }

    /// A chunk that trickles in is forwarded as it arrives rather than gathered.
    #[tokio::test]
    async fn a_trickling_chunk_is_forwarded_as_it_arrives() {
        let wire = b"5\r\nhello\r\n0\r\n\r\n".to_vec();
        let mut loop_buffer = crate::tcp_utils::LoopBuffer::new();
        let mut source = FakeSource::with_max_read(wire.clone(), 4);
        let mut sink = RelaySink::new();

        let transferred =
            transfer_chunked_body(0, &mut source, &mut sink, &mut loop_buffer, test_timeouts())
                .await
                .unwrap();

        assert_eq!(sink.written(), wire);
        assert_eq!(transferred, wire.len());
        assert!(
            sink.writes.len() > 1,
            "arriving pieces are relayed as they come, not gathered into one write"
        );
    }

    /// What became of a body whose bytes came `max_read` at a time: the result, what went on, and
    /// what is left on the connection behind the body.
    async fn relay(
        wire: &[u8],
        max_read: usize,
    ) -> (Result<usize, ProxyServerError>, Vec<u8>, Vec<u8>) {
        let mut loop_buffer = crate::tcp_utils::LoopBuffer::new();
        let mut source = FakeSource::with_max_read(wire.to_vec(), max_read);
        let mut sink = RelaySink::new();

        let result =
            transfer_chunked_body(0, &mut source, &mut sink, &mut loop_buffer, test_timeouts())
                .await;

        (result, sink.written(), loop_buffer.get_data().to_vec())
    }

    /// The upstream finds the end of a chunk by its size as the proxy does, and one which looks
    /// for the line end instead must not find it elsewhere.
    #[tokio::test]
    async fn a_chunk_which_is_longer_than_its_size_is_refused() {
        for wire in [
            &b"5\r\nhelloXX0\r\n\r\n"[..],
            b"5\r\nhello0\r\n\r\n",
            b"5\r\nhello\n0\r\n\r\n",
            b"5\r\nhello\rX0\r\n\r\n",
            b"5\r\nhello\r\r\n0\r\n\r\n",
        ] {
            for max_read in [1, 7, usize::MAX] {
                let (result, written, _) = relay(wire, max_read).await;

                assert!(
                    matches!(result, Err(ProxyServerError::ParsingPayloadError(_))),
                    "{:?} by {max_read}: {result:?}",
                    String::from_utf8_lossy(wire)
                );
                assert!(
                    b"5\r\nhello\r".starts_with(&written),
                    "{:?}",
                    String::from_utf8_lossy(&written)
                );
            }
        }
    }

    /// What the client sent behind the last chunk is a part of its request, up to the empty line:
    /// the next request starts after it, and not in the middle of it.
    #[tokio::test]
    async fn the_trailer_section_is_read_to_its_end_and_does_not_go_on() {
        let wire = b"5\r\nhello\r\n0\r\nX-Checksum: 1\r\nServer-Timing:\r\n\r\nGET /next";

        for max_read in [1, 3, 20, usize::MAX] {
            let (result, written, left) = relay(wire, max_read).await;

            assert_eq!(written, b"5\r\nhello\r\n0\r\n\r\n", "by {max_read}");
            assert_eq!(result.unwrap(), written.len());
            assert!(b"GET /next".starts_with(&left), "by {max_read}: {left:?}");
        }
    }

    #[tokio::test]
    async fn a_trailer_section_which_is_not_header_lines_is_refused() {
        for wire in [
            &b"0\r\nGET / HTTP/1.1\r\n\r\n"[..],
            b"0\r\nX-Checksum : 1\r\n\r\n",
            b"0\r\n folded: 1\r\n\r\n",
            b"0\r\nX-Checksum: 1\nX-Other: 2\r\n\r\n",
            b"0\r\n\n\r\n",
        ] {
            let (result, written, _) = relay(wire, usize::MAX).await;

            assert!(
                matches!(result, Err(ProxyServerError::ParsingPayloadError(_))),
                "{:?}: {result:?}",
                String::from_utf8_lossy(wire)
            );
            assert!(written.is_empty(), "the body has no end then");
        }
    }

    #[tokio::test]
    async fn a_trailer_section_is_not_read_past_its_limit() {
        let line = b"X-Checksum: 0123456789\r\n";

        let mut wire = b"0\r\n".to_vec();
        while wire.len() < MAX_TRAILERS_SIZE - line.len() {
            wire.extend_from_slice(line);
        }
        let (result, ..) = relay(&[&wire[..], b"\r\n"].concat(), usize::MAX).await;
        assert!(result.is_ok(), "{result:?}");

        for _ in 0..2 {
            wire.extend_from_slice(line);
        }
        let (result, ..) = relay(&[&wire[..], b"\r\n"].concat(), usize::MAX).await;
        assert!(result.is_err());

        // One line, which never ends.
        let endless = [b"0\r\nX-Checksum: ".to_vec(), vec![b'1'; 64 * 1024]].concat();
        let (result, ..) = relay(&endless, 1000).await;
        assert!(matches!(
            result,
            Err(ProxyServerError::ParsingPayloadError(_))
        ));
    }

    /// Enough of the size line is there to know that it is none: nothing more is waited for.
    #[tokio::test]
    async fn a_size_line_which_does_not_end_is_refused_without_another_read() {
        let mut loop_buffer = preloaded_buffer(&[b'1'; MAX_CHUNK_SIZE_DIGITS + 2]);
        let mut source = FakeSource::exhausted();
        let mut sink = RelaySink::new();

        let result =
            transfer_chunked_body(0, &mut source, &mut sink, &mut loop_buffer, test_timeouts())
                .await;

        assert!(matches!(
            result,
            Err(ProxyServerError::ParsingPayloadError(_))
        ));
        assert_eq!(source.reads, 0);
    }
}
