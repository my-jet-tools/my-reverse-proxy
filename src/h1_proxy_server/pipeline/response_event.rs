use std::time::Duration;

use tokio::sync::mpsc;

use crate::network_stream::*;

use super::super::{
    transfer_body::{as_chunk, LAST_CHUNK},
    AnswerFraming, H1Writer,
};
use super::RequestBodyEvent;

/// One unit of a single response, produced by a worker task and consumed by the
/// client-writer task. A response is a stream of `Chunk`s terminated by exactly
/// one `Done` (clean) or `Abort` (the response was truncated and the client
/// connection must be closed).
///
/// Ordering is NOT encoded here — it comes from the FIFO of per-slot receivers
/// the writer drains (see [`ResponseSlot`]); within one slot the events are
/// naturally ordered by the channel.
pub enum ResponseEvent {
    /// Raw bytes to forward to the client verbatim — the compiled response head
    /// or a body chunk (chunked-framing bytes included).
    Chunk(Vec<u8>),
    /// The response finished cleanly; the writer advances to the next slot.
    Done,
    /// The upstream broke after the writer had already begun sending this
    /// response (head / partial body), so no error page can be substituted —
    /// the only correct H1 behaviour is to close the client connection.
    Abort,
}

/// A reserved place in the client-writer's ordered output queue. The reader
/// pushes one of these onto the writer's queue at request-accept time (this is
/// what enforces response order — FIFO of slots); the worker for that request
/// owns the matching `mpsc::Sender<ResponseEvent>` and streams events in.
pub struct ResponseSlot {
    pub events: mpsc::Receiver<ResponseEvent>,
    /// Client-side write timeout for this response (endpoint-scoped, known once
    /// the route is resolved).
    pub write_timeout: Duration,
    /// The line of the access log of the request this answers: written by the writer once the
    /// answer is out, with its status and the bytes of its body.
    pub access: Option<crate::access_log::AccessRecord>,
}

/// Bounded capacity of a single response's event channel. Bounds memory for a
/// non-head (pipelined-behind) response: a worker that outruns the writer
/// blocks on `send`, which back-pressures its upstream read. Picked small —
/// each `Chunk` is already a buffer-sized slice.
pub const RESPONSE_CHANNEL_CAPACITY: usize = 4;

/// An [`H1Writer`] sink that funnels response bytes into a [`ResponseEvent`]
/// channel. Lets the worker reuse `H1Reader::transfer_body` (and the
/// `transfer_known_size` / `transfer_chunked_body` primitives) to pump the
/// upstream response body straight into the writer's per-slot channel, with one
/// copy out of the reused loop buffer.
///
/// A body which ends with the connection of the upstream comes with no framing, and goes on in
/// chunks: see [`AnswerFraming::head_for_the_client`].
pub struct ChannelSink {
    tx: mpsc::Sender<ResponseEvent>,
    in_chunks: bool,
}

impl ChannelSink {
    pub fn new(tx: mpsc::Sender<ResponseEvent>, framing: AnswerFraming) -> Self {
        Self {
            tx,
            in_chunks: framing == AnswerFraming::UntilClose,
        }
    }

    /// The body is over: the client is told so, where nothing in the body tells it.
    pub async fn finish(self) -> Result<(), NetworkError> {
        if !self.in_chunks {
            return Ok(());
        }

        self.send(LAST_CHUNK.to_vec()).await
    }

    /// The receiver (writer task) going away means the client connection is
    /// gone — surface it as a disconnect so the body pump stops.
    async fn send(&self, bytes: Vec<u8>) -> Result<(), NetworkError> {
        self.tx
            .send(ResponseEvent::Chunk(bytes))
            .await
            .map_err(|_| NetworkError::Disconnected)
    }
}

#[async_trait::async_trait]
impl H1Writer for ChannelSink {
    async fn write_http_payload(
        &mut self,
        _request_id: u64,
        buffer: &[u8],
        _timeout: Duration,
    ) -> Result<(), NetworkError> {
        self.send(if self.in_chunks {
            as_chunk(buffer)
        } else {
            buffer.to_vec()
        })
        .await
    }
}

/// An [`H1Writer`] sink that streams REQUEST body chunks from the reader to the
/// worker as [`RequestBodyEvent`]s. Lets the reader reuse `H1Reader::transfer_body`
/// to pump the request body into the worker. A closed receiver (worker gone /
/// abandoned the request) surfaces as a disconnect so the reader stops and
/// closes the connection.
pub struct BodyChannelSink {
    tx: mpsc::Sender<RequestBodyEvent>,
    /// `max_request_body`: past so many bytes the body is cut - as a body which stopped coming
    /// is. Counted as the body comes on the wire, the framing of its chunks with it.
    max_size: Option<usize>,
    passed: usize,
}

impl BodyChannelSink {
    pub fn new(tx: mpsc::Sender<RequestBodyEvent>, max_size: Option<usize>) -> Self {
        Self {
            tx,
            max_size,
            passed: 0,
        }
    }

    /// Tells the worker that the body is over: all of it was read off the client. A worker which
    /// is gone by then has answered without it.
    pub async fn finish(self) {
        let _ = self.tx.send(RequestBodyEvent::End).await;
    }
}

#[async_trait::async_trait]
impl H1Writer for BodyChannelSink {
    async fn write_http_payload(
        &mut self,
        _request_id: u64,
        buffer: &[u8],
        _timeout: Duration,
    ) -> Result<(), NetworkError> {
        self.passed = self.passed.saturating_add(buffer.len());

        if self.max_size.is_some_and(|max_size| self.passed > max_size) {
            return Err(NetworkError::IoError(std::io::Error::other(
                "the request body is larger than max_request_body",
            )));
        }

        self.tx
            .send(RequestBodyEvent::Chunk(buffer.to_vec()))
            .await
            .map_err(|_| NetworkError::Disconnected)
    }
}

/// Bounded capacity of the request-body channel (reader → worker). Same
/// back-pressure rationale as [`RESPONSE_CHANNEL_CAPACITY`].
pub const REQUEST_BODY_CHANNEL_CAPACITY: usize = 4;
