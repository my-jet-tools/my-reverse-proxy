//! The h1 pipeline's side of the encryption of bodies ([`crate::encrypted_location`]): where the
//! keys of the endpoint (the client side) and of the location (the upstream side) are not the
//! same, the request body is taken whole off the client and prepared - decrypted, encrypted -
//! before anything goes upstream, and an answer which has to be decrypted or encrypted is taken
//! whole off the upstream before anything goes to the client. Everything else keeps the byte pipe,
//! untouched.

use std::collections::VecDeque;
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::mpsc;

use crate::configurations::{HttpEndpointInfo, ProxyPassLocationConfig};
use crate::encrypted_location::{self, AnswerPlan, EncryptedLocationRefusal, EncryptionSides};
use crate::h1_utils::HttpContentLength;
use crate::network_stream::*;
use crate::types::{BufferedBodyShare, BUFFERED_REQUEST_BODIES};

use super::super::{H1Reader, H1Writer};
use super::{Dechunker, ResponseEvent};

/// What an h1 client which sent `Expect: 100-continue` waits for before it sends the body: the
/// proxy takes the body itself, so it answers it itself.
pub(super) const CONTINUE: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";

/// Why a body was not taken whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WholeBodyRefusal {
    /// Larger than the most one body may take.
    TooLarge,
    /// The bodies held together would take more than they may.
    BodiesFull,
    /// The chunked framing is broken.
    BadFraming,
}

/// An [`H1Writer`] which takes a body whole - a chunked one without its framing - up to a limit,
/// and for a request body within the bodies the proxy holds together
/// (`max_buffered_request_bodies_total`). It stops the transfer the moment the body goes over: the
/// rest of it is not read, and the connection is closed behind the answer.
pub(super) struct WholeBodySink {
    body: Vec<u8>,
    dechunker: Option<Dechunker>,
    pending: VecDeque<Bytes>,
    max_body: usize,
    /// The share of a request body of all those held, with the most they may take.
    held: Option<(BufferedBodyShare, usize)>,
    refusal: Option<WholeBodyRefusal>,
}

impl WholeBodySink {
    fn new(
        content_length: HttpContentLength,
        max_body: usize,
        held: Option<(BufferedBodyShare, usize)>,
    ) -> Self {
        Self {
            body: Vec::new(),
            dechunker: matches!(content_length, HttpContentLength::Chunked)
                .then(Dechunker::default),
            pending: VecDeque::new(),
            max_body,
            held,
            refusal: None,
        }
    }

    /// A request body, held among the others the proxy holds.
    pub(super) fn for_request(
        content_length: HttpContentLength,
        limits: crate::types::BufferedBodyLimits,
        max_request_body: Option<usize>,
    ) -> Self {
        let max_body = match max_request_body {
            Some(max_request_body) => limits.max_body.min(max_request_body),
            None => limits.max_body,
        };

        Self::new(
            content_length,
            max_body,
            Some((BUFFERED_REQUEST_BODIES.share(), limits.max_total)),
        )
    }

    /// An answer: held for the moment it is encrypted.
    pub(super) fn for_answer(content_length: HttpContentLength, max_body: usize) -> Self {
        Self::new(content_length, max_body, None)
    }

    pub(super) fn refusal(&self) -> Option<WholeBodyRefusal> {
        self.refusal
    }

    /// The body, once the transfer ended well. A chunked one which did not come to its last chunk
    /// is broken framing.
    pub(super) fn into_body(self) -> Result<Vec<u8>, WholeBodyRefusal> {
        if let Some(refusal) = self.refusal {
            return Err(refusal);
        }

        if self
            .dechunker
            .as_ref()
            .is_some_and(|dechunker| !dechunker.is_done())
        {
            return Err(WholeBodyRefusal::BadFraming);
        }

        Ok(self.body)
    }

    fn refuse(&mut self, refusal: WholeBodyRefusal) -> Result<(), NetworkError> {
        self.refusal = Some(refusal);
        self.body = Vec::new();
        Err(NetworkError::OtherStr(
            "the body is not taken whole: the transfer stops",
        ))
    }

    fn append(&mut self, data: &[u8]) -> Result<(), NetworkError> {
        if self.body.len().saturating_add(data.len()) > self.max_body {
            return self.refuse(WholeBodyRefusal::TooLarge);
        }

        if let Some((share, max_total)) = self.held.as_mut() {
            if !share.take(data.len(), *max_total) {
                return self.refuse(WholeBodyRefusal::BodiesFull);
            }
        }

        self.body.extend_from_slice(data);
        Ok(())
    }
}

#[async_trait::async_trait]
impl H1Writer for WholeBodySink {
    async fn write_http_payload(
        &mut self,
        _request_id: u64,
        buffer: &[u8],
        _timeout: Duration,
    ) -> Result<(), NetworkError> {
        if self.refusal.is_some() {
            return Err(NetworkError::OtherStr("the body is not taken whole"));
        }

        let Some(dechunker) = self.dechunker.as_mut() else {
            return self.append(buffer);
        };

        if dechunker
            .feed(&Bytes::copy_from_slice(buffer), &mut self.pending)
            .is_err()
        {
            return self.refuse(WholeBodyRefusal::BadFraming);
        }

        while let Some(data) = self.pending.pop_front() {
            self.append(&data)?;
        }

        Ok(())
    }
}

/// The answer to a body which was not taken whole. `413` and `503` as the hyper path answers a
/// body it can not hold; `400` for broken framing.
pub(super) fn whole_body_refusal_response(refusal: WholeBodyRefusal) -> Vec<u8> {
    let (status, text) = match refusal {
        WholeBodyRefusal::TooLarge => (
            413,
            "Payload Too Large: an encrypted request body is decrypted whole, and this one is larger than max_buffered_request_body",
        ),
        WholeBodyRefusal::BodiesFull => (
            503,
            "Service Temporarily Unavailable: the request bodies held whole take all they may",
        ),
        WholeBodyRefusal::BadFraming => (400, "Bad Request: the chunked body is broken"),
    };

    crate::h1_utils::Http1ResponseBuilder::new(status)
        .add_content_type("text/plain; charset=utf-8")
        .add_header("Connection", "close")
        .build_with_body(text.as_bytes())
}

/// What the reader sends upstream for a request whose body was taken whole and prepared.
pub(super) struct OpenedH1Request {
    /// The compiled head with the framing of the body which goes on.
    pub head: Vec<u8>,
    pub body: Vec<u8>,
    pub content_length: HttpContentLength,
    /// What is done to the answer.
    pub answer: AnswerPlan,
}

/// The request whose body was taken whole, prepared for its upstream with its head rewritten - or
/// the refusal to answer it with.
async fn prepare_h1_request(
    location: &ProxyPassLocationConfig,
    sides: EncryptionSides<'_>,
    ip: Option<String>,
    head: &[u8],
    body: Vec<u8>,
) -> Result<OpenedH1Request, EncryptedLocationRefusal> {
    let content_encoding = encrypted_location::h1_header_values(head, "content-encoding");

    let prepared = encrypted_location::prepare_request(
        location.id,
        ip,
        sides,
        content_encoding.as_deref(),
        body,
    )
    .await?;

    let head = encrypted_location::h1_request_head(
        head,
        prepared.content_encoding.as_deref(),
        prepared.body.len(),
    );

    let content_length = if prepared.body.is_empty() {
        HttpContentLength::None
    } else {
        HttpContentLength::Known(prepared.body.len())
    };

    Ok(OpenedH1Request {
        head,
        body: prepared.body,
        content_length,
        answer: prepared.answer,
    })
}

/// How the reader goes on after a request of a location with `network_key` which it answered
/// itself.
pub(super) enum AnsweredByTheProxy {
    /// The body was read whole: the next request may come.
    ConnectionGoesOn,
    /// The body was not read to its end, or the client broke: the connection closes.
    Close,
}

/// Takes the body of a request whose sides do not pass it as it is off the client - answering
/// `100 Continue` first, when the client waits for it - and prepares it: what goes upstream.
/// `Err`: the request is answered already, through `response_tx` - its slot - and how the reader
/// goes on.
pub(super) async fn take_and_prepare_request<
    ReadPart: NetworkStreamReadPart + Send + Sync + 'static,
>(
    h1_reader: &mut H1Reader<ReadPart>,
    location: &ProxyPassLocationConfig,
    end_point_info: &HttpEndpointInfo,
    ip: Option<String>,
    response_tx: &mpsc::Sender<ResponseEvent>,
    head: Vec<u8>,
    content_length: HttpContentLength,
) -> Result<OpenedH1Request, AnsweredByTheProxy> {
    let sides = EncryptionSides {
        client: &end_point_info.network_keys,
        upstream: &location.network_keys,
    };

    let mut sink = WholeBodySink::for_request(
        content_length,
        end_point_info.buffered_body_limits,
        end_point_info.max_request_body,
    );

    // A body which says it is larger than may be held is refused before a byte of it is read.
    if let HttpContentLength::Known(size) = content_length {
        if size > sink.max_body {
            answer(
                response_tx,
                whole_body_refusal_response(WholeBodyRefusal::TooLarge),
            )
            .await;
            return Err(AnsweredByTheProxy::Close);
        }
    }

    if expects_continue(&head)
        && response_tx
            .send(ResponseEvent::Chunk(CONTINUE.to_vec()))
            .await
            .is_err()
    {
        return Err(AnsweredByTheProxy::Close);
    }

    let transferred = h1_reader.transfer_body(0, &mut sink, content_length).await;

    let body = match (transferred, sink.into_body()) {
        (Ok(_), Ok(body)) => body,
        (_, Err(refusal)) => {
            answer(response_tx, whole_body_refusal_response(refusal)).await;
            return Err(AnsweredByTheProxy::Close);
        }
        // The client broke, or went silent: the slot is left without an answer, and the writer
        // closes the connection.
        (Err(_), Ok(_)) => return Err(AnsweredByTheProxy::Close),
    };

    match prepare_h1_request(location, sides, ip, &head, body).await {
        Ok(opened) => Ok(opened),
        Err(refusal) => {
            answer(response_tx, refusal.h1_response()).await;
            Err(AnsweredByTheProxy::ConnectionGoesOn)
        }
    }
}

/// The whole answer of the slot `response_tx`.
async fn answer(response_tx: &mpsc::Sender<ResponseEvent>, bytes: Vec<u8>) {
    if response_tx.send(ResponseEvent::Chunk(bytes)).await.is_ok() {
        let _ = response_tx.send(ResponseEvent::Done).await;
    }
}

/// Whether a request head asks for `100 Continue` before it sends its body.
pub(super) fn expects_continue(head: &[u8]) -> bool {
    encrypted_location::h1_header_values(head, "expect")
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("100-continue"))
}

/// Whether the answer whose compiled head is `head` - its body framed as `content_length` - has to
/// be taken whole, for `plan` to decrypt or encrypt it.
pub(super) fn answer_is_taken_whole(
    plan: &AnswerPlan,
    head: &[u8],
    content_length: HttpContentLength,
) -> bool {
    let has_body = match content_length {
        HttpContentLength::None | HttpContentLength::Known(0) => false,
        HttpContentLength::Known(_) | HttpContentLength::Chunked => true,
    } && encrypted_location::h1_status_of(head)
        .is_some_and(|status| encrypted_location::answer_has_body(false, status));

    plan.takes_answer_whole(
        encrypted_location::h1_header_values(head, "content-encoding").as_deref(),
        has_body,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn write(sink: &mut WholeBodySink, payload: &[u8]) -> Result<(), NetworkError> {
        sink.write_http_payload(0, payload, Duration::from_secs(1))
            .await
    }

    #[tokio::test]
    async fn a_known_length_body_is_taken_as_it_comes() {
        let mut sink = WholeBodySink::for_answer(HttpContentLength::Known(10), 64);

        write(&mut sink, b"01234").await.unwrap();
        write(&mut sink, b"56789").await.unwrap();

        assert_eq!(sink.into_body().unwrap(), b"0123456789");
    }

    #[tokio::test]
    async fn a_chunked_body_is_taken_without_its_framing() {
        let mut sink = WholeBodySink::for_answer(HttpContentLength::Chunked, 64);

        write(&mut sink, b"5\r\nhel").await.unwrap();
        write(&mut sink, b"lo\r\n6\r\n world\r\n0\r").await.unwrap();
        write(&mut sink, b"\n\r\n").await.unwrap();

        assert_eq!(sink.into_body().unwrap(), b"hello world");
    }

    #[tokio::test]
    async fn a_chunked_body_without_its_last_chunk_is_broken() {
        let mut sink = WholeBodySink::for_answer(HttpContentLength::Chunked, 64);

        write(&mut sink, b"5\r\nhello\r\n").await.unwrap();

        assert_eq!(sink.into_body(), Err(WholeBodyRefusal::BadFraming));

        let mut sink = WholeBodySink::for_answer(HttpContentLength::Chunked, 64);
        assert!(write(&mut sink, b"zz\r\n").await.is_err());
        assert_eq!(sink.refusal(), Some(WholeBodyRefusal::BadFraming));
    }

    #[tokio::test]
    async fn a_body_over_the_limit_stops_the_transfer() {
        let mut sink = WholeBodySink::for_answer(HttpContentLength::Known(10), 8);

        write(&mut sink, b"0123").await.unwrap();
        assert!(write(&mut sink, b"45678").await.is_err());
        assert!(write(&mut sink, b"9").await.is_err());

        assert_eq!(sink.refusal(), Some(WholeBodyRefusal::TooLarge));
        assert_eq!(sink.into_body(), Err(WholeBodyRefusal::TooLarge));
    }

    #[tokio::test]
    async fn a_request_body_is_held_within_max_request_body_too() {
        let limits = crate::types::BufferedBodyLimits {
            max_body: 100,
            max_total: 1000,
        };

        let mut sink = WholeBodySink::for_request(HttpContentLength::Known(20), limits, Some(10));
        assert!(write(&mut sink, &[0u8; 11]).await.is_err());
        assert_eq!(sink.refusal(), Some(WholeBodyRefusal::TooLarge));

        let mut sink = WholeBodySink::for_request(HttpContentLength::Known(20), limits, None);
        write(&mut sink, &[0u8; 20]).await.unwrap();
        assert_eq!(sink.into_body().unwrap().len(), 20);
    }

    #[test]
    fn an_answer_is_taken_whole_when_it_has_a_body_to_change() {
        let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n";
        let encrypted = b"HTTP/1.1 200 OK\r\nContent-Encoding: aes128gcm\r\n\r\n";

        let for_the_client = AnswerPlan {
            upstream_keys: Vec::new(),
            client_key: Some(my_http_server::BodyEncryptionKey::from_bytes("k", &[1; 32]).unwrap()),
        };
        let from_the_upstream = AnswerPlan {
            upstream_keys: vec!["u".to_string()],
            client_key: None,
        };

        assert!(answer_is_taken_whole(
            &for_the_client,
            ok,
            HttpContentLength::Known(5)
        ));
        assert!(answer_is_taken_whole(
            &for_the_client,
            ok,
            HttpContentLength::Chunked
        ));
        assert!(!answer_is_taken_whole(
            &for_the_client,
            ok,
            HttpContentLength::Known(0)
        ));
        assert!(!answer_is_taken_whole(
            &for_the_client,
            ok,
            HttpContentLength::None
        ));
        assert!(!answer_is_taken_whole(
            &for_the_client,
            b"HTTP/1.1 304 Not Modified\r\n\r\n",
            HttpContentLength::Known(5)
        ));
        // Encrypted by the upstream itself: not encrypted again.
        assert!(!answer_is_taken_whole(
            &for_the_client,
            encrypted,
            HttpContentLength::Known(5)
        ));

        // The upstream side opens an encrypted answer, and leaves a plain one as it is.
        assert!(answer_is_taken_whole(
            &from_the_upstream,
            encrypted,
            HttpContentLength::Known(5)
        ));
        assert!(!answer_is_taken_whole(
            &from_the_upstream,
            ok,
            HttpContentLength::Known(5)
        ));
    }

    #[test]
    fn expect_continue_is_seen_in_the_head() {
        assert!(expects_continue(
            b"POST / HTTP/1.1\r\nExpect: 100-Continue\r\n\r\n"
        ));
        assert!(!expects_continue(b"POST / HTTP/1.1\r\nHost: a\r\n\r\n"));
    }
}
