use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;

use crate::configurations::{HttpEndpointInfo, ProxyPassToConfig};
use crate::h1_proxy_server::{
    AnswerFraming, H1HeadersKind, H1Reader, H1Writer, HttpConnectionInfo, ProxyServerError,
};
use crate::h1_remote_connection::{H1PoolHolder, OwnedUpstream};
use crate::network_stream::NetworkError;

use super::{ChannelSink, RequestBodyEvent, ResponseEvent};

/// Total attempts to deliver the request to an upstream. The request is replayed
/// (head + the part of the body already taken from the client) on a fresh
/// connection only while NOTHING has reached the client yet, that part still
/// fits [`REPLAY_WINDOW`] AND the upstream can not have executed the request, or
/// may execute it twice — see [`run_upstream_request`] for the exact rule.
const MAX_DELIVERY_ATTEMPTS: u32 = 2;

/// How much of an already-forwarded request body is kept in memory so the request
/// can be replayed on a fresh connection.
///
/// The body itself is STREAMED to the upstream as the reader delivers it — this
/// only bounds the replay window. Inside it a stale kept-alive connection stays
/// invisible to the client (the case [`MAX_DELIVERY_ATTEMPTS`] exists for); past
/// it the request simply stops being replayable instead of being accumulated, so
/// an upload of any size flows through with a bounded footprint.
const REPLAY_WINDOW: usize = 64 * 1024;

/// Everything one request's worker needs. Built by the reader and handed to a
/// spawned worker task.
pub struct UpstreamRequest {
    pub pool: Arc<H1PoolHolder>,
    /// Identity of the upstream (also the pool key). Owned because for
    /// dynamic_proxy it is synthesized per request.
    pub proxy_pass_to: ProxyPassToConfig,
    pub end_point_info: Arc<HttpEndpointInfo>,
    /// The location of the request: its `modify_http_headers` are applied to the
    /// response head as well as those of the endpoint.
    pub location: Arc<crate::configurations::ProxyPassLocationConfig>,
    pub http_connection_info: HttpConnectionInfo,
    pub location_id: i64,
    /// Compiled request head (status line + headers), ready to write to upstream.
    pub head: Vec<u8>,
    /// The request is a `HEAD`: its response has no body, whatever its headers say.
    pub is_head: bool,
    /// What is done to the answer where the keys of the endpoint and of the location are not the
    /// same: decrypted with the ones of the location, encrypted with the one of the endpoint.
    /// `None`: it goes as it comes.
    pub answer: Option<crate::encrypted_location::AnswerPlan>,
    /// The request body, streamed from the reader as it comes.
    pub body_rx: mpsc::Receiver<RequestBodyEvent>,
    /// Response events to the client-writer for this request's slot.
    pub response_tx: mpsc::Sender<ResponseEvent>,
}

/// Pipes a request body from the reader to the upstream as it arrives, keeping
/// the first [`REPLAY_WINDOW`] bytes so one delivery attempt can be repeated on a
/// fresh connection.
struct RequestBodyPump {
    rx: mpsc::Receiver<RequestBodyEvent>,
    /// Everything taken from `rx` so far, or `None` once the body outgrew the
    /// window — from that point the request cannot be replayed.
    replay: Option<Vec<u8>>,
    /// The whole body has been taken off the client.
    completed: bool,
    /// Body bytes taken from the client (traffic accounting). Counted once, so a
    /// replayed request is not counted twice.
    total: u64,
}

/// How the delivery of a request body to an upstream ended.
#[derive(Debug, PartialEq)]
enum BodyDelivery {
    /// The upstream was sent all of it.
    Whole,
    /// The upstream did not take it.
    UpstreamBroke,
    /// The client did not send all of it: there is no such request, and nothing to try again.
    ClientBroke,
}

impl RequestBodyPump {
    fn new(rx: mpsc::Receiver<RequestBodyEvent>) -> Self {
        Self {
            rx,
            replay: Some(Vec::new()),
            completed: false,
            total: 0,
        }
    }

    /// Whether everything taken from the client so far can still be re-sent.
    fn is_replayable(&self) -> bool {
        self.replay.is_some()
    }

    /// Re-send the part of the body already taken from the client onto a fresh
    /// connection. A no-op on the first attempt (nothing taken yet).
    async fn resend<TWriter: H1Writer + Send + Sync + 'static>(
        &self,
        upstream: &mut TWriter,
        write_timeout: Duration,
    ) -> bool {
        let Some(replay) = self.replay.as_ref() else {
            return false; // must not be called for a non-replayable request
        };

        if replay.is_empty() {
            return true;
        }

        upstream
            .write_http_payload(0, replay, write_timeout)
            .await
            .is_ok()
    }

    /// Everything of the body: [`Self::resend`], then [`Self::stream`].
    async fn deliver<TWriter: H1Writer + Send + Sync + 'static>(
        &mut self,
        upstream: &mut TWriter,
        write_timeout: Duration,
    ) -> BodyDelivery {
        if !self.resend(upstream, write_timeout).await {
            return BodyDelivery::UpstreamBroke;
        }

        self.stream(upstream, write_timeout).await
    }

    /// Forward the rest of the body chunk by chunk, as the reader delivers it.
    /// Nothing is accumulated beyond the replay window.
    async fn stream<TWriter: H1Writer + Send + Sync + 'static>(
        &mut self,
        upstream: &mut TWriter,
        write_timeout: Duration,
    ) -> BodyDelivery {
        while !self.completed {
            let chunk = match self.rx.recv().await {
                Some(RequestBodyEvent::Chunk(chunk)) => chunk,
                Some(RequestBodyEvent::End) => {
                    self.completed = true;
                    break;
                }
                None => return BodyDelivery::ClientBroke,
            };

            self.total += chunk.len() as u64;

            // Remembered BEFORE the write: a chunk that fails on the wire still
            // has to be part of a replay.
            if let Some(replay) = self.replay.as_mut() {
                if replay.len() + chunk.len() > REPLAY_WINDOW {
                    self.replay = None;
                } else {
                    replay.extend_from_slice(&chunk);
                }
            }

            if upstream
                .write_http_payload(0, &chunk, write_timeout)
                .await
                .is_err()
            {
                return BodyDelivery::UpstreamBroke;
            }
        }

        BodyDelivery::Whole
    }

    /// Take (and discard) whatever is left of the body after the request has
    /// already failed, so the CLIENT connection stays byte-synced for the next
    /// request. Bounded by the replay window: reading an arbitrarily large upload
    /// only to throw it away is not worth it — `false` means the connection has to
    /// be closed instead, as it has to be after a body which broke.
    async fn discard_rest(&mut self) -> bool {
        let mut discarded = 0usize;

        while !self.completed {
            match self.rx.recv().await {
                Some(RequestBodyEvent::Chunk(chunk)) => {
                    self.total += chunk.len() as u64;
                    discarded += chunk.len();
                    if discarded > REPLAY_WINDOW {
                        return false;
                    }
                }
                Some(RequestBodyEvent::End) => self.completed = true,
                None => return false,
            }
        }

        true
    }
}

/// Drive one request against an upstream: acquire a connection, write the head,
/// stream the body, read the response, and stream it back as [`ResponseEvent`]s.
///
/// Replay rule — the one of the h2 pools (`docs/pool-invisibility-plan.md`): a replay
/// is invisible to the client, and must not make the upstream execute twice what
/// is not to be executed twice.
/// - The request could not be WRITTEN whole: the upstream has not got it. Reset the
///   connection and replay head + the already-forwarded body on a fresh one, up to
///   [`MAX_DELIVERY_ATTEMPTS`], whatever the method is. It needs the body still to
///   be inside [`REPLAY_WINDOW`]; a bigger body is streamed through and answered
///   instead of being replayed.
/// - The request was written, and a REUSED connection ended before its answer. The
///   upstream closed a connection it had no use for, and never saw the request (the
///   write still SUCCEEDS then: the bytes land in the kernel send buffer) — or it
///   executed the request, and failed to say so. Nobody can tell, so only a request
///   of an idempotent method is replayed; a POST is answered with an error. It is
///   rare: a connection which ended while nobody used it is noticed before anything
///   is written to it ([`H1PoolHolder::acquire`]), so this one ended at that very
///   moment.
/// - A failure on a FRESHLY dialled connection is a broken upstream, not
///   staleness — replaying it would just hit the same wall, so it is answered.
/// - A timeout is never replayed: the upstream may be working on the request.
/// - Once the client has received bytes nothing can be substituted or replayed —
///   the response is aborted and the client connection closed.
pub async fn run_upstream_request(req: UpstreamRequest) {
    let UpstreamRequest {
        pool,
        proxy_pass_to,
        end_point_info,
        location,
        http_connection_info,
        location_id,
        head,
        is_head,
        answer,
        body_rx,
        response_tx,
    } = req;

    let endpoint = end_point_info.host_endpoint.as_str();
    let ip = http_connection_info.connection_ip.get_ip_log();
    let is_mcp = proxy_pass_to.is_mcp();

    // An MCP listening stream is SSE that legitimately idles with no keepalive
    // between server-initiated messages, far longer than a normal response body
    // ever would. Reading it on the endpoint's ordinary read timeout tears down
    // a perfectly healthy stream every few minutes, which the client can only
    // see as the transport dropping. The hyper path already carves this out
    // (`DEFAULT_MCP_READ_TIMEOUT` via `PoolParams::read_stream_timeout`); this
    // path reads the upstream itself, so it needs the same carve-out.
    let mut timeouts = end_point_info.timeouts;
    if is_mcp {
        timeouts.read_timeout = crate::consts::DEFAULT_MCP_READ_TIMEOUT;
    }

    // The body is piped to the upstream as the reader delivers it — the worker
    // never waits for (nor holds) the whole thing; only the first REPLAY_WINDOW
    // bytes are remembered, for a possible replay.
    let mut body = RequestBodyPump::new(body_rx);

    // Set once an interim 1xx has been forwarded: from then on the client has seen
    // bytes, so nothing may be replayed or substituted for it.
    let mut interim_forwarded = false;

    // Deliver the request, replaying it while the client has seen nothing yet.
    // Breaks with a connection whose response head has been read.
    let mut attempt = 0u32;
    let (upstream, mut resp_reader, framing, upstream_closes, disconnect_trigger, ssh_handler) = 'attempt: loop {
        attempt += 1;
        // Whether a replay is still possible is re-checked at every failure site:
        // streaming the body can end the replay window mid-attempt.
        let retries_left = attempt < MAX_DELIVERY_ATTEMPTS;

        let (mut owned, reused) = match pool.acquire(&proxy_pass_to).await {
            Ok(c) => c,
            Err(NetworkError::ControlPortIsNotAllowed) => {
                let page = crate::error_templates::PROXY_TO_HOST_NOT_ALLOWED.as_slice();
                fail_request(&response_tx, is_mcp, page, &mut body).await;
                return;
            }
            Err(err) => {
                crate::app::APP_CTX.proxy_logs.write_returned_5xx(
                    endpoint,
                    Some(location_id),
                    ip.clone(),
                    503,
                    format!("can not connect to upstream {}: {:?}", proxy_pass_to, err),
                );
                fail_request(
                    &response_tx,
                    is_mcp,
                    crate::error_templates::REMOTE_RESOURCE_IS_NOT_AVAILABLE.as_slice(),
                    &mut body,
                )
                .await;
                return;
            }
        };

        // Write the head. Failure = the request did not reach a working upstream
        // → reset the connection and retry on a fresh one.
        if !owned
            .upstream
            .send_head_bytes(&head, timeouts.write_timeout)
            .await
        {
            drop(owned); // reset (the dead connection is never pooled)
            if retries_left && body.is_replayable() {
                continue;
            }
            crate::app::APP_CTX.proxy_logs.write_returned_5xx(
                endpoint,
                Some(location_id),
                ip.clone(),
                503,
                format!("upstream {} did not accept request head", proxy_pass_to),
            );
            fail_request(
                &response_tx,
                is_mcp,
                crate::error_templates::REMOTE_RESOURCE_IS_NOT_AVAILABLE.as_slice(),
                &mut body,
            )
            .await;
            return;
        }

        // Re-deliver the part of the body already taken from the client (nothing
        // on the first attempt), then stream the rest through as it arrives. Same
        // rule as the head: a write failure means it did not get through → reset
        // and retry.
        let delivery = body
            .deliver(&mut owned.upstream, timeouts.write_timeout)
            .await;

        // The request has no end: the upstream would wait for it, or answer what there is of it
        // and read the next request of the connection as the rest of this one. The reader closes
        // the client's connection as well.
        if delivery == BodyDelivery::ClientBroke {
            drop(owned);
            let _ = response_tx.send(ResponseEvent::Abort).await;
            return;
        }

        if delivery == BodyDelivery::UpstreamBroke {
            drop(owned);
            if retries_left && body.is_replayable() {
                continue;
            }
            crate::app::APP_CTX.proxy_logs.write_returned_5xx(
                endpoint,
                Some(location_id),
                ip.clone(),
                502,
                format!(
                    "upstream {} broke while forwarding request body",
                    proxy_pass_to
                ),
            );
            fail_request(
                &response_tx,
                is_mcp,
                crate::error_templates::ERROR_GETTING_CONTENT_FROM_REMOTE_RESOURCE.as_slice(),
                &mut body,
            )
            .await;
            return;
        }

        // Read the response head. On a REUSED connection a transport failure here
        // may mean that the upstream closed it as the request was on its way — the
        // write could not tell us, because it only reached the kernel send buffer.
        // Nothing has been handed to the client: a request which may be executed
        // twice is replayed on a fresh connection.
        let OwnedUpstream {
            upstream,
            response_read,
            disconnect_trigger,
            ssh_handler,
        } = owned;
        let mut resp_reader = H1Reader::new(response_read, timeouts);

        // An upstream answers an interim `100 Continue` whenever the client asked
        // for one with `Expect: 100-continue` — which curl and most HTTP libraries
        // add by themselves to any large upload. It is NOT the response: handed to
        // the client as one, the client reads "100 Continue" as its final answer
        // and then waits for a body that never arrives, while the real response is
        // dropped with the connection. Forward every interim status verbatim (a
        // proxy must relay 1xx) and keep reading until the final one. 101 is an
        // upgrade rather than an interim response and is handled further down.
        let resp_headers = loop {
            let headers = match resp_reader.read_headers().await {
                Ok(h) => h,
                Err(err) => {
                    disconnect_trigger.store(true, Ordering::Relaxed);
                    if reused
                        && retries_left
                        && body.is_replayable()
                        && !interim_forwarded
                        && is_stale_connection(&err)
                        && is_idempotent(&head)
                    {
                        continue 'attempt;
                    }
                    let (page, label) = classify_upstream_failure(&err);
                    crate::app::APP_CTX.proxy_logs.write_returned_5xx(
                        endpoint,
                        Some(location_id),
                        ip.clone(),
                        502,
                        format!(
                            "reading response head from upstream {} ({}): {:?}",
                            proxy_pass_to, label, err
                        ),
                    );
                    if interim_forwarded {
                        // An interim head is already on its way to the client — an
                        // error page after it would be a second response.
                        let _ = response_tx.send(ResponseEvent::Abort).await;
                        return;
                    }
                    fail_request(&response_tx, is_mcp, page, &mut body).await;
                    return;
                }
            };

            if !is_interim_response(&headers, resp_reader.loop_buffer.get_data()) {
                break headers;
            }

            let interim_head = resp_reader.loop_buffer.get_data()[..headers.end].to_vec();
            resp_reader.loop_buffer.commit_read(headers.end);
            interim_forwarded = true;

            if response_tx
                .send(ResponseEvent::Chunk(interim_head))
                .await
                .is_err()
            {
                return; // writer/client gone
            }
        };

        // A websocket goes through a tunnel of its own, and no request here asked for another
        // protocol: the upstream which switched to one says nothing more in HTTP.
        if resp_headers.get_status_code(resp_reader.loop_buffer.get_data()) == Some(101) {
            disconnect_trigger.store(true, Ordering::Relaxed);
            crate::app::APP_CTX.proxy_logs.write_returned_5xx(
                endpoint,
                Some(location_id),
                ip.clone(),
                502,
                format!(
                    "upstream {} answered 101 to a request which is no websocket handshake",
                    proxy_pass_to
                ),
            );
            if interim_forwarded {
                let _ = response_tx.send(ResponseEvent::Abort).await;
                return;
            }
            fail_request(
                &response_tx,
                is_mcp,
                crate::error_templates::ERROR_GETTING_CONTENT_FROM_REMOTE_RESOURCE.as_slice(),
                &mut body,
            )
            .await;
            return;
        }

        let upstream_closes = resp_headers.connection.close;

        let compiled =
            AnswerFraming::of(is_head, &resp_headers, resp_reader.loop_buffer.get_data()).and_then(
                |framing| {
                    resp_reader
                        .compile_headers(
                            resp_headers,
                            H1HeadersKind::Response(&end_point_info, &location),
                            &http_connection_info,
                            &None,
                            None,
                            None,
                        )
                        .map(|_| framing)
                },
            );

        let framing = match compiled {
            Ok(framing) => framing,
            Err(err) => {
                disconnect_trigger.store(true, Ordering::Relaxed);
                let (page, label) = classify_upstream_failure(&err);
                crate::app::APP_CTX.proxy_logs.write_returned_5xx(
                    endpoint,
                    Some(location_id),
                    ip.clone(),
                    502,
                    format!(
                        "compiling response head from upstream {} ({}): {:?}",
                        proxy_pass_to, label, err
                    ),
                );
                fail_request(&response_tx, is_mcp, page, &mut body).await;
                return;
            }
        };

        break (
            upstream,
            resp_reader,
            framing,
            upstream_closes,
            disconnect_trigger,
            ssh_handler,
        );
    };

    crate::app::APP_CTX.traffic.record_c2s(endpoint, body.total);

    // An answer to decrypt with the keys of the location, or to encrypt with the one of the
    // endpoint, is taken whole first - nothing has reached the client yet, so a failure is still
    // answered with an error page.
    let encrypted_answer = match answer.as_ref() {
        Some(plan)
            if super::encrypted::answer_is_taken_whole(
                plan,
                resp_reader.h1_headers_builder.as_slice(),
                framing,
            ) =>
        {
            let mut sink = super::encrypted::WholeBodySink::for_answer(
                framing,
                end_point_info.buffered_body_limits.max_body,
            );

            let transferred = resp_reader
                .transfer_answer_body(upstream.connection_id, &mut sink, framing)
                .await;

            let content_encoding = crate::encrypted_location::h1_header_values(
                resp_reader.h1_headers_builder.as_slice(),
                "content-encoding",
            );

            let answer: Result<(Vec<u8>, Vec<u8>), String> = match (transferred, sink.into_body()) {
                (Ok(_), Ok(whole)) => plan
                    .transform(content_encoding.as_deref(), whole)
                    .await
                    .map(|answer| {
                        let head = crate::encrypted_location::h1_answer_head(
                            resp_reader.h1_headers_builder.as_slice(),
                            answer.content_encoding.as_deref(),
                            answer.encrypted_for_client,
                            answer.body.len(),
                        );
                        (head, answer.body)
                    }),
                (_, Err(super::encrypted::WholeBodyRefusal::TooLarge)) => {
                    Err("it is larger than max_buffered_request_body".to_string())
                }
                (_, Err(refusal)) => Err(format!("{refusal:?}")),
                (Err(err), Ok(_)) => Err(format!("its body broke: {err:?}")),
            };

            match answer {
                Ok(answer) => Some(answer),
                Err(reason) => {
                    disconnect_trigger.store(true, Ordering::Relaxed);
                    crate::app::APP_CTX.proxy_logs.write_returned_5xx(
                        endpoint,
                        Some(location_id),
                        ip.clone(),
                        502,
                        format!(
                            "the answer of upstream {} is not passed on for network_key: {}",
                            proxy_pass_to, reason
                        ),
                    );
                    fail_request(
                        &response_tx,
                        is_mcp,
                        crate::error_templates::ERROR_GETTING_CONTENT_FROM_REMOTE_RESOURCE
                            .as_slice(),
                        &mut body,
                    )
                    .await;
                    return;
                }
            }
        }
        _ => None,
    };

    let bytes_to_client = match encrypted_answer {
        Some((head, encrypted)) => {
            let bytes = encrypted.len();

            if response_tx.send(ResponseEvent::Chunk(head)).await.is_err()
                || response_tx
                    .send(ResponseEvent::Chunk(encrypted))
                    .await
                    .is_err()
            {
                return; // writer/client gone
            }

            bytes
        }
        None => {
            // From here on the client begins receiving the response — any failure must
            // Abort (close the connection), never substitute an error page.
            if response_tx
                .send(ResponseEvent::Chunk(framing.head_for_the_client(
                    resp_reader.h1_headers_builder.as_slice(),
                )))
                .await
                .is_err()
            {
                return; // writer/client gone
            }

            let mut sink = ChannelSink::new(response_tx.clone(), framing);
            let transferred = resp_reader
                .transfer_answer_body(upstream.connection_id, &mut sink, framing)
                .await;

            match transferred {
                Ok(bytes) if sink.finish().await.is_ok() => bytes,
                _ => {
                    // Response truncated mid-body — cannot recover, close the connection.
                    let _ = response_tx.send(ResponseEvent::Abort).await;
                    return;
                }
            }
        }
    };

    if response_tx.send(ResponseEvent::Done).await.is_err() {
        return;
    }

    crate::app::APP_CTX
        .traffic
        .record_s2c(endpoint, bytes_to_client as u64);

    // --- Keep-alive reuse. Keep only when safely reusable: a response which
    // ended before its connection did, no leftover bytes, live socket, and
    // no `Connection: close` of the upstream, which is about to close it.
    // Everything else is dropped (closed). ---
    let (response_read, leftover) = resp_reader.into_read_part();
    if framing.leaves_the_connection_open()
        && !upstream_closes
        && leftover.get_data().is_empty()
        && !disconnect_trigger.load(Ordering::Relaxed)
    {
        let owned = OwnedUpstream {
            upstream,
            response_read,
            disconnect_trigger,
            ssh_handler,
        };
        pool.release(&proxy_pass_to, owned);
    }
}

/// Whether this response head is an interim (1xx) one that must be forwarded and
/// followed by another read, rather than the response itself. 101 is excluded: it
/// is a protocol upgrade, which is a final answer on this exchange.
fn is_interim_response(headers: &crate::h1_utils::Http1Headers, data: &[u8]) -> bool {
    match headers.get_status_code(data) {
        Some(status) => status < 200 && status != 101,
        None => false,
    }
}

/// Whether an upstream failure looks like a connection that went stale rather
/// than an upstream that is broken — i.e. the transport dropped. A timeout does
/// NOT qualify: the upstream may be processing the request, so replaying it
/// could duplicate a side effect. Neither does a parse error — bytes came back,
/// the connection was alive, the upstream just is not speaking HTTP.
fn is_stale_connection(err: &ProxyServerError) -> bool {
    matches!(err, ProxyServerError::NetworkError(e) if !e.is_timeout())
}

/// Whether the request of this compiled head does the same when it is executed twice, by its
/// method (RFC 9110 §9.2.2).
fn is_idempotent(head: &[u8]) -> bool {
    let method = head.split(|byte| *byte == b' ').next().unwrap_or_default();

    hyper::Method::from_bytes(method).is_ok_and(|method| method.is_idempotent())
}

/// Pick the client error page for an upstream-response failure: unparseable
/// bytes → "upstream is not HTTP"; a timeout → timeout; anything else
/// (disconnect / io) → "remote resource is not available".
fn classify_upstream_failure(err: &ProxyServerError) -> (&'static [u8], &'static str) {
    match err {
        ProxyServerError::NetworkError(e) if e.is_timeout() => {
            (crate::error_templates::ERROR_TIMEOUT.as_slice(), "timeout")
        }
        ProxyServerError::NetworkError(_) => (
            crate::error_templates::REMOTE_RESOURCE_IS_NOT_AVAILABLE.as_slice(),
            "disconnected",
        ),
        // Got bytes but they are not valid HTTP.
        _ => (
            crate::error_templates::UPSTREAM_IS_NOT_HTTP.as_slice(),
            "non-HTTP response",
        ),
    }
}

/// Finish a request that failed before the client received a single byte.
///
/// For a browser-facing location that means substituting an error page. For mcp
/// it does not: the client speaks JSON-RPC over a single endpoint and an HTML
/// "Bad gateway" body is noise it cannot interpret — it would have to be parsed
/// as a protocol message and fail. The one thing such a client acts on is the
/// transport dropping, so the connection is closed and it redials.
///
/// Because the body is streamed, the failure can land mid-upload: the rest of it
/// still has to come off the client socket or the connection is desynced and
/// every request after it on that socket is garbage. What is left is discarded
/// when it is small enough to be worth reading, and the connection is closed
/// otherwise.
///
/// Best-effort: if the writer/client is gone the sends just fail.
async fn fail_request(
    response_tx: &mpsc::Sender<ResponseEvent>,
    is_mcp: bool,
    page: &[u8],
    body: &mut RequestBodyPump,
) {
    let stays_synced = body.discard_rest().await;

    if is_mcp {
        let _ = response_tx.send(ResponseEvent::Abort).await;
        return;
    }

    if response_tx
        .send(ResponseEvent::Chunk(page.to_vec()))
        .await
        .is_err()
    {
        return;
    }

    let _ = if stays_synced {
        response_tx.send(ResponseEvent::Done).await
    } else {
        // Part of the request body was left unread — nothing else can be served
        // on this connection.
        response_tx.send(ResponseEvent::Abort).await
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A body which is over — nothing left to take.
    fn drained_body() -> RequestBodyPump {
        body_of(Vec::new())
    }

    /// A body pre-loaded with the chunks the reader would deliver.
    fn body_of(chunks: Vec<Vec<u8>>) -> RequestBodyPump {
        pump_of(chunks, true)
    }

    /// A body whose client left after `chunks`.
    fn broken_body_of(chunks: Vec<Vec<u8>>) -> RequestBodyPump {
        pump_of(chunks, false)
    }

    fn pump_of(chunks: Vec<Vec<u8>>, ends: bool) -> RequestBodyPump {
        let (tx, rx) = mpsc::channel(chunks.len() + 1);
        for chunk in chunks {
            tx.try_send(RequestBodyEvent::Chunk(chunk)).unwrap();
        }
        if ends {
            tx.try_send(RequestBodyEvent::End).unwrap();
        }
        RequestBodyPump::new(rx)
    }

    /// Records what reached the upstream, and can start failing after N writes.
    struct RecordingUpstream {
        writes: Vec<Vec<u8>>,
        fail_from: usize,
    }

    impl RecordingUpstream {
        fn new() -> Self {
            Self {
                writes: Vec::new(),
                fail_from: usize::MAX,
            }
        }

        fn failing_from(fail_from: usize) -> Self {
            Self {
                writes: Vec::new(),
                fail_from,
            }
        }

        fn written(&self) -> Vec<u8> {
            self.writes.concat()
        }
    }

    #[async_trait::async_trait]
    impl H1Writer for RecordingUpstream {
        async fn write_http_payload(
            &mut self,
            _request_id: u64,
            buffer: &[u8],
            _timeout: Duration,
        ) -> Result<(), NetworkError> {
            if self.writes.len() >= self.fail_from {
                return Err(NetworkError::Disconnected);
            }
            self.writes.push(buffer.to_vec());
            Ok(())
        }
    }

    const TIMEOUT: Duration = Duration::from_secs(1);

    /// Each chunk goes out as the reader delivers it — the pump does not join them
    /// into one write, and a small body stays replayable.
    #[tokio::test]
    async fn a_body_is_forwarded_chunk_by_chunk() {
        let mut body = body_of(vec![b"first".to_vec(), b"second".to_vec()]);
        let mut upstream = RecordingUpstream::new();

        assert_eq!(
            body.stream(&mut upstream, TIMEOUT).await,
            BodyDelivery::Whole
        );

        assert_eq!(upstream.writes, vec![b"first".to_vec(), b"second".to_vec()]);
        assert_eq!(body.total, 11);
        assert!(body.completed);
        assert!(body.is_replayable());
    }

    /// A body larger than the replay window still streams through in full — it
    /// just stops being replayable instead of being accumulated.
    #[tokio::test]
    async fn a_body_past_the_replay_window_still_streams_but_cannot_be_replayed() {
        let big = vec![b'x'; REPLAY_WINDOW];
        let mut body = body_of(vec![big.clone(), b"tail".to_vec()]);
        let mut upstream = RecordingUpstream::new();

        assert_eq!(
            body.stream(&mut upstream, TIMEOUT).await,
            BodyDelivery::Whole
        );

        assert_eq!(body.total, REPLAY_WINDOW as u64 + 4);
        assert_eq!(upstream.written().len(), REPLAY_WINDOW + 4);
        assert!(!body.is_replayable());
    }

    /// The failed chunk is part of the replay: a retry re-sends everything taken
    /// from the client, then continues with the rest of the stream.
    #[tokio::test]
    async fn a_retry_resends_everything_taken_from_the_client() {
        let mut body = body_of(vec![b"aa".to_vec(), b"bb".to_vec(), b"cc".to_vec()]);
        let mut broken = RecordingUpstream::failing_from(1);

        assert_eq!(
            body.deliver(&mut broken, TIMEOUT).await,
            BodyDelivery::UpstreamBroke
        );
        assert_eq!(broken.written(), b"aa".to_vec());
        assert!(body.is_replayable());

        // The second one takes the end of the body as well, and a third one has it all.
        for _ in 0..2 {
            let mut fresh = RecordingUpstream::new();
            assert_eq!(body.deliver(&mut fresh, TIMEOUT).await, BodyDelivery::Whole);

            assert_eq!(fresh.written(), b"aabbcc".to_vec());
            assert_eq!(body.total, 6);
        }
    }

    /// A channel closed with no end of the body in it is a client which left, or a body which is
    /// refused: not a shorter body.
    #[tokio::test]
    async fn a_body_which_broke_is_not_a_whole_one() {
        let mut body = broken_body_of(vec![b"half of".to_vec()]);
        let mut upstream = RecordingUpstream::new();

        assert_eq!(
            body.deliver(&mut upstream, TIMEOUT).await,
            BodyDelivery::ClientBroke
        );
        assert_eq!(upstream.written(), b"half of".to_vec());

        assert!(
            !broken_body_of(vec![b"half of".to_vec()])
                .discard_rest()
                .await
        );
    }

    /// The rest of a body has to come off the client socket before the connection
    /// can serve anything else; an oversized remainder is not worth reading.
    #[tokio::test]
    async fn the_rest_of_a_body_is_discarded_only_while_it_is_small() {
        let mut small = body_of(vec![b"left over".to_vec()]);
        assert!(small.discard_rest().await);
        assert!(small.completed);

        let mut huge = body_of(vec![vec![b'x'; REPLAY_WINDOW + 1]]);
        assert!(!huge.discard_rest().await);
    }

    #[test]
    fn a_request_is_idempotent_by_its_method() {
        for method in ["GET", "HEAD", "PUT", "DELETE", "OPTIONS", "TRACE"] {
            assert!(
                is_idempotent(format!("{method} /order HTTP/1.1\r\n\r\n").as_bytes()),
                "{method}"
            );
        }

        for method in ["POST", "PATCH", "CONNECT", "LOCK", "get", ""] {
            assert!(
                !is_idempotent(format!("{method} /order HTTP/1.1\r\n\r\n").as_bytes()),
                "{method}"
            );
        }
    }

    /// The upstream closed a kept connection, so the request write landed in the
    /// kernel buffer and only the response read reported it.
    #[test]
    fn a_dropped_transport_is_stale() {
        assert!(is_stale_connection(&ProxyServerError::NetworkError(
            NetworkError::Disconnected
        )));
        assert!(is_stale_connection(&ProxyServerError::NetworkError(
            NetworkError::IoError(std::io::Error::from(std::io::ErrorKind::ConnectionReset))
        )));
    }

    /// A timeout means the upstream may be working on the request — replaying it
    /// could duplicate a side effect.
    #[test]
    fn a_timeout_is_not_replayable() {
        assert!(!is_stale_connection(&ProxyServerError::NetworkError(
            NetworkError::Timeout(Duration::from_secs(1))
        )));
    }

    /// Bytes came back, so the connection was alive — the upstream just is not
    /// speaking HTTP. Retrying would hit the same wall.
    #[test]
    fn a_parse_failure_is_not_replayable() {
        assert!(!is_stale_connection(&ProxyServerError::HeadersParseError(
            "bad"
        )));
        assert!(!is_stale_connection(
            &ProxyServerError::BufferAllocationFail
        ));
    }

    #[test]
    fn upstream_failures_map_to_the_matching_page() {
        let (page, label) = classify_upstream_failure(&ProxyServerError::NetworkError(
            NetworkError::Timeout(Duration::from_secs(1)),
        ));
        assert_eq!(page, crate::error_templates::ERROR_TIMEOUT.as_slice());
        assert_eq!(label, "timeout");

        let (page, label) =
            classify_upstream_failure(&ProxyServerError::NetworkError(NetworkError::Disconnected));
        assert_eq!(
            page,
            crate::error_templates::REMOTE_RESOURCE_IS_NOT_AVAILABLE.as_slice()
        );
        assert_eq!(label, "disconnected");

        let (page, label) = classify_upstream_failure(&ProxyServerError::HeadersParseError("bad"));
        assert_eq!(
            page,
            crate::error_templates::UPSTREAM_IS_NOT_HTTP.as_slice()
        );
        assert_eq!(label, "non-HTTP response");
    }

    fn head_of(src: &[u8]) -> crate::h1_utils::Http1Headers {
        crate::h1_utils::Http1Headers::parse(src).unwrap()
    }

    /// The bug this exists for: a `100 Continue` answering the client's
    /// `Expect: 100-continue` is not the response. Relayed as one, the client reads
    /// it as its final answer and then waits forever for a body.
    #[test]
    fn an_interim_status_is_not_the_response() {
        let src = b"HTTP/1.1 100 Continue\r\n\r\n";
        assert!(is_interim_response(&head_of(src), src));

        let src = b"HTTP/1.1 103 Early-Hints\r\n\r\n";
        assert!(is_interim_response(&head_of(src), src));
    }

    #[test]
    fn a_final_status_is_the_response() {
        let src = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        assert!(!is_interim_response(&head_of(src), src));

        let src = b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n";
        assert!(!is_interim_response(&head_of(src), src));
    }

    /// 101 is 1xx but it is an upgrade — a final answer on this exchange, refused rather than
    /// read past.
    #[test]
    fn an_upgrade_is_not_interim() {
        let src = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n";
        assert!(!is_interim_response(&head_of(src), src));
    }

    /// mcp gets the connection closed instead of an error page — an HTML body is
    /// not something a JSON-RPC client can act on.
    #[tokio::test]
    async fn mcp_is_failed_by_closing_the_connection() {
        let (tx, mut rx) = mpsc::channel(4);
        fail_request(&tx, true, b"<html>bad gateway</html>", &mut drained_body()).await;
        assert!(matches!(rx.recv().await, Some(ResponseEvent::Abort)));
        drop(tx);
        assert!(rx.recv().await.is_none());
    }

    /// Everything else still gets the page, followed by a clean end of response.
    #[tokio::test]
    async fn a_plain_location_is_failed_with_the_error_page() {
        let page = b"<html>bad gateway</html>";
        let (tx, mut rx) = mpsc::channel(4);
        fail_request(&tx, false, page, &mut drained_body()).await;
        match rx.recv().await {
            Some(ResponseEvent::Chunk(bytes)) => assert_eq!(bytes, page.to_vec()),
            Some(_) => panic!("expected the page chunk, got another event"),
            None => panic!("expected the page chunk, got nothing"),
        }
        assert!(matches!(rx.recv().await, Some(ResponseEvent::Done)));
    }

    /// A failure mid-upload with an oversized remainder: the page is still served,
    /// then the connection is closed — it cannot be resynced for a next request.
    #[tokio::test]
    async fn a_failure_with_an_unread_body_closes_the_connection_after_the_page() {
        let mut body = body_of(vec![vec![b'x'; REPLAY_WINDOW + 1]]);
        let (tx, mut rx) = mpsc::channel(4);

        fail_request(&tx, false, b"<html>bad gateway</html>", &mut body).await;

        assert!(matches!(rx.recv().await, Some(ResponseEvent::Chunk(_))));
        assert!(matches!(rx.recv().await, Some(ResponseEvent::Abort)));
    }
}
