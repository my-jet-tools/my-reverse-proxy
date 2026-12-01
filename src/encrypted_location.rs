//! The encryption of the bodies of proxied requests: `Content-Encoding: aes128gcm`, RFC 8188, the
//! scheme of my-http-server and FlUrl (`encrypted(&key)` for a request, `encode(&key)` for an
//! answer). Two sides, each with keys of its own, from the pool of network keys:
//!
//! - **the client side** - `network_key` of the endpoint: what the clients outside hold. A request
//!   body comes encrypted with it (`415` otherwise) and is decrypted; every answer with a body goes
//!   back encrypted with it.
//! - **the upstream side** - `network_key` of the location: what the service at the other end
//!   holds. The request body goes to it encrypted - with the sender's clock of the client's body,
//!   or the proxy's own - and its encrypted answer is decrypted.
//!
//! The same keys on both sides - or none on either: the bodies pass as they are, nothing is
//! decrypted to be encrypted again. A body which no key opens is `400`, a replay `403` - the
//! checks and the texts are my-http-server's (`BodyEncryptionKeys::open_request_body`) - and a
//! side none of whose keys the pool has `503`. Bodies are held whole where they are opened or
//! encrypted: the encryption is of one buffer.

use bytes::Bytes;
use http_body_util::{combinators::BoxBody, BodyExt, Full};
use hyper::header::{HeaderMap, HeaderValue};
use my_http_server::{BodyEncryptionKey, EncryptedBody, AES128GCM_CONTENT_ENCODING};
use rust_extensions::date_time::DateTimeAsMicroseconds;

/// A body this large or larger is decrypted or encrypted on the blocking pool: it is CPU work.
const BLOCKING_POOL_FROM: usize = 64 * 1024;

/// The keys of the two sides of a request: `network_key` of its endpoint and of its location.
#[derive(Clone, Copy)]
pub struct EncryptionSides<'s> {
    /// The client side: the keys of the endpoint.
    pub client: &'s [String],
    /// The upstream side: the keys of the location.
    pub upstream: &'s [String],
}

impl EncryptionSides<'_> {
    /// No keys on either side, or the same on both: the bodies pass as they are - there is
    /// nothing to decrypt only to encrypt it again with the very same keys.
    pub fn pass_as_they_are(&self) -> bool {
        self.client.len() == self.upstream.len()
            && self.client.iter().all(|id| self.upstream.contains(id))
    }

    /// Whether a side has keys: such a location passes on no websocket.
    pub fn has_keys(&self) -> bool {
        !self.client.is_empty() || !self.upstream.is_empty()
    }
}

/// A request prepared for its upstream: its body - decrypted with the key of the client side,
/// encrypted with the one of the upstream side - and how its answer goes back.
pub struct PreparedRequest {
    pub body: Vec<u8>,
    /// The `Content-Encoding` the upstream gets. `None`: no header.
    pub content_encoding: Option<String>,
    pub answer: AnswerPlan,
}

/// What is done to the answer of a request on its way back.
#[derive(Clone, Default)]
pub struct AnswerPlan {
    /// The keys of the upstream side: an answer the upstream encrypted is decrypted with them.
    /// Empty: an encrypted answer is not opened here.
    pub upstream_keys: Vec<String>,
    /// The key of the client side the answer is encrypted with: the one which opened the request
    /// body, or the first of the endpoint. `None`: the answer goes as it is - decrypted, if it was.
    pub client_key: Option<BodyEncryptionKey>,
}

impl AnswerPlan {
    /// What is done to an answer with `content_encoding`, which has a body or not: `(decrypt,
    /// encrypt)`. An answer the upstream encrypted is decrypted when the upstream side has keys,
    /// and is not encrypted again over its own encryption; a plain one, or a decrypted one, is
    /// encrypted when the client side has a key.
    pub fn steps(&self, content_encoding: Option<&str>, has_body: bool) -> (bool, bool) {
        if !has_body {
            return (false, false);
        }

        let encrypted = is_encrypted(content_encoding);
        let decrypt = encrypted && !self.upstream_keys.is_empty();
        let encrypt = self.client_key.is_some() && (!encrypted || decrypt);

        (decrypt, encrypt)
    }

    /// Whether the answer has to be taken whole: to be decrypted, or encrypted.
    pub fn takes_answer_whole(&self, content_encoding: Option<&str>, has_body: bool) -> bool {
        let (decrypt, encrypt) = self.steps(content_encoding, has_body);
        decrypt || encrypt
    }

    /// The answer body, taken whole, with the steps done: its new `Content-Encoding`, and whether
    /// it is encrypted for the client - which wants `Cache-Control: no-store`. `Err`: the
    /// upstream's encrypted answer opens with no key of the location, for the log.
    pub async fn transform(
        &self,
        content_encoding: Option<&str>,
        body: Vec<u8>,
    ) -> Result<TransformedAnswer, String> {
        let (decrypt, encrypt) = self.steps(content_encoding, true);

        let mut content_encoding = content_encoding.map(str::to_string);
        let mut body = body;

        if decrypt {
            let pool = crate::app::APP_CTX.secure.network_key_pool.clone();
            let ids = self.upstream_keys.clone();

            body = run_cpu(body.len(), move || pool.decrypt_with(&ids, &body))
                .await
                .ok_or_else(|| {
                    "the encrypted answer of the upstream opens with no key of the location"
                        .to_string()
                })?;

            content_encoding = content_encoding
                .as_deref()
                .and_then(before_aes128gcm)
                .and_then(non_empty);
        }

        let encrypted_for_client = match self.client_key.as_ref().filter(|_| encrypt) {
            Some(key) => {
                body = encrypt_answer(key, body).await;
                content_encoding = Some(answer_content_encoding(content_encoding.as_deref()));
                true
            }
            None => false,
        };

        Ok(TransformedAnswer {
            body,
            content_encoding,
            encrypted_for_client,
        })
    }
}

/// An answer [`AnswerPlan::transform`] did its steps on.
pub struct TransformedAnswer {
    pub body: Vec<u8>,
    pub content_encoding: Option<String>,
    pub encrypted_for_client: bool,
}

/// Why a location with `network_key` refused a request: answered with `status` and `text`, as
/// plain text. The body of the request was read whole, so the connection goes on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedLocationRefusal {
    pub status: u16,
    pub text: String,
}

impl EncryptedLocationRefusal {
    fn new(status: u16, text: impl Into<String>) -> Self {
        Self {
            status,
            text: text.into(),
        }
    }

    /// `415`: the body came plain. It carries `Accept-Encoding: aes128gcm` - what a 415 for a
    /// content coding says the server takes (RFC 9110 §15.5.16).
    fn must_come_encrypted() -> Self {
        Self::new(
            415,
            format!(
                "The request body has to come encrypted with a network key of this endpoint (Content-Encoding: {AES128GCM_CONTENT_ENCODING}): FlUrl's encrypted(&key)"
            ),
        )
    }

    /// `503`: the pool has none of the keys of a side - the proxy is not initialized yet, or the
    /// keys are not loaded. The client is not told which keys.
    pub fn no_key_installed() -> Self {
        Self::new(
            503,
            "Service Unavailable: the network key is not installed in the proxy",
        )
    }

    /// `400`: a websocket handshake - its frames can be neither decrypted nor encrypted.
    pub fn websocket_refused() -> Self {
        Self::new(
            400,
            "Bad Request: a websocket is not passed on where the bodies are encrypted",
        )
    }

    /// `502`: the answer of the upstream could not be taken whole, or does not open with a key of
    /// the location. Why is for the log: the client is told no more than that.
    pub fn answer_not_encrypted() -> Self {
        Self::new(
            502,
            "Bad Gateway: the answer of the upstream could not be passed on",
        )
    }

    /// The answer as an HTTP/1.1 response.
    pub fn h1_response(&self) -> Vec<u8> {
        let mut builder = crate::h1_utils::Http1ResponseBuilder::new(self.status)
            .add_content_type("text/plain; charset=utf-8");

        if self.status == 415 {
            builder = builder.add_header("Accept-Encoding", AES128GCM_CONTENT_ENCODING);
        }

        builder.build_with_body(self.text.as_bytes())
    }

    /// The answer as a response of the hyper path.
    pub fn hyper_response(&self) -> hyper::Response<BoxBody<Bytes, String>> {
        let mut builder = hyper::Response::builder()
            .status(self.status)
            .header(hyper::header::CONTENT_TYPE, "text/plain; charset=utf-8");

        if self.status == 415 {
            builder = builder.header(hyper::header::ACCEPT_ENCODING, AES128GCM_CONTENT_ENCODING);
        }

        builder
            .body(
                Full::new(Bytes::from(self.text.clone()))
                    .map_err(crate::to_hyper_error)
                    .boxed(),
            )
            .expect("a status code and two valid headers")
    }
}

/// A request whose sides do not pass the bodies as they are, prepared for its upstream by its body
/// and `content_encoding` - every value of the header, joined with `, `. See the module.
///
/// `location_id` and `ip` are for the log of the location, which every refusal goes to.
pub async fn prepare_request(
    location_id: i64,
    ip: Option<String>,
    sides: EncryptionSides<'_>,
    content_encoding: Option<&str>,
    body: Vec<u8>,
) -> Result<PreparedRequest, EncryptedLocationRefusal> {
    let result = prepare(sides, content_encoding, body).await;

    if let Err(refusal) = &result {
        crate::app::APP_CTX.proxy_logs.write_location(
            location_id,
            ip,
            format!(
                "network_key (endpoint {:?}, location {:?}): the request is refused with {}: {}",
                sides.client, sides.upstream, refusal.status, refusal.text
            ),
        );
    }

    result
}

async fn prepare(
    sides: EncryptionSides<'_>,
    content_encoding: Option<&str>,
    body: Vec<u8>,
) -> Result<PreparedRequest, EncryptedLocationRefusal> {
    let pool = crate::app::APP_CTX.secure.network_key_pool.clone();

    let encrypted_by_the_client = !body.is_empty() && is_encrypted(content_encoding);

    // The standard has an empty body be empty bytes, encrypted or not: the header of one which
    // says it is encrypted means nothing to the upstream.
    let mut content_encoding = match content_encoding {
        Some(value) if body.is_empty() => before_aes128gcm(value)
            .map(non_empty)
            .unwrap_or_else(|| Some(value.to_string())),
        other => other.map(str::to_string),
    };

    let mut body = body;
    let mut sent_at = None;
    let mut client_key = None;

    if !sides.client.is_empty() {
        if body.is_empty() {
            // Nothing to decrypt: the answer goes encrypted all the same.
            client_key = Some(
                pool.first_of(sides.client)
                    .ok_or_else(EncryptedLocationRefusal::no_key_installed)?,
            );
        } else if encrypted_by_the_client {
            if pool.first_of(sides.client).is_none() {
                return Err(EncryptedLocationRefusal::no_key_installed());
            }

            let ids = sides.client.to_vec();
            let opened = {
                let pool = pool.clone();
                run_cpu(body.len(), move || pool.open_request_body(&ids, &body)).await
            }
            .map_err(|refusal| {
                EncryptedLocationRefusal::new(refusal.status_code(), refusal.to_string())
            })?;

            sent_at = Some(opened.encryption_info.timestamp);
            client_key = Some(opened.encryption_info.key);
            body = opened.body;
            content_encoding = content_encoding
                .as_deref()
                .and_then(before_aes128gcm)
                .and_then(non_empty);
        } else {
            return Err(EncryptedLocationRefusal::must_come_encrypted());
        }
    } else if encrypted_by_the_client {
        // The client side takes no key, and the client encrypted the body itself: it goes on as it
        // came, and so does the answer.
        return Ok(PreparedRequest {
            body,
            content_encoding,
            answer: AnswerPlan::default(),
        });
    }

    let mut upstream_keys = Vec::new();

    if !sides.upstream.is_empty() {
        let key = pool
            .first_of(sides.upstream)
            .ok_or_else(EncryptedLocationRefusal::no_key_installed)?;

        if !body.is_empty() {
            // The sender's clock of the client's body, or the proxy's own: the upstream checks it
            // as the time the body was sent.
            let sent_at = sent_at.unwrap_or_else(DateTimeAsMicroseconds::now);

            body = run_cpu(body.len(), move || {
                EncryptedBody {
                    salt: EncryptedBody::random_salt(),
                    timestamp: sent_at,
                    body,
                }
                .encrypt(&key)
            })
            .await;

            content_encoding = Some(answer_content_encoding(content_encoding.as_deref()));
        }

        upstream_keys = sides.upstream.to_vec();
    }

    Ok(PreparedRequest {
        body,
        content_encoding,
        answer: AnswerPlan {
            upstream_keys,
            client_key,
        },
    })
}

/// `work` on the blocking pool when `len` bytes of it are this many or more: it is CPU work. A
/// panic inside goes on as a panic.
async fn run_cpu<T: Send + 'static>(len: usize, work: impl FnOnce() -> T + Send + 'static) -> T {
    if len < BLOCKING_POOL_FROM {
        return work();
    }

    match tokio::task::spawn_blocking(work).await {
        Ok(result) => result,
        Err(err) => std::panic::resume_unwind(err.into_panic()),
    }
}

/// Whether a body with `content_encoding` is encrypted: `aes128gcm` is its last coding.
pub fn is_encrypted(content_encoding: Option<&str>) -> bool {
    content_encoding.is_some_and(|value| before_aes128gcm(value).is_some())
}

/// Whether an answer of `status` to a request of `method` has a body to encrypt: not a `HEAD`, not
/// an interim one, a `204` or a `304`.
pub fn answer_has_body(is_head: bool, status: u16) -> bool {
    !is_head && status >= 200 && status != 204 && status != 304
}

/// `body` encrypted with `key`, the way my-http-server encrypts an answer (`encode`): plain
/// aes128gcm, with no clock in it. The encryption panics only when the system gives no random
/// bytes for the salt: the answer is never sent plain instead.
pub async fn encrypt_answer(key: &BodyEncryptionKey, body: Vec<u8>) -> Vec<u8> {
    let key = key.clone();
    run_cpu(body.len(), move || key.encrypt(&body)).await
}

/// The whole body of an answer of the hyper path or of an h2 upstream, to encrypt it: at most
/// `max_body` bytes, with no more than `read_timeout` between two frames. Trailers are dropped, as
/// for any answer written as h1. `Err`: why it was not taken, for the log.
pub async fn take_whole_answer(
    body: &mut BoxBody<Bytes, String>,
    read_timeout: std::time::Duration,
    max_body: usize,
) -> Result<Vec<u8>, String> {
    let mut whole = Vec::new();

    loop {
        let frame = match tokio::time::timeout(read_timeout, body.frame()).await {
            Ok(Some(Ok(frame))) => frame,
            Ok(None) => return Ok(whole),
            Ok(Some(Err(err))) => return Err(format!("its body broke: {err}")),
            Err(_) => return Err(format!("it sent nothing of its body for {read_timeout:?}")),
        };

        let Ok(data) = frame.into_data() else {
            continue;
        };

        if whole.len().saturating_add(data.len()) > max_body {
            return Err("it is larger than max_buffered_request_body".to_string());
        }

        whole.extend_from_slice(&data);
    }
}

/// An answer of the hyper path with the steps of `plan` done - decrypted, encrypted - or as it is
/// when there is none to do. `Err`: its body could not be taken whole, or does not open, and why.
pub async fn transform_hyper_answer(
    response: hyper::Response<BoxBody<Bytes, String>>,
    plan: &AnswerPlan,
    is_head: bool,
    read_timeout: std::time::Duration,
    max_body: usize,
) -> Result<hyper::Response<BoxBody<Bytes, String>>, String> {
    let content_encoding = header_values(response.headers(), hyper::header::CONTENT_ENCODING);
    let has_body = answer_has_body(is_head, response.status().as_u16());

    if !plan.takes_answer_whole(content_encoding.as_deref(), has_body) {
        return Ok(response);
    }

    let (mut parts, mut body) = response.into_parts();

    let whole = take_whole_answer(&mut body, read_timeout, max_body).await?;
    let answer = plan.transform(content_encoding.as_deref(), whole).await?;

    set_answer_headers(
        &mut parts.headers,
        answer.content_encoding.as_deref(),
        answer.encrypted_for_client,
        answer.body.len(),
    );

    Ok(hyper::Response::from_parts(
        parts,
        Full::new(Bytes::from(answer.body))
            .map_err(crate::to_hyper_error)
            .boxed(),
    ))
}

/// The `Content-Encoding` of an encrypted answer: the codings the answer had, then `aes128gcm` -
/// in the order they were applied (RFC 9110 §8.4).
pub fn answer_content_encoding(content_encoding: Option<&str>) -> String {
    match content_encoding
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        Some(value) => format!("{value}, {AES128GCM_CONTENT_ENCODING}"),
        None => AES128GCM_CONTENT_ENCODING.to_string(),
    }
}

/// What `Content-Encoding` lists before `aes128gcm`, when `aes128gcm` is its last coding: the
/// body was encrypted last, and is decrypted first. `""` for `aes128gcm` alone; `None` when the
/// body was not encrypted last. The rule of my-http-server.
fn before_aes128gcm(content_encoding: &str) -> Option<&str> {
    let (before, last) = content_encoding
        .rsplit_once(',')
        .unwrap_or(("", content_encoding));

    last.trim()
        .eq_ignore_ascii_case(AES128GCM_CONTENT_ENCODING)
        .then_some(before)
}

fn non_empty(value: &str) -> Option<String> {
    let value = value.trim();

    if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

// ---- The heads of the h1 pipeline: compiled heads, written as they go on the wire ----

/// The status code of a compiled h1 answer head: `HTTP/1.1 200 OK` is `200`.
pub fn h1_status_of(head: &[u8]) -> Option<u16> {
    let first_line = h1_head_lines(head).into_iter().next()?;
    let first_line = std::str::from_utf8(first_line).ok()?;

    first_line.split_ascii_whitespace().nth(1)?.parse().ok()
}

/// Every value of the header `name` of a compiled h1 head, joined with `, ` - several lines of one
/// header are one list (RFC 9110 §5.3). `None`: the head has no such header.
pub fn h1_header_values(head: &[u8], name: &str) -> Option<String> {
    let values: Vec<&str> = h1_head_lines(head)
        .into_iter()
        .skip(1)
        .filter_map(|line| {
            let (header, value) = split_header(line)?;
            header.eq_ignore_ascii_case(name).then_some(value)
        })
        .collect();

    if values.is_empty() {
        None
    } else {
        Some(values.join(", "))
    }
}

/// The compiled head of a request whose body was taken whole: its framing and `Content-Encoding`
/// replaced by those of the body which goes on, and no `Expect` - the body is sent whole, at once.
/// An empty body is told by a `Content-Length: 0` only when the request had framing of its own: a
/// `GET` stays without one.
pub fn h1_request_head(
    head: &[u8],
    content_encoding: Option<&str>,
    content_length: usize,
) -> Vec<u8> {
    let mut added = Vec::with_capacity(2);

    if let Some(content_encoding) = content_encoding {
        added.push(("Content-Encoding", content_encoding.to_string()));
    }

    let had_framing = h1_header_values(head, "content-length").is_some()
        || h1_header_values(head, "transfer-encoding").is_some();

    if content_length > 0 || had_framing {
        added.push(("Content-Length", content_length.to_string()));
    }

    rewrite_h1_head(
        head,
        &[
            "content-length",
            "transfer-encoding",
            "content-encoding",
            "expect",
        ],
        &added,
    )
}

/// The compiled head of an answer whose body was decrypted or encrypted here: its
/// `Content-Encoding` and length replaced, and - for an answer encrypted for the client -
/// `Cache-Control: no-store` unless it has a `Cache-Control` of its own, what my-http-server's
/// `encode` writes.
pub fn h1_answer_head(
    head: &[u8],
    content_encoding: Option<&str>,
    encrypted_for_client: bool,
    content_length: usize,
) -> Vec<u8> {
    let mut added = Vec::with_capacity(3);

    if let Some(content_encoding) = content_encoding {
        added.push(("Content-Encoding", content_encoding.to_string()));
    }

    if encrypted_for_client && h1_header_values(head, "cache-control").is_none() {
        added.push(("Cache-Control", "no-store".to_string()));
    }

    added.push(("Content-Length", content_length.to_string()));

    rewrite_h1_head(
        head,
        &["content-length", "transfer-encoding", "content-encoding"],
        &added,
    )
}

/// A whole HTTP/1.1 answer the proxy made itself - of a static or a files location - with its body
/// encrypted with `key`, for an endpoint whose client side has keys. One with no body goes as it
/// is.
pub async fn encrypt_h1_response(response: Vec<u8>, key: &BodyEncryptionKey) -> Vec<u8> {
    let Some(head_end) = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|position| position + 4)
    else {
        return response;
    };

    let has_body =
        h1_status_of(&response[..head_end]).is_some_and(|status| answer_has_body(false, status));

    if !has_body || head_end == response.len() {
        return response;
    }

    let content_encoding = h1_header_values(&response[..head_end], "content-encoding");
    let body = encrypt_answer(key, response[head_end..].to_vec()).await;

    let mut out = h1_answer_head(
        &response[..head_end],
        Some(&answer_content_encoding(content_encoding.as_deref())),
        true,
        body.len(),
    );
    out.extend_from_slice(&body);
    out
}

/// `head` with every header named in `dropped` (lower case) left out and `added` written at the
/// end. The first line and every other header stay as they are.
fn rewrite_h1_head(head: &[u8], dropped: &[&str], added: &[(&str, String)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(head.len() + 64);

    for (index, line) in h1_head_lines(head).into_iter().enumerate() {
        if index > 0 {
            if let Some((name, _)) = split_header(line) {
                if dropped
                    .iter()
                    .any(|dropped| name.eq_ignore_ascii_case(dropped))
                {
                    continue;
                }
            }
        }

        out.extend_from_slice(line);
        out.extend_from_slice(crate::consts::HTTP_CR_LF);
    }

    for (name, value) in added {
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(crate::consts::HTTP_CR_LF);
    }

    out.extend_from_slice(crate::consts::HTTP_CR_LF);
    out
}

/// The lines of a compiled h1 head - the first line, then the headers - without their line ends,
/// up to the empty line which ends the head.
fn h1_head_lines(head: &[u8]) -> Vec<&[u8]> {
    let mut lines = Vec::new();
    let mut rest = head;

    while let Some(end) = rest.windows(2).position(|pair| pair == b"\r\n") {
        let line = &rest[..end];

        if line.is_empty() {
            break;
        }

        lines.push(line);
        rest = &rest[end + 2..];
    }

    lines
}

/// The name and the value of a header line; `None` for a line which is not one, or not text.
fn split_header(line: &[u8]) -> Option<(&str, &str)> {
    let line = std::str::from_utf8(line).ok()?;
    let (name, value) = line.split_once(':')?;
    Some((name.trim(), value.trim()))
}

// ---- The headers of the hyper path ----

/// Every value of the header `name`, joined with `, `. `None`: there is none, or none is text.
pub fn header_values(headers: &HeaderMap, name: hyper::header::HeaderName) -> Option<String> {
    let values: Vec<&str> = headers
        .get_all(name)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect();

    if values.is_empty() {
        None
    } else {
        Some(values.join(", "))
    }
}

/// The headers of a request whose body was decrypted: its `Content-Encoding` replaced, and no
/// `Expect`. The framing is the caller's: it writes the length of the body it sends.
pub fn set_request_content_encoding(headers: &mut HeaderMap, content_encoding: Option<&str>) {
    headers.remove(hyper::header::CONTENT_ENCODING);
    headers.remove(hyper::header::EXPECT);

    if let Some(value) = content_encoding.and_then(|value| HeaderValue::from_str(value).ok()) {
        headers.insert(hyper::header::CONTENT_ENCODING, value);
    }
}

/// The headers of an answer whose body was decrypted or encrypted here: its `Content-Encoding`
/// and length replaced, and `Cache-Control: no-store` for one encrypted for the client unless it
/// has one.
pub fn set_answer_headers(
    headers: &mut HeaderMap,
    content_encoding: Option<&str>,
    encrypted_for_client: bool,
    content_length: usize,
) {
    headers.remove(hyper::header::CONTENT_ENCODING);
    headers.remove(hyper::header::CONTENT_LENGTH);
    headers.remove(hyper::header::TRANSFER_ENCODING);

    if let Some(value) = content_encoding.and_then(|value| HeaderValue::from_str(value).ok()) {
        headers.insert(hyper::header::CONTENT_ENCODING, value);
    }

    if encrypted_for_client && !headers.contains_key(hyper::header::CACHE_CONTROL) {
        headers.insert(
            hyper::header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        );
    }

    headers.insert(
        hyper::header::CONTENT_LENGTH,
        HeaderValue::from(content_length),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes128gcm_last_is_what_was_encrypted_last() {
        assert_eq!(before_aes128gcm("aes128gcm"), Some(""));
        assert_eq!(before_aes128gcm(" AES128GCM "), Some(""));
        assert_eq!(before_aes128gcm("gzip, aes128gcm"), Some("gzip"));
        assert_eq!(before_aes128gcm("gzip,aes128gcm"), Some("gzip"));

        assert_eq!(before_aes128gcm("gzip"), None);
        assert_eq!(before_aes128gcm("aes128gcm, gzip"), None);
        assert_eq!(before_aes128gcm(""), None);

        assert!(is_encrypted(Some("gzip, aes128gcm")));
        assert!(!is_encrypted(Some("gzip")));
        assert!(!is_encrypted(None));
    }

    #[test]
    fn the_answer_lists_aes128gcm_after_its_codings() {
        assert_eq!(answer_content_encoding(None), "aes128gcm");
        assert_eq!(answer_content_encoding(Some(" ")), "aes128gcm");
        assert_eq!(answer_content_encoding(Some("gzip")), "gzip, aes128gcm");
    }

    #[test]
    fn answers_without_a_body_are_not_encrypted() {
        assert!(answer_has_body(false, 200));
        assert!(answer_has_body(false, 404));
        assert!(!answer_has_body(true, 200));
        assert!(!answer_has_body(false, 204));
        assert!(!answer_has_body(false, 304));
        assert!(!answer_has_body(false, 101));
    }

    const REQUEST_HEAD: &[u8] = b"POST /api/orders HTTP/1.1\r\nHost: orders\r\nContent-Type: application/json\r\ncontent-encoding: gzip, aes128gcm\r\nTransfer-Encoding: chunked\r\nExpect: 100-continue\r\nX-Forwarded-For: 10.0.0.1\r\n\r\n";

    #[test]
    fn the_status_is_the_second_word_of_the_answer_head() {
        assert_eq!(h1_status_of(b"HTTP/1.1 200 OK\r\n\r\n"), Some(200));
        assert_eq!(
            h1_status_of(b"HTTP/1.1 404 Not Found\r\nA: b\r\n\r\n"),
            Some(404)
        );
        assert_eq!(h1_status_of(b"garbage\r\n\r\n"), None);
    }

    #[test]
    fn header_values_of_a_head_are_one_list() {
        assert_eq!(
            h1_header_values(REQUEST_HEAD, "Content-Encoding").as_deref(),
            Some("gzip, aes128gcm")
        );
        assert_eq!(
            h1_header_values(
                b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\ncontent-encoding: br\r\n\r\n",
                "content-encoding"
            )
            .as_deref(),
            Some("gzip, br")
        );
        assert_eq!(h1_header_values(REQUEST_HEAD, "Accept-Encoding"), None);
    }

    #[test]
    fn a_decrypted_request_goes_on_with_its_plain_framing() {
        let head = h1_request_head(REQUEST_HEAD, Some("gzip"), 42);

        assert_eq!(
            String::from_utf8(head).unwrap(),
            "POST /api/orders HTTP/1.1\r\nHost: orders\r\nContent-Type: application/json\r\nX-Forwarded-For: 10.0.0.1\r\nContent-Encoding: gzip\r\nContent-Length: 42\r\n\r\n"
        );

        let head = h1_request_head(REQUEST_HEAD, None, 0);
        assert!(String::from_utf8(head)
            .unwrap()
            .ends_with("X-Forwarded-For: 10.0.0.1\r\nContent-Length: 0\r\n\r\n"));

        // A request which came with no body and no framing goes on without a length.
        let get = b"GET /api/orders HTTP/1.1\r\nHost: orders\r\nAccept-Encoding: aes128gcm\r\n\r\n";
        assert_eq!(h1_request_head(get, None, 0), get.to_vec());
    }

    #[test]
    fn an_answer_head_tells_what_was_done_to_the_body() {
        // Encrypted for the client.
        let head = h1_answer_head(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n",
            Some("aes128gcm"),
            true,
            100,
        );

        assert_eq!(
            String::from_utf8(head).unwrap(),
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: aes128gcm\r\nCache-Control: no-store\r\nContent-Length: 100\r\n\r\n"
        );

        // A Cache-Control of the upstream stays.
        let head = h1_answer_head(
            b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nCache-Control: private\r\nContent-Length: 5\r\n\r\n",
            Some("gzip, aes128gcm"),
            true,
            39,
        );

        assert_eq!(
            String::from_utf8(head).unwrap(),
            "HTTP/1.1 200 OK\r\nCache-Control: private\r\nContent-Encoding: gzip, aes128gcm\r\nContent-Length: 39\r\n\r\n"
        );

        // Decrypted, and going on plain: no word of the encryption is left.
        let head = h1_answer_head(
            b"HTTP/1.1 200 OK\r\nContent-Encoding: aes128gcm\r\nCache-Control: no-store\r\nContent-Length: 40\r\n\r\n",
            None,
            false,
            8,
        );

        assert_eq!(
            String::from_utf8(head).unwrap(),
            "HTTP/1.1 200 OK\r\nCache-Control: no-store\r\nContent-Length: 8\r\n\r\n"
        );
    }

    #[test]
    fn the_sides_pass_the_bodies_as_they_are_with_the_same_keys() {
        let ids = |list: &[&str]| -> Vec<String> { list.iter().map(|id| id.to_string()).collect() };

        let (none, a, ab, ba, b) = (
            ids(&[]),
            ids(&["a"]),
            ids(&["a", "b"]),
            ids(&["b", "a"]),
            ids(&["b"]),
        );

        let sides = |client: &[String], upstream: &[String]| {
            EncryptionSides { client, upstream }.pass_as_they_are()
        };

        assert!(sides(&none, &none));
        assert!(sides(&a, &a));
        assert!(sides(&ab, &ba));

        assert!(!sides(&a, &none));
        assert!(!sides(&none, &a));
        assert!(!sides(&a, &b));
        assert!(!sides(&a, &ab));
    }

    #[test]
    fn the_steps_of_an_answer() {
        let key = BodyEncryptionKey::from_bytes("k", &[1; 32]).unwrap();

        let client_only = AnswerPlan {
            upstream_keys: Vec::new(),
            client_key: Some(key.clone()),
        };
        let upstream_only = AnswerPlan {
            upstream_keys: vec!["u".to_string()],
            client_key: None,
        };
        let both = AnswerPlan {
            upstream_keys: vec!["u".to_string()],
            client_key: Some(key),
        };

        // A plain answer: encrypted for the client, as it is otherwise.
        assert_eq!(client_only.steps(None, true), (false, true));
        assert_eq!(upstream_only.steps(None, true), (false, false));
        assert_eq!(both.steps(None, true), (false, true));

        // An encrypted one: opened when the upstream side has keys, and not encrypted again over
        // the upstream's own encryption.
        assert_eq!(client_only.steps(Some("aes128gcm"), true), (false, false));
        assert_eq!(upstream_only.steps(Some("aes128gcm"), true), (true, false));
        assert_eq!(both.steps(Some("gzip, aes128gcm"), true), (true, true));

        // No body: nothing.
        assert_eq!(both.steps(Some("aes128gcm"), false), (false, false));
    }

    #[test]
    fn the_hyper_headers_follow_the_same_rules() {
        let mut headers = HeaderMap::new();
        headers.insert(
            hyper::header::CONTENT_ENCODING,
            HeaderValue::from_static("gzip, aes128gcm"),
        );
        headers.insert(
            hyper::header::EXPECT,
            HeaderValue::from_static("100-continue"),
        );

        set_request_content_encoding(&mut headers, Some("gzip"));
        assert_eq!(
            headers.get(hyper::header::CONTENT_ENCODING).unwrap(),
            "gzip"
        );
        assert!(headers.get(hyper::header::EXPECT).is_none());

        set_request_content_encoding(&mut headers, None);
        assert!(headers.get(hyper::header::CONTENT_ENCODING).is_none());

        let mut headers = HeaderMap::new();
        headers.insert(
            hyper::header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
        set_answer_headers(&mut headers, Some("aes128gcm"), true, 77);
        assert_eq!(
            headers.get(hyper::header::CONTENT_ENCODING).unwrap(),
            "aes128gcm"
        );
        assert_eq!(
            headers.get(hyper::header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        assert_eq!(headers.get(hyper::header::CONTENT_LENGTH).unwrap(), "77");
        assert!(headers.get(hyper::header::TRANSFER_ENCODING).is_none());

        // Decrypted and going on plain.
        set_answer_headers(&mut headers, None, false, 5);
        assert!(headers.get(hyper::header::CONTENT_ENCODING).is_none());
        assert_eq!(headers.get(hyper::header::CONTENT_LENGTH).unwrap(), "5");
    }

    #[test]
    fn a_refusal_is_plain_text_and_a_415_names_the_coding_it_takes() {
        let response =
            String::from_utf8(EncryptedLocationRefusal::must_come_encrypted().h1_response())
                .unwrap();

        assert!(response.starts_with("HTTP/1.1 415"), "{response}");
        assert!(
            response.contains("Accept-Encoding: aes128gcm\r\n"),
            "{response}"
        );
        assert!(response.contains("text/plain"), "{response}");

        let response = EncryptedLocationRefusal::no_key_installed().hyper_response();
        assert_eq!(response.status(), 503);
        assert!(response
            .headers()
            .get(hyper::header::ACCEPT_ENCODING)
            .is_none());
    }
}
